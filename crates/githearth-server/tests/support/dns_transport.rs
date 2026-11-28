//! Loopback DNS servers used to verify the doctor's UDP and TCP client.

use super::*;
use tokio::net::{TcpListener, UdpSocket};

fn txt_answer(question: &[u8]) -> Vec<u8> {
    let mut response = question.to_vec();
    response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    // One TXT record with two strings, under the name in the question.
    response.extend_from_slice(&[0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60, 0, 6]);
    response.extend_from_slice(b"\x02ok\x0242");
    response
}

async fn bind_dns_listeners() -> (UdpSocket, TcpListener, SocketAddr) {
    for _ in 0..32 {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        match UdpSocket::bind(address).await {
            Ok(udp) => return (udp, tcp, address),
            // Ephemeral port allocation only reserves one transport.
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(error) => panic!("cannot bind DNS fixture on {address}: {error}"),
        }
    }
    panic!("could not reserve a loopback DNS port for both UDP and TCP");
}

#[tokio::test]
async fn txt_lookup_retries_a_truncated_udp_answer_over_tcp() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (udp, tcp, address) = bind_dns_listeners().await;
    let name = "_dmarc.example.test";
    let expected = build_query(name).unwrap();
    let client = tokio::task::spawn_blocking(move || lookup_txt(name, &[address]));
    let server = async {
        let mut buf = [0u8; 512];
        let (length, peer) = udp.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..length], expected);
        buf[2..4].copy_from_slice(&0x8380u16.to_be_bytes());
        udp.send_to(&buf[..length], peer).await.unwrap();
        let (mut stream, _) = tcp.accept().await.unwrap();
        let length = stream.read_u16().await.unwrap();
        let mut question = vec![0; usize::from(length)];
        stream.read_exact(&mut question).await.unwrap();
        assert_eq!(question, expected);
        let answer = txt_answer(&question);
        stream.write_u16(answer.len() as u16).await.unwrap();
        stream.write_all(&answer).await.unwrap();
    };
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap();
    assert_eq!(client.await.unwrap().unwrap(), ["ok42"]);
}

#[tokio::test]
async fn txt_lookup_can_use_an_ipv6_nameserver_as_its_only_resolver() {
    let udp = UdpSocket::bind("[::1]:0").await.unwrap();
    let address = udp.local_addr().unwrap();
    let name = "mail.example.test";
    let server = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (length, peer) = udp.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..length], build_query(name).unwrap());
        udp.send_to(&txt_answer(&buf[..length]), peer)
            .await
            .unwrap();
    });
    let answers = tokio::task::spawn_blocking(move || lookup_txt(name, &[address]))
        .await
        .unwrap();
    assert_eq!(answers.unwrap(), ["ok42"]);
    server.await.unwrap();
}
