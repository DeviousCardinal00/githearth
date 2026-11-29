//! The remote client against a stub HTTP server that speaks the batch-read
//! and compare contracts. The stub records every request, so the tests can
//! show that no Git transport endpoint (clone or fetch) is ever touched.

use rustls::{
    ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    path::Path,
    process::{Command, Output},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

const TOKEN: &str = "gth_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const BASE: &str = "1111111111111111111111111111111111111111";
const HEAD: &str = "2222222222222222222222222222222222222222";

#[derive(Clone, Debug)]
struct Request {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

struct Stub {
    url: String,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl Stub {
    fn start(handler: impl Fn(&Request) -> (u16, Value) + Send + 'static) -> Self {
        Self::start_raw(move |request| {
            let (status, body) = handler(request);
            (status, "application/json", body.to_string())
        })
    }

    fn start_raw(
        handler: impl Fn(&Request) -> (u16, &'static str, String) + Send + 'static,
    ) -> Self {
        Self::start_response(move |request| {
            let (status, content_type, body) = handler(request);
            response_with_length(status, content_type, &body)
        })
    }

    fn start_response(handler: impl Fn(&Request) -> String + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let request = read_request(&mut BufReader::new(stream.try_clone().unwrap()));
                let response = handler(&request);
                recorded.lock().unwrap().push(request);
                stream.write_all(response.as_bytes()).unwrap();
            }
        });
        Self { url, requests }
    }

    fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }
}

fn response_with_length(status: u16, content_type: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} X\r\nContent-Type: {content_type}\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn read_request_headers(reader: &mut impl BufRead) -> Request {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap().to_owned();
    let target = parts.next().unwrap().to_owned();
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        headers.push((name.to_owned(), value.trim().to_owned()));
    }
    Request {
        method,
        target,
        headers,
        body: Vec::new(),
    }
}

fn read_body(reader: &mut impl BufRead, request: &mut Request) {
    let length = request
        .header("content-length")
        .map_or(0, |value| value.parse().unwrap());
    request.body.resize(length, 0);
    reader.read_exact(&mut request.body).unwrap();
}

fn read_request(reader: &mut impl BufRead) -> Request {
    let mut request = read_request_headers(reader);
    read_body(reader, &mut request);
    request
}

fn remote(args: &[&str]) -> Output {
    remote_command(args)
        .env("GITHEARTH_ALLOW_LOOPBACK_HTTP", "1")
        .output()
        .unwrap()
}

fn remote_command(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_githearth"));
    command
        .arg("remote")
        .args(args)
        .env_remove("GITHEARTH_CA_FILE")
        .env("GITHEARTH_TOKEN", TOKEN);
    command
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

/// Answer every path as a small text file, except paths starting with
/// `missing`, in request order.
fn batch_files(request: &Request) -> Vec<Value> {
    request.json()["paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            let path = p.as_str().unwrap();
            if path.starts_with("missing") {
                json!({"path": path, "status": "missing"})
            } else {
                let content = format!("content of {path}\n");
                json!({"path": path, "status": "ok", "id": "a".repeat(40),
                       "size": content.len(), "binary": false, "truncated": false,
                       "encoding": "utf-8", "content": content})
            }
        })
        .collect()
}

fn batch(request: &Request) -> (u16, Value) {
    let commit = request.json()["commit"].as_str().unwrap().to_owned();
    let algorithm = if commit.len() == 40 { "sha1" } else { "sha256" };
    (
        200,
        json!({"commit": commit, "revision": format!("git:{algorithm}:{commit}"),
               "files": batch_files(request), "total_bytes": 0}),
    )
}

#[test]
fn reads_two_files_and_their_diff_without_a_clone() {
    let stub = Stub::start(|request| {
        if request.target.ends_with("/batch-read") {
            let commit = request.json()["commit"].as_str().unwrap().to_owned();
            let text = if commit == BASE { "old\n" } else { "new\n" };
            return (
                200,
                json!({"commit": commit, "revision": format!("git:sha1:{commit}"),
                       "files": [
                    {"path": "src/lib.rs", "status": "ok", "id": "b".repeat(40), "size": 4,
                     "binary": false, "truncated": false, "encoding": "utf-8", "content": text},
                    {"path": "logo.png", "status": "ok", "id": "c".repeat(40), "size": 4,
                     "binary": true, "truncated": false, "encoding": "base64",
                     "content": "iVAAAQ=="}],
                       "total_bytes": 8}),
            );
        }
        (
            200,
            json!({"base_id": BASE, "head_id": HEAD, "merge_base": BASE,
                   "ahead_by": 1, "behind_by": 0, "commits_truncated": false,
                   "mergeable": {"status": "clean", "conflicts": []}, "commits": [],
                   "truncated": false, "files": [
                {"old_path": "src/lib.rs", "new_path": "src/lib.rs", "status": "modified",
                 "additions": 1, "deletions": 1, "binary": false,
                 "patch": "diff --git a/src/lib.rs b/src/lib.rs\n-old\n+new\n"},
                {"old_path": "logo.png", "new_path": "logo.png", "status": "modified",
                 "additions": 0, "deletions": 0, "binary": true,
                 "patch": "diff --git a/logo.png b/logo.png\nBinary files differ\n"},
                {"old_path": "other.txt", "new_path": "other.txt", "status": "modified",
                 "additions": 1, "deletions": 0, "binary": false,
                 "patch": "diff --git a/other.txt b/other.txt\n+x\n"}]}),
        )
    });

    let repo = "acme/widgets";
    let base = remote(&["read", &stub.url, repo, BASE, "src/lib.rs", "logo.png"]);
    assert!(base.status.success(), "{}", stderr(&base));
    let expected = |commit: &str, text: &str| {
        let mut bytes = format!(
            "### \"src/lib.rs\" ok id={} size=4 returned=4 binary=false truncated=false revision=git:sha1:{commit}\n{text}\n\
             ### \"logo.png\" ok id={} size=4 returned=4 binary=true truncated=false revision=git:sha1:{commit}\n",
            "b".repeat(40),
            "c".repeat(40)
        )
        .into_bytes();
        bytes.extend_from_slice(&[0x89, 0x50, 0x00, 0x01, b'\n']);
        bytes
    };
    assert_eq!(base.stdout, expected(BASE, "old\n"));

    let head = remote(&["read", &stub.url, repo, HEAD, "src/lib.rs", "logo.png"]);
    assert!(head.status.success(), "{}", stderr(&head));
    assert_eq!(head.stdout, expected(HEAD, "new\n"));

    let diff = remote(&[
        "diff",
        &stub.url,
        repo,
        BASE,
        HEAD,
        "src/lib.rs",
        "logo.png",
    ]);
    assert!(diff.status.success(), "{}", stderr(&diff));
    assert_eq!(
        stdout(&diff),
        "diff --git a/src/lib.rs b/src/lib.rs\n-old\n+new\n\
         diff --git a/logo.png b/logo.png\nBinary files differ\n"
    );
    assert!(diff.stderr.is_empty());

    let requests = stub.requests();
    let api = "/api/v1/organizations/acme/repositories/widgets";
    let targets: Vec<_> = requests
        .iter()
        .map(|r| format!("{} {}", r.method, r.target))
        .collect();
    assert_eq!(
        targets,
        [
            format!("POST {api}/batch-read"),
            format!("POST {api}/batch-read"),
            format!("GET {api}/compare/{BASE}...{HEAD}"),
        ]
    );
    for request in &requests {
        assert_eq!(
            request.header("authorization"),
            Some(format!("Bearer {TOKEN}").as_str())
        );
    }
    assert_eq!(
        requests[0].json(),
        json!({"commit": BASE, "paths": ["src/lib.rs", "logo.png"]})
    );
    assert_eq!(requests[1].json()["commit"], HEAD);
    assert_eq!(requests[0].header("content-type"), Some("application/json"));
}

#[test]
fn truncated_blob_prints_full_size_and_exact_returned_bytes() {
    let stub = Stub::start(|_| {
        (
            200,
            json!({"commit": BASE, "revision": format!("git:sha1:{BASE}"), "files": [{
                "path": "large.bin", "status": "ok", "id": "c".repeat(40),
                "size": 1_048_576, "binary": true, "truncated": true,
                "encoding": "base64", "content": "iVAAAQ=="
            }], "total_bytes": 4}),
        )
    });
    let output = remote(&["read", &stub.url, "acme/w", BASE, "large.bin"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let mut expected = format!(
        "### \"large.bin\" ok id={} size=1048576 returned=4 binary=true truncated=true revision=git:sha1:{BASE}\n",
        "c".repeat(40)
    )
    .into_bytes();
    expected.extend_from_slice(b"\x89P\0\x01\n");
    assert_eq!(output.stdout, expected);
}

#[test]
fn whole_diff_is_printed_without_paths_and_renames_match_either_path() {
    let stub = Stub::start(|_| {
        (
            200,
            json!({"base_id": BASE, "head_id": HEAD, "truncated": false, "files": [
                {"old_path": "a", "new_path": "b", "patch": "rename\n"},
                {"old_path": "c", "new_path": "c", "patch": "change\n"}]}),
        )
    });
    let output = remote(&["diff", &stub.url, "acme/w", BASE, HEAD]);
    assert!(output.status.success());
    assert_eq!(stdout(&output), "rename\nchange\n");
    assert!(output.stderr.is_empty());
    for path in ["a", "b"] {
        let output = remote(&["diff", &stub.url, "acme/w", BASE, HEAD, path]);
        assert!(output.status.success(), "{}", stderr(&output));
        assert_eq!(stdout(&output), "rename\n");
    }
}

#[test]
fn truncated_diffs_fail_even_when_the_requested_path_is_omitted() {
    let stub = Stub::start(|_| {
        (
            200,
            json!({"base_id": BASE, "head_id": HEAD, "truncated": true, "files": [
                {"old_path": "included", "new_path": "included", "patch": "change\n"}]}),
        )
    });
    for (path, patch) in [("omitted", ""), ("included", "change\n")] {
        let output = remote(&["diff", &stub.url, "acme/w", BASE, HEAD, path]);
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(stdout(&output), patch);
        assert_eq!(
            stderr(&output),
            "githearth: the server truncated this diff; any emitted patch may be partial\n"
        );
    }
}

#[test]
fn diff_rejects_peeled_ids_before_printing_a_patch() {
    let tag_id = "3333333333333333333333333333333333333333";
    let stub = Stub::start(|_| {
        (
            200,
            json!({"base_id": BASE, "head_id": HEAD, "truncated": false, "files": [
                {"old_path": "a", "new_path": "a", "patch": "change\n"}]}),
        )
    });
    for (base, head) in [(tag_id, HEAD), (BASE, tag_id)] {
        let output = remote(&["diff", &stub.url, "acme/w", base, head]);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            stderr(&output),
            "githearth: compare IDs do not match the requested commits\n"
        );
    }
}

#[test]
fn missing_paths_are_listed_and_fail_the_command() {
    let stub = Stub::start(batch);
    let output = remote(&["read", &stub.url, "acme/w", BASE, "missing.txt", "here"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stdout(&output),
        format!(
            "### \"missing.txt\" missing revision=git:sha1:{BASE}\n\
             ### \"here\" ok id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa size=16 returned=16 binary=false truncated=false revision=git:sha1:{BASE}\n\
             content of here\n\n"
        )
    );
    assert_eq!(stderr(&output), "githearth: 1 of 2 paths missing\n");
}

#[test]
fn read_headers_escape_found_and_missing_paths() {
    let stub = Stub::start(batch);
    let found = "sub/a\nb\\\".txt";
    let missing = "missing\r\nb\\\".txt";
    let output = remote(&["read", &stub.url, "acme/w", BASE, found, missing]);
    assert_eq!(output.status.code(), Some(1));
    let content = format!("content of {found}\n");
    let size = content.len();
    assert_eq!(
        stdout(&output),
        format!(
            "### \"sub/a\\nb\\\\\\\".txt\" ok id={} size={size} returned={size} binary=false truncated=false revision=git:sha1:{BASE}\n{content}\n\
             ### \"missing\\r\\nb\\\\\\\".txt\" missing revision=git:sha1:{BASE}\n",
            "a".repeat(40)
        )
    );
    assert_eq!(stub.requests()[0].json()["paths"], json!([found, missing]));
}

#[test]
fn sha256_reads_print_the_validated_typed_revision() {
    let stub = Stub::start(batch);
    let lowercase = "ab".repeat(32);
    let output = remote(&["read", &stub.url, "acme/w", &lowercase.to_uppercase(), "a"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains(&format!(" revision=git:sha256:{lowercase}\n")));
    assert_eq!(stub.requests()[0].json()["commit"], lowercase);
}

#[test]
fn inconsistent_or_missing_revision_is_rejected_before_printing_files() {
    for revision in [
        Some(format!("git:sha1:{HEAD}")),
        Some(format!("git:sha256:{BASE}")),
        Some(BASE.to_owned()),
        None,
    ] {
        let stub = Stub::start(move |request| {
            let (status, mut body) = batch(request);
            if let Some(revision) = &revision {
                body["revision"] = json!(revision);
            } else {
                body.as_object_mut().unwrap().remove("revision");
            }
            (status, body)
        });
        let output = remote(&["read", &stub.url, "acme/w", BASE, "a"]);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(stderr(&output).contains("batch-read"));
    }
}

#[test]
fn substituted_or_reordered_paths_are_rejected_before_printing_files() {
    for paths in [["a", "stale"], ["b", "a"]] {
        let stub = Stub::start(move |request| {
            let (status, mut body) = batch(request);
            for (file, path) in body["files"].as_array_mut().unwrap().iter_mut().zip(paths) {
                file["path"] = json!(path);
            }
            (status, body)
        });
        let output = remote(&["read", &stub.url, "acme/w", BASE, "a", "b"]);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            stderr(&output),
            "githearth: batch-read paths do not match the requested paths in order\n"
        );
    }
}

#[test]
fn successful_records_require_content_even_for_an_empty_file() {
    let stub = Stub::start(|request| {
        let (status, mut body) = batch(request);
        let file = body["files"][1].as_object_mut().unwrap();
        file.insert("size".into(), json!(0));
        file.remove("content");
        (status, body)
    });
    let output = remote(&["read", &stub.url, "acme/w", BASE, "a", "b"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        stderr(&output),
        "githearth: unexpected batch-read response\n"
    );
}

#[test]
fn more_than_one_hundred_paths_are_split_in_order() {
    let stub = Stub::start(batch);
    let paths: Vec<String> = (0..150).map(|i| format!("f{i}")).collect();
    let mut args = vec!["read", &stub.url, "acme/w", BASE];
    args.extend(paths.iter().map(String::as_str));
    let output = remote(&args);
    assert!(output.status.success(), "{}", stderr(&output));
    let order: Vec<_> = stdout(&output)
        .lines()
        .filter_map(|l| l.strip_prefix("### "))
        .map(|l| l.split(' ').next().unwrap().trim_matches('"').to_owned())
        .collect();
    assert_eq!(order, paths);
    let sizes: Vec<_> = stub
        .requests()
        .iter()
        .map(|r| r.json()["paths"].as_array().unwrap().len())
        .collect();
    assert_eq!(sizes, [100, 50]);
}

#[test]
fn over_budget_batches_are_halved_and_retried() {
    for (content_type, error) in [
        ("application/json", r#"{"error":"batch over budget"}"#),
        ("text/plain", "request body too large"),
    ] {
        assert_batches_are_halved(content_type, error);
    }
}

fn assert_batches_are_halved(content_type: &'static str, error: &'static str) {
    let stub = Stub::start_raw(move |request| {
        if request.json()["paths"].as_array().unwrap().len() > 2 {
            (413, content_type, error.to_owned())
        } else {
            let (status, body) = batch(request);
            (status, "application/json", body.to_string())
        }
    });
    let output = remote(&["read", &stub.url, "acme/w", BASE, "a", "b", "c", "d", "e"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let order: Vec<_> = stdout(&output)
        .lines()
        .filter_map(|l| l.strip_prefix("### "))
        .map(|l| l.split(' ').next().unwrap().trim_matches('"').to_owned())
        .collect();
    assert_eq!(order, ["a", "b", "c", "d", "e"]);
    let sizes: Vec<_> = stub
        .requests()
        .iter()
        .map(|r| r.json()["paths"].as_array().unwrap().len())
        .collect();
    assert_eq!(sizes, [5, 2, 3, 1, 2]);

    // One path that is over budget by itself is an error, not a loop.
    let stub = Stub::start_raw(move |_| (413, content_type, error.to_owned()));
    let output = remote(&["read", &stub.url, "acme/w", BASE, "a", "b"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stderr(&output), "githearth: server answered HTTP 413\n");
    // [a, b] is refused, then [a] alone is refused and the command stops.
    assert_eq!(stub.requests().len(), 2);
}

#[test]
fn a_gateway_can_reject_a_large_batch_from_its_headers() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let gateway = thread::spawn(move || {
        let mut first = BufReader::new(listener.accept().unwrap().0);
        let request = read_request_headers(&mut first);
        assert_eq!(request.method, "POST");
        assert!(request.target.ends_with("/batch-read"));
        assert!(
            request
                .header("content-length")
                .unwrap()
                .parse::<usize>()
                .unwrap()
                > 100_000
        );
        assert_eq!(request.header("expect"), Some("100-continue"));
        assert!(first.buffer().is_empty());
        first
            .get_mut()
            .write_all(
                b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
        drop(first);

        let mut retries = Vec::new();
        for send_continue in [true, false] {
            let mut stream = BufReader::new(listener.accept().unwrap().0);
            let mut request = read_request_headers(&mut stream);
            assert_eq!(request.header("expect"), Some("100-continue"));
            if send_continue {
                stream
                    .get_mut()
                    .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                    .unwrap();
            }
            read_body(&mut stream, &mut request);
            retries.push(request.json()["paths"].clone());
            let (status, body) = batch(&request);
            let response = response_with_length(status, "application/json", &body.to_string());
            stream.get_mut().write_all(response.as_bytes()).unwrap();
        }
        retries
    });
    let paths: Vec<_> = (0..48)
        .map(|i| format!("f{i}-{}", "x".repeat(3000)))
        .collect();
    let mut args = vec!["read", &url, "acme/w", BASE];
    args.extend(paths.iter().map(String::as_str));
    let output = remote(&args);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        gateway.join().unwrap(),
        [json!(paths[..24]), json!(paths[24..])]
    );
    let order: Vec<_> = stdout(&output)
        .lines()
        .filter_map(|line| line.strip_prefix("### "))
        .map(|line| line.split(' ').next().unwrap().trim_matches('"').to_owned())
        .collect();
    assert_eq!(order, paths);
}

#[test]
fn a_proxy_rejecting_expect_gets_one_retry_without_it() {
    for retry_status in [200, 413, 417] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let proxy = thread::spawn(move || {
            let mut first = BufReader::new(listener.accept().unwrap().0);
            let first_request = read_request_headers(&mut first);
            assert_eq!(first_request.header("expect"), Some("100-continue"));
            assert!(first.buffer().is_empty());
            let response = response_with_length(417, "text/plain", "expectation failed");
            first.get_mut().write_all(response.as_bytes()).unwrap();
            drop(first);

            let mut attempts = Vec::new();
            let statuses: &[_] = if retry_status == 413 {
                &[413, 200, 200]
            } else {
                std::slice::from_ref(&retry_status)
            };
            for &status in statuses {
                let mut stream = BufReader::new(listener.accept().unwrap().0);
                let mut request = read_request_headers(&mut stream);
                assert_eq!(request.header("expect"), None);
                assert_eq!(request.method, "POST");
                assert_eq!(request.target, first_request.target);
                assert_eq!(
                    request.header("authorization"),
                    first_request.header("authorization")
                );
                read_body(&mut stream, &mut request);
                attempts.push(request.json());
                let response = if status == 200 {
                    response_with_length(status, "application/json", &batch(&request).1.to_string())
                } else {
                    response_with_length(status, "text/plain", "")
                };
                stream.get_mut().write_all(response.as_bytes()).unwrap();
            }
            attempts
        });

        let paths: Vec<_> = (0..24)
            .map(|i| format!("f{i}-{}", "x".repeat(3000)))
            .collect();
        let mut args = vec!["read", &url, "acme/w", BASE];
        args.extend(paths.iter().map(String::as_str));
        let output = remote(&args);
        if retry_status == 417 {
            assert_eq!(output.status.code(), Some(1));
            assert_eq!(stderr(&output), "githearth: server answered HTTP 417\n");
            assert!(output.stdout.is_empty());
        } else {
            assert!(output.status.success(), "{}", stderr(&output));
            let order: Vec<_> = stdout(&output)
                .lines()
                .filter_map(|line| line.strip_prefix("### "))
                .map(|line| line.split(' ').next().unwrap().trim_matches('"').to_owned())
                .collect();
            assert_eq!(order, paths);
        }

        let mut expected = vec![json!({"commit": BASE, "paths": paths})];
        if retry_status == 413 {
            expected.extend([
                json!({"commit": BASE, "paths": paths[..12]}),
                json!({"commit": BASE, "paths": paths[12..]}),
            ]);
        }
        assert_eq!(proxy.join().unwrap(), expected);
    }
}

#[test]
fn http_response_framing_and_size_limits_are_enforced() {
    let body = json!({
        "base_id": BASE,
        "head_id": HEAD,
        "truncated": false,
        "files": [{"old_path": "a", "new_path": "a", "patch": "change\n"}],
    });
    let body = body.to_string();
    for response in [
        format!("HTTP/1.0 200 OK\r\n\r\n{body}"),
        format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x};x\r\n{body}\r\n0\r\n\r\n",
            body.len()
        ),
    ] {
        let stub = Stub::start_response(move |_| response.clone());
        let output = remote(&["diff", &stub.url, "acme/w", BASE, HEAD]);
        assert!(output.status.success(), "{}", stderr(&output));
        assert_eq!(stdout(&output), "change\n");
    }
    for response in [
        "HTTP/1.1 200 OK\r\nContent-Length: 999999999999\r\n\r\n".to_owned(),
        format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n{:x}\r\n",
            usize::MAX
        ),
        "SSH-2.0-OpenSSH\r\n".to_owned(),
    ] {
        let stub = Stub::start_response(move |_| response.clone());
        let output = remote(&["diff", &stub.url, "acme/w", BASE, HEAD]);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn server_errors_are_reported_without_echoing_credentials() {
    let stub = Stub::start(|request| {
        if request.method == "GET" {
            (
                401,
                json!({"error": request.header("authorization").unwrap()}),
            )
        } else {
            (404, json!({"error": "revision not found"}))
        }
    });
    let output = remote(&["read", &stub.url, "acme/w", BASE, "a"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stderr(&output), "githearth: server answered HTTP 404\n");
    assert!(output.stdout.is_empty());
    let output = remote(&["diff", &stub.url, "acme/w", BASE, HEAD]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stderr(&output), "githearth: server answered HTTP 401\n");
}

#[test]
fn https_uses_the_custom_ca_bundle_and_still_verifies_the_server_name() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/remote-tls");
    let certificate = CertificateDer::from_pem_file(fixtures.join("server.pem")).unwrap();
    let key = PrivateKeyDer::from_pem_file(fixtures.join("server-key.pem")).unwrap();
    let config = Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut requests = Vec::new();
        for stream in listener.incoming().take(3) {
            let mut stream = stream.unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut connection = ServerConnection::new(Arc::clone(&config)).unwrap();
            if connection.complete_io(&mut stream).is_err() {
                continue;
            }
            let mut stream = StreamOwned::new(connection, stream);
            let request = read_request(&mut BufReader::new(&mut stream));
            let (status, body) = batch(&request);
            let response = response_with_length(status, "application/json", &body.to_string());
            stream.write_all(response.as_bytes()).unwrap();
            requests.push(request);
        }
        requests
    });
    let run = |url: &str, custom_ca| {
        let mut command = remote_command(&["read", url, "acme/w", BASE, "a"]);
        if custom_ca {
            command.env("GITHEARTH_CA_FILE", fixtures.join("ca-bundle.pem"));
        }
        command.output().unwrap()
    };

    let url = format!("https://{address}");
    let untrusted = run(&url, false);
    let wrong_name = run(&format!("https://localhost:{}", address.port()), true);
    let trusted = run(&url, true);
    for output in [untrusted, wrong_name] {
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(stderr(&output), "githearth: TLS connection failed\n");
        assert!(output.stdout.is_empty());
    }
    assert!(trusted.status.success(), "{}", stderr(&trusted));
    assert!(stdout(&trusted).ends_with("content of a\n\n"));
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].header("authorization"),
        Some(format!("Bearer {TOKEN}").as_str())
    );
}

#[test]
fn custom_ca_file_errors_do_not_echo_the_path_or_credential() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/remote-tls");
    let output = remote_command(&["read", "https://127.0.0.1:1", "acme/w", BASE, "a"])
        .env("GITHEARTH_CA_FILE", fixtures.join("missing").join(TOKEN))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stderr(&output),
        "githearth: cannot open GITHEARTH_CA_FILE\n"
    );
    assert!(output.stdout.is_empty());
}

#[test]
fn https_rejects_an_entire_invalid_ca_bundle() {
    let ca = include_str!("fixtures/remote-tls/ca-bundle.pem");
    let leaf = include_str!("fixtures/remote-tls/server.pem");
    let (_, issuer) = ca.split_once("-----END CERTIFICATE-----\n").unwrap();
    let private_key = include_str!("fixtures/remote-tls/server-key.pem");
    let invalid_pem = "invalid PEM in GITHEARTH_CA_FILE; expected only CERTIFICATE blocks";
    let cases = [
        (
            "empty",
            "\r\n\n".to_owned(),
            "GITHEARTH_CA_FILE contains no PEM certificates",
        ),
        (
            "corrupted footer",
            ca.replacen(
                "-----END CERTIFICATE-----",
                &format!("-----END CERTIFICATE-----{TOKEN}"),
                1,
            ),
            invalid_pem,
        ),
        ("trailing text", format!("{ca}{TOKEN}\n"), invalid_pem),
        (
            "non-certificate block",
            format!("{ca}{private_key}"),
            invalid_pem,
        ),
        (
            "unclosed block",
            format!("{ca}-----BEGIN CERTIFICATE-----\nAA==\n"),
            invalid_pem,
        ),
        (
            "invalid base64",
            format!("{ca}-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n"),
            invalid_pem,
        ),
        (
            "invalid DER",
            format!("{ca}-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"),
            "invalid certificate in GITHEARTH_CA_FILE",
        ),
        (
            "full chain",
            format!("{leaf}{issuer}"),
            "GITHEARTH_CA_FILE certificate requires basicConstraints CA:TRUE",
        ),
    ];
    let path = std::env::temp_dir().join(format!("githearth-ca-{}.pem", uuid::Uuid::new_v4()));
    for (case, bundle, message) in cases {
        fs::write(&path, bundle).unwrap();
        let output = remote_command(&["read", "https://127.0.0.1:1", "acme/w", BASE, "a"])
            .env("GITHEARTH_CA_FILE", &path)
            .output();
        fs::remove_file(&path).unwrap();
        let output = output.unwrap();
        assert_eq!(output.status.code(), Some(1), "{case}");
        assert_eq!(stderr(&output), format!("githearth: {message}\n"), "{case}");
        assert!(output.stdout.is_empty(), "{case}");
    }
}

#[test]
fn credential_bearing_urls_are_rejected_without_echoing_the_url() {
    let output = remote(&[
        "read",
        "https://git-user:dummy-secret@git.example.test",
        "acme/w",
        BASE,
        "a",
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        stderr(&output),
        "githearth: invalid server URL; expected http(s)://host[:port]\n"
    );
}

#[test]
fn server_url_queries_and_fragments_are_rejected_without_echoing_them() {
    for url in [
        "https://git.example.test?token=dummy-secret",
        "https://git.example.test#dummy-secret",
        "https://git.example.test/prefix?token=dummy-secret",
        "https://git.example.test/prefix#dummy-secret",
    ] {
        let output = remote(&["read", url, "acme/w", BASE, "a"]);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            stderr(&output),
            "githearth: invalid server URL; expected http(s)://host[:port]\n"
        );
    }
}

#[test]
fn remote_requests_do_not_follow_redirects() {
    let destination = Stub::start(batch);
    let location = format!("{}/batch-read", destination.url);
    let selected = Stub::start_response(move |_| {
        format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n"
        )
    });
    let output = remote(&["read", &selected.url, "acme/w", BASE, "a"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(stderr(&output), "githearth: server answered HTTP 307\n");
    assert_eq!(selected.requests().len(), 1);
    assert!(destination.requests().is_empty());
}

#[test]
fn loopback_http_sends_no_request_without_opt_in() {
    let stub = Stub::start(batch);
    let args = ["read", &stub.url, "acme/w", BASE, "a"];
    let output = remote_command(&args)
        .env_remove("GITHEARTH_ALLOW_LOOPBACK_HTTP")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("loopback HTTP requires GITHEARTH_ALLOW_LOOPBACK_HTTP=1"));
    assert!(stub.requests().is_empty());

    let output = remote(&args);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stub.requests().len(), 1);
}

#[test]
fn invalid_arguments_send_no_request() {
    let stub = Stub::start(batch);
    for (args, error) in [
        (
            vec!["fetch", &stub.url, "a/b", BASE, "p"],
            "unknown remote command; expected read, diff",
        ),
        (vec!["read", &stub.url, "a/b", BASE], "usage:"),
        (vec!["diff", &stub.url, "a/b", BASE], "usage:"),
        (
            vec!["read", &stub.url, "a/b", "main", "p"],
            "invalid commit \"main\"",
        ),
        (
            vec!["diff", &stub.url, "a/b", BASE, "abc123"],
            "invalid commit \"abc123\"",
        ),
        (
            vec!["read", &stub.url, "a", BASE, "p"],
            "invalid repository \"a\"",
        ),
        (
            vec!["read", "ftp://h", "a/b", BASE, "p"],
            "invalid server URL",
        ),
    ] {
        let output = remote(&args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(
            stderr(&output).starts_with(&format!("githearth: {error}")),
            "{args:?}: {}",
            stderr(&output)
        );
    }
    let output = remote_command(&["read", &stub.url, "a/b", BASE, "p"])
        .env_remove("GITHEARTH_TOKEN")
        .env("GITHEARTH_ALLOW_LOOPBACK_HTTP", "1")
        .output()
        .unwrap();
    assert_eq!(stderr(&output), "githearth: GITHEARTH_TOKEN is not set\n");
    assert!(stub.requests().is_empty());
}
