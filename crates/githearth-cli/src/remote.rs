//! The remote client (roadmap 9.1.b): reads selected files and a diff at full
//! commit IDs through the server's API, without cloning or fetching the
//! repository. Files come from `POST .../batch-read`; diffs come from the
//! existing `GET .../compare/{base}...{head}`.
//!
//! The credential is read from `GITHEARTH_TOKEN` so it never appears in the
//! process list or shell history. One request is one HTTP/1.1 connection.

use base64::Engine as _;
use githearth_core::{ObjectId, RevisionId};
use serde::Deserialize;
use std::{
    error::Error,
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, TcpStream},
    sync::Arc,
    time::Duration,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Paths per batch request; the server refuses more with 413.
const MAX_PATHS_PER_REQUEST: usize = 100;
/// Largest response body accepted: the 8 MiB batch budget base64-encoded plus
/// JSON overhead fits well within this, and so does a bounded compare.
const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(60);
const TOKEN_VAR: &str = "GITHEARTH_TOKEN";
const LOOPBACK_HTTP_VAR: &str = "GITHEARTH_ALLOW_LOOPBACK_HTTP";

pub fn usage() -> &'static str {
    "       githearth remote read <server-url> <org>/<repo> <commit> <path>...\n       \
     githearth remote diff <server-url> <org>/<repo> <base-commit> <head-commit> [path...]\n       \
     (remote commands read the credential from GITHEARTH_TOKEN)\n       \
     (HTTPS required; set GITHEARTH_ALLOW_LOOPBACK_HTTP=1 for loopback IP addresses)"
}

pub fn run(args: &[String]) -> Result<()> {
    let (command, rest) = args.split_first().ok_or_else(remote_usage)?;
    if command != "read" && command != "diff" {
        return Err("unknown remote command; expected read, diff".into());
    }
    // read: server, repository, commit, at least one path; diff: server,
    // repository, base, head.
    if rest.len() < 4 {
        return Err(remote_usage());
    }
    let server = Server::parse(
        &rest[0],
        std::env::var(LOOPBACK_HTTP_VAR).as_deref() == Ok("1"),
    )?;
    let repository = repository_path(&rest[1])?;
    let token = std::env::var(TOKEN_VAR)
        .ok()
        .filter(|t| !t.is_empty())
        .ok_or("GITHEARTH_TOKEN is not set")?;
    let client = Client {
        server,
        repository,
        token,
    };
    let mut out = io::stdout().lock();
    match command.as_str() {
        "read" => {
            let commit = full_commit(&rest[2])?;
            read(&client, &RevisionId::Git(commit), &rest[3..], &mut out)
        }
        _ => {
            let base = full_commit(&rest[2])?;
            let head = full_commit(&rest[3])?;
            diff(&client, &base, &head, &rest[4..], &mut out)
        }
    }
}

fn remote_usage() -> Box<dyn Error> {
    format!("usage:\n{}", usage()).into()
}

/// `org/repo` -> `organizations/org/repositories/repo`. Both parts use the
/// server's name alphabet, so neither needs escaping in a URL path.
fn repository_path(value: &str) -> Result<String> {
    let valid = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    };
    match value.split_once('/') {
        Some((org, repo)) if valid(org) && valid(repo) => {
            Ok(format!("organizations/{org}/repositories/{repo}"))
        }
        _ => Err(format!("invalid repository {value:?}; expected <org>/<repo>").into()),
    }
}

/// Only a full commit ID names an immutable revision; branch names would let
/// the two reads and the diff see different commits.
fn full_commit(value: &str) -> Result<ObjectId> {
    value.to_ascii_lowercase().parse().map_err(|_| {
        format!("invalid commit {value:?}; expected a full 40 or 64 hex commit ID").into()
    })
}

#[derive(Deserialize)]
struct BatchResponse {
    commit: String,
    revision: String,
    files: Vec<BatchFile>,
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum BatchFile {
    Ok {
        path: String,
        id: String,
        size: u64,
        binary: bool,
        truncated: bool,
        encoding: String,
        content: String,
    },
    Missing {
        path: String,
    },
}

impl BatchFile {
    fn path(&self) -> &str {
        match self {
            Self::Ok { path, .. } | Self::Missing { path } => path,
        }
    }
}

/// Print each file as one header line followed by exactly `returned` bytes and
/// a newline, so binary and newline-less content stays unambiguous:
///
/// `### "<escaped path>" ok id=<blob> size=<n> returned=<n> binary=<bool> truncated=<bool> revision=<revision>`
/// `### "<escaped path>" missing revision=<revision>`
fn read(
    client: &Client,
    revision: &RevisionId,
    paths: &[String],
    out: &mut impl Write,
) -> Result<()> {
    let mut missing = 0;
    for chunk in paths.chunks(MAX_PATHS_PER_REQUEST) {
        for file in client.batch_read(revision, chunk)? {
            match file {
                BatchFile::Ok {
                    path,
                    id,
                    size,
                    binary,
                    truncated,
                    encoding,
                    content,
                } => {
                    let bytes = match encoding.as_str() {
                        "utf-8" => content.into_bytes(),
                        "base64" => base64::engine::general_purpose::STANDARD
                            .decode(content.as_bytes())
                            .map_err(|_| "invalid base64 in batch-read response")?,
                        _ => return Err("unknown encoding in batch-read response".into()),
                    };
                    writeln!(
                        out,
                        "### {path:?} ok id={id} size={size} returned={} binary={binary} truncated={truncated} revision={revision}",
                        bytes.len()
                    )?;
                    out.write_all(&bytes)?;
                    out.write_all(b"\n")?;
                }
                BatchFile::Missing { path } => {
                    missing += 1;
                    writeln!(out, "### {path:?} missing revision={revision}")?;
                }
            }
        }
    }
    out.flush()?;
    if missing > 0 {
        return Err(format!("{missing} of {} paths missing", paths.len()).into());
    }
    Ok(())
}

#[derive(Deserialize)]
struct CompareResponse {
    base_id: String,
    head_id: String,
    truncated: bool,
    files: Vec<CompareFile>,
}

#[derive(Deserialize)]
struct CompareFile {
    old_path: String,
    new_path: String,
    patch: String,
}

/// Print the unified patch of every changed file, or only of the files whose
/// old or new path is in `paths`.
fn diff(
    client: &Client,
    base: &ObjectId,
    head: &ObjectId,
    paths: &[String],
    out: &mut impl Write,
) -> Result<()> {
    let body = client.request(
        "GET",
        &format!("{}/compare/{base}...{head}", client.repository),
        None,
    )?;
    let compare: CompareResponse =
        serde_json::from_slice(&body).map_err(|_| "unexpected compare response")?;
    if compare.base_id != base.as_str() || compare.head_id != head.as_str() {
        return Err("compare IDs do not match the requested commits".into());
    }
    for file in compare
        .files
        .iter()
        .filter(|f| paths.is_empty() || paths.iter().any(|p| *p == f.old_path || *p == f.new_path))
    {
        out.write_all(file.patch.as_bytes())?;
    }
    out.flush()?;
    if compare.truncated {
        eprintln!("githearth: warning: the server truncated this diff");
    }
    Ok(())
}

struct Client {
    server: Server,
    repository: String,
    token: String,
}

impl Client {
    /// Split rejected batches on HTTP 413, whether the request body or the
    /// response content is too large. A single path cannot be split further.
    fn batch_read(&self, revision: &RevisionId, paths: &[String]) -> Result<Vec<BatchFile>> {
        let RevisionId::Git(commit) = revision;
        let body = serde_json::json!({ "commit": commit.as_str(), "paths": paths });
        match self.request(
            "POST",
            &format!("{}/batch-read", self.repository),
            Some(body.to_string().as_bytes()),
        ) {
            Ok(body) => {
                let response: BatchResponse =
                    serde_json::from_slice(&body).map_err(|_| "unexpected batch-read response")?;
                if response.commit != commit.as_str() || response.revision != revision.to_string() {
                    return Err("batch-read revision does not match the requested commit".into());
                }
                if response.files.len() != paths.len() {
                    return Err("batch-read answered a different number of paths".into());
                }
                if response
                    .files
                    .iter()
                    .zip(paths)
                    .any(|(file, path)| file.path() != path)
                {
                    return Err("batch-read paths do not match the requested paths in order".into());
                }
                Ok(response.files)
            }
            Err(RequestError::Status(413)) if paths.len() > 1 => {
                let (left, right) = paths.split_at(paths.len() / 2);
                let mut files = self.batch_read(revision, left)?;
                files.extend(self.batch_read(revision, right)?);
                Ok(files)
            }
            Err(error) => Err(error.into()),
        }
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> std::result::Result<Vec<u8>, RequestError> {
        let target = format!("{}/api/v1/{path}", self.server.prefix);
        // outbound-exempt: CLI request to the server explicitly selected on the command line
        let (status, body) = self.server.round_trip(method, &target, &self.token, body)?;
        if (200..300).contains(&status) {
            return Ok(body);
        }
        Err(RequestError::Status(status))
    }
}

#[derive(Debug)]
enum RequestError {
    Status(u16),
    Transport(String),
}

impl From<RequestError> for Box<dyn Error> {
    fn from(error: RequestError) -> Self {
        match error {
            RequestError::Status(status) => format!("server answered HTTP {status}").into(),
            RequestError::Transport(message) => message.into(),
        }
    }
}

impl From<io::Error> for RequestError {
    fn from(error: io::Error) -> Self {
        RequestError::Transport(format!("request failed: {error}"))
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Server {
    tls: bool,
    host: String,
    port: u16,
    /// Any path the server is mounted under, without a trailing slash.
    prefix: String,
}

impl Server {
    fn parse(url: &str, allow_loopback_http: bool) -> Result<Self> {
        const INVALID: &str = "invalid server URL; expected http(s)://host[:port]";
        let (tls, rest) = if let Some(rest) = url.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err(INVALID.into());
        };
        let (authority, prefix) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].trim_end_matches('/')),
            None => (rest, ""),
        };
        if prefix.contains(['?', '#']) || authority.contains('@') {
            return Err(INVALID.into());
        }
        let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let (host, after) = bracketed.split_once(']').ok_or(INVALID)?;
            let port = if after.is_empty() {
                None
            } else {
                Some(after.strip_prefix(':').ok_or(INVALID)?)
            };
            (host, port)
        } else {
            match authority.rsplit_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            }
        };
        if host.is_empty() {
            return Err(INVALID.into());
        }
        let port = match port {
            Some(port) => port.parse().map_err(|_| INVALID)?,
            None if tls => 443,
            None => 80,
        };
        if !tls {
            if !host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()) {
                return Err("HTTPS is required for remote servers".into());
            }
            if !allow_loopback_http {
                return Err(format!("loopback HTTP requires {LOOPBACK_HTTP_VAR}=1").into());
            }
        }
        Ok(Self {
            tls,
            host: host.to_owned(),
            port,
            prefix: prefix.to_owned(),
        })
    }

    fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match (self.tls, self.port) {
            (true, 443) | (false, 80) => host,
            _ => format!("{host}:{}", self.port),
        }
    }

    fn round_trip(
        &self,
        method: &str,
        target: &str,
        token: &str,
        body: Option<&[u8]>,
    ) -> std::result::Result<(u16, Vec<u8>), RequestError> {
        // outbound-exempt: CLI connects to the user-selected server using TLS or explicitly enabled loopback HTTP
        let tcp = TcpStream::connect((self.host.as_str(), self.port)).map_err(|e| {
            RequestError::Transport(format!("cannot connect to {}: {e}", self.host_header()))
        })?;
        tcp.set_read_timeout(Some(TIMEOUT))?;
        tcp.set_write_timeout(Some(TIMEOUT))?;
        let mut stream: Box<dyn ReadWrite> = if self.tls {
            let name = rustls::pki_types::ServerName::try_from(self.host.clone())
                .map_err(|_| RequestError::Transport("invalid TLS server name".into()))?;
            let connection = rustls::ClientConnection::new(tls_config(), name)
                .map_err(|e| RequestError::Transport(format!("TLS setup failed: {e}")))?;
            Box::new(rustls::StreamOwned::new(connection, tcp))
        } else {
            Box::new(tcp)
        };
        let body = body.unwrap_or_default();
        let mut head = format!(
            "{method} {target} HTTP/1.1\r\nHost: {}\r\nUser-Agent: githearth-cli/{}\r\n\
             Accept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\
             Authorization: Bearer {token}\r\n",
            self.host_header(),
            env!("CARGO_PKG_VERSION"),
        );
        if method != "GET" {
            head.push_str("Content-Type: application/json\r\n");
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes())?;
        stream.write_all(body)?;
        stream.flush()?;
        read_response(&mut BufReader::new(stream))
    }
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

fn tls_config() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

fn protocol(what: &str) -> RequestError {
    RequestError::Transport(format!("invalid HTTP response: {what}"))
}

fn read_line(reader: &mut impl BufRead) -> std::result::Result<String, RequestError> {
    let mut line = Vec::new();
    reader.take(8192).read_until(b'\n', &mut line)?;
    if !line.ends_with(b"\n") {
        return Err(protocol("unterminated line"));
    }
    let line = String::from_utf8(line).map_err(|_| protocol("non-UTF-8 header"))?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

fn read_response(reader: &mut impl BufRead) -> std::result::Result<(u16, Vec<u8>), RequestError> {
    let mut status;
    let mut length = None;
    let mut chunked = false;
    loop {
        let line = read_line(reader)?;
        let mut parts = line.split_whitespace();
        if !matches!(parts.next(), Some("HTTP/1.1" | "HTTP/1.0")) {
            return Err(protocol("bad status line"));
        }
        status = parts
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| protocol("bad status code"))?;
        // Error bodies may contain sensitive request data. The status alone
        // determines the diagnostic and whether the batch can be retried.
        if !(100..300).contains(&status) {
            return Ok((status, Vec::new()));
        }
        for _ in 0..200 {
            let line = read_line(reader)?;
            if line.is_empty() {
                break;
            }
            let (name, value) = line.split_once(':').ok_or_else(|| protocol("bad header"))?;
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                length = Some(
                    value
                        .parse::<usize>()
                        .map_err(|_| protocol("bad content length"))?,
                );
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                chunked = value.to_ascii_lowercase().contains("chunked");
            }
        }
        // Skip interim 1xx responses; they carry no body.
        if !(100..200).contains(&status) {
            break;
        }
    }
    let too_large = || RequestError::Transport("response too large".into());
    let mut body = Vec::new();
    if chunked {
        loop {
            let line = read_line(reader)?;
            let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
                .map_err(|_| protocol("bad chunk size"))?;
            if size == 0 {
                break;
            }
            if size > MAX_RESPONSE_BYTES - body.len() {
                return Err(too_large());
            }
            let start = body.len();
            body.resize(start + size, 0);
            reader.read_exact(&mut body[start..])?;
            read_line(reader)?;
        }
    } else if let Some(length) = length {
        if length > MAX_RESPONSE_BYTES {
            return Err(too_large());
        }
        body.resize(length, 0);
        reader.read_exact(&mut body)?;
    } else {
        reader
            .take(MAX_RESPONSE_BYTES as u64 + 1)
            .read_to_end(&mut body)?;
        if body.len() > MAX_RESPONSE_BYTES {
            return Err(too_large());
        }
    }
    Ok((status, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_urls_parse() {
        for (url, tls, host, port, prefix) in [
            ("http://127.0.0.1:8080", false, "127.0.0.1", 8080, ""),
            ("https://git.example.com", true, "git.example.com", 443, ""),
            ("https://git.example.com/", true, "git.example.com", 443, ""),
            ("https://h/base/", true, "h", 443, "/base"),
            ("http://[::1]:9000", false, "::1", 9000, ""),
        ] {
            assert_eq!(
                Server::parse(url, !tls).unwrap(),
                Server {
                    tls,
                    host: host.into(),
                    port,
                    prefix: prefix.into()
                },
                "{url}"
            );
        }
        for url in [
            "",
            "ftp://h",
            "http://",
            "http://h:x",
            "http://u@h",
            "http://h/a?b",
            "h:80",
        ] {
            assert!(Server::parse(url, true).is_err(), "{url}");
        }
    }

    #[test]
    fn plaintext_requires_a_loopback_ip_and_explicit_opt_in() {
        for url in ["http://127.0.0.1", "http://[::1]"] {
            assert!(Server::parse(url, false).is_err(), "{url}");
            assert!(Server::parse(url, true).is_ok(), "{url}");
        }
        for url in [
            "http://git.example.com",
            "http://127.0.0.1.example.com",
            "http://192.0.2.1",
            "http://[2001:db8::1]",
        ] {
            assert!(Server::parse(url, true).is_err(), "{url}");
        }
    }

    #[test]
    fn repository_and_commit_arguments_are_validated() {
        assert_eq!(
            repository_path("acme/widgets.rs").unwrap(),
            "organizations/acme/repositories/widgets.rs"
        );
        for bad in ["acme", "acme/", "/w", "a/b/c", "a/..", "a/w?x", "a/w%2f"] {
            assert!(repository_path(bad).is_err(), "{bad}");
        }
        let sha1 = "A".repeat(40);
        assert_eq!(full_commit(&sha1).unwrap().as_str(), "a".repeat(40));
        assert!(full_commit(&"b".repeat(64)).is_ok());
        for bad in ["main", "abc123", &"g".repeat(40), &"a".repeat(41)] {
            assert!(full_commit(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn responses_parse_with_length_chunked_and_eof_bodies() {
        let mut fixed =
            &b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhiXX"[..];
        assert_eq!(read_response(&mut fixed).unwrap(), (200, b"hi".to_vec()));
        let mut chunked =
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n1;x\r\nd\r\n0\r\n\r\n"[..];
        assert_eq!(
            read_response(&mut chunked).unwrap(),
            (200, b"abcd".to_vec())
        );
        let mut eof = &b"HTTP/1.0 200 OK\r\n\r\nrest"[..];
        assert_eq!(read_response(&mut eof).unwrap(), (200, b"rest".to_vec()));
        let mut big = &b"HTTP/1.1 200 OK\r\nContent-Length: 999999999999\r\n\r\n"[..];
        assert!(read_response(&mut big).is_err());
        let mut garbage = &b"SSH-2.0-OpenSSH\r\n"[..];
        assert!(read_response(&mut garbage).is_err());
    }

    #[test]
    fn overflowing_chunk_size_is_rejected() {
        let response = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n{:x}\r\n",
            usize::MAX
        );
        let error = read_response(&mut response.as_bytes()).unwrap_err();
        assert_eq!(
            Box::<dyn Error>::from(error).to_string(),
            "response too large"
        );
    }
}
