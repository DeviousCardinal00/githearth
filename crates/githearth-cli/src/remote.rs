//! Read selected files and diffs at immutable revisions without cloning the
//! repository. Scion preview edits publish through the edits API.
//!
//! The credential is read from `GITHEARTH_TOKEN` so it never appears in the
//! process list or shell history. One request is one HTTP/1.1 connection.

use base64::Engine as _;
use githearth_core::{ObjectId, RevisionId};
use http_body_util::{
    BodyExt, Full, LengthLimitError, Limited, StreamBody, combinators::UnsyncBoxBody,
};
use hyper::{
    Request, Uri,
    body::{Body, Bytes, Frame},
    client::conn::http1,
    header,
};
// outbound-exempt: HTTP adapter for the CLI's explicitly selected server
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use serde::Deserialize;
use std::{
    convert::Infallible,
    error::Error,
    io::{self, Read, Write},
    net::{IpAddr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    runtime::{Builder, Runtime},
    sync::Notify,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use x509_cert::{
    Certificate,
    der::Decode,
    ext::pkix::{BasicConstraints, KeyUsage},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Paths per batch request; the server refuses more with 413.
const MAX_PATHS_PER_REQUEST: usize = 100;
/// Largest response body accepted: the 8 MiB batch budget base64-encoded plus
/// JSON overhead fits well within this, and so does a bounded compare.
const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(60);
const EXPECT_CONTINUE_THRESHOLD: usize = 64 * 1024;
const EXPECT_CONTINUE_TIMEOUT: Duration = Duration::from_secs(1);
const TOKEN_VAR: &str = "GITHEARTH_TOKEN";
const CA_FILE_VAR: &str = "GITHEARTH_CA_FILE";
const LOOPBACK_HTTP_VAR: &str = "GITHEARTH_ALLOW_LOOPBACK_HTTP";
const INVALID_URL: &str = "invalid server URL; expected http(s)://host[:port]";
type RequestBody = UnsyncBoxBody<Bytes, Infallible>;

pub fn usage() -> &'static str {
    "       githearth remote read <server-url> <org>/<repo> <revision> <path>...\n       \
     githearth remote diff <server-url> <org>/<repo> <base-revision> <head-revision> [path...]\n       \
     githearth remote edit <server-url> <org>/<repo> <operation-uuid> <edit-json-file>\n       \
     (remote commands read the credential from GITHEARTH_TOKEN)\n       \
     (GITHEARTH_CA_FILE adds PEM CA certificates to the public HTTPS roots)\n       \
     (HTTPS required; set GITHEARTH_ALLOW_LOOPBACK_HTTP=1 for loopback IP addresses)"
}

pub fn run(args: &[String]) -> Result<()> {
    let (command, rest) = args.split_first().ok_or_else(remote_usage)?;
    if !matches!(command.as_str(), "read" | "diff" | "edit") {
        return Err("unknown remote command; expected read, diff, edit".into());
    }
    // read: server, repository, commit, at least one path; diff: server,
    // repository, base, head.
    if rest.len() < 4 || command == "edit" && rest.len() != 4 {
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
        tls: if server.tls {
            Some(TlsConnector::from(tls_config()?))
        } else {
            None
        },
        server,
        repository,
        token,
        runtime: Builder::new_current_thread().enable_all().build()?,
    };
    let mut out = io::stdout().lock();
    match command.as_str() {
        "read" => read(&client, &full_revision(&rest[2])?, &rest[3..], &mut out),
        "diff" => {
            let base = full_revision(&rest[2])?;
            let head = full_revision(&rest[3])?;
            if std::mem::discriminant(&base) != std::mem::discriminant(&head) {
                return Err("comparison requires revisions of the same kind".into());
            }
            diff(
                &client,
                &revision_arg(&base),
                &revision_arg(&head),
                &rest[4..],
                &mut out,
            )
        }
        _ => edit(&client, &rest[2], &rest[3], &mut out),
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
fn full_revision(value: &str) -> Result<RevisionId> {
    if value.starts_with("scion:") {
        Ok(value.parse()?)
    } else {
        Ok(RevisionId::Git(full_commit(value)?))
    }
}

fn revision_arg(revision: &RevisionId) -> String {
    match revision {
        RevisionId::Git(commit) => commit.to_string(),
        RevisionId::Scion(_) => revision.to_string(),
    }
}

fn edit(client: &Client, operation: &str, path: &str, out: &mut impl Write) -> Result<()> {
    let operation = uuid::Uuid::parse_str(operation)?;
    if operation.is_nil() {
        return Err("operation ID must be a non-nil UUID".into());
    }
    let mut body = String::new();
    // Eight MiB of base64 content plus framing, paths and message fit here.
    const MAX_EDIT_BODY: usize = 12 * 1024 * 1024;
    std::fs::File::open(path)?
        .take(MAX_EDIT_BODY as u64 + 1)
        .read_to_string(&mut body)?;
    if body.len() > MAX_EDIT_BODY {
        return Err("edit JSON exceeds the upload limit".into());
    }
    let request: serde_json::Value = serde_json::from_str(&body)?;
    for field in ["base", "expected_target"] {
        match request.get(field) {
            Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::String(value))
                if matches!(value.parse::<RevisionId>(), Ok(RevisionId::Scion(_))) => {}
            _ => {
                return Err(
                    format!("edit JSON requires a Scion revision or null in {field}").into(),
                );
            }
        }
    }
    let reference = request["target_ref"]
        .as_str()
        .ok_or("edit JSON requires target_ref")?;
    let response = client.request_with_key(
        "POST",
        &format!("{}/edits", client.repository),
        Some(body),
        Some(&operation.to_string()),
    )?;
    let receipt: serde_json::Value = serde_json::from_slice(&response)?;
    let revision = receipt["revision"]
        .as_str()
        .ok_or("edit receipt has no revision")?;
    if receipt["operation_id"]
        .as_str()
        .and_then(|value| uuid::Uuid::parse_str(value).ok())
        != Some(operation)
        || receipt["ref"].as_str() != Some(reference)
        || !matches!(revision.parse::<RevisionId>(), Ok(RevisionId::Scion(_)))
    {
        return Err("edit receipt does not match the request".into());
    }
    writeln!(out, "{revision}")?;
    Ok(())
}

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
    base: &str,
    head: &str,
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
    if compare.base_id != base || compare.head_id != head {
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
        return Err("the server truncated this diff; any emitted patch may be partial".into());
    }
    Ok(())
}

struct Client {
    tls: Option<TlsConnector>,
    server: Server,
    repository: String,
    token: String,
    runtime: Runtime,
}

impl Client {
    /// Split rejected batches on HTTP 413, whether the request body or the
    /// response content is too large. A single path cannot be split further.
    fn batch_read(&self, revision: &RevisionId, paths: &[String]) -> Result<Vec<BatchFile>> {
        let commit = revision_arg(revision);
        let body = serde_json::json!({ "commit": &commit, "paths": paths });
        match self.request(
            "POST",
            &format!("{}/batch-read", self.repository),
            Some(body.to_string()),
        ) {
            Ok(body) => {
                let response: BatchResponse =
                    serde_json::from_slice(&body).map_err(|_| "unexpected batch-read response")?;
                if response.commit != commit || response.revision != revision.to_string() {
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
        body: Option<String>,
    ) -> std::result::Result<Bytes, RequestError> {
        self.request_with_key(method, path, body, None)
    }

    fn request_with_key(
        &self,
        method: &str,
        path: &str,
        body: Option<String>,
        operation: Option<&str>,
    ) -> std::result::Result<Bytes, RequestError> {
        let target = format!("{}/api/v1/{path}", self.server.prefix);
        let host = self.server.host_header();
        let body = body.map(Bytes::from);
        let build_request = |allow_expect| {
            let mut request = make_request(
                method,
                &target,
                &host,
                &self.token,
                body.clone(),
                allow_expect,
            )?;
            if let Some(operation) = operation {
                let value = header::HeaderValue::from_str(operation)
                    .map_err(|_| RequestError::Transport("invalid operation ID"))?;
                request.headers_mut().insert("idempotency-key", value);
            }
            Ok::<_, RequestError>(request)
        };
        let request = build_request(true)?;
        let sent_expect = request.headers().contains_key(header::EXPECT);
        let server = &self.server;
        let tls = self.tls.as_ref();
        self.runtime.block_on(async {
            timeout(TIMEOUT, async {
                // outbound-exempt: CLI request to the server explicitly selected on the command line
                match server.round_trip(request, tls).await {
                    Err(RequestError::Status(417)) if sent_expect => {
                        // outbound-exempt: retry to the same user-selected server without Expect
                        server.round_trip(build_request(false)?, tls).await
                    }
                    result => result,
                }
            })
            .await
            .map_err(|_| RequestError::Transport("request timed out"))?
        })
    }
}

#[derive(Debug)]
enum RequestError {
    Status(u16),
    Transport(&'static str),
}

impl From<RequestError> for Box<dyn Error> {
    fn from(error: RequestError) -> Self {
        match error {
            RequestError::Status(status) => format!("server answered HTTP {status}").into(),
            RequestError::Transport(message) => message.into(),
        }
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
        if url.contains(['?', '#']) {
            return Err(INVALID_URL.into());
        }
        let uri = url.parse::<Uri>().map_err(|_| INVALID_URL)?;
        let tls = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => return Err(INVALID_URL.into()),
        };
        let authority = uri.authority().ok_or(INVALID_URL)?.as_str();
        if authority.contains('@') {
            return Err(INVALID_URL.into());
        }
        let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let (host, after) = bracketed.split_once(']').ok_or(INVALID_URL)?;
            host.parse::<Ipv6Addr>().map_err(|_| INVALID_URL)?;
            let port = if after.is_empty() {
                None
            } else {
                Some(after.strip_prefix(':').ok_or(INVALID_URL)?)
            };
            (host, port)
        } else {
            match authority.rsplit_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            }
        };
        ServerName::try_from(host).map_err(|_| INVALID_URL)?;
        let port = match port {
            Some(port) => port.parse().map_err(|_| INVALID_URL)?,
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
            prefix: uri.path().trim_end_matches('/').to_owned(),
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

    async fn round_trip(
        &self,
        request: Request<RequestBody>,
        tls: Option<&TlsConnector>,
    ) -> std::result::Result<Bytes, RequestError> {
        // outbound-exempt: CLI connects to the user-selected server using TLS or explicitly enabled loopback HTTP
        let tcp = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(|_| RequestError::Transport("cannot connect to the server"))?;
        if let Some(tls) = tls {
            let name = ServerName::try_from(self.host.clone())
                .map_err(|_| RequestError::Transport(INVALID_URL))?;
            let stream = tls
                .connect(name, tcp)
                .await
                .map_err(|_| RequestError::Transport("TLS connection failed"))?;
            send_request(stream, request).await
        } else {
            send_request(tcp, request).await
        }
    }
}

fn make_request(
    method: &str,
    target: &str,
    host: &str,
    token: &str,
    body: Option<Bytes>,
    allow_expect: bool,
) -> std::result::Result<Request<RequestBody>, RequestError> {
    let mut authorization = header::HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| RequestError::Transport("invalid GITHEARTH_TOKEN"))?;
    authorization.set_sensitive(true);
    let mut request = Request::builder()
        .method(method)
        .uri(target)
        .header(header::HOST, host)
        .header(
            header::USER_AGENT,
            concat!("githearth-cli/", env!("CARGO_PKG_VERSION")),
        )
        .header(header::ACCEPT, "application/json")
        .header(header::ACCEPT_ENCODING, "identity")
        .header(header::CONNECTION, "close")
        .header(header::AUTHORIZATION, authorization);
    if let Some(body) = &body {
        request = request
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONTENT_LENGTH, body.len());
    }
    let body = body.unwrap_or_default();
    let invalid = |_| RequestError::Transport("cannot build HTTP request");
    if !allow_expect || body.len() < EXPECT_CONTINUE_THRESHOLD {
        return request
            .body(Full::new(body).boxed_unsync())
            .map_err(invalid);
    }

    // Give a gateway a chance to reject a large upload from its headers.
    // Start sending after a bounded wait if the gateway ignores Expect.
    let allow_upload = Arc::new(Notify::new());
    let continue_signal = Arc::clone(&allow_upload);
    let frames = futures_util::stream::once(async move {
        let _ = timeout(EXPECT_CONTINUE_TIMEOUT, continue_signal.notified()).await;
        Ok(Frame::data(body))
    });
    let mut request = request
        .header(header::EXPECT, "100-continue")
        .body(StreamBody::new(frames).boxed_unsync())
        .map_err(invalid)?;
    hyper::ext::on_informational(&mut request, move |response| {
        if response.status() == 100 {
            allow_upload.notify_one();
        }
    });
    Ok(request)
}

async fn send_request(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    request: Request<RequestBody>,
) -> std::result::Result<Bytes, RequestError> {
    let failed = |_| RequestError::Transport("HTTP request failed");
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(failed)?;
    let connection = tokio::spawn(connection);
    let result = async {
        let response = sender.send_request(request).await.map_err(failed)?;
        if !response.status().is_success() {
            return Err(RequestError::Status(response.status().as_u16()));
        }

        let body = response.into_body();
        if body.size_hint().lower() > MAX_RESPONSE_BYTES as u64 {
            return Err(RequestError::Transport("response too large"));
        }
        let body = Limited::new(body, MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|error| {
                if error.is::<LengthLimitError>() {
                    RequestError::Transport("response too large")
                } else {
                    RequestError::Transport("invalid or incomplete HTTP response body")
                }
            })?;
        Ok(body.to_bytes())
    }
    .await;
    connection.abort();
    result
}

fn tls_config() -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = std::env::var_os(CA_FILE_VAR) {
        let bundle = std::fs::read(path).map_err(|_| "cannot open GITHEARTH_CA_FILE")?;
        for certificate in parse_ca_bundle(&bundle)? {
            roots
                .add(certificate)
                .map_err(|_| "invalid certificate in GITHEARTH_CA_FILE")?;
        }
    }
    Ok(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

fn parse_ca_bundle(bundle: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    const INVALID_PEM: &str = "invalid PEM in GITHEARTH_CA_FILE; expected only CERTIFICATE blocks";
    let mut lines = std::str::from_utf8(bundle)
        .map_err(|_| INVALID_PEM)?
        .lines();
    let mut certificates = Vec::new();
    while let Some(line) = lines.find(|line| !line.trim_ascii().is_empty()) {
        if line != BEGIN {
            return Err(INVALID_PEM.into());
        }
        let mut base64 = String::new();
        loop {
            let line = lines.next().ok_or(INVALID_PEM)?;
            if line == END {
                break;
            }
            base64.push_str(line);
        }
        if base64.is_empty() {
            return Err(INVALID_PEM.into());
        }
        let der = base64::engine::general_purpose::STANDARD
            .decode(base64)
            .map_err(|_| INVALID_PEM)?;
        validate_ca_certificate(&der)?;
        certificates.push(CertificateDer::from(der));
    }
    if certificates.is_empty() {
        return Err("GITHEARTH_CA_FILE contains no PEM certificates".into());
    }
    Ok(certificates)
}

fn validate_ca_certificate(der: &[u8]) -> Result<()> {
    let invalid = |_| "invalid certificate in GITHEARTH_CA_FILE";
    let certificate = Certificate::from_der(der).map_err(invalid)?;
    let tbs = certificate.tbs_certificate;
    if !tbs
        .get::<BasicConstraints>()
        .map_err(invalid)?
        .is_some_and(|(_, constraints)| constraints.ca)
    {
        return Err("GITHEARTH_CA_FILE certificate requires basicConstraints CA:TRUE".into());
    }
    if tbs
        .get::<KeyUsage>()
        .map_err(invalid)?
        .is_some_and(|(_, usage)| !usage.key_cert_sign())
    {
        return Err("GITHEARTH_CA_FILE certificate Key Usage requires keyCertSign".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_certificate_requires_basic_constraints_and_honors_optional_key_usage() {
        use x509_cert::{
            der::{Encode, asn1::OctetString, oid::AssociatedOid},
            ext::pkix::KeyUsages,
        };

        let bundle = include_str!("../tests/fixtures/remote-tls/ca-bundle.pem");
        let bundle = bundle.trim_end().replace('\n', "\r\n");
        let certificates = parse_ca_bundle(bundle.as_bytes()).unwrap();
        assert_eq!(certificates.len(), 2);
        let mut certificate = Certificate::from_der(certificates[0].as_ref()).unwrap();
        let extensions = certificate.tbs_certificate.extensions.as_mut().unwrap();
        let key_usage = extensions
            .iter_mut()
            .find(|extension| extension.extn_id == KeyUsage::OID)
            .unwrap();
        // Trust anchor loading does not use the certificate's signature.
        key_usage.extn_value = OctetString::new(
            KeyUsage(KeyUsages::DigitalSignature.into())
                .to_der()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            validate_ca_certificate(&certificate.to_der().unwrap())
                .unwrap_err()
                .to_string(),
            "GITHEARTH_CA_FILE certificate Key Usage requires keyCertSign"
        );

        let extensions = certificate.tbs_certificate.extensions.as_mut().unwrap();
        extensions.retain(|extension| extension.extn_id != KeyUsage::OID);
        validate_ca_certificate(&certificate.to_der().unwrap()).unwrap();

        let extensions = certificate.tbs_certificate.extensions.as_mut().unwrap();
        extensions.retain(|extension| extension.extn_id != BasicConstraints::OID);
        assert_eq!(
            validate_ca_certificate(&certificate.to_der().unwrap())
                .unwrap_err()
                .to_string(),
            "GITHEARTH_CA_FILE certificate requires basicConstraints CA:TRUE"
        );
    }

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
}
