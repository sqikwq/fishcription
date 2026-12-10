//! Shared helpers for the CLI integration tests.
//!
//! Each [`User`] owns an isolated temp directory with its own configuration,
//! state and file-backed clipboard, so tests never touch the developer's real
//! environment and never need X11/Wayland.

#![allow(dead_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Output;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use assert_cmd::Command;
use tempfile::TempDir;

pub struct User {
    root: TempDir,
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
    pub clipboard_file: PathBuf,
    discord_api_base: Option<String>,
}

impl User {
    pub fn new() -> Self {
        let root = TempDir::new().expect("temp dir");
        let config_dir = root.path().join("config");
        let state_dir = root.path().join("state");
        let clipboard_file = root.path().join("clipboard.txt");

        Self {
            root,
            config_dir,
            state_dir,
            clipboard_file,
            discord_api_base: None,
        }
    }

    /// Points the Discord client at a local mock server.
    pub fn use_discord(&mut self, base_url: &str) {
        self.discord_api_base = Some(base_url.to_string());
    }

    pub fn fish(&self) -> Command {
        let mut command = assert_cmd::cargo::cargo_bin_cmd!("fish");
        command
            .env("FISH_CONFIG_DIR", &self.config_dir)
            .env("FISH_STATE_DIR", &self.state_dir)
            .env("FISH_CLIPBOARD_FILE", &self.clipboard_file)
            .env("FISH_PASSPHRASE", "test-passphrase")
            .env_remove("FISH_DISCORD_TOKEN")
            .env_remove("FISH_DISCORD_API_BASE")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_STATE_HOME");
        if let Some(base) = &self.discord_api_base {
            command.env("FISH_DISCORD_API_BASE", base);
        }
        command
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.fish().args(args).output().expect("run fish")
    }

    /// A plain `std::process::Command` for tests that spawn concurrently.
    pub fn command(&self) -> std::process::Command {
        let mut command = std::process::Command::new(assert_cmd::cargo::cargo_bin("fish"));
        command
            .env("FISH_CONFIG_DIR", &self.config_dir)
            .env("FISH_STATE_DIR", &self.state_dir)
            .env("FISH_CLIPBOARD_FILE", &self.clipboard_file)
            .env("FISH_PASSPHRASE", "test-passphrase")
            .env_remove("FISH_DISCORD_TOKEN")
            .env_remove("FISH_DISCORD_API_BASE")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_STATE_HOME");
        if let Some(base) = &self.discord_api_base {
            command.env("FISH_DISCORD_API_BASE", base);
        }
        command
    }

    pub fn token_file(&self) -> PathBuf {
        self.config_dir.join("discord.token")
    }

    /// Creates the identity and returns its formatted fingerprint.
    pub fn init(&self, name: &str) -> String {
        let output = self.run(&["init", "--name", name]);
        assert!(
            output.status.success(),
            "init {name} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .expect("utf8")
            .lines()
            .find_map(|line| line.strip_prefix("Fingerprint: "))
            .map(str::trim)
            .unwrap_or_default()
            .to_string()
    }

    pub fn public_key(&self) -> String {
        let output = self.run(&["key", "export", "--public"]);
        assert!(
            output.status.success(),
            "key export failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("utf8")
    }

    /// Writes a file under this user's temp directory and returns its path.
    pub fn write_file(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.root.path().join(name);
        fs::write(&path, contents).expect("write helper file");
        path
    }

    /// Adds `other`'s public key as a contact named `name`.
    pub fn add_contact(&self, name: &str, other: &User) {
        let path = self.write_file(&format!("{name}.asc"), &other.public_key());
        let output = self.run(&["contacts", "add", name, path.to_str().expect("utf8 path")]);
        assert!(
            output.status.success(),
            "contacts add {name} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    pub fn clipboard_text(&self) -> String {
        fs::read_to_string(&self.clipboard_file).unwrap_or_default()
    }

    pub fn state_file(&self, name: &str) -> PathBuf {
        self.state_dir.join(name)
    }

    pub fn config_set(&self, key: &str, value: &str) {
        let output = self.run(&["config", "set", key, value]);
        assert!(
            output.status.success(),
            "config set {key}={value} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// One request captured by [`MockDiscord`].
#[derive(Debug, Clone)]
pub struct MockRequest {
    pub method: String,
    pub path: String,
    pub body: String,
    pub authorization: String,
}

/// Response returned by the mock handler.
#[derive(Debug, Clone)]
pub struct MockResponse {
    pub status: u16,
    pub body: String,
}

impl MockResponse {
    pub fn ok(body: impl Into<String>) -> Self {
        Self {
            status: 200,
            body: body.into(),
        }
    }

    pub fn status(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            body: body.into(),
        }
    }
}

type Handler = dyn Fn(&MockRequest) -> MockResponse + Send + Sync;

/// Minimal blocking HTTP/1.1 server for Discord API tests.
pub struct MockDiscord {
    base_url: String,
    requests: Arc<Mutex<Vec<MockRequest>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockDiscord {
    pub fn start(handler: impl Fn(&MockRequest) -> MockResponse + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        listener
            .set_nonblocking(true)
            .expect("non-blocking listener");
        let address = listener.local_addr().expect("local address");

        let requests: Arc<Mutex<Vec<MockRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let handler: Arc<Handler> = Arc::new(handler);

        let handle = {
            let requests = Arc::clone(&requests);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            // Accepted sockets inherit the listener's non-blocking
                            // mode on Windows. Switch back to blocking I/O before
                            // reading so a slow client cannot look like EOF.
                            let _ = stream.set_nonblocking(false);

                            let response = match read_http_request(&mut stream) {
                                Ok(request) => {
                                    let mut log = requests
                                        .lock()
                                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                                    log.push(request.clone());
                                    drop(log);
                                    handler(&request)
                                }
                                Err(err) => MockResponse::status(err.status(), err.body()),
                            };

                            write_http_response(&mut stream, response);
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            })
        };

        Self {
            base_url: format!("http://{address}"),
            requests,
            stop,
            handle: Some(handle),
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn requests(&self) -> Vec<MockRequest> {
        self.requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

impl Drop for MockDiscord {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Why the mock could not parse a request. The server still answers the client.
enum ReadError {
    BadRequest(String),
    Io(String),
}

impl ReadError {
    fn status(&self) -> u16 {
        match self {
            Self::BadRequest(_) => 400,
            Self::Io(_) => 500,
        }
    }

    fn body(&self) -> String {
        let message = match self {
            Self::BadRequest(message) | Self::Io(message) => message,
        };
        let escaped = message.replace('\\', "\\\\").replace('"', "\\\"");
        format!(r#"{{"code":0,"message":"mock request error: {escaped}"}}"#)
    }
}

fn read_http_request(stream: &mut TcpStream) -> Result<MockRequest, ReadError> {
    if let Err(err) = stream.set_nonblocking(false) {
        return Err(ReadError::Io(format!("cannot set blocking mode: {err}")));
    }
    if let Err(err) = stream.set_read_timeout(Some(Duration::from_millis(200))) {
        return Err(ReadError::Io(format!("cannot set read timeout: {err}")));
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut data = Vec::new();
    let mut header_end = None;
    let mut body_len = 0usize;

    loop {
        let mut buffer = [0u8; 4096];
        match stream.read(&mut buffer) {
            Ok(0) => {
                return Err(ReadError::BadRequest(
                    "connection closed before a complete request".to_string(),
                ))
            }
            Ok(read) => {
                data.extend_from_slice(&buffer[..read]);

                if header_end.is_none() {
                    if let Some(position) = data.windows(4).position(|window| window == b"\r\n\r\n")
                    {
                        header_end = Some(position + 4);
                        body_len = content_length(&data[..position]);
                    }
                }

                if let Some(end) = header_end {
                    if data.len() >= end + body_len {
                        return parse_request(&data, end, body_len);
                    }
                }

                if data.len() > 1_000_000 {
                    return Err(ReadError::BadRequest(
                        "request headers are too large".to_string(),
                    ));
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                if Instant::now() >= deadline {
                    return Err(ReadError::Io(format!(
                        "timed out waiting for a complete request: {err}"
                    )));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(err) => return Err(ReadError::Io(format!("cannot read request: {err}"))),
        }
    }
}

fn content_length(headers: &[u8]) -> usize {
    String::from_utf8_lossy(headers)
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0)
}

fn parse_request(data: &[u8], end: usize, body_len: usize) -> Result<MockRequest, ReadError> {
    if end < 4 || end > data.len() {
        return Err(ReadError::BadRequest(
            "malformed request headers".to_string(),
        ));
    }

    let header = String::from_utf8_lossy(&data[..end - 4]);
    let body_end = (end + body_len).min(data.len());
    let body = String::from_utf8_lossy(&data[end..body_end]).to_string();

    let mut lines = header.lines();
    let request_line = lines
        .next()
        .ok_or_else(|| ReadError::BadRequest("empty request line".to_string()))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| ReadError::BadRequest("missing request method".to_string()))?
        .to_string();
    let path = parts
        .next()
        .ok_or_else(|| ReadError::BadRequest("missing request path".to_string()))?
        .to_string();
    let authorization = lines
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("authorization") {
                Some(value.trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_default();

    Ok(MockRequest {
        method,
        path,
        body,
        authorization,
    })
}

fn write_http_response(stream: &mut TcpStream, response: MockResponse) {
    let _ = stream.set_nonblocking(false);

    let reason = match response.status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let body = response.body.into_bytes();
    let head = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        response.status,
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&body);
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Both);
}
