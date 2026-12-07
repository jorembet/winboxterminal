use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;
use wbterm::{exec_command, exec_commands};

#[derive(Debug, Deserialize)]
struct ApiExecRequest {
    host: String,
    #[serde(default = "default_port")]
    port: u16,
    #[serde(default = "default_user")]
    user: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    commands: Option<Vec<String>>,
    #[serde(default = "default_timeout")]
    timeout_secs: u64,
    #[serde(default = "default_idle_ms")]
    idle_ms: u64,
}

fn default_port() -> u16 {
    8291
}
fn default_user() -> String {
    "admin".to_string()
}
fn default_timeout() -> u64 {
    10
}
fn default_idle_ms() -> u64 {
    500
}

const MAX_BODY_BYTES: usize = 256 * 1024;

fn write_json_response(stream: &mut TcpStream, status: u16, status_text: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status} {status_text}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Headers: Content-Type, Authorization, X-API-Key\r\n\
         Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn read_http_request(
    stream: &mut TcpStream,
) -> Result<(String, String, HashMap<String, String>, Vec<u8>), String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut buf = Vec::<u8>::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        let n = stream
            .read(&mut tmp)
            .map_err(|e| format!("read header: {e}"))?;
        if n == 0 {
            return Err("EOF sebelum header selesai".to_string());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 32 * 1024 {
            return Err("Header terlalu besar".to_string());
        }
    };

    let head_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head_str.lines();
    let req_line = lines.next().ok_or("Request kosong")?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_uppercase();
    let path = parts.next().unwrap_or("/").to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if content_len > MAX_BODY_BYTES {
        return Err("Body terlalu besar".to_string());
    }

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let need = (content_len - body.len()).min(tmp.len());
        let n = stream
            .read(&mut tmp[..need])
            .map_err(|e| format!("read body: {e}"))?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    Ok((method, path, headers, body))
}

fn check_auth(headers: &HashMap<String, String>, expected_token: &Option<String>) -> bool {
    let Some(token) = expected_token.as_deref() else {
        return true;
    };
    if token.is_empty() {
        return true;
    }
    if let Some(auth) = headers.get("authorization") {
        if let Some(bearer) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
            if bearer.trim() == token {
                return true;
            }
        }
    }
    if let Some(key) = headers.get("x-api-key") {
        if key.trim() == token {
            return true;
        }
    }
    false
}

fn handle_client(mut stream: TcpStream, api_token: Arc<Option<String>>) {
    let (method, path, headers, body) = match read_http_request(&mut stream) {
        Ok(v) => v,
        Err(e) => {
            let err = json!({"ok": false, "error": e}).to_string();
            write_json_response(&mut stream, 400, "Bad Request", &err);
            return;
        }
    };

    if method == "OPTIONS" {
        write_json_response(&mut stream, 204, "No Content", "");
        return;
    }

    let route = path.split('?').next().unwrap_or(&path);

    if method == "GET" && route == "/health" {
        let resp = json!({
            "ok": true,
            "service": "wbterm",
            "version": env!("CARGO_PKG_VERSION"),
        })
        .to_string();
        write_json_response(&mut stream, 200, "OK", &resp);
        return;
    }

    if !check_auth(&headers, &api_token) {
        let err = json!({"ok": false, "error": "Unauthorized: API token tidak valid"}).to_string();
        write_json_response(&mut stream, 401, "Unauthorized", &err);
        return;
    }

    if method == "POST" && route == "/api/exec" {
        let req: ApiExecRequest = match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => {
                let err = json!({"ok": false, "error": format!("JSON tidak valid: {e}")}).to_string();
                write_json_response(&mut stream, 400, "Bad Request", &err);
                return;
            }
        };

        if req.host.trim().is_empty() {
            let err = json!({"ok": false, "error": "Field 'host' wajib diisi"}).to_string();
            write_json_response(&mut stream, 400, "Bad Request", &err);
            return;
        }

        let exec_res = if let Some(cmds) = req.commands.as_ref().filter(|c| !c.is_empty()) {
            exec_commands(
                req.host.trim(),
                req.port,
                &req.user,
                &req.password,
                cmds,
                req.timeout_secs,
                req.idle_ms,
            )
        } else if let Some(cmd) = req.command.as_deref().filter(|c| !c.trim().is_empty()) {
            exec_command(
                req.host.trim(),
                req.port,
                &req.user,
                &req.password,
                cmd,
                req.timeout_secs,
                req.idle_ms,
            )
        } else {
            let err =
                json!({"ok": false, "error": "Isi field 'command' atau 'commands'"}).to_string();
            write_json_response(&mut stream, 400, "Bad Request", &err);
            return;
        };

        match exec_res {
            Ok(result) => {
                let body = serde_json::to_string(&result).unwrap_or_else(|_| "{}".to_string());
                write_json_response(&mut stream, 200, "OK", &body);
            }
            Err(e) => {
                let err = json!({"ok": false, "error": e}).to_string();
                write_json_response(&mut stream, 502, "Bad Gateway", &err);
            }
        }
        return;
    }

    let err = json!({"ok": false, "error": format!("Endpoint tidak ditemukan: {method} {route}")})
        .to_string();
    write_json_response(&mut stream, 404, "Not Found", &err);
}

pub fn run_http_server(bind: &str, api_token: Option<String>) -> Result<(), String> {
    let listener =
        TcpListener::bind(bind).map_err(|e| format!("Gagal bind HTTP API di {bind}: {e}"))?;
    let auth_info = if api_token.as_deref().is_some_and(|t| !t.is_empty()) {
        "AKTIF (Bearer / X-API-Key)"
    } else {
        "NONAKTIF (gunakan --api-token untuk produksi)"
    };
    eprintln!("wbterm HTTP API berjalan di http://{bind}");
    eprintln!("  GET  /health");
    eprintln!("  POST /api/exec  (Auth: {auth_info})");

    let token = Arc::new(api_token);
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let tok = token.clone();
                std::thread::spawn(move || handle_client(stream, tok));
            }
            Err(e) => eprintln!("Accept error: {e}"),
        }
    }
    Ok(())
}
