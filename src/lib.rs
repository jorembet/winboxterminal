pub mod winbox;

use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
pub use winbox::WinboxTerminalClient;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandOutput {
    pub command: String,
    pub output: String,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecResult {
    pub ok: bool,
    pub host: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub results: Option<Vec<CommandOutput>>,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Menghapus escape sequence ANSI/VT100 dari output terminal RouterOS.
pub fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    while let Some(nc) = chars.next() {
                        if ('@'..='~').contains(&nc) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(nc) = chars.next() {
                        if nc == '\x07' {
                            break;
                        }
                        if nc == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some('(' | ')') => {
                    chars.next();
                    let _ = chars.next();
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
        } else if c != '\r' {
            out.push(c);
        }
    }
    out
}

fn drain_initial_banner(client: &mut WinboxTerminalClient) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut quiet_since = Instant::now();
    while Instant::now() < deadline {
        let chunk = client.receive_terminal_output(80)?;
        if !chunk.is_empty() {
            quiet_since = Instant::now();
        } else if quiet_since.elapsed() >= Duration::from_millis(300) {
            break;
        }
    }
    Ok(())
}

fn run_single_on_client(
    client: &mut WinboxTerminalClient,
    cmd: &str,
    max_wait_secs: u64,
    idle_ms: u64,
) -> Result<(String, String), String> {
    let line = format!("{cmd}\r");
    client.send_terminal_input(line.as_bytes())?;

    let deadline = Instant::now() + Duration::from_secs(max_wait_secs.max(3));
    let idle_dur = Duration::from_millis(idle_ms.clamp(150, 5000));
    let mut last_data = Instant::now();
    let mut got_any = false;
    let mut raw_bytes = Vec::<u8>::with_capacity(1024);

    while Instant::now() < deadline {
        let chunk = client.receive_terminal_output(80)?;
        if !chunk.is_empty() {
            got_any = true;
            last_data = Instant::now();
            raw_bytes.extend_from_slice(&chunk);
        } else if got_any && last_data.elapsed() >= idle_dur {
            break;
        }
    }

    let raw = String::from_utf8_lossy(&raw_bytes).into_owned();
    let cleaned = strip_ansi(&raw);
    Ok((cleaned, raw))
}

fn open_authenticated_client(
    host: &str,
    port: u16,
    user: &str,
    password: &str,
    timeout_secs: u64,
    cols: u32,
    rows: u32,
) -> Result<WinboxTerminalClient, String> {
    let mut client = WinboxTerminalClient::new(host, port, timeout_secs);
    client.connect()?;
    client.authenticate(user, password)?;
    let opened = client.open_terminal(password, cols, rows)?;
    if !opened {
        client.close();
        return Err("Router menolak pembukaan sesi terminal.".to_string());
    }
    client.send_ready_signal()?;
    Ok(client)
}

/// Eksekusi satu perintah RouterOS lewat WinBox M2 (untuk pemakaian sebagai library / API).
pub fn exec_command(
    host: &str,
    port: u16,
    user: &str,
    password: &str,
    command: &str,
    timeout_secs: u64,
    idle_ms: u64,
) -> Result<ExecResult, String> {
    let started = Instant::now();
    let mut client = open_authenticated_client(host, port, user, password, timeout_secs, 160, 40)?;
    let res = (|| {
        drain_initial_banner(&mut client)?;
        run_single_on_client(&mut client, command, timeout_secs.max(12), idle_ms)
    })();
    client.close();

    let (output, raw) = res?;
    Ok(ExecResult {
        ok: true,
        host: host.to_string(),
        port,
        output: Some(output),
        raw: Some(raw),
        results: None,
        elapsed_ms: started.elapsed().as_millis() as u64,
        error: None,
    })
}

/// Eksekusi beberapa perintah RouterOS sekaligus dalam satu koneksi WinBox M2.
pub fn exec_commands(
    host: &str,
    port: u16,
    user: &str,
    password: &str,
    commands: &[String],
    timeout_secs: u64,
    idle_ms: u64,
) -> Result<ExecResult, String> {
    let started = Instant::now();
    let mut client = open_authenticated_client(host, port, user, password, timeout_secs, 160, 40)?;
    let res: Result<Vec<CommandOutput>, String> = (|| {
        drain_initial_banner(&mut client)?;
        let mut out = Vec::with_capacity(commands.len());
        for cmd in commands {
            let (output, raw) =
                run_single_on_client(&mut client, cmd, timeout_secs.max(12), idle_ms)?;
            out.push(CommandOutput {
                command: cmd.clone(),
                output,
                raw,
            });
        }
        Ok(out)
    })();
    client.close();

    let results = res?;
    Ok(ExecResult {
        ok: true,
        host: host.to_string(),
        port,
        output: None,
        raw: None,
        results: Some(results),
        elapsed_ms: started.elapsed().as_millis() as u64,
        error: None,
    })
}
