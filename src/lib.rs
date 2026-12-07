pub mod winbox;

use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
pub use winbox::mac_transport::{is_mac_address, MAC_WINBOX_PORT};
pub use winbox::mndp::{discover_neighbors, NeighborInfo};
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

/// Menghapus escape sequence ANSI/VT100 dan merapikan carriage-return redraw dari output terminal RouterOS.
pub fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut cr_pending = false;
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
        } else if c == '\r' {
            cr_pending = true;
        } else if c == '\n' {
            cr_pending = false;
            out.push('\n');
        } else {
            if cr_pending {
                cr_pending = false;
                let line_start = out.rfind('\n').map(|i| i + 1).unwrap_or(0);
                out.truncate(line_start);
            }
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
    bind_ip: Option<&str>,
) -> Result<WinboxTerminalClient, String> {
    let mut client = WinboxTerminalClient::new(host, port, timeout_secs)
        .with_bind_ip(bind_ip.map(|s| s.to_string()));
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

/// Eksekusi satu perintah RouterOS lewat WinBox M2 (TCP atau MAC-WinBox).
pub fn exec_command(
    host: &str,
    port: u16,
    user: &str,
    password: &str,
    command: &str,
    timeout_secs: u64,
    idle_ms: u64,
) -> Result<ExecResult, String> {
    exec_command_with_bind(host, port, user, password, command, timeout_secs, idle_ms, None)
}

/// Eksekusi satu perintah RouterOS dengan opsi bind local IP (berguna untuk MAC-WinBox multi-NIC).
#[allow(clippy::too_many_arguments)]
pub fn exec_command_with_bind(
    host: &str,
    port: u16,
    user: &str,
    password: &str,
    command: &str,
    timeout_secs: u64,
    idle_ms: u64,
    bind_ip: Option<&str>,
) -> Result<ExecResult, String> {
    let started = Instant::now();
    let mut client =
        open_authenticated_client(host, port, user, password, timeout_secs, 160, 40, bind_ip)?;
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

/// Eksekusi beberapa perintah RouterOS sekaligus dalam satu koneksi WinBox M2 (TCP atau MAC-WinBox).
pub fn exec_commands(
    host: &str,
    port: u16,
    user: &str,
    password: &str,
    commands: &[String],
    timeout_secs: u64,
    idle_ms: u64,
) -> Result<ExecResult, String> {
    exec_commands_with_bind(host, port, user, password, commands, timeout_secs, idle_ms, None)
}

/// Eksekusi beberapa perintah RouterOS dengan opsi bind local IP.
#[allow(clippy::too_many_arguments)]
pub fn exec_commands_with_bind(
    host: &str,
    port: u16,
    user: &str,
    password: &str,
    commands: &[String],
    timeout_secs: u64,
    idle_ms: u64,
    bind_ip: Option<&str>,
) -> Result<ExecResult, String> {
    let started = Instant::now();
    let mut client =
        open_authenticated_client(host, port, user, password, timeout_secs, 160, 40, bind_ip)?;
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

/// Jalankan `/tool romon discover` melalui RoMON Agent (WinBox M2 TCP atau MAC-WinBox).
#[allow(clippy::too_many_arguments)]
pub fn romon_discover(
    agent_host: &str,
    agent_port: u16,
    agent_user: &str,
    agent_password: &str,
    scan_secs: u64,
    timeout_secs: u64,
    bind_ip: Option<&str>,
) -> Result<ExecResult, String> {
    let started = Instant::now();
    let secs = scan_secs.clamp(1, 30);
    let mut client = open_authenticated_client(
        agent_host,
        agent_port,
        agent_user,
        agent_password,
        timeout_secs,
        160,
        40,
        bind_ip,
    )?;

    let res: Result<(String, String), String> = (|| {
        drain_initial_banner(&mut client)?;
        client.send_terminal_input(b"/tool romon discover\r")?;

        // Tunggu penuh selama `secs` detik agar RouterOS mengumpulkan semua RoMON peers
        let scan_deadline = Instant::now() + Duration::from_secs(secs);
        let mut live_bytes = Vec::<u8>::with_capacity(2048);
        while Instant::now() < scan_deadline {
            let chunk = client.receive_terminal_output(100)?;
            if !chunk.is_empty() {
                live_bytes.extend_from_slice(&chunk);
                let txt = strip_ansi(&String::from_utf8_lossy(&live_bytes)).to_ascii_lowercase();
                if txt.contains("romon is disabled") || txt.contains("failure:") {
                    break;
                }
            }
        }

        // Tekan 'd' (Dump) agar RouterOS mencetak tabel bersih, lalu 'q' (Quit)
        let _ = client.send_terminal_input(b"d");
        let dump_deadline = Instant::now() + Duration::from_millis(600);
        let mut dump_bytes = Vec::<u8>::with_capacity(2048);
        let mut last_dump = Instant::now();
        while Instant::now() < dump_deadline {
            let chunk = client.receive_terminal_output(80)?;
            if !chunk.is_empty() {
                dump_bytes.extend_from_slice(&chunk);
                last_dump = Instant::now();
            } else if !dump_bytes.is_empty() && last_dump.elapsed() >= Duration::from_millis(200) {
                break;
            }
        }
        let _ = client.send_terminal_input(b"q");
        let _ = client.receive_terminal_output(150);

        let chosen = if !dump_bytes.is_empty() {
            dump_bytes
        } else {
            live_bytes
        };
        let raw = String::from_utf8_lossy(&chosen).into_owned();
        let cleaned = strip_ansi(&raw);
        // Bersihkan baris kontrol `-- [Q quit|D dump|C-z pause]` jika masih ada
        let filtered: Vec<&str> = cleaned
            .lines()
            .filter(|l| {
                let t = l.trim();
                !t.starts_with("-- [Q quit") && !t.ends_with("/tool romon discover")
            })
            .collect();
        let output = filtered.join("\n").trim().to_string();
        Ok((output, raw))
    })();
    client.close();

    let (output, raw) = res?;
    Ok(ExecResult {
        ok: true,
        host: agent_host.to_string(),
        port: agent_port,
        output: Some(output),
        raw: Some(raw),
        results: None,
        elapsed_ms: started.elapsed().as_millis() as u64,
        error: None,
    })
}

/// Buka sesi RoMON SSH otomatis melalui RoMON Agent untuk eksekusi non-interaktif.
#[allow(clippy::too_many_arguments)]
fn open_romon_ssh_authenticated(
    agent_host: &str,
    agent_port: u16,
    agent_user: &str,
    agent_password: &str,
    target_romon_id: &str,
    target_user: &str,
    target_password: &str,
    timeout_secs: u64,
    bind_ip: Option<&str>,
) -> Result<WinboxTerminalClient, String> {
    if !is_mac_address(target_romon_id) {
        return Err(format!(
            "Target RoMON ID harus berupa MAC address (mis. AA:BB:CC:DD:EE:FF), bukan '{target_romon_id}'."
        ));
    }

    let mut client = open_authenticated_client(
        agent_host,
        agent_port,
        agent_user,
        agent_password,
        timeout_secs,
        160,
        40,
        bind_ip,
    )?;
    drain_initial_banner(&mut client)?;

    let ssh_cmd = format!(
        "/tool romon ssh address={} user={}\r",
        target_romon_id.to_ascii_uppercase(),
        target_user
    );
    client.send_terminal_input(ssh_cmd.as_bytes())?;

    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(10));
    let mut acc = String::new();
    let mut sent_password = false;
    let mut sent_yes = false;

    while Instant::now() < deadline {
        let chunk = client.receive_terminal_output(100)?;
        if !chunk.is_empty() {
            let text = strip_ansi(&String::from_utf8_lossy(&chunk));
            acc.push_str(&text);
            let lower = acc.to_ascii_lowercase();

            if !sent_yes && (lower.contains("(yes/no)") || lower.contains("[y/n]")) {
                client.send_terminal_input(b"y\r")?;
                sent_yes = true;
                acc.clear();
                continue;
            }
            if !sent_password && lower.contains("password:") {
                let pass_line = format!("{target_password}\r");
                client.send_terminal_input(pass_line.as_bytes())?;
                sent_password = true;
                acc.clear();
                continue;
            }
            if lower.contains("connection refused")
                || lower.contains("no route")
                || lower.contains("host unreachable")
                || lower.contains("not enabled")
                || lower.contains("romon is disabled")
                || lower.contains("failed to connect")
            {
                client.close();
                return Err(format!(
                    "RoMON SSH ke {target_romon_id} gagal: {}",
                    acc.trim()
                ));
            }
            if sent_password {
                if lower.contains("permission denied")
                    || lower.contains("authentication failed")
                    || lower.contains("wrong password")
                    || lower.contains("password:")
                {
                    client.close();
                    return Err(format!(
                        "Autentikasi RoMON SSH ke {target_user}@{target_romon_id} ditolak."
                    ));
                }
                if acc.contains("] >") || acc.contains("] > ") {
                    return Ok(client);
                }
            }
        } else if sent_password && (acc.contains("] >") || acc.contains("\n> ")) {
            return Ok(client);
        }
    }

    client.close();
    Err(format!(
        "Timeout saat membuka sesi RoMON SSH ke {target_romon_id} melalui agent {agent_host}. Pastikan RoMON aktif di kedua router dan service SSH aktif di router tujuan."
    ))
}

/// Eksekusi satu perintah RouterOS pada router tujuan melalui RoMON Agent.
#[allow(clippy::too_many_arguments)]
pub fn exec_romon_command(
    agent_host: &str,
    agent_port: u16,
    agent_user: &str,
    agent_password: &str,
    target_romon_id: &str,
    target_user: &str,
    target_password: &str,
    command: &str,
    timeout_secs: u64,
    idle_ms: u64,
    bind_ip: Option<&str>,
) -> Result<ExecResult, String> {
    let started = Instant::now();
    let mut client = open_romon_ssh_authenticated(
        agent_host,
        agent_port,
        agent_user,
        agent_password,
        target_romon_id,
        target_user,
        target_password,
        timeout_secs,
        bind_ip,
    )?;
    let res = run_single_on_client(&mut client, command, timeout_secs.max(12), idle_ms);
    let _ = client.send_terminal_input(b"/quit\r");
    client.close();

    let (output, raw) = res?;
    Ok(ExecResult {
        ok: true,
        host: target_romon_id.to_ascii_uppercase(),
        port: agent_port,
        output: Some(output),
        raw: Some(raw),
        results: None,
        elapsed_ms: started.elapsed().as_millis() as u64,
        error: None,
    })
}

/// Eksekusi beberapa perintah RouterOS pada router tujuan melalui RoMON Agent.
#[allow(clippy::too_many_arguments)]
pub fn exec_romon_commands(
    agent_host: &str,
    agent_port: u16,
    agent_user: &str,
    agent_password: &str,
    target_romon_id: &str,
    target_user: &str,
    target_password: &str,
    commands: &[String],
    timeout_secs: u64,
    idle_ms: u64,
    bind_ip: Option<&str>,
) -> Result<ExecResult, String> {
    let started = Instant::now();
    let mut client = open_romon_ssh_authenticated(
        agent_host,
        agent_port,
        agent_user,
        agent_password,
        target_romon_id,
        target_user,
        target_password,
        timeout_secs,
        bind_ip,
    )?;
    let res: Result<Vec<CommandOutput>, String> = (|| {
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
    let _ = client.send_terminal_input(b"/quit\r");
    client.close();

    let results = res?;
    Ok(ExecResult {
        ok: true,
        host: target_romon_id.to_ascii_uppercase(),
        port: agent_port,
        output: None,
        raw: None,
        results: Some(results),
        elapsed_ms: started.elapsed().as_millis() as u64,
        error: None,
    })
}
