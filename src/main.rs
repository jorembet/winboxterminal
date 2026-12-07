mod api;

use clap::Parser;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::terminal::{self, disable_raw_mode, enable_raw_mode};
use serde_json::json;
use std::io::{self, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};
use wbterm::{
    discover_neighbors, exec_command_with_bind, exec_romon_command, is_mac_address, romon_discover,
    strip_ansi, NeighborInfo, WinboxTerminalClient, MAC_WINBOX_PORT,
};

#[derive(Parser, Debug)]
#[command(
    name = "wbterm",
    version,
    about = "WinBox M2, MAC-WinBox & RoMON CLI Terminal + HTTP API untuk MikroTik RouterOS (Linux/Windows)"
)]
struct Cli {
    /// Target router: HOST[:PORT], USER@HOST[:PORT], atau USER@MAC (mis. admin@AA:BB:CC:DD:EE:FF)
    target: Option<String>,

    /// Username WinBox (bisa juga lewat USER@HOST atau env WB_USER)
    #[arg(short = 'u', long, env = "WB_USER")]
    user: Option<String>,

    /// Password WinBox / router tujuan (kosongkan untuk prompt tersembunyi, atau env WB_PASS)
    #[arg(short = 'p', long, env = "WB_PASS", hide_env_values = true)]
    password: Option<String>,

    /// RoMON Agent: USER@HOST[:PORT] atau USER@MAC (mis. admin@192.168.88.1)
    #[arg(long)]
    romon_agent: Option<String>,

    /// Password RoMON Agent (opsional, env WB_AGENT_PASS; jika kosong pada mode -c memakai -p)
    #[arg(long, env = "WB_AGENT_PASS", hide_env_values = true)]
    romon_agent_password: Option<String>,

    /// Scan daftar router di jaringan RoMON melalui --romon-agent (/tool romon discover)
    #[arg(long, default_value_t = false)]
    romon_discover: bool,

    /// Jalankan satu perintah lalu keluar (mode non-interaktif)
    #[arg(short = 'c', long)]
    cmd: Option<String>,

    /// Scan perangkat MikroTik neighbor di jaringan lokal (MNDP UDP 5678)
    #[arg(short = 'n', long, default_value_t = false)]
    neighbors: bool,

    /// Durasi scan neighbor MNDP / RoMON discover dalam detik (default 3)
    #[arg(long, default_value_t = 3)]
    scan_secs: u64,

    /// IP lokal interface untuk MAC-WinBox / MNDP (opsional jika komputer punya banyak NIC)
    #[arg(long)]
    bind: Option<String>,

    /// Format output JSON saat memakai --cmd, --neighbors, atau --romon-discover
    #[arg(long, default_value_t = false)]
    json: bool,

    /// Jalankan sebagai HTTP REST API server, mis. --serve 127.0.0.1:8788
    #[arg(long)]
    serve: Option<String>,

    /// Token autentikasi untuk HTTP API (Bearer / X-API-Key, atau env WB_API_TOKEN)
    #[arg(long, env = "WB_API_TOKEN", hide_env_values = true)]
    api_token: Option<String>,

    /// Timeout koneksi dalam detik
    #[arg(long, default_value_t = 10)]
    timeout: u64,

    /// Batas idle (ms) setelah output terakhir pada mode --cmd
    #[arg(long, default_value_t = 500)]
    idle_ms: u64,
}

fn parse_target(raw: &str, cli_user: Option<String>) -> Result<(String, String, u16), String> {
    let (user_part, host_port) = match raw.rsplit_once('@') {
        Some((u, hp)) if !u.is_empty() => (Some(u.to_string()), hp),
        _ => (None, raw),
    };
    let user = cli_user
        .or(user_part)
        .unwrap_or_else(|| "admin".to_string());

    if is_mac_address(host_port) {
        return Ok((user, host_port.trim().to_ascii_uppercase(), MAC_WINBOX_PORT));
    }

    let (host, port) = if host_port.starts_with('[') {
        if let Some(end) = host_port.find(']') {
            let h = &host_port[1..end];
            let rest = &host_port[end + 1..];
            let p = if let Some(ps) = rest.strip_prefix(':') {
                ps.parse::<u16>()
                    .map_err(|_| format!("Port tidak valid: {ps}"))?
            } else {
                8291
            };
            (h.to_string(), p)
        } else {
            return Err(format!("Format IPv6 tidak valid: {host_port}"));
        }
    } else if let Some((h, ps)) = host_port.rsplit_once(':') {
        let p = ps
            .parse::<u16>()
            .map_err(|_| format!("Port tidak valid: {ps}"))?;
        (h.to_string(), p)
    } else {
        (host_port.to_string(), 8291)
    };

    if host.is_empty() {
        return Err("Host tidak boleh kosong.".to_string());
    }
    Ok((user, host, port))
}

fn print_neighbors_table(neighbors: &[NeighborInfo]) {
    if neighbors.is_empty() {
        eprintln!("Tidak ada perangkat MikroTik neighbor terdeteksi (MNDP UDP 5678).");
        return;
    }
    println!(
        "{:<3} {:<18} {:<16} {:<20} {:<14} {:<18} {}",
        "#", "MAC Address", "IP Address", "Identity", "Version", "Board", "Interface"
    );
    println!("{}", "-".repeat(102));
    for (i, n) in neighbors.iter().enumerate() {
        println!(
            "{:<3} {:<18} {:<16} {:<20} {:<14} {:<18} {}",
            i + 1,
            n.mac,
            n.ipv4.as_deref().unwrap_or("-"),
            n.identity.as_deref().unwrap_or("-"),
            n.version.as_deref().unwrap_or("-"),
            n.board.as_deref().unwrap_or("-"),
            n.interface.as_deref().unwrap_or("-"),
        );
    }
}

struct RawModeGuard {
    active: bool,
}

impl RawModeGuard {
    fn enter() -> Self {
        let active = enable_raw_mode().is_ok();
        let _ = crossterm::execute!(io::stdout(), crossterm::style::ResetColor);
        Self { active }
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = disable_raw_mode();
        }
    }
}

fn terminal_size() -> (u32, u32) {
    match terminal::size() {
        Ok((c, r)) if c > 0 && r > 0 => ((c as u32).clamp(40, 240), (r as u32).clamp(12, 80)),
        _ => (120, 36),
    }
}

fn prompt_line(prompt: &str) -> io::Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut input = String::new();
    let n = io::stdin().read_line(&mut input)?;
    if n == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF"));
    }
    Ok(input.trim().to_string())
}

fn pause_before_exit() {
    eprint!("\nTekan Enter untuk keluar...");
    let _ = io::stderr().flush();
    let mut dummy = String::new();
    let _ = io::stdin().read_line(&mut dummy);
}

fn exit_with_pause(code: i32, pause: bool) -> ! {
    if pause {
        pause_before_exit();
    }
    std::process::exit(code);
}

fn prompt_target_interactive(
    cli_user: Option<String>,
    bind_ip: Option<&str>,
) -> io::Result<(String, Option<String>)> {
    eprintln!("=== WinBox M2 / MAC-WinBox Terminal (wbterm) ===");
    eprintln!("Tekan Ctrl+C untuk batal. Saat terhubung, ketik ~. di awal baris untuk putus.\n");

    let mut last_neighbors: Vec<NeighborInfo> = Vec::new();
    let host_input = loop {
        let val = prompt_line(
            "Host / IP / MAC (contoh 192.168.88.1, AA:BB:CC:DD:EE:FF, atau ketik 'scan'): ",
        )?;
        if val.eq_ignore_ascii_case("scan") {
            eprintln!("Memindai neighbor MikroTik (MNDP UDP 5678, 3 detik)...");
            match discover_neighbors(3, bind_ip) {
                Ok(list) => {
                    print_neighbors_table(&list);
                    if !list.is_empty() {
                        eprintln!("Ketik nomor (1-{}) untuk konek via MAC, atau ketik IP/MAC langsung.", list.len());
                    }
                    last_neighbors = list;
                }
                Err(e) => eprintln!("Gagal scan neighbor: {e}"),
            }
            continue;
        }
        if !last_neighbors.is_empty() {
            if let Ok(idx) = val.parse::<usize>() {
                if idx >= 1 && idx <= last_neighbors.len() {
                    break last_neighbors[idx - 1].mac.clone();
                }
            }
        }
        if !val.is_empty() {
            break val;
        }
        eprintln!("Host / MAC tidak boleh kosong.");
    };

    let has_user_in_target = host_input
        .rsplit_once('@')
        .map(|(u, _)| !u.is_empty())
        .unwrap_or(false);

    let user = if has_user_in_target {
        cli_user
    } else {
        let default_user = cli_user.unwrap_or_else(|| "admin".to_string());
        let entered = prompt_line(&format!("Username [{default_user}]: "))?;
        if entered.is_empty() {
            Some(default_user)
        } else {
            Some(entered)
        }
    };

    Ok((host_input, user))
}

fn prompt_password(prompt: &str) -> io::Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;

    let _raw = RawModeGuard::enter();
    let mut pass = String::new();
    loop {
        if let Event::Key(KeyEvent {
            code,
            modifiers,
            kind,
            ..
        }) = event::read()?
        {
            if kind == KeyEventKind::Release {
                continue;
            }
            match code {
                KeyCode::Enter => break,
                KeyCode::Backspace => {
                    pass.pop();
                }
                KeyCode::Char('c') if modifiers.contains(KeyModifiers::CONTROL) => {
                    drop(_raw);
                    eprintln!();
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "Dibatalkan"));
                }
                KeyCode::Char(ch) => pass.push(ch),
                _ => {}
            }
        }
    }
    drop(_raw);
    eprintln!();
    Ok(pass)
}

#[cfg(windows)]
fn key_event_to_bytes(ev: KeyEvent) -> Option<Vec<u8>> {
    if ev.kind == KeyEventKind::Release {
        return None;
    }
    let ctrl = ev.modifiers.contains(KeyModifiers::CONTROL);
    let alt = ev.modifiers.contains(KeyModifiers::ALT);

    let mut out = Vec::new();
    match ev.code {
        KeyCode::Char(c) if ctrl => {
            let b = c.to_ascii_lowercase() as u8;
            if (b'a'..=b'z').contains(&b) {
                out.push(b - b'a' + 1);
            } else if c == '[' {
                out.push(0x1b);
            } else if c == '\\' {
                out.push(0x1c);
            } else if c == ']' {
                out.push(0x1d);
            } else {
                return None;
            }
        }
        KeyCode::Char(c) => {
            if alt {
                out.push(0x1b);
            }
            let mut tmp = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut tmp).as_bytes());
        }
        KeyCode::Enter => out.push(b'\r'),
        KeyCode::Backspace => out.push(0x7f),
        KeyCode::Tab => out.push(b'\t'),
        KeyCode::BackTab => out.extend_from_slice(b"\x1b[Z"),
        KeyCode::Esc => out.push(0x1b),
        KeyCode::Up => out.extend_from_slice(b"\x1b[A"),
        KeyCode::Down => out.extend_from_slice(b"\x1b[B"),
        KeyCode::Right => out.extend_from_slice(b"\x1b[C"),
        KeyCode::Left => out.extend_from_slice(b"\x1b[D"),
        KeyCode::Home => out.extend_from_slice(b"\x1b[H"),
        KeyCode::End => out.extend_from_slice(b"\x1b[F"),
        KeyCode::Insert => out.extend_from_slice(b"\x1b[2~"),
        KeyCode::Delete => out.extend_from_slice(b"\x1b[3~"),
        KeyCode::PageUp => out.extend_from_slice(b"\x1b[5~"),
        KeyCode::PageDown => out.extend_from_slice(b"\x1b[6~"),
        KeyCode::F(n) => {
            let seq: &[u8] = match n {
                1 => b"\x1bOP",
                2 => b"\x1bOQ",
                3 => b"\x1bOR",
                4 => b"\x1bOS",
                5 => b"\x1b[15~",
                6 => b"\x1b[17~",
                7 => b"\x1b[18~",
                8 => b"\x1b[19~",
                9 => b"\x1b[20~",
                10 => b"\x1b[21~",
                11 => b"\x1b[23~",
                12 => b"\x1b[24~",
                _ => return None,
            };
            out.extend_from_slice(seq);
        }
        _ => return None,
    }
    Some(out)
}

#[cfg(unix)]
fn spawn_input_reader(tx: mpsc::Sender<Vec<u8>>, _stop: Arc<AtomicBool>) -> std::thread::JoinHandle<()> {
    use std::io::Read;
    std::thread::spawn(move || {
        let mut stdin = io::stdin();
        let mut buf = [0u8; 256];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    })
}

#[cfg(windows)]
fn spawn_input_reader(tx: mpsc::Sender<Vec<u8>>, stop: Arc<AtomicBool>) -> std::thread::JoinHandle<()> {
    use std::time::Duration;
    std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match event::poll(Duration::from_millis(50)) {
                Ok(true) => match event::read() {
                    Ok(Event::Key(ev)) => {
                        if let Some(bytes) = key_event_to_bytes(ev) {
                            if tx.send(bytes).is_err() {
                                break;
                            }
                        }
                    }
                    Ok(Event::Paste(text)) => {
                        if tx.send(text.into_bytes()).is_err() {
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                },
                Ok(false) => {}
                Err(_) => break,
            }
        }
    })
}

fn main() {
    let cli = Cli::parse();

    // Mode 0: Scan Neighbor (MNDP UDP 5678)
    if cli.neighbors {
        if !cli.json {
            eprintln!(
                "Memindai neighbor MikroTik (MNDP UDP 5678, {} detik)...",
                cli.scan_secs.clamp(1, 30)
            );
        }
        match discover_neighbors(cli.scan_secs, cli.bind.as_deref()) {
            Ok(list) => {
                if cli.json {
                    println!(
                        "{}",
                        json!({
                            "ok": true,
                            "count": list.len(),
                            "neighbors": list,
                        })
                    );
                } else {
                    print_neighbors_table(&list);
                }
            }
            Err(e) => {
                if cli.json {
                    println!("{}", json!({"ok": false, "error": e}));
                } else {
                    eprintln!("Error: {e}");
                }
                std::process::exit(1);
            }
        }
        return;
    }

    // Mode 1: HTTP REST API server
    if let Some(bind) = cli.serve {
        if let Err(e) = api::run_http_server(&bind, cli.api_token) {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
        return;
    }

    // Mode 1b: RoMON Agent (--romon-agent ... --romon-discover / target)
    if let Some(agent_raw) = cli.romon_agent {
        let (agent_user, agent_host, agent_port) = match parse_target(&agent_raw, None) {
            Ok(v) => v,
            Err(e) => {
                if cli.json {
                    println!("{}", json!({"ok": false, "error": format!("RoMON agent tidak valid: {e}")}));
                } else {
                    eprintln!("Error: RoMON agent tidak valid: {e}");
                }
                std::process::exit(2);
            }
        };
        let agent_is_mac = is_mac_address(&agent_host);
        let agent_label = if agent_is_mac {
            format!("{agent_user}@{agent_host} (MAC-WinBox)")
        } else {
            format!("{agent_user}@{agent_host}:{agent_port}")
        };

        // Sub-mode: --romon-discover
        if cli.romon_discover {
            let agent_pass = match cli.romon_agent_password.or(cli.password) {
                Some(p) => p,
                None => match prompt_password(&format!("Password RoMON Agent ({agent_label}): ")) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("Gagal membaca password: {e}");
                        std::process::exit(1);
                    }
                },
            };
            if !cli.json {
                eprintln!(
                    "Memindai RoMON peers melalui {agent_label} ({} detik)...",
                    cli.scan_secs.clamp(1, 30)
                );
            }
            match romon_discover(
                &agent_host,
                agent_port,
                &agent_user,
                &agent_pass,
                cli.scan_secs,
                cli.timeout,
                cli.bind.as_deref(),
            ) {
                Ok(res) => {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string())
                        );
                    } else if let Some(out) = res.output {
                        print!("{out}");
                        if !out.ends_with('\n') {
                            println!();
                        }
                    }
                }
                Err(e) => {
                    if cli.json {
                        println!("{}", json!({"ok": false, "error": e}));
                    } else {
                        eprintln!("Error: {e}");
                    }
                    std::process::exit(1);
                }
            }
            return;
        }

        // Sub-mode: koneksi ke router tujuan melalui RoMON Agent
        let target_raw = match cli.target {
            Some(t) => t,
            None => {
                let msg = "Isi <TARGET> RoMON ID (mis. admin@AA:BB:CC:DD:EE:FF) atau tambahkan --romon-discover";
                if cli.json {
                    println!("{}", json!({"ok": false, "error": msg}));
                } else {
                    eprintln!("Error: {msg}");
                }
                std::process::exit(2);
            }
        };
        let (target_user, target_romon_id, _) = match parse_target(&target_raw, cli.user) {
            Ok(v) => v,
            Err(e) => {
                if cli.json {
                    println!("{}", json!({"ok": false, "error": e}));
                } else {
                    eprintln!("Error: {e}");
                }
                std::process::exit(2);
            }
        };
        if !is_mac_address(&target_romon_id) {
            let msg = format!(
                "Target RoMON harus berupa RoMON ID / MAC address (mis. AA:BB:CC:DD:EE:FF), bukan '{target_romon_id}'."
            );
            if cli.json {
                println!("{}", json!({"ok": false, "error": msg}));
            } else {
                eprintln!("Error: {msg}");
            }
            std::process::exit(2);
        }

        // Sub-mode: One-shot --cmd via RoMON
        if let Some(cmd) = cli.cmd {
            let agent_pass = match cli.romon_agent_password.or_else(|| cli.password.clone()) {
                Some(p) => p,
                None => match prompt_password(&format!("Password RoMON Agent ({agent_label}): ")) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("Gagal membaca password agent: {e}");
                        std::process::exit(1);
                    }
                },
            };
            let target_pass = match cli.password {
                Some(p) => p,
                None => match prompt_password(&format!(
                    "Password Router Tujuan ({target_user}@{target_romon_id}): "
                )) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("Gagal membaca password tujuan: {e}");
                        std::process::exit(1);
                    }
                },
            };
            match exec_romon_command(
                &agent_host,
                agent_port,
                &agent_user,
                &agent_pass,
                &target_romon_id,
                &target_user,
                &target_pass,
                &cmd,
                cli.timeout,
                cli.idle_ms,
                cli.bind.as_deref(),
            ) {
                Ok(res) => {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string())
                        );
                    } else if let Some(out) = res.output {
                        print!("{out}");
                        if !out.ends_with('\n') {
                            println!();
                        }
                    }
                }
                Err(e) => {
                    if cli.json {
                        println!("{}", json!({"ok": false, "error": e}));
                    } else {
                        eprintln!("Error: {e}");
                    }
                    std::process::exit(1);
                }
            }
            return;
        }

        // Sub-mode: Terminal interaktif via RoMON Agent -> /tool romon ssh
        let agent_pass = match cli.romon_agent_password {
            Some(p) => p,
            None => match prompt_password(&format!("Password RoMON Agent ({agent_label}): ")) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("Gagal membaca password agent: {e}");
                    std::process::exit(1);
                }
            },
        };
        let (cols, rows) = terminal_size();
        eprintln!("Menghubungkan ke RoMON Agent {agent_label}...");
        let mut client =
            WinboxTerminalClient::new(&agent_host, agent_port, cli.timeout).with_bind_ip(cli.bind);
        if let Err(e) = client.connect() {
            eprintln!("Gagal konek ke RoMON Agent {agent_label}: {e}");
            std::process::exit(1);
        }
        if let Err(e) = client.authenticate(&agent_user, &agent_pass) {
            eprintln!("Autentikasi RoMON Agent gagal: {e}");
            std::process::exit(1);
        }
        match client.open_terminal(&agent_pass, cols, rows) {
            Ok(true) => {}
            Ok(false) => {
                eprintln!("RoMON Agent menolak pembukaan sesi terminal.");
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("Gagal membuka terminal di RoMON Agent: {e}");
                std::process::exit(1);
            }
        }
        if let Err(e) = client.send_ready_signal() {
            eprintln!("Gagal kirim sinyal siap terminal: {e}");
            std::process::exit(1);
        }

        // Tunggu sebentar sampai prompt agent siap sebelum kirim /tool romon ssh
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        let mut quiet = Instant::now();
        while Instant::now() < wait_deadline {
            match client.receive_terminal_output(60) {
                Ok(b) if !b.is_empty() => quiet = Instant::now(),
                Ok(_) if quiet.elapsed() >= Duration::from_millis(250) => break,
                Ok(_) => {}
                Err(_) => break,
            }
        }

        eprintln!("Membuka sesi RoMON SSH ke {target_user}@{target_romon_id}...");
        let ssh_cmd = format!("/tool romon ssh address={target_romon_id} user={target_user}\r");
        if let Err(e) = client.send_terminal_input(ssh_cmd.as_bytes()) {
            eprintln!("Gagal kirim perintah RoMON SSH: {e}");
            client.close();
            std::process::exit(1);
        }

        // Jika -p diberikan untuk router tujuan, tunggu prompt password: lalu kirim otomatis
        if let Some(target_pass) = cli.password {
            let pass_deadline = Instant::now() + Duration::from_secs(5);
            let mut acc = String::new();
            let mut stdout = io::stdout();
            while Instant::now() < pass_deadline {
                match client.receive_terminal_output(80) {
                    Ok(bytes) if !bytes.is_empty() => {
                        let _ = stdout.write_all(&bytes);
                        let _ = stdout.flush();
                        acc.push_str(&strip_ansi(&String::from_utf8_lossy(&bytes)));
                        let lower = acc.to_ascii_lowercase();
                        if lower.contains("(yes/no)") || lower.contains("[y/n]") {
                            let _ = client.send_terminal_input(b"y\r");
                            acc.clear();
                        } else if lower.contains("password:") {
                            let line = format!("{target_pass}\r");
                            let _ = client.send_terminal_input(line.as_bytes());
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }

        run_interactive_loop(&mut client, false);
        return;
    }

    let (target, cli_user, interactive_launch) = match cli.target {
        Some(t) => (t, cli.user, false),
        None if io::stdin().is_terminal() => {
            match prompt_target_interactive(cli.user, cli.bind.as_deref()) {
                Ok((t, u)) => (t, u, true),
                Err(e) => {
                    eprintln!("\nDibatalkan: {e}");
                    std::process::exit(1);
                }
            }
        }
        None => {
            eprintln!("Error: isi <TARGET> (mis. admin@192.168.88.1:8291 atau admin@AA:BB:CC:DD:EE:FF), --neighbors, atau --serve 127.0.0.1:8788");
            std::process::exit(2);
        }
    };

    let (user, host, port) = match parse_target(&target, cli_user) {
        Ok(v) => v,
        Err(e) => {
            if cli.json {
                println!("{}", json!({"ok": false, "error": e}));
            } else {
                eprintln!("Error: {e}");
            }
            exit_with_pause(2, interactive_launch);
        }
    };

    let is_mac = is_mac_address(&host);
    let target_label = if is_mac {
        format!("{user}@{host} (MAC-WinBox)")
    } else {
        format!("{user}@{host}:{port}")
    };

    let password = match cli.password {
        Some(p) => p,
        None => match prompt_password(&format!("Password WinBox ({target_label}): ")) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Gagal membaca password: {e}");
                exit_with_pause(1, interactive_launch);
            }
        },
    };

    // Mode 2: One-shot command (plain text atau --json)
    if let Some(cmd) = cli.cmd {
        match exec_command_with_bind(
            &host,
            port,
            &user,
            &password,
            &cmd,
            cli.timeout,
            cli.idle_ms,
            cli.bind.as_deref(),
        ) {
            Ok(res) => {
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string())
                    );
                } else if let Some(out) = res.output {
                    print!("{out}");
                    if !out.ends_with('\n') {
                        println!();
                    }
                }
            }
            Err(e) => {
                if cli.json {
                    println!("{}", json!({"ok": false, "error": e}));
                } else {
                    eprintln!("Error: {e}");
                }
                exit_with_pause(1, interactive_launch);
            }
        }
        return;
    }

    // Mode 3: Terminal interaktif (raw TTY)
    let (cols, rows) = terminal_size();
    if is_mac {
        eprintln!("Menghubungkan ke {user}@{host} (MAC-WinBox UDP {MAC_WINBOX_PORT})...");
    } else {
        eprintln!("Menghubungkan ke {user}@{host}:{port} (WinBox M2)...");
    }

    let mut client = WinboxTerminalClient::new(&host, port, cli.timeout).with_bind_ip(cli.bind);
    if let Err(e) = client.connect() {
        eprintln!("Gagal konek ke {target_label}: {e}");
        exit_with_pause(1, interactive_launch);
    }
    if let Err(e) = client.authenticate(&user, &password) {
        eprintln!("Autentikasi WinBox gagal: {e}");
        exit_with_pause(1, interactive_launch);
    }
    match client.open_terminal(&password, cols, rows) {
        Ok(true) => {}
        Ok(false) => {
            eprintln!("Router menolak pembukaan sesi terminal.");
            exit_with_pause(1, interactive_launch);
        }
        Err(e) => {
            eprintln!("Gagal membuka terminal: {e}");
            exit_with_pause(1, interactive_launch);
        }
    }
    if let Err(e) = client.send_ready_signal() {
        eprintln!("Gagal kirim sinyal siap terminal: {e}");
        exit_with_pause(1, interactive_launch);
    }

    run_interactive_loop(&mut client, interactive_launch);
}

fn run_interactive_loop(client: &mut WinboxTerminalClient, interactive_launch: bool) {
    let _raw = RawModeGuard::enter();
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let stop_input = Arc::new(AtomicBool::new(false));
    let _input_handle = spawn_input_reader(tx, Arc::clone(&stop_input));

    let mut stdout = io::stdout();
    let mut at_line_start = true;
    let mut tilde_pending = false;

    'main_loop: loop {
        while let Ok(data) = rx.try_recv() {
            let mut to_send = Vec::with_capacity(data.len());
            for &b in &data {
                if tilde_pending {
                    tilde_pending = false;
                    if b == b'.' {
                        break 'main_loop;
                    }
                    to_send.push(b'~');
                    to_send.push(b);
                    at_line_start = b == b'\r' || b == b'\n';
                } else if at_line_start && b == b'~' {
                    tilde_pending = true;
                } else {
                    to_send.push(b);
                    at_line_start = b == b'\r' || b == b'\n';
                }
            }
            if !to_send.is_empty() && client.send_terminal_input(&to_send).is_err() {
                break 'main_loop;
            }
        }

        match client.receive_terminal_output(25) {
            Ok(bytes) => {
                if !bytes.is_empty() {
                    let _ = stdout.write_all(&bytes);
                    let _ = stdout.flush();
                }
            }
            Err(_) => break,
        }
    }

    stop_input.store(true, Ordering::Relaxed);
    #[cfg(windows)]
    let _ = _input_handle.join();

    client.close();
    drop(_raw);
    eprintln!("\r\nKoneksi WinBox terminal ditutup.");
    if interactive_launch {
        pause_before_exit();
    }
}
