mod api;

use clap::Parser;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::terminal::{self, disable_raw_mode, enable_raw_mode};
use serde_json::json;
use std::io::{self, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use wbterm::{exec_command, WinboxTerminalClient};

#[derive(Parser, Debug)]
#[command(
    name = "wbterm",
    version,
    about = "WinBox M2 CLI Terminal & HTTP API untuk MikroTik RouterOS (Linux/Windows)"
)]
struct Cli {
    /// Target router: HOST[:PORT] atau USER@HOST[:PORT] (default port 8291)
    target: Option<String>,

    /// Username WinBox (bisa juga lewat USER@HOST atau env WB_USER)
    #[arg(short = 'u', long, env = "WB_USER")]
    user: Option<String>,

    /// Password WinBox (kosongkan untuk prompt tersembunyi, atau env WB_PASS)
    #[arg(short = 'p', long, env = "WB_PASS", hide_env_values = true)]
    password: Option<String>,

    /// Jalankan satu perintah lalu keluar (mode non-interaktif)
    #[arg(short = 'c', long)]
    cmd: Option<String>,

    /// Format output JSON saat memakai --cmd (cocok untuk dipanggil dari script/app lain)
    #[arg(long, default_value_t = false)]
    json: bool,

    /// Jalankan sebagai HTTP REST API server, mis. --serve 127.0.0.1:8788
    #[arg(long)]
    serve: Option<String>,

    /// Token autentikasi untuk HTTP API (Bearer / X-API-Key, atau env WB_API_TOKEN)
    #[arg(long, env = "WB_API_TOKEN", hide_env_values = true)]
    api_token: Option<String>,

    /// Timeout koneksi TCP dalam detik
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

fn prompt_target_interactive(cli_user: Option<String>) -> io::Result<(String, Option<String>)> {
    eprintln!("=== WinBox M2 Terminal (wbterm) ===");
    eprintln!("Tekan Ctrl+C untuk batal. Saat terhubung, ketik ~. di awal baris untuk putus.\n");

    let host_input = loop {
        let val = prompt_line("Host / IP (contoh 192.168.88.1 atau 192.168.88.1:8291): ")?;
        if !val.is_empty() {
            break val;
        }
        eprintln!("Host tidak boleh kosong.");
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

    // Mode 1: HTTP REST API server
    if let Some(bind) = cli.serve {
        if let Err(e) = api::run_http_server(&bind, cli.api_token) {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
        return;
    }

    let (target, cli_user, interactive_launch) = match cli.target {
        Some(t) => (t, cli.user, false),
        None if io::stdin().is_terminal() => match prompt_target_interactive(cli.user) {
            Ok((t, u)) => (t, u, true),
            Err(e) => {
                eprintln!("\nDibatalkan: {e}");
                std::process::exit(1);
            }
        },
        None => {
            eprintln!("Error: isi <TARGET> (mis. admin@192.168.88.1:8291) atau jalankan --serve 127.0.0.1:8788");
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

    let password = match cli.password {
        Some(p) => p,
        None => match prompt_password(&format!("Password WinBox ({user}@{host}:{port}): ")) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Gagal membaca password: {e}");
                exit_with_pause(1, interactive_launch);
            }
        },
    };

    // Mode 2: One-shot command (plain text atau --json)
    if let Some(cmd) = cli.cmd {
        match exec_command(&host, port, &user, &password, &cmd, cli.timeout, cli.idle_ms) {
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
    eprintln!("Menghubungkan ke {user}@{host}:{port} (WinBox M2)...");

    let mut client = WinboxTerminalClient::new(&host, port, cli.timeout);
    if let Err(e) = client.connect() {
        eprintln!("Gagal konek ke {host}:{port}: {e}");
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
