use rand::Rng;
use std::collections::VecDeque;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

pub const MAC_WINBOX_PORT: u16 = 20561;

const MT_PROTO_VER: u8 = 0x01;
const PTYPE_START: u8 = 0x00;
const PTYPE_DATA: u8 = 0x01;
const PTYPE_ACK: u8 = 0x02;
const PTYPE_END: u8 = 0xFF;

const CLIENT_TYPE_WINBOX: u16 = 0x0f90;
const HEADER_LEN: usize = 22;
const MAX_CHUNK_SIZE: usize = 1350;

pub fn parse_mac(input: &str) -> Option<[u8; 6]> {
    let trimmed = input.trim();
    let sep = if trimmed.contains(':') {
        ':'
    } else if trimmed.contains('-') {
        '-'
    } else {
        return None;
    };
    let parts: Vec<&str> = trimmed.split(sep).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        if part.len() != 2 {
            return None;
        }
        mac[i] = u8::from_str_radix(part, 16).ok()?;
    }
    Some(mac)
}

pub fn is_mac_address(input: &str) -> bool {
    parse_mac(input).is_some()
}

pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn detect_local_mac() -> [u8; 6] {
    #[cfg(target_os = "linux")]
    {
        if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
            let mut fallback: Option<[u8; 6]> = None;
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str == "lo" {
                    continue;
                }
                let path = entry.path();
                let addr_str = match std::fs::read_to_string(path.join("address")) {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                let Some(mac) = parse_mac(&addr_str) else {
                    continue;
                };
                if mac == [0u8; 6] {
                    continue;
                }
                let oper = std::fs::read_to_string(path.join("operstate"))
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                if oper == "up" {
                    return mac;
                }
                if fallback.is_none() {
                    fallback = Some(mac);
                }
            }
            if let Some(mac) = fallback {
                return mac;
            }
        }
    }

    // Fallback: random locally-administered unicast MAC
    let mut rng = rand::thread_rng();
    let mut mac = [0u8; 6];
    rng.fill(&mut mac);
    mac[0] = (mac[0] & 0xFE) | 0x02;
    mac
}

#[derive(Debug)]
struct ParsedPacket<'a> {
    ptype: u8,
    counter: u32,
    payload: &'a [u8],
}

pub struct MacWinboxStream {
    socket: UdpSocket,
    target_addr: SocketAddr,
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    seskey: u16,
    out_counter: u32,
    in_counter: u32,
    read_timeout: Duration,
    write_timeout: Duration,
    incoming: VecDeque<u8>,
    closed: bool,
}

impl MacWinboxStream {
    pub fn connect(
        dst_mac: [u8; 6],
        timeout: Duration,
        bind_ip: Option<&str>,
    ) -> Result<Self, String> {
        let bind_host = bind_ip.unwrap_or("0.0.0.0");
        let bind_addr = format!("{bind_host}:0");
        let socket = UdpSocket::bind(&bind_addr)
            .map_err(|e| format!("Gagal bind UDP {bind_addr} untuk MAC-WinBox: {e}"))?;
        socket
            .set_broadcast(true)
            .map_err(|e| format!("Gagal aktifkan UDP broadcast: {e}"))?;

        let target_addr: SocketAddr = format!("255.255.255.255:{MAC_WINBOX_PORT}")
            .parse()
            .expect("valid broadcast addr");

        let mut rng = rand::thread_rng();
        let mut seskey: u16 = rng.gen();
        if seskey == 0 {
            seskey = 1;
        }
        let src_mac = detect_local_mac();

        let mut stream = Self {
            socket,
            target_addr,
            src_mac,
            dst_mac,
            seskey,
            out_counter: 0,
            in_counter: 0,
            read_timeout: timeout,
            write_timeout: timeout,
            incoming: VecDeque::with_capacity(4096),
            closed: false,
        };

        stream.handshake(timeout)?;
        Ok(stream)
    }

    fn build_packet(&self, ptype: u8, counter: u32, payload: &[u8]) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(HEADER_LEN + payload.len());
        pkt.push(MT_PROTO_VER);
        pkt.push(ptype);
        pkt.extend_from_slice(&self.src_mac);
        pkt.extend_from_slice(&self.dst_mac);
        pkt.extend_from_slice(&self.seskey.to_be_bytes());
        pkt.extend_from_slice(&CLIENT_TYPE_WINBOX.to_be_bytes());
        pkt.extend_from_slice(&counter.to_be_bytes());
        pkt.extend_from_slice(payload);
        pkt
    }

    fn parse_server_packet<'a>(&self, raw: &'a [u8]) -> Option<ParsedPacket<'a>> {
        if raw.len() < HEADER_LEN {
            return None;
        }
        if raw[0] != MT_PROTO_VER {
            return None;
        }
        let ptype = raw[1];
        if &raw[2..8] != self.dst_mac.as_slice() {
            return None;
        }
        if &raw[8..14] != self.src_mac.as_slice() {
            return None;
        }
        // Server -> Client: [14..16] = clienttype (0x0f90), [16..18] = seskey
        let srv_client_type = u16::from_be_bytes([raw[14], raw[15]]);
        let srv_seskey = u16::from_be_bytes([raw[16], raw[17]]);
        if srv_client_type != CLIENT_TYPE_WINBOX || srv_seskey != self.seskey {
            return None;
        }
        let counter = u32::from_be_bytes([raw[18], raw[19], raw[20], raw[21]]);
        Some(ParsedPacket {
            ptype,
            counter,
            payload: &raw[HEADER_LEN..],
        })
    }

    fn send_packet(&self, ptype: u8, counter: u32, payload: &[u8]) -> io::Result<()> {
        let pkt = self.build_packet(ptype, counter, payload);
        self.socket.send_to(&pkt, self.target_addr)?;
        Ok(())
    }

    fn send_ack(&self) -> io::Result<()> {
        self.send_packet(PTYPE_ACK, self.in_counter, &[])
    }

    fn handle_incoming_data(&mut self, counter: u32, payload: &[u8]) -> io::Result<()> {
        if payload.is_empty() {
            self.send_ack()?;
            return Ok(());
        }
        let end = counter.wrapping_add(payload.len() as u32);
        if counter == self.in_counter {
            self.incoming.extend(payload);
            self.in_counter = end;
        } else if counter < self.in_counter && end > self.in_counter {
            // Partial overlap with already-received bytes
            let skip = (self.in_counter - counter) as usize;
            if skip < payload.len() {
                self.incoming.extend(&payload[skip..]);
                self.in_counter = end;
            }
        }
        self.send_ack()?;
        Ok(())
    }

    fn handshake(&mut self, timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        let retry_interval = Duration::from_millis(350);
        let mut last_send = Instant::now() - retry_interval;
        let mut buf = [0u8; 2048];

        while Instant::now() < deadline {
            if last_send.elapsed() >= retry_interval {
                self.send_packet(PTYPE_START, 0, &[])
                    .map_err(|e| format!("Gagal kirim MAC-WinBox START: {e}"))?;
                last_send = Instant::now();
            }

            let wait = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(120));
            let _ = self.socket.set_read_timeout(Some(wait.max(Duration::from_millis(20))));

            match self.socket.recv_from(&mut buf) {
                Ok((n, _addr)) => {
                    if let Some(pkt) = self.parse_server_packet(&buf[..n]) {
                        match pkt.ptype {
                            PTYPE_ACK => return Ok(()),
                            PTYPE_DATA => {
                                let _ = self.handle_incoming_data(pkt.counter, pkt.payload);
                                return Ok(());
                            }
                            PTYPE_END => {
                                self.closed = true;
                                return Err(
                                    "Router menutup sesi MAC-WinBox saat handshake (pastikan MAC WinBox aktif di /tool mac-server mac-winbox)."
                                        .to_string(),
                                );
                            }
                            _ => {}
                        }
                    }
                }
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut => {}
                Err(e) => return Err(format!("MAC-WinBox handshake error: {e}")),
            }
        }

        Err(format!(
            "Timeout MAC-WinBox ke {} (UDP 20561). Pastikan router satu segmen Layer-2, MAC-WinBox aktif, dan firewall tidak memblokir UDP 20561.",
            format_mac(&self.dst_mac)
        ))
    }

    pub fn set_read_timeout(&mut self, dur: Option<Duration>) {
        self.read_timeout = dur.unwrap_or(Duration::from_secs(10));
    }

    pub fn set_write_timeout(&mut self, dur: Option<Duration>) {
        self.write_timeout = dur.unwrap_or(Duration::from_secs(10));
    }

    pub fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        if self.closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "MAC-WinBox session closed",
            ));
        }

        let mut buf = [0u8; 2048];
        for chunk in data.chunks(MAX_CHUNK_SIZE) {
            let expected_ack = self.out_counter.wrapping_add(chunk.len() as u32);
            let deadline = Instant::now() + self.write_timeout.max(Duration::from_secs(3));
            let retry_interval = Duration::from_millis(250);
            let mut last_send = Instant::now() - retry_interval;
            let mut acked = false;

            while Instant::now() < deadline {
                if last_send.elapsed() >= retry_interval {
                    self.send_packet(PTYPE_DATA, self.out_counter, chunk)?;
                    last_send = Instant::now();
                }

                let wait = deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(80));
                let _ = self
                    .socket
                    .set_read_timeout(Some(wait.max(Duration::from_millis(15))));

                match self.socket.recv_from(&mut buf) {
                    Ok((n, _)) => {
                        let parsed = match self.parse_server_packet(&buf[..n]) {
                            Some(p) => (p.ptype, p.counter, p.payload.to_vec()),
                            None => continue,
                        };
                        match parsed.0 {
                            PTYPE_ACK => {
                                if parsed.1 >= expected_ack {
                                    acked = true;
                                    break;
                                }
                            }
                            PTYPE_DATA => {
                                self.handle_incoming_data(parsed.1, &parsed.2)?;
                            }
                            PTYPE_END => {
                                let _ = self.send_ack();
                                self.closed = true;
                                return Err(io::Error::new(
                                    io::ErrorKind::ConnectionReset,
                                    "MAC-WinBox closed by router",
                                ));
                            }
                            _ => {}
                        }
                    }
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::TimedOut => {}
                    Err(e) => return Err(e),
                }
            }

            if !acked {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "MAC-WinBox timeout menunggu ACK dari router",
                ));
            }
            self.out_counter = expected_ack;
        }
        Ok(())
    }

    pub fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if !self.incoming.is_empty() {
            let n = self.incoming.len().min(out.len());
            for slot in out.iter_mut().take(n) {
                *slot = self.incoming.pop_front().unwrap();
            }
            return Ok(n);
        }
        if self.closed {
            return Ok(0);
        }

        let deadline = Instant::now() + self.read_timeout;
        let mut buf = [0u8; 2048];

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "read timed out"));
            }
            let _ = self
                .socket
                .set_read_timeout(Some(remaining.min(Duration::from_millis(200))));

            match self.socket.recv_from(&mut buf) {
                Ok((n, _)) => {
                    let parsed = match self.parse_server_packet(&buf[..n]) {
                        Some(p) => (p.ptype, p.counter, p.payload.to_vec()),
                        None => continue,
                    };
                    match parsed.0 {
                        PTYPE_DATA => {
                            self.handle_incoming_data(parsed.1, &parsed.2)?;
                            if !self.incoming.is_empty() {
                                let take = self.incoming.len().min(out.len());
                                for slot in out.iter_mut().take(take) {
                                    *slot = self.incoming.pop_front().unwrap();
                                }
                                return Ok(take);
                            }
                        }
                        PTYPE_END => {
                            let _ = self.send_ack();
                            self.closed = true;
                            return Ok(0);
                        }
                        PTYPE_ACK => {
                            // Keepalive / delayed ACK; continue waiting for data
                        }
                        _ => {}
                    }
                }
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "read timed out"));
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    pub fn close(&mut self) {
        if !self.closed {
            let _ = self.send_packet(PTYPE_END, self.out_counter, &[]);
            self.closed = true;
        }
    }
}

impl Drop for MacWinboxStream {
    fn drop(&mut self) {
        self.close();
    }
}
