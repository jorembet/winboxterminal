use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

pub const MNDP_PORT: u16 = 5678;

const TLV_MAC_ADDRESS: u16 = 0x0001;
const TLV_IDENTITY: u16 = 0x0005;
const TLV_VERSION: u16 = 0x0007;
const TLV_PLATFORM: u16 = 0x0008;
const TLV_UPTIME: u16 = 0x000a;
const TLV_SOFTWARE_ID: u16 = 0x000b;
const TLV_BOARD: u16 = 0x000c;
const TLV_IPV6_ADDRESS: u16 = 0x000f;
const TLV_INTERFACE: u16 = 0x0010;
const TLV_IPV4_ADDRESS: u16 = 0x0011;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NeighborInfo {
    pub mac: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub board: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub software_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime_secs: Option<u32>,
    pub source_ip: String,
}

fn format_mac_bytes(b: &[u8]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    )
}

pub fn parse_mndp_packet(data: &[u8], source_ip: String) -> Option<NeighborInfo> {
    if data.len() < 8 {
        return None;
    }
    let mut pos = 4usize; // 4-byte MNDP header (type/ttl/seq)
    let mut mac: Option<String> = None;
    let mut ipv4: Option<String> = None;
    let mut ipv6: Option<String> = None;
    let mut identity: Option<String> = None;
    let mut version: Option<String> = None;
    let mut platform: Option<String> = None;
    let mut board: Option<String> = None;
    let mut interface: Option<String> = None;
    let mut software_id: Option<String> = None;
    let mut uptime_secs: Option<u32> = None;

    while pos + 4 <= data.len() {
        let tlv_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let tlv_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + tlv_len > data.len() {
            break;
        }
        let val = &data[pos..pos + tlv_len];
        pos += tlv_len;

        match tlv_type {
            TLV_MAC_ADDRESS if val.len() == 6 => {
                mac = Some(format_mac_bytes(val));
            }
            TLV_IDENTITY => {
                identity = Some(String::from_utf8_lossy(val).trim_end_matches('\0').to_string());
            }
            TLV_VERSION => {
                version = Some(String::from_utf8_lossy(val).trim_end_matches('\0').to_string());
            }
            TLV_PLATFORM => {
                platform = Some(String::from_utf8_lossy(val).trim_end_matches('\0').to_string());
            }
            TLV_UPTIME if val.len() == 4 => {
                uptime_secs = Some(u32::from_le_bytes([val[0], val[1], val[2], val[3]]));
            }
            TLV_SOFTWARE_ID => {
                software_id = Some(String::from_utf8_lossy(val).trim_end_matches('\0').to_string());
            }
            TLV_BOARD => {
                board = Some(String::from_utf8_lossy(val).trim_end_matches('\0').to_string());
            }
            TLV_IPV6_ADDRESS if val.len() == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(val);
                ipv6 = Some(Ipv6Addr::from(octets).to_string());
            }
            TLV_INTERFACE => {
                interface = Some(String::from_utf8_lossy(val).trim_end_matches('\0').to_string());
            }
            TLV_IPV4_ADDRESS if val.len() == 4 => {
                ipv4 = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]).to_string());
            }
            _ => {}
        }
    }

    let mac = mac?;
    if ipv4.is_none() && source_ip != "0.0.0.0" {
        ipv4 = Some(source_ip.clone());
    }

    Some(NeighborInfo {
        mac,
        ipv4,
        ipv6,
        identity,
        version,
        platform,
        board,
        interface,
        software_id,
        uptime_secs,
        source_ip,
    })
}

fn bind_mndp_socket(bind_host: &str) -> Result<UdpSocket, String> {
    let bind_addr: SocketAddr = format!("{bind_host}:{MNDP_PORT}")
        .parse()
        .map_err(|e| format!("Alamat bind tidak valid '{bind_host}': {e}"))?;

    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("Gagal buat socket UDP MNDP: {e}"))?;
    let _ = sock.set_reuse_address(true);
    #[cfg(unix)]
    {
        let _ = sock.set_reuse_port(true);
    }
    let _ = sock.set_broadcast(true);
    sock.bind(&bind_addr.into()).map_err(|e| {
        format!(
            "Gagal bind UDP {bind_addr} untuk MNDP (jika WinBox/aplikasi lain mengunci port 5678 tanpa reuse, tutup sementara): {e}"
        )
    })?;
    Ok(sock.into())
}

/// Scan perangkat MikroTik di jaringan lokal menggunakan MNDP (UDP port 5678).
pub fn discover_neighbors(
    duration_secs: u64,
    bind_ip: Option<&str>,
) -> Result<Vec<NeighborInfo>, String> {
    let bind_host = bind_ip.unwrap_or("0.0.0.0");
    let socket = bind_mndp_socket(bind_host)?;
    let _ = socket.set_broadcast(true);
    let _ = socket.set_read_timeout(Some(Duration::from_millis(200)));

    // Kirim probe kosong agar perangkat MikroTik segera membalas pengumuman MNDP.
    let probe = [0u8; 4];
    let _ = socket.send_to(&probe, ("255.255.255.255", MNDP_PORT));

    let duration = Duration::from_secs(duration_secs.clamp(1, 30));
    let deadline = Instant::now() + duration;
    let mut last_probe = Instant::now();
    let mut found: BTreeMap<String, NeighborInfo> = BTreeMap::new();
    let mut buf = [0u8; 2048];

    while Instant::now() < deadline {
        if last_probe.elapsed() >= Duration::from_secs(1) {
            let _ = socket.send_to(&probe, ("255.255.255.255", MNDP_PORT));
            last_probe = Instant::now();
        }
        match socket.recv_from(&mut buf) {
            Ok((n, addr)) => {
                if n >= 8 {
                    if let Some(info) = parse_mndp_packet(&buf[..n], addr.ip().to_string()) {
                        found.insert(info.mac.clone(), info);
                    }
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(_) => break,
        }
    }

    let mut list: Vec<NeighborInfo> = found.into_values().collect();
    list.sort_by(|a, b| {
        a.identity
            .as_deref()
            .unwrap_or("")
            .cmp(b.identity.as_deref().unwrap_or(""))
            .then_with(|| a.mac.cmp(&b.mac))
    });
    Ok(list)
}
