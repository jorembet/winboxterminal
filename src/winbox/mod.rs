pub mod curve;
pub mod m2;
pub mod mac_transport;
pub mod mndp;

use aes::cipher::{block_padding::NoPadding, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use num_bigint::BigUint;
use rand::RngCore;
use sha1::Sha1;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use curve::{gen_stream_keys, get_sha2_digest, WCurve};
use m2::{
    build_initial_request, build_mepty_data, build_mepty_login, encode_bool, encode_raw_user,
    encode_string_user, encode_u32, encode_u32_array, encode_u8, get_key2_raw, get_session_id,
    get_sys_from, get_sys_status, get_sys_to, parse_m2, M2Value, SESSION_ID, SYS_CMD, SYS_FROM,
    SYS_REQID, SYS_REQUEST, SYS_TO,
};
use mac_transport::{parse_mac, MacWinboxStream};

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
type HmacSha1 = Hmac<Sha1>;

enum WinboxTransport {
    Tcp(TcpStream),
    Mac(MacWinboxStream),
}

impl WinboxTransport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            WinboxTransport::Tcp(s) => s.read(buf),
            WinboxTransport::Mac(m) => m.read(buf),
        }
    }

    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            WinboxTransport::Tcp(s) => s.write_all(data),
            WinboxTransport::Mac(m) => m.write_all(data),
        }
    }

    fn set_read_timeout(&mut self, dur: Option<Duration>) {
        match self {
            WinboxTransport::Tcp(s) => {
                let _ = s.set_read_timeout(dur);
            }
            WinboxTransport::Mac(m) => m.set_read_timeout(dur),
        }
    }

    fn close(&mut self) {
        if let WinboxTransport::Mac(m) = self {
            m.close();
        }
    }
}

pub struct WinboxTerminalClient {
    host: String,
    port: u16,
    timeout: Duration,
    bind_ip: Option<String>,
    stream: Option<WinboxTransport>,
    w: WCurve,

    send_aes_key: [u8; 16],
    receive_aes_key: [u8; 16],
    send_hmac_key: [u8; 20],
    receive_hmac_key: [u8; 20],

    pub authenticated: bool,
    pub encrypted: bool,
    auth_session_id: Option<u32>,

    source_id: u32,
    req_id: u32,
    session_id: Option<u32>,
    counter: u32,
    recv_counter: u32,
    recv_buf: Vec<u8>,
}

impl WinboxTerminalClient {
    pub fn new(host: &str, port: u16, timeout_secs: u64) -> Self {
        Self {
            host: host.to_string(),
            port,
            timeout: Duration::from_secs(timeout_secs),
            bind_ip: None,
            stream: None,
            w: WCurve::new(),
            send_aes_key: [0u8; 16],
            receive_aes_key: [0u8; 16],
            send_hmac_key: [0u8; 20],
            receive_hmac_key: [0u8; 20],
            authenticated: false,
            encrypted: true,
            auth_session_id: None,
            source_id: 8,
            req_id: 0,
            session_id: None,
            counter: 0,
            recv_counter: 0,
            recv_buf: Vec::new(),
        }
    }

    pub fn with_bind_ip(mut self, bind_ip: Option<String>) -> Self {
        self.bind_ip = bind_ip;
        self
    }

    pub fn is_mac_mode(&self) -> bool {
        parse_mac(&self.host).is_some()
    }

    pub fn connect(&mut self) -> Result<(), String> {
        if let Some(mac) = parse_mac(&self.host) {
            let mut m = MacWinboxStream::connect(mac, self.timeout, self.bind_ip.as_deref())?;
            m.set_read_timeout(Some(self.timeout));
            m.set_write_timeout(Some(self.timeout));
            self.stream = Some(WinboxTransport::Mac(m));
            return Ok(());
        }

        let addr_str = format!("{}:{}", self.host, self.port);
        let addr = addr_str
            .to_socket_addrs()
            .map_err(|e| format!("resolve {addr_str}: {e}"))?
            .next()
            .ok_or_else(|| format!("cannot resolve {addr_str}"))?;
        let s = TcpStream::connect_timeout(&addr, self.timeout)
            .map_err(|e| format!("connect {addr_str}: {e}"))?;
        let _ = s.set_read_timeout(Some(self.timeout));
        let _ = s.set_write_timeout(Some(self.timeout));
        let _ = s.set_nodelay(true);
        self.stream = Some(WinboxTransport::Tcp(s));
        Ok(())
    }

    pub fn close(&mut self) {
        if let Some(mut s) = self.stream.take() {
            s.close();
        }
    }

    pub fn authenticate(&mut self, username: &str, password: &str) -> Result<(), String> {
        match self.ec_srp5_authenticate(username, password) {
            Ok(()) => Ok(()),
            Err(e) => {
                if e.contains("does not support EC-SRP5") || e.contains("No response") {
                    self.close();
                    self.connect()?;
                    self.old_authenticate(username, password)
                } else {
                    Err(e)
                }
            }
        }
    }

    fn ec_srp5_authenticate(&mut self, username: &str, password: &str) -> Result<(), String> {
        let mut s_a = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut s_a);
        let (x_w_a, x_w_a_parity) = self.w.gen_public_key(&s_a);

        let mut payload = Vec::with_capacity(username.len() + 34);
        payload.extend_from_slice(username.as_bytes());
        payload.push(0x00);
        payload.extend_from_slice(&x_w_a);
        payload.push(x_w_a_parity);

        let mut msg = Vec::with_capacity(payload.len() + 2);
        msg.push(payload.len() as u8);
        msg.push(0x06);
        msg.extend_from_slice(&payload);

        {
            let s = self.stream.as_mut().ok_or("not connected")?;
            s.write_all(&msg).map_err(|e| format!("send init: {e}"))?;
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
        }

        let mut resp_buf = [0u8; 1024];
        let n = {
            let s = self.stream.as_mut().ok_or("not connected")?;
            match s.read(&mut resp_buf) {
                Ok(n) => n,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    return Err("No response from server — does not support EC-SRP5.".into());
                }
                Err(e) => return Err(format!("recv challenge: {e}")),
            }
        };

        if n == 0 {
            return Err("Connection closed by server — WinBox may not be enabled.".into());
        }
        if n < 2 {
            return Err("Invalid response from server — not a WinBox service?".into());
        }

        let resp_len = resp_buf[0] as usize;
        let resp_tag = resp_buf[1];
        let resp = &resp_buf[2..n];

        if resp_tag != 0x06 {
            return Err(format!(
                "Server does not support EC-SRP5 (tag=0x{resp_tag:02x})."
            ));
        }
        if resp.len() != resp_len || resp_len != 49 {
            return Err(format!(
                "Unexpected challenge size (got {}, expected 49).",
                resp.len()
            ));
        }

        let x_w_b = &resp[0..32];
        let x_w_b_parity = resp[32];
        let salt = &resp[33..49];

        let i = self.w.gen_password_validator_priv(username, password, salt);
        let (x_gamma, _) = self.w.gen_public_key(&i);
        let v = self.w.redp1(&x_gamma, 1);
        let w_b_raw = self
            .w
            .lift_x(&BigUint::from_bytes_be(x_w_b), x_w_b_parity)
            .ok_or("lift_x failed for server pubkey")?;
        let w_b = self.w.point_add(&w_b_raw, &v);

        let mut j_in = Vec::with_capacity(64);
        j_in.extend_from_slice(&x_w_a);
        j_in.extend_from_slice(x_w_b);
        let j = get_sha2_digest(&j_in);

        let i_int = BigUint::from_bytes_be(&i);
        let j_int = BigUint::from_bytes_be(&j);
        let sa_int = BigUint::from_bytes_be(&s_a);
        let scalar = self.w.finite_field_value(&(i_int * j_int + sa_int));
        let pt = self.w.scalar_mul(&scalar, &w_b);
        let (z, _) = self.w.to_montgomery(&pt);
        let secret = get_sha2_digest(&z);

        let mut cc_in = Vec::with_capacity(64);
        cc_in.extend_from_slice(&j);
        cc_in.extend_from_slice(&z);
        let client_cc = get_sha2_digest(&cc_in);

        let mut cc_msg = Vec::with_capacity(34);
        cc_msg.push(client_cc.len() as u8);
        cc_msg.push(0x06);
        cc_msg.extend_from_slice(&client_cc);

        {
            let s = self.stream.as_mut().ok_or("not connected")?;
            s.write_all(&cc_msg)
                .map_err(|e| format!("send confirm: {e}"))?;
            let _ = s.set_read_timeout(Some(self.timeout));
        }

        let n = {
            let s = self.stream.as_mut().ok_or("not connected")?;
            s.read(&mut resp_buf)
                .map_err(|_| "No confirmation from server — authentication failed.".to_string())?
        };
        if n < 3 {
            return Err("Empty confirmation — wrong username or password.".into());
        }

        let mut scc_in = Vec::with_capacity(96);
        scc_in.extend_from_slice(&j);
        scc_in.extend_from_slice(&client_cc);
        scc_in.extend_from_slice(&z);
        let server_cc = get_sha2_digest(&scc_in);

        if &resp_buf[2..n] != server_cc.as_slice() {
            return Err("Wrong username or password.".into());
        }

        let (sa, ra, sh, rh) = gen_stream_keys(false, &secret);
        self.send_aes_key = sa;
        self.receive_aes_key = ra;
        self.send_hmac_key = sh;
        self.receive_hmac_key = rh;
        self.authenticated = true;
        self.encrypted = true;
        Ok(())
    }

    fn next_req_id(&mut self) -> u32 {
        self.req_id += 1;
        self.req_id
    }

    fn send_raw_m2(&mut self, msg: &[u8]) -> Result<(), String> {
        let msg_len = msg.len();
        let mut frame = Vec::with_capacity(msg_len + 4);
        if msg_len < 0xFF {
            frame.push((msg_len + 2) as u8);
            frame.push(0x01);
            frame.push(0x00);
            frame.push(msg_len as u8);
        } else {
            frame.push(0xFF);
            frame.push(0x01);
            frame.extend_from_slice(&(msg_len as u16).to_be_bytes());
        }
        frame.extend_from_slice(msg);
        let s = self.stream.as_mut().ok_or("not connected")?;
        s.write_all(&frame).map_err(|e| format!("send raw: {e}"))
    }

    fn send_and_recv_raw(&mut self, msg: &[u8], timeout: Duration) -> Result<Option<Vec<u8>>, String> {
        self.send_raw_m2(msg)?;
        let mut buf = [0u8; 65536];
        {
            let s = self.stream.as_mut().ok_or("not connected")?;
            let _ = s.set_read_timeout(Some(timeout));
            if let Ok(n) = s.read(&mut buf) {
                if n > 0 {
                    self.recv_buf.extend_from_slice(&buf[..n]);
                }
            }
            let _ = s.set_read_timeout(Some(self.timeout));
        }
        let msgs = self.process_recv_buf_raw();
        Ok(msgs.into_iter().next())
    }

    fn old_authenticate(&mut self, username: &str, password: &str) -> Result<(), String> {
        self.encrypted = false;

        // Step 1: request_list
        let rid = self.next_req_id();
        let mut msg = b"M2".to_vec();
        msg.extend_from_slice(&encode_u32_array(SYS_TO, &[2, 2]));
        msg.extend_from_slice(&encode_u32_array(SYS_FROM, &[0, self.source_id]));
        msg.extend_from_slice(&encode_u32(SYS_CMD, 7));
        msg.extend_from_slice(&encode_bool(SYS_REQUEST, true));
        msg.extend_from_slice(&encode_u8(SYS_REQID, rid));
        msg.extend_from_slice(&encode_string_user(1, "list"));

        let resp = self
            .send_and_recv_raw(&msg, Duration::from_secs(5))?
            .ok_or("No response to list request — old auth failed.")?;
        let parsed = parse_m2(&resp);
        let session_id =
            get_session_id(&parsed).ok_or("No session ID in list response.")?;
        self.auth_session_id = Some(session_id);

        // Step 2a: request_challenge setup
        let rid = self.next_req_id();
        let mut msg = b"M2".to_vec();
        msg.extend_from_slice(&encode_u32_array(SYS_TO, &[2, 2]));
        msg.extend_from_slice(&encode_u32_array(SYS_FROM, &[0, self.source_id]));
        msg.extend_from_slice(&encode_u32(SYS_CMD, 5));
        msg.extend_from_slice(&encode_bool(SYS_REQUEST, true));
        msg.extend_from_slice(&encode_u8(SYS_REQID, rid));
        msg.extend_from_slice(&encode_u8(SESSION_ID, session_id));
        self.send_raw_m2(&msg)?;

        std::thread::sleep(Duration::from_millis(200));
        let mut drain = [0u8; 65536];
        let mut drained = false;
        if let Some(s) = self.stream.as_mut() {
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            if let Ok(n) = s.read(&mut drain) {
                if n > 0 {
                    self.recv_buf.extend_from_slice(&drain[..n]);
                    drained = true;
                }
            }
            let _ = s.set_read_timeout(Some(self.timeout));
        }
        if drained {
            let _ = self.process_recv_buf_raw();
        }

        // Step 2b: request_challenge
        let rid = self.next_req_id();
        let mut msg = b"M2".to_vec();
        msg.extend_from_slice(&encode_u32_array(SYS_TO, &[13, 4]));
        msg.extend_from_slice(&encode_u32_array(SYS_FROM, &[0, self.source_id]));
        msg.extend_from_slice(&encode_u32(SYS_CMD, 4));
        msg.extend_from_slice(&encode_bool(SYS_REQUEST, true));
        msg.extend_from_slice(&encode_u8(SYS_REQID, rid));
        msg.extend_from_slice(&encode_u8(SESSION_ID, session_id));

        let resp = self
            .send_and_recv_raw(&msg, Duration::from_secs(5))?
            .ok_or("No response to challenge request.")?;
        let parsed = parse_m2(&resp);
        let salt = match parsed.get(&0x000009) {
            Some(M2Value::Raw(v)) => v.clone(),
            _ => return Err("No salt in challenge response.".into()),
        };

        // Step 3: login
        let mut hasher = Md5::new();
        hasher.update([0x00u8]);
        hasher.update(password.as_bytes());
        hasher.update(&salt);
        let digest = hasher.finalize();
        let mut hashed = Vec::with_capacity(17);
        hashed.push(0x00);
        hashed.extend_from_slice(&digest);

        let rid = self.next_req_id();
        let mut msg = b"M2".to_vec();
        msg.extend_from_slice(&encode_u32_array(SYS_TO, &[13, 4]));
        msg.extend_from_slice(&encode_u32_array(SYS_FROM, &[0, self.source_id]));
        msg.extend_from_slice(&encode_u32(SYS_CMD, 1));
        msg.extend_from_slice(&encode_bool(SYS_REQUEST, true));
        msg.extend_from_slice(&encode_u8(SYS_REQID, rid));
        msg.extend_from_slice(&encode_u8(SESSION_ID, session_id));
        msg.extend_from_slice(&encode_string_user(1, username));
        msg.extend_from_slice(&encode_raw_user(9, &salt));
        msg.extend_from_slice(&encode_raw_user(10, &hashed));

        let resp = self
            .send_and_recv_raw(&msg, Duration::from_secs(5))?
            .ok_or("No response to login — authentication failed.")?;
        let parsed = parse_m2(&resp);
        if let Some(st) = get_sys_status(&parsed) {
            if st != 0 {
                return Err("Wrong username or password (old auth).".into());
            }
        }
        self.authenticated = true;
        Ok(())
    }

    fn encrypt_and_send(&mut self, msg: &[u8]) -> Result<(), String> {
        if !self.encrypted {
            return self.send_raw_m2(msg);
        }

        let mut mac = HmacSha1::new_from_slice(&self.send_hmac_key).expect("HMAC key");
        mac.update(msg);
        let h = mac.finalize().into_bytes();

        let mut iv = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut iv);

        let total_unpadded = msg.len() + h.len();
        let pad_byte = (0x0fusize - (total_unpadded % 0x10)) as u8;
        let pad_len = (pad_byte as usize) + 1;

        let mut plain = Vec::with_capacity(total_unpadded + pad_len);
        plain.extend_from_slice(msg);
        plain.extend_from_slice(&h);
        plain.resize(total_unpadded + pad_len, pad_byte);

        let plain_len = plain.len();
        let encrypted = Aes128CbcEnc::new(&self.send_aes_key.into(), &iv.into())
            .encrypt_padded_mut::<NoPadding>(&mut plain, plain_len)
            .map_err(|e| format!("aes encrypt: {e:?}"))?
            .to_vec();

        let mut full_msg = Vec::with_capacity(2 + 16 + encrypted.len());
        full_msg.extend_from_slice(&(encrypted.len() as u16).to_be_bytes());
        full_msg.extend_from_slice(&iv);
        full_msg.extend_from_slice(&encrypted);

        let mut output = Vec::with_capacity(full_msg.len() + 16);
        let mut remaining = full_msg.as_slice();
        let mut index = 0x06u8;
        loop {
            let frame_len = if remaining.len() >= 0xff {
                0xff
            } else {
                remaining.len()
            };
            output.push(frame_len as u8);
            output.push(index);
            output.extend_from_slice(&remaining[..frame_len]);
            if remaining.len() >= 0xff {
                remaining = &remaining[0xff..];
                index = 0xff;
            } else {
                break;
            }
        }

        let s = self.stream.as_mut().ok_or("not connected")?;
        s.write_all(&output).map_err(|e| format!("send enc: {e}"))
    }

    fn try_extract_raw_frame(&self) -> Option<(Vec<u8>, usize)> {
        let buf = &self.recv_buf;
        if buf.len() < 2 {
            return None;
        }
        if buf[1] != 0x01 {
            return Some((Vec::new(), 1));
        }

        let mut pos = 0usize;
        let mut assembled = Vec::new();
        while pos < buf.len() {
            if pos + 2 > buf.len() {
                return None;
            }
            let chunk_len = buf[pos] as usize;
            pos += 2;
            if pos + chunk_len > buf.len() {
                return None;
            }
            assembled.extend_from_slice(&buf[pos..pos + chunk_len]);
            pos += chunk_len;
            if chunk_len < 0xFF {
                break;
            }
        }
        if assembled.len() < 2 {
            return Some((Vec::new(), pos));
        }
        Some((assembled[2..].to_vec(), pos))
    }

    fn process_recv_buf_raw(&mut self) -> Vec<Vec<u8>> {
        let mut messages = Vec::new();
        while self.recv_buf.len() >= 4 {
            let Some((body, consumed)) = self.try_extract_raw_frame() else {
                break;
            };
            self.recv_buf.drain(..consumed);
            if body.len() >= 2 && &body[..2] == b"M2" {
                messages.push(body);
            }
        }
        messages
    }

    fn try_extract_frame(&self) -> Option<(Vec<u8>, usize)> {
        let buf = &self.recv_buf;
        if buf.len() < 2 {
            return None;
        }
        let mut pos = 0usize;
        let mut assembled = Vec::new();
        while pos < buf.len() {
            if pos + 2 > buf.len() {
                return None;
            }
            let chunk_len = buf[pos] as usize;
            pos += 2;
            if pos + chunk_len > buf.len() {
                return None;
            }
            assembled.extend_from_slice(&buf[pos..pos + chunk_len]);
            pos += chunk_len;
            if chunk_len < 0xFF {
                break;
            }
        }
        Some((assembled, pos))
    }

    fn decrypt_assembled(&self, assembled: &[u8]) -> Option<Vec<u8>> {
        if assembled.len() < 2 + 16 {
            return None;
        }
        let body = &assembled[2..];
        let iv: [u8; 16] = body[..16].try_into().ok()?;
        let encrypted = &body[16..];
        if encrypted.is_empty() || encrypted.len() % 16 != 0 {
            return None;
        }

        let mut buf = encrypted.to_vec();
        let decrypted = Aes128CbcDec::new(&self.receive_aes_key.into(), &iv.into())
            .decrypt_padded_mut::<NoPadding>(&mut buf)
            .ok()?;

        // Winbox padding: last byte `p` means there are `p + 1` padding bytes (same as Python:
        // if last != 0: PKCS7 unpad (removes `p` bytes) then `[:-1]` removes 1 more byte).
        let last = *decrypted.last()? as usize;
        let pad_total = last + 1;
        if pad_total > decrypted.len() || pad_total > 16 {
            return None;
        }
        let unpadded = &decrypted[..decrypted.len() - pad_total];
        if unpadded.len() < 20 {
            return None;
        }
        // Strip 20-byte HMAC-SHA1 tail
        Some(unpadded[..unpadded.len() - 20].to_vec())
    }

    fn process_recv_buf(&mut self) -> Vec<Vec<u8>> {
        if !self.encrypted {
            return self.process_recv_buf_raw();
        }
        let mut messages = Vec::new();
        while self.recv_buf.len() >= 2 {
            let Some((assembled, consumed)) = self.try_extract_frame() else {
                break;
            };
            self.recv_buf.drain(..consumed);
            if let Some(dec) = self.decrypt_assembled(&assembled) {
                messages.push(dec);
            }
        }
        messages
    }

    fn receive_and_decrypt(&mut self, timeout: Duration) -> Result<Vec<Vec<u8>>, String> {
        let mut buf = [0u8; 65536];
        {
            let s = self.stream.as_mut().ok_or("not connected")?;
            let _ = s.set_read_timeout(Some(timeout));
            match s.read(&mut buf) {
                Ok(0) => return Err("connection closed by peer".into()),
                Ok(n) => self.recv_buf.extend_from_slice(&buf[..n]),
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(e) => return Err(format!("recv error: {e}")),
            }
            let _ = s.set_read_timeout(Some(self.timeout));
        }
        Ok(self.process_recv_buf())
    }

    fn inject_auth_session(&self, mut msg: Vec<u8>) -> Vec<u8> {
        if !self.encrypted {
            if let Some(sid) = self.auth_session_id {
                msg.extend_from_slice(&encode_u8(SESSION_ID, sid));
            }
        }
        msg
    }

    pub fn open_terminal(&mut self, password: &str, cols: u32, rows: u32) -> Result<bool, String> {
        // Step 1: initial request
        let msg = self.inject_auth_session(build_initial_request(self.source_id));
        let resp = if !self.encrypted {
            self.send_and_recv_raw(&msg, Duration::from_secs(5))?
        } else {
            self.encrypt_and_send(&msg)?;
            self.receive_and_decrypt(Duration::from_secs(5))?
                .into_iter()
                .next()
        };
        if let Some(r) = resp {
            let parsed = parse_m2(&r);
            if let Some(sys_from) = get_sys_from(&parsed) {
                if sys_from.len() >= 2 {
                    if let Some(sys_to) = get_sys_to(&parsed) {
                        if sys_to.len() >= 2 {
                            self.source_id = sys_to[1];
                        }
                    }
                }
            }
        }

        // Step 2: meptyLogin
        let rid = self.next_req_id();
        let msg = self.inject_auth_session(build_mepty_login(
            self.source_id,
            rid,
            password,
            cols,
            rows,
        ));
        self.encrypt_and_send(&msg)?;

        for _ in 0..20 {
            let messages = self.receive_and_decrypt(Duration::from_secs(3))?;
            for m in messages {
                let parsed = parse_m2(&m);
                if let Some(sid) = get_session_id(&parsed) {
                    if let Some(sys_from) = get_sys_from(&parsed) {
                        if sys_from.contains(&76) {
                            self.session_id = Some(sid);
                            return Ok(true);
                        }
                    }
                }
            }
            if self.session_id.is_some() {
                return Ok(true);
            }
        }

        Ok(false)
    }

    pub fn send_ready_signal(&mut self) -> Result<(), String> {
        let sid = self.session_id.ok_or("no terminal session")?;
        let msg = build_mepty_data(self.source_id, sid, self.counter, None);
        self.encrypt_and_send(&msg)
    }

    pub fn send_ack(&mut self) -> Result<(), String> {
        let sid = self.session_id.ok_or("no terminal session")?;
        let msg = build_mepty_data(self.source_id, sid, self.recv_counter, None);
        self.encrypt_and_send(&msg)
    }

    pub fn send_terminal_input(&mut self, data: &[u8]) -> Result<(), String> {
        let sid = self.session_id.ok_or("no terminal session")?;
        let msg = build_mepty_data(self.source_id, sid, self.counter, Some(data));
        self.encrypt_and_send(&msg)?;
        self.counter = self.counter.wrapping_add(data.len() as u32);
        Ok(())
    }

    pub fn receive_terminal_output(&mut self, timeout_ms: u64) -> Result<Vec<u8>, String> {
        let mut output = Vec::new();
        let messages = self.receive_and_decrypt(Duration::from_millis(timeout_ms))?;
        for m in messages {
            let parsed = parse_m2(&m);
            if let Some(raw) = get_key2_raw(&parsed) {
                output.extend_from_slice(raw);
                self.recv_counter = self.recv_counter.wrapping_add(raw.len() as u32);
            }
        }
        if !output.is_empty() {
            self.send_ack()?;
        }
        Ok(output)
    }
}
