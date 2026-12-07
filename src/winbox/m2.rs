use std::collections::HashMap;

pub type KeyTuple = (u8, u8, u8);

pub const SYS_TO: KeyTuple = (0x01, 0x00, 0xFF);
pub const SYS_FROM: KeyTuple = (0x02, 0x00, 0xFF);
pub const SYS_REQUEST: KeyTuple = (0x05, 0x00, 0xFF);
pub const SYS_REQID: KeyTuple = (0x06, 0x00, 0xFF);
pub const SYS_CMD: KeyTuple = (0x07, 0x00, 0xFF);
pub const SESSION_ID: KeyTuple = (0x01, 0x00, 0xFE);

fn key_header(k: KeyTuple) -> [u8; 3] {
    [k.0, k.1, k.2]
}

fn user_key_header(key_id: u16) -> [u8; 3] {
    [(key_id & 0xFF) as u8, ((key_id >> 8) & 0xFF) as u8, 0x00]
}

pub fn encode_bool(k: KeyTuple, val: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(4);
    out.extend_from_slice(&key_header(k));
    out.push(if val { 0x01 } else { 0x00 });
    out
}

pub fn encode_u8(k: KeyTuple, val: u32) -> Vec<u8> {
    if val <= 0xFF {
        let mut out = Vec::with_capacity(5);
        out.extend_from_slice(&key_header(k));
        out.push(0x09);
        out.push(val as u8);
        out
    } else {
        encode_u32(k, val)
    }
}

pub fn encode_u8_user(key_id: u16, val: u32) -> Vec<u8> {
    if val <= 0xFF {
        let mut out = Vec::with_capacity(5);
        out.extend_from_slice(&user_key_header(key_id));
        out.push(0x09);
        out.push(val as u8);
        out
    } else {
        encode_u32_user(key_id, val)
    }
}

pub fn encode_u32(k: KeyTuple, val: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    out.extend_from_slice(&key_header(k));
    out.push(0x08);
    out.extend_from_slice(&val.to_le_bytes());
    out
}

pub fn encode_u32_user(key_id: u16, val: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    out.extend_from_slice(&user_key_header(key_id));
    out.push(0x08);
    out.extend_from_slice(&val.to_le_bytes());
    out
}

pub fn encode_u32_array(k: KeyTuple, values: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + values.len() * 4);
    out.extend_from_slice(&key_header(k));
    out.push(0x88);
    out.extend_from_slice(&(values.len() as u16).to_le_bytes());
    for v in values {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

pub fn encode_string_user(key_id: u16, value: &str) -> Vec<u8> {
    let data = value.as_bytes();
    let hdr = user_key_header(key_id);
    let mut out = Vec::with_capacity(6 + data.len());
    out.extend_from_slice(&hdr);
    if data.len() > 255 {
        out.push(0x20);
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    } else {
        out.push(0x21);
        out.push(data.len() as u8);
    }
    out.extend_from_slice(data);
    out
}

pub fn encode_raw_user(key_id: u16, data: &[u8]) -> Vec<u8> {
    let hdr = user_key_header(key_id);
    let mut out = Vec::with_capacity(6 + data.len());
    out.extend_from_slice(&hdr);
    if data.len() > 255 {
        out.push(0x30);
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    } else {
        out.push(0x31);
        out.push(data.len() as u8);
    }
    out.extend_from_slice(data);
    out
}

pub fn encode_embedded_msg_user(key_id: u16, inner_msg_body: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(2 + inner_msg_body.len());
    inner.extend_from_slice(b"M2");
    inner.extend_from_slice(inner_msg_body);
    let hdr = user_key_header(key_id);
    let mut out = Vec::with_capacity(6 + inner.len());
    out.extend_from_slice(&hdr);
    if inner.len() > 255 {
        out.push(0x28);
        out.extend_from_slice(&(inner.len() as u16).to_le_bytes());
    } else {
        out.push(0x29);
        out.push(inner.len() as u8);
    }
    out.extend_from_slice(&inner);
    out
}

pub fn build_initial_request(source_id: u32) -> Vec<u8> {
    let mut msg = b"M2".to_vec();
    msg.extend_from_slice(&encode_u32_array(SYS_TO, &[13, 4]));
    msg.extend_from_slice(&encode_u32_array(SYS_FROM, &[0, source_id]));
    msg.extend_from_slice(&encode_bool(SYS_REQUEST, true));
    msg.extend_from_slice(&encode_u8(SYS_REQID, 0));
    msg.extend_from_slice(&encode_u8(SYS_CMD, 7));
    msg
}

pub fn build_mepty_login(
    source_id: u32,
    req_id: u32,
    password: &str,
    cols: u32,
    rows: u32,
) -> Vec<u8> {
    let mut msg = b"M2".to_vec();
    msg.extend_from_slice(&encode_u32_array(SYS_TO, &[76]));
    msg.extend_from_slice(&encode_u32_array(SYS_FROM, &[0, source_id]));
    msg.extend_from_slice(&encode_bool(SYS_REQUEST, true));
    msg.extend_from_slice(&encode_u32_user(5, cols));
    msg.extend_from_slice(&encode_u32_user(6, rows));
    msg.extend_from_slice(&encode_u8_user(8, 0));
    msg.extend_from_slice(&encode_u8(SYS_REQID, req_id));
    msg.extend_from_slice(&encode_u32(SYS_CMD, 0x0A0065));
    let inner_body = encode_u8_user(1, 0);
    msg.extend_from_slice(&encode_embedded_msg_user(11, &inner_body));
    msg.extend_from_slice(&encode_string_user(7, "vt102"));
    msg.extend_from_slice(&encode_string_user(1, password));
    msg
}

pub fn build_mepty_data(
    source_id: u32,
    session_id: u32,
    counter: u32,
    data: Option<&[u8]>,
) -> Vec<u8> {
    let mut msg = b"M2".to_vec();
    msg.extend_from_slice(&encode_u32_array(SYS_TO, &[76]));
    msg.extend_from_slice(&encode_u32_array(SYS_FROM, &[0, source_id]));
    msg.extend_from_slice(&encode_u32_user(3, counter));
    msg.extend_from_slice(&encode_u8(SESSION_ID, session_id));
    msg.extend_from_slice(&encode_u32(SYS_CMD, 0x0A0067));
    if let Some(raw) = data {
        msg.extend_from_slice(&encode_raw_user(2, raw));
    }
    msg
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub enum M2Value {
    Bool(bool),
    U8(u8),
    U32(u32),
    U64(u64),
    U32Array(Vec<u32>),
    Str(String),
    Raw(Vec<u8>),
    Msg(Vec<u8>),
    StrArray,
    MsgArray,
}

impl M2Value {
    pub fn as_u32(&self) -> Option<u32> {
        match self {
            M2Value::U8(v) => Some(*v as u32),
            M2Value::U32(v) => Some(*v),
            _ => None,
        }
    }
}

pub fn parse_m2(data: &[u8]) -> HashMap<u32, M2Value> {
    let mut result = HashMap::new();
    if data.len() < 2 || &data[..2] != b"M2" {
        return result;
    }

    let mut pos = 2usize;
    while pos + 4 <= data.len() {
        let key_low = data[pos] as u32;
        let key_high = data[pos + 1] as u32;
        let namespace = data[pos + 2] as u32;
        let type_byte = data[pos + 3];
        pos += 4;

        let full_key = (namespace << 16) | (key_high << 8) | key_low;

        match type_byte {
            0x00 => {
                result.insert(full_key, M2Value::Bool(false));
            }
            0x01 => {
                result.insert(full_key, M2Value::Bool(true));
            }
            0x09 => {
                if pos < data.len() {
                    result.insert(full_key, M2Value::U8(data[pos]));
                    pos += 1;
                }
            }
            0x08 => {
                if pos + 4 <= data.len() {
                    let val = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
                    result.insert(full_key, M2Value::U32(val));
                    pos += 4;
                }
            }
            0x10 => {
                if pos + 8 <= data.len() {
                    let val = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
                    result.insert(full_key, M2Value::U64(val));
                    pos += 8;
                }
            }
            0x88 => {
                if pos + 2 <= data.len() {
                    let count = u16::from_le_bytes(data[pos..pos + 2].try_into().unwrap()) as usize;
                    pos += 2;
                    let mut values = Vec::with_capacity(count);
                    for _ in 0..count {
                        if pos + 4 <= data.len() {
                            values.push(u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()));
                            pos += 4;
                        }
                    }
                    result.insert(full_key, M2Value::U32Array(values));
                }
            }
            0x20 => {
                if pos + 2 <= data.len() {
                    let slen = u16::from_le_bytes(data[pos..pos + 2].try_into().unwrap()) as usize;
                    pos += 2;
                    if pos + slen <= data.len() {
                        let s = String::from_utf8_lossy(&data[pos..pos + slen]).into_owned();
                        result.insert(full_key, M2Value::Str(s));
                        pos += slen;
                    }
                }
            }
            0x21 => {
                if pos < data.len() {
                    let slen = data[pos] as usize;
                    pos += 1;
                    if pos + slen <= data.len() {
                        let s = String::from_utf8_lossy(&data[pos..pos + slen]).into_owned();
                        result.insert(full_key, M2Value::Str(s));
                        pos += slen;
                    }
                }
            }
            0x30 => {
                if pos + 2 <= data.len() {
                    let rlen = u16::from_le_bytes(data[pos..pos + 2].try_into().unwrap()) as usize;
                    pos += 2;
                    if pos + rlen <= data.len() {
                        result.insert(full_key, M2Value::Raw(data[pos..pos + rlen].to_vec()));
                        pos += rlen;
                    }
                }
            }
            0x31 => {
                if pos < data.len() {
                    let rlen = data[pos] as usize;
                    pos += 1;
                    if pos + rlen <= data.len() {
                        result.insert(full_key, M2Value::Raw(data[pos..pos + rlen].to_vec()));
                        pos += rlen;
                    }
                }
            }
            0x28 => {
                if pos + 2 <= data.len() {
                    let elen = u16::from_le_bytes(data[pos..pos + 2].try_into().unwrap()) as usize;
                    pos += 2;
                    if pos + elen <= data.len() {
                        result.insert(full_key, M2Value::Msg(data[pos..pos + elen].to_vec()));
                        pos += elen;
                    }
                }
            }
            0x29 => {
                if pos < data.len() {
                    let elen = data[pos] as usize;
                    pos += 1;
                    if pos + elen <= data.len() {
                        result.insert(full_key, M2Value::Msg(data[pos..pos + elen].to_vec()));
                        pos += elen;
                    }
                }
            }
            0xA0 => {
                if pos + 2 <= data.len() {
                    let count = u16::from_le_bytes(data[pos..pos + 2].try_into().unwrap()) as usize;
                    pos += 2;
                    for _ in 0..count {
                        if pos + 2 > data.len() {
                            break;
                        }
                        let slen =
                            u16::from_le_bytes(data[pos..pos + 2].try_into().unwrap()) as usize;
                        pos += 2 + slen;
                    }
                    result.insert(full_key, M2Value::StrArray);
                }
            }
            0xA8 => {
                if pos + 2 <= data.len() {
                    let count = u16::from_le_bytes(data[pos..pos + 2].try_into().unwrap()) as usize;
                    pos += 2;
                    for _ in 0..count {
                        if pos + 2 > data.len() {
                            break;
                        }
                        let mlen =
                            u16::from_le_bytes(data[pos..pos + 2].try_into().unwrap()) as usize;
                        pos += 2 + mlen;
                    }
                    result.insert(full_key, M2Value::MsgArray);
                }
            }
            _ => break,
        }
    }

    result
}

pub fn get_sys_to(parsed: &HashMap<u32, M2Value>) -> Option<&[u32]> {
    match parsed.get(&0xFF0001) {
        Some(M2Value::U32Array(v)) => Some(v.as_slice()),
        _ => None,
    }
}

pub fn get_sys_from(parsed: &HashMap<u32, M2Value>) -> Option<&[u32]> {
    match parsed.get(&0xFF0002) {
        Some(M2Value::U32Array(v)) => Some(v.as_slice()),
        _ => None,
    }
}

pub fn get_session_id(parsed: &HashMap<u32, M2Value>) -> Option<u32> {
    parsed.get(&0xFE0001).and_then(|v| v.as_u32())
}

pub fn get_key2_raw(parsed: &HashMap<u32, M2Value>) -> Option<&[u8]> {
    match parsed.get(&0x000002) {
        Some(M2Value::Raw(v)) => Some(v.as_slice()),
        _ => None,
    }
}

pub fn get_sys_status(parsed: &HashMap<u32, M2Value>) -> Option<u32> {
    parsed.get(&0xFF0008).and_then(|v| v.as_u32())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_m2_roundtrip() {
        let msg = build_mepty_data(8, 42, 100, Some(b"hello"));
        let parsed = parse_m2(&msg);
        assert_eq!(get_sys_to(&parsed), Some(&[76u32][..]));
        assert_eq!(get_sys_from(&parsed), Some(&[0u32, 8][..]));
        assert_eq!(get_session_id(&parsed), Some(42));
        assert_eq!(get_key2_raw(&parsed), Some(&b"hello"[..]));
    }
}
