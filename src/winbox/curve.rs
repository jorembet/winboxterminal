use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use num_traits::{One, Zero};
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;

type HmacSha1 = Hmac<Sha1>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Point {
    Infinity,
    Affine { x: BigUint, y: BigUint },
}

pub struct WCurve {
    p: BigUint,
    r: BigUint,
    mont_a: BigUint,
    conversion_from_m: BigUint,
    conversion: BigUint,
    a: BigUint,
    g: Point,
}

fn mod_add(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    (a + b) % p
}

fn mod_sub(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    let a = a % p;
    let b = b % p;
    if a >= b {
        a - b
    } else {
        (p + a) - b
    }
}

fn mod_mul(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    (a * b) % p
}

/// Modular inverse using Fermat's little theorem: a^(p-2) mod p (valid for prime p).
fn mod_inv(a: &BigUint, p: &BigUint) -> Option<BigUint> {
    let a = a % p;
    if a.is_zero() {
        return None;
    }
    let exp = p - BigUint::from(2u32);
    Some(a.modpow(&exp, p))
}

fn legendre_symbol(a: &BigUint, p: &BigUint) -> i8 {
    let exp = (p - BigUint::one()) >> 1usize;
    let l = a.modpow(&exp, p);
    if l.is_zero() {
        0
    } else if l == p - BigUint::one() {
        -1
    } else {
        1
    }
}

/// Tonelli-Shanks modular square root, matching `_prime_mod_sqrt` in Python.
fn prime_mod_sqrt(a: &BigUint, p: &BigUint) -> Vec<BigUint> {
    let a = a % p;
    if a.is_zero() {
        return vec![BigUint::zero()];
    }
    let two = BigUint::from(2u32);
    if *p == two {
        return vec![a];
    }
    if legendre_symbol(&a, p) != 1 {
        return vec![];
    }
    let four = BigUint::from(4u32);
    let three = BigUint::from(3u32);
    if p % &four == three {
        let exp = (p + BigUint::one()) / &four;
        let x = a.modpow(&exp, p);
        let nx = p - &x;
        return vec![x, nx];
    }

    let mut q = p - BigUint::one();
    let mut s: u32 = 0;
    while (&q & BigUint::one()).is_zero() {
        s += 1;
        q >>= 1usize;
    }

    let mut z = BigUint::one();
    while legendre_symbol(&z, p) != -1 {
        z += BigUint::one();
    }

    let mut c = z.modpow(&q, p);
    let mut x = a.modpow(&((&q + BigUint::one()) >> 1usize), p);
    let mut t = a.modpow(&q, p);
    let mut m = s;

    while !t.is_one() {
        let mut i = 1u32;
        let mut e = BigUint::from(2u32);
        while i < m {
            if t.modpow(&e, p).is_one() {
                break;
            }
            e <<= 1usize;
            i += 1;
        }
        let b_exp = BigUint::one() << ((m - i - 1) as usize);
        let b = c.modpow(&b_exp, p);
        x = mod_mul(&x, &b, p);
        let b2 = mod_mul(&b, &b, p);
        t = mod_mul(&t, &b2, p);
        c = b2;
        m = i;
    }

    let nx = p - &x;
    vec![x, nx]
}

fn to_32_bytes_be(n: &BigUint) -> [u8; 32] {
    let raw = n.to_bytes_be();
    let mut out = [0u8; 32];
    if raw.len() >= 32 {
        out.copy_from_slice(&raw[raw.len() - 32..]);
    } else {
        out[32 - raw.len()..].copy_from_slice(&raw);
    }
    out
}

impl WCurve {
    pub fn new() -> Self {
        let p = BigUint::parse_bytes(
            b"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed",
            16,
        )
        .unwrap();
        let r = BigUint::parse_bytes(
            b"1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed",
            16,
        )
        .unwrap();
        let mont_a = BigUint::from(486662u64);
        let inv3 = mod_inv(&BigUint::from(3u32), &p).unwrap();
        let conversion_from_m = mod_mul(&mont_a, &inv3, &p);
        let conversion = mod_sub(&p, &conversion_from_m, &p);
        let a = BigUint::parse_bytes(
            b"2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa984914a144",
            16,
        )
        .unwrap();

        let mut w = Self {
            p,
            r,
            mont_a,
            conversion_from_m,
            conversion,
            a,
            g: Point::Infinity,
        };
        w.g = w.lift_x(&BigUint::from(9u32), 0).expect("generator lift_x");
        w
    }

    pub fn lift_x(&self, x_in: &BigUint, parity: u8) -> Option<Point> {
        let x = x_in % &self.p;
        let x2 = mod_mul(&x, &x, &self.p);
        let x3 = mod_mul(&x2, &x, &self.p);
        let ax2 = mod_mul(&self.mont_a, &x2, &self.p);
        let y_squared = mod_add(&mod_add(&x3, &ax2, &self.p), &x, &self.p);

        let wx = mod_add(&x, &self.conversion_from_m, &self.p);
        let ys = prime_mod_sqrt(&y_squared, &self.p);
        if ys.is_empty() {
            return None;
        }
        let y0 = &ys[0];
        let y1 = if ys.len() > 1 { &ys[1] } else { &ys[0] };
        let y0_odd = !(y0 & BigUint::one()).is_zero();
        let y1_odd = !(y1 & BigUint::one()).is_zero();

        let chosen_y = if parity != 0 {
            if y0_odd {
                y0.clone()
            } else if y1_odd {
                y1.clone()
            } else {
                y1.clone()
            }
        } else if !y0_odd {
            y0.clone()
        } else {
            y1.clone()
        };

        Some(Point::Affine {
            x: wx,
            y: chosen_y,
        })
    }

    pub fn point_double(&self, pt: &Point) -> Point {
        let (x1, y1) = match pt {
            Point::Infinity => return Point::Infinity,
            Point::Affine { x, y } => (x, y),
        };
        if y1.is_zero() {
            return Point::Infinity;
        }
        let three = BigUint::from(3u32);
        let two = BigUint::from(2u32);
        let x1_sq = mod_mul(x1, x1, &self.p);
        let num = mod_add(&mod_mul(&three, &x1_sq, &self.p), &self.a, &self.p);
        let den = mod_mul(&two, y1, &self.p);
        let den_inv = match mod_inv(&den, &self.p) {
            Some(v) => v,
            None => return Point::Infinity,
        };
        let lam = mod_mul(&num, &den_inv, &self.p);
        let lam2 = mod_mul(&lam, &lam, &self.p);
        let two_x1 = mod_mul(&two, x1, &self.p);
        let x3 = mod_sub(&lam2, &two_x1, &self.p);
        let x1_minus_x3 = mod_sub(x1, &x3, &self.p);
        let y3 = mod_sub(&mod_mul(&lam, &x1_minus_x3, &self.p), y1, &self.p);
        Point::Affine { x: x3, y: y3 }
    }

    pub fn point_add(&self, p1: &Point, p2: &Point) -> Point {
        let (x1, y1) = match p1 {
            Point::Infinity => return p2.clone(),
            Point::Affine { x, y } => (x, y),
        };
        let (x2, y2) = match p2 {
            Point::Infinity => return p1.clone(),
            Point::Affine { x, y } => (x, y),
        };
        if x1 == x2 {
            if mod_add(y1, y2, &self.p).is_zero() {
                return Point::Infinity;
            }
            return self.point_double(p1);
        }
        let num = mod_sub(y2, y1, &self.p);
        let den = mod_sub(x2, x1, &self.p);
        let den_inv = match mod_inv(&den, &self.p) {
            Some(v) => v,
            None => return Point::Infinity,
        };
        let lam = mod_mul(&num, &den_inv, &self.p);
        let lam2 = mod_mul(&lam, &lam, &self.p);
        let x3 = mod_sub(&mod_sub(&lam2, x1, &self.p), x2, &self.p);
        let x1_minus_x3 = mod_sub(x1, &x3, &self.p);
        let y3 = mod_sub(&mod_mul(&lam, &x1_minus_x3, &self.p), y1, &self.p);
        Point::Affine { x: x3, y: y3 }
    }

    pub fn scalar_mul(&self, scalar: &BigUint, pt: &Point) -> Point {
        let mut res = Point::Infinity;
        let mut base = pt.clone();
        let bits = scalar.bits();
        for bit in 0..bits {
            if scalar.bit(bit) {
                res = self.point_add(&res, &base);
            }
            base = self.point_double(&base);
        }
        res
    }

    pub fn to_montgomery(&self, pt: &Point) -> ([u8; 32], u8) {
        match pt {
            Point::Infinity => ([0u8; 32], 0),
            Point::Affine { x, y } => {
                let mx = mod_add(x, &self.conversion, &self.p);
                let parity = if !(y & BigUint::one()).is_zero() { 1 } else { 0 };
                (to_32_bytes_be(&mx), parity)
            }
        }
    }

    pub fn gen_public_key(&self, priv_bytes: &[u8]) -> ([u8; 32], u8) {
        let priv_n = BigUint::from_bytes_be(priv_bytes);
        let pt = self.scalar_mul(&priv_n, &self.g);
        self.to_montgomery(&pt)
    }

    pub fn redp1(&self, x_in: &[u8], parity: u8) -> Point {
        let mut x = get_sha2_digest(x_in);
        loop {
            let x2 = get_sha2_digest(&x);
            let x2_int = BigUint::from_bytes_be(&x2);
            if let Some(pt) = self.lift_x(&x2_int, parity) {
                return pt;
            }
            let next = BigUint::from_bytes_be(&x) + BigUint::one();
            x = to_32_bytes_be(&next);
        }
    }

    pub fn gen_password_validator_priv(&self, username: &str, password: &str, salt: &[u8]) -> [u8; 32] {
        let user_pass = format!("{username}:{password}");
        let up_hash = get_sha2_digest(user_pass.as_bytes());
        let mut buf = Vec::with_capacity(salt.len() + 32);
        buf.extend_from_slice(salt);
        buf.extend_from_slice(&up_hash);
        get_sha2_digest(&buf)
    }

    pub fn finite_field_value(&self, a: &BigUint) -> BigUint {
        a % &self.r
    }
}

pub fn get_sha2_digest(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let res = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

pub fn hkdf(message: &[u8]) -> [u8; 0x24] {
    let zero_key = [0u8; 0x40];
    let mut h = HmacSha1::new_from_slice(&zero_key).expect("HMAC key");
    h.update(message);
    let h1 = h.finalize().into_bytes();

    let mut h2: Vec<u8> = Vec::new();
    let mut res: Vec<u8> = Vec::with_capacity(40);
    for i in 0u8..2u8 {
        let mut mac = HmacSha1::new_from_slice(&h1).expect("HMAC key");
        mac.update(&h2);
        mac.update(&[i + 1]);
        h2 = mac.finalize().into_bytes().to_vec();
        res.extend_from_slice(&h2);
    }

    let mut out = [0u8; 0x24];
    out.copy_from_slice(&res[..0x24]);
    out
}

/// Returns (send_aes_key[16], receive_aes_key[16], send_hmac_key[20], receive_hmac_key[20])
pub fn gen_stream_keys(server: bool, z: &[u8]) -> ([u8; 16], [u8; 16], [u8; 20], [u8; 20]) {
    let magic2 = b"On the client side, this is the send key; on the server side, it is the receive key.";
    let magic3 = b"On the client side, this is the receive key; on the server side, it is the send key.";

    let (tx_magic, rx_magic) = if server {
        (magic3.as_slice(), magic2.as_slice())
    } else {
        (magic2.as_slice(), magic3.as_slice())
    };

    let mut rx_enc = Vec::with_capacity(z.len() + 40 + rx_magic.len() + 40);
    rx_enc.extend_from_slice(z);
    rx_enc.extend_from_slice(&[0x00u8; 40]);
    rx_enc.extend_from_slice(rx_magic);
    rx_enc.extend_from_slice(&[0xf2u8; 40]);

    let mut tx_enc = Vec::with_capacity(z.len() + 40 + tx_magic.len() + 40);
    tx_enc.extend_from_slice(z);
    tx_enc.extend_from_slice(&[0x00u8; 40]);
    tx_enc.extend_from_slice(tx_magic);
    tx_enc.extend_from_slice(&[0xf2u8; 40]);

    let rx_sha = Sha1::digest(&rx_enc);
    let tx_sha = Sha1::digest(&tx_enc);

    let send_key = hkdf(&tx_sha[..16]);
    let receive_key = hkdf(&rx_sha[..16]);

    let mut send_aes = [0u8; 16];
    let mut recv_aes = [0u8; 16];
    let mut send_hmac = [0u8; 20];
    let mut recv_hmac = [0u8; 20];
    send_aes.copy_from_slice(&send_key[..0x10]);
    recv_aes.copy_from_slice(&receive_key[..0x10]);
    send_hmac.copy_from_slice(&send_key[0x10..0x24]);
    recv_hmac.copy_from_slice(&receive_key[0x10..0x24]);

    (send_aes, recv_aes, send_hmac, recv_hmac)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wcurve_basic_roundtrip() {
        let w = WCurve::new();
        // Generator G lifts x=9, parity=0 -> to_montgomery(G) must return x=9, parity=0
        let (gx, gpar) = w.to_montgomery(&w.g);
        let mut expected = [0u8; 32];
        expected[31] = 9;
        assert_eq!(gx, expected);
        assert_eq!(gpar, 0);

        // 2*G via point_double == point_add(G, G)
        let g2_dbl = w.point_double(&w.g);
        let g2_add = w.point_add(&w.g, &w.g);
        assert_eq!(g2_dbl, g2_add);

        // redp1 produces a valid curve point
        let pt = w.redp1(b"test", 1);
        let (_, par) = w.to_montgomery(&pt);
        assert_eq!(par, 1);
    }
}
