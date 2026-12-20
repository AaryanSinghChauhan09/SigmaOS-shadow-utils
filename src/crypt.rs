//! Pure-Rust port of libxcrypt 4.4.36 `crypt(3)` for the hash methods
//! used by shadow-utils password paths: traditional DES, bigcrypt,
//! BSD extended DES (`_`), md5crypt (`$1$`), sha256crypt (`$5$`) and
//! sha512crypt (`$6$`), plus the shadow-side salt generation
//! (`crypt_make_salt`, libmisc/salt.c) and `pw_encrypt` (lib/encrypt.c).
//!
//! Semantics replicate lib/crypt.c `do_crypt`/`get_hashfn`/
//! `check_badsalt_chars`/`make_failure_token` exactly: the whole setting
//! string is rejected when it contains bytes <= 0x20, >= 0x7f, or one of
//! `! * : ; \`; passphrases >= 512 bytes (CRYPT_MAX_PASSPHRASE_SIZE) are
//! rejected; failures yield the `*0` token (`*1` when the setting
//! itself begins with `*0`).
//!
//! bcrypt (`$2*`), yescrypt (`$y$`, `$gy$`), scrypt (`$7$`), NT (`$3$`),
//! sunmd5 (`$md5`), sha1crypt (`$sha1`) are recognised as valid prefixes
//! but are not implemented — they produce the failure token, matching
//! libxcrypt's output for malformed settings but diverging for valid
//! hashes of those types.  None of them are reachable through
//! shadow's crypt_make_salt on a default Debian login.defs
//! (ENCRYPT_METHOD=SHA512).

use crate::crypt_des_tables as dt;
use crate::{getdef_bool, getdef_long, getdef_str};
use std::path::Path;

const ASCII64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const CRYPT_MAX_PASSPHRASE_SIZE: usize = 512;

fn ascii_to_bin(ch: u8) -> i32 {
    match ch {
        b'a'..=b'z' => ch as i32 - b'a' as i32 + 38,
        b'A'..=b'Z' => ch as i32 - b'A' as i32 + 12,
        b'.'..=b'9' => ch as i32 - b'.' as i32,
        _ => -1,
    }
}

fn is_des_salt_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'.' || c == b'/'
}

/// C-string semantics: inputs are truncated at the first NUL byte.
fn cstr(b: &[u8]) -> &[u8] {
    match b.iter().position(|&c| c == 0) {
        Some(i) => &b[..i],
        None => b,
    }
}

fn failure_token(setting: &[u8]) -> Vec<u8> {
    // make_failure_token(): "*0", or "*1" when setting begins "*0".
    if setting.len() >= 2 && setting[0] == b'*' && setting[1] == b'0' {
        b"*1".to_vec()
    } else {
        b"*0".to_vec()
    }
}

fn check_badsalt_chars(setting: &[u8]) -> bool {
    // Returns true when the setting must be rejected.
    for &c in setting {
        if c <= 0x20 || c >= 0x7f || b"!*:;\\".contains(&c) {
            return true;
        }
    }
    false
}

/// libxcrypt crypt(3): returns the hash, or the "*0"/"*1" failure token.
pub fn crypt(key: &[u8], setting: &[u8]) -> Vec<u8> {
    let phrase = cstr(key);
    let setting = cstr(setting);
    if phrase.len() >= CRYPT_MAX_PASSPHRASE_SIZE || check_badsalt_chars(setting) {
        return failure_token(setting);
    }
    let out = match dispatch(setting) {
        Some(HashFn::Md5) => md5crypt(phrase, setting),
        Some(HashFn::Sha256) => sha256crypt(phrase, setting),
        Some(HashFn::Sha512) => sha512crypt(phrase, setting),
        Some(HashFn::BsdExtDes) => bsdicrypt(phrase, setting),
        Some(HashFn::BigCrypt) => bigcrypt(phrase, setting),
        None => None,
    };
    out.unwrap_or_else(|| failure_token(setting))
}

enum HashFn {
    Md5,
    Sha256,
    Sha512,
    BsdExtDes,
    BigCrypt,
}

/// get_hashfn(): prefixes in HASH_ALGORITHM_TABLE_ENTRIES order.
/// Entries for unimplemented algorithms (yescrypt, gost_yescrypt,
/// scrypt, bcrypt variants, sha1crypt, sunmd5, nt) yield None, which
/// produces the failure token — identical to libxcrypt for malformed
/// settings, divergent for valid hashes of those types.
fn dispatch(setting: &[u8]) -> Option<HashFn> {
    for p in [
        &b"$y$"[..],
        b"$gy$",
        b"$7$",
        b"$2b$",
        b"$2y$",
        b"$2a$",
        b"$2x$",
        b"$sha1",
        b"$md5",
        b"$3$",
    ] {
        if setting.starts_with(p) {
            return None;
        }
    }
    if setting.starts_with(b"$6$") {
        return Some(HashFn::Sha512);
    }
    if setting.starts_with(b"$5$") {
        return Some(HashFn::Sha256);
    }
    // bsdicrypt has prefix "_" (plen 1) and precedes the plen==0 entries.
    if setting.starts_with(b"_") {
        return Some(HashFn::BsdExtDes);
    }
    // md5crypt $1$ comes after sunmd5/sha1crypt in the table, but its
    // prefix cannot collide with theirs.
    if setting.starts_with(b"$1$") {
        return Some(HashFn::Md5);
    }
    // plen==0 entries (bigcrypt then descrypt): empty setting or two
    // DES-alphabet salt chars dispatch to bigcrypt first.
    if setting.is_empty()
        || (setting.len() > 1 && is_des_salt_char(setting[0]) && is_des_salt_char(setting[1]))
    {
        return Some(HashFn::BigCrypt);
    }
    None
}

// ---------------------------------------------------------------------------
// DES (FreeSec/alg-des port)
// ---------------------------------------------------------------------------

struct DesCtx {
    keysl: [u32; 16],
    keysr: [u32; 16],
    saltbits: u32,
}

const KEY_SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

fn des_set_key(ctx: &mut DesCtx, key: &[u8; 8]) {
    let rawkey0 = u32::from_be_bytes([key[0], key[1], key[2], key[3]]);
    let rawkey1 = u32::from_be_bytes([key[4], key[5], key[6], key[7]]);

    let k0 = dt::key_perm_maskl[0][((rawkey0 >> 25) & 0x7f) as usize]
        | dt::key_perm_maskl[1][((rawkey0 >> 17) & 0x7f) as usize]
        | dt::key_perm_maskl[2][((rawkey0 >> 9) & 0x7f) as usize]
        | dt::key_perm_maskl[3][((rawkey0 >> 1) & 0x7f) as usize]
        | dt::key_perm_maskl[4][((rawkey1 >> 25) & 0x7f) as usize]
        | dt::key_perm_maskl[5][((rawkey1 >> 17) & 0x7f) as usize]
        | dt::key_perm_maskl[6][((rawkey1 >> 9) & 0x7f) as usize]
        | dt::key_perm_maskl[7][((rawkey1 >> 1) & 0x7f) as usize];
    let k1 = dt::key_perm_maskr[0][((rawkey0 >> 25) & 0x7f) as usize]
        | dt::key_perm_maskr[1][((rawkey0 >> 17) & 0x7f) as usize]
        | dt::key_perm_maskr[2][((rawkey0 >> 9) & 0x7f) as usize]
        | dt::key_perm_maskr[3][((rawkey0 >> 1) & 0x7f) as usize]
        | dt::key_perm_maskr[4][((rawkey1 >> 25) & 0x7f) as usize]
        | dt::key_perm_maskr[5][((rawkey1 >> 17) & 0x7f) as usize]
        | dt::key_perm_maskr[6][((rawkey1 >> 9) & 0x7f) as usize]
        | dt::key_perm_maskr[7][((rawkey1 >> 1) & 0x7f) as usize];

    let mut shifts = 0u32;
    for round in 0..16 {
        shifts += KEY_SHIFTS[round];
        // C: (k << shifts) | (k >> (28 - shifts)) — a 28-bit rotation,
        // NOT a u32 rotate_left (high bits are never masked off but are
        // also never read by the 7-bit table lookups).
        let t0 = (k0 << shifts) | (k0 >> (28 - shifts));
        let t1 = (k1 << shifts) | (k1 >> (28 - shifts));
        ctx.keysl[round] = dt::comp_maskl[0][((t0 >> 21) & 0x7f) as usize]
            | dt::comp_maskl[1][((t0 >> 14) & 0x7f) as usize]
            | dt::comp_maskl[2][((t0 >> 7) & 0x7f) as usize]
            | dt::comp_maskl[3][(t0 & 0x7f) as usize]
            | dt::comp_maskl[4][((t1 >> 21) & 0x7f) as usize]
            | dt::comp_maskl[5][((t1 >> 14) & 0x7f) as usize]
            | dt::comp_maskl[6][((t1 >> 7) & 0x7f) as usize]
            | dt::comp_maskl[7][(t1 & 0x7f) as usize];
        ctx.keysr[round] = dt::comp_maskr[0][((t0 >> 21) & 0x7f) as usize]
            | dt::comp_maskr[1][((t0 >> 14) & 0x7f) as usize]
            | dt::comp_maskr[2][((t0 >> 7) & 0x7f) as usize]
            | dt::comp_maskr[3][(t0 & 0x7f) as usize]
            | dt::comp_maskr[4][((t1 >> 21) & 0x7f) as usize]
            | dt::comp_maskr[5][((t1 >> 14) & 0x7f) as usize]
            | dt::comp_maskr[6][((t1 >> 7) & 0x7f) as usize]
            | dt::comp_maskr[7][(t1 & 0x7f) as usize];
    }
}

fn des_set_salt(ctx: &mut DesCtx, salt: u32) {
    let mut saltbits = 0u32;
    let mut saltbit = 1u32;
    let mut obit = 0x800000u32;
    for _ in 0..24 {
        if salt & saltbit != 0 {
            saltbits |= obit;
        }
        saltbit <<= 1;
        obit >>= 1;
    }
    ctx.saltbits = saltbits;
}

fn des_crypt_block(ctx: &DesCtx, out: &mut [u8], input: &[u8], mut count: u32) {
    debug_assert_eq!(out.len(), 8);
    debug_assert_eq!(input.len(), 8);
    if count == 0 {
        count = 1;
    }
    let saltbits = ctx.saltbits;

    let l_in = u32::from_be_bytes([input[0], input[1], input[2], input[3]]);
    let r_in = u32::from_be_bytes([input[4], input[5], input[6], input[7]]);

    let mut l = dt::ip_maskl[0][((l_in >> 24) & 0xff) as usize]
        | dt::ip_maskl[1][((l_in >> 16) & 0xff) as usize]
        | dt::ip_maskl[2][((l_in >> 8) & 0xff) as usize]
        | dt::ip_maskl[3][(l_in & 0xff) as usize]
        | dt::ip_maskl[4][((r_in >> 24) & 0xff) as usize]
        | dt::ip_maskl[5][((r_in >> 16) & 0xff) as usize]
        | dt::ip_maskl[6][((r_in >> 8) & 0xff) as usize]
        | dt::ip_maskl[7][(r_in & 0xff) as usize];
    let mut r = dt::ip_maskr[0][((l_in >> 24) & 0xff) as usize]
        | dt::ip_maskr[1][((l_in >> 16) & 0xff) as usize]
        | dt::ip_maskr[2][((l_in >> 8) & 0xff) as usize]
        | dt::ip_maskr[3][(l_in & 0xff) as usize]
        | dt::ip_maskr[4][((r_in >> 24) & 0xff) as usize]
        | dt::ip_maskr[5][((r_in >> 16) & 0xff) as usize]
        | dt::ip_maskr[6][((r_in >> 8) & 0xff) as usize]
        | dt::ip_maskr[7][(r_in & 0xff) as usize];

    loop {
        let (mut kl, mut kr) = (0usize, 0usize);
        let mut round = 16;
        let mut f;
        loop {
            // Expand R to 48 bits (simulate the E-box).
            let r48l = ((r & 0x00000001) << 23)
                | ((r & 0xf8000000) >> 9)
                | ((r & 0x1f800000) >> 11)
                | ((r & 0x01f80000) >> 13)
                | ((r & 0x001f8000) >> 15);
            let r48r = ((r & 0x0001f800) << 7)
                | ((r & 0x00001f80) << 5)
                | ((r & 0x000001f8) << 3)
                | ((r & 0x0000001f) << 1)
                | ((r & 0x80000000) >> 31);

            // Apply salt and permuted round key.
            let x = (r48l ^ r48r) & saltbits;
            let r48l = r48l ^ x ^ ctx.keysl[kl];
            let r48r = r48r ^ x ^ ctx.keysr[kr];
            kl += 1;
            kr += 1;

            // S-box lookups + P-box permutation.
            f = dt::psbox[0][dt::m_sbox[0][(r48l >> 12) as usize] as usize]
                | dt::psbox[1][dt::m_sbox[1][(r48l & 0xfff) as usize] as usize]
                | dt::psbox[2][dt::m_sbox[2][(r48r >> 12) as usize] as usize]
                | dt::psbox[3][dt::m_sbox[3][(r48r & 0xfff) as usize] as usize];
            f ^= l;
            l = r;
            r = f;
            round -= 1;
            if round == 0 {
                break;
            }
        }
        // C: r = l; l = f;  (f == r here, so this swaps l and r)
        let f_hold = f;
        r = l;
        l = f_hold;
        count -= 1;
        if count == 0 {
            break;
        }
    }

    // Final permutation (inverse of IP).
    let l_out = dt::fp_maskl[0][((l >> 24) & 0xff) as usize]
        | dt::fp_maskl[1][((l >> 16) & 0xff) as usize]
        | dt::fp_maskl[2][((l >> 8) & 0xff) as usize]
        | dt::fp_maskl[3][(l & 0xff) as usize]
        | dt::fp_maskl[4][((r >> 24) & 0xff) as usize]
        | dt::fp_maskl[5][((r >> 16) & 0xff) as usize]
        | dt::fp_maskl[6][((r >> 8) & 0xff) as usize]
        | dt::fp_maskl[7][(r & 0xff) as usize];
    let r_out = dt::fp_maskr[0][((l >> 24) & 0xff) as usize]
        | dt::fp_maskr[1][((l >> 16) & 0xff) as usize]
        | dt::fp_maskr[2][((l >> 8) & 0xff) as usize]
        | dt::fp_maskr[3][(l & 0xff) as usize]
        | dt::fp_maskr[4][((r >> 24) & 0xff) as usize]
        | dt::fp_maskr[5][((r >> 16) & 0xff) as usize]
        | dt::fp_maskr[6][((r >> 8) & 0xff) as usize]
        | dt::fp_maskr[7][(r & 0xff) as usize];

    out[0..4].copy_from_slice(&l_out.to_be_bytes());
    out[4..8].copy_from_slice(&r_out.to_be_bytes());
}

/// des_gen_hash(): encrypt 8 zero bytes `count` times, encode to 11 chars.
fn des_gen_hash(ctx: &DesCtx, count: u32, cbuf: &mut [u8; 8]) -> [u8; 11] {
    let plaintext = [0u8; 8];
    des_crypt_block(ctx, cbuf, &plaintext, count);

    let mut out = [0u8; 11];
    let mut sptr = 0usize;
    let mut optr = 0usize;
    loop {
        let c1 = cbuf[sptr];
        sptr += 1;
        out[optr] = ASCII64[(c1 >> 2) as usize];
        optr += 1;
        let mut c1v = (c1 & 0x03) << 4;
        if 8 - sptr == 0 {
            out[optr] = ASCII64[c1v as usize];
            optr += 1;
            break;
        }
        let c2 = cbuf[sptr];
        sptr += 1;
        c1v |= c2 >> 4;
        out[optr] = ASCII64[c1v as usize];
        optr += 1;
        c1v = (c2 & 0x0f) << 2;
        if 8 - sptr == 0 {
            out[optr] = ASCII64[c1v as usize];
            optr += 1;
            break;
        }
        let c2 = cbuf[sptr];
        sptr += 1;
        c1v |= c2 >> 6;
        out[optr] = ASCII64[c1v as usize];
        optr += 1;
        out[optr] = ASCII64[(c2 & 0x3f) as usize];
        optr += 1;
        if 8 - sptr == 0 {
            break;
        }
    }
    debug_assert_eq!(optr, 11);
    out
}

/// C-string phrase cursor: reads return 0 past the end (NUL semantics).
struct Phrase<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Phrase<'a> {
    fn at(&self) -> u8 {
        self.bytes.get(self.pos).copied().unwrap_or(0)
    }
    fn bump_if_nonzero(&mut self) {
        if self.at() != 0 {
            self.pos += 1;
        }
    }
}

/// Shared salt decode for descrypt/bigcrypt: two ascii64 chars -> u32.
fn des_salt2(setting: &[u8]) -> Option<u32> {
    if setting.len() < 2 {
        return None;
    }
    let i0 = ascii_to_bin(setting[0]);
    if i0 < 0 {
        return None;
    }
    let i1 = ascii_to_bin(setting[1]);
    if i1 < 0 {
        return None;
    }
    Some(i0 as u32 | ((i1 as u32) << 6))
}

/// crypt_descrypt_rn: 13-char traditional DES hash.
fn descrypt(phrase: &[u8], setting: &[u8]) -> Option<Vec<u8>> {
    let salt = des_salt2(setting)?;
    let mut out = Vec::with_capacity(13);
    out.push(ASCII64[(salt & 0x3f) as usize]);
    out.push(ASCII64[((salt >> 6) & 0x3f) as usize]);

    let mut keybuf = [0u8; 8];
    let mut p = Phrase {
        bytes: phrase,
        pos: 0,
    };
    for kb in keybuf.iter_mut() {
        *kb = p.at() << 1;
        p.bump_if_nonzero();
    }

    let mut ctx = DesCtx {
        keysl: [0; 16],
        keysr: [0; 16],
        saltbits: 0,
    };
    des_set_key(&mut ctx, &keybuf);
    des_set_salt(&mut ctx, salt);
    let mut cbuf = [0u8; 8];
    let h = des_gen_hash(&ctx, 25, &mut cbuf);
    out.extend_from_slice(&h);
    Some(out)
}

/// crypt_bigcrypt_rn: multi-block DES (up to 16 segments of 11 chars).
fn bigcrypt(phrase: &[u8], setting: &[u8]) -> Option<Vec<u8>> {
    if phrase.len() > 8 && setting.len() <= 13 {
        return descrypt(phrase, setting);
    }
    let mut salt = des_salt2(setting)?;
    let mut out = Vec::with_capacity(2 + 11 * 16);
    out.push(ASCII64[(salt & 0x3f) as usize]);
    out.push(ASCII64[((salt >> 6) & 0x3f) as usize]);

    let mut p = Phrase {
        bytes: phrase,
        pos: 0,
    };
    let mut ctx = DesCtx {
        keysl: [0; 16],
        keysr: [0; 16],
        saltbits: 0,
    };
    let mut cbuf = [0u8; 8];
    for _seg in 0..16 {
        let mut keybuf = [0u8; 8];
        for kb in keybuf.iter_mut() {
            *kb = p.at() << 1;
            p.bump_if_nonzero();
        }
        des_set_key(&mut ctx, &keybuf);
        des_set_salt(&mut ctx, salt);
        let h = des_gen_hash(&ctx, 25, &mut cbuf);
        out.extend_from_slice(&h);
        if p.at() == 0 {
            break;
        }
        // Next salt = first two chars of the hash just emitted.
        salt = ascii_to_bin(out[out.len() - 11]) as u32
            | ((ascii_to_bin(out[out.len() - 10]) as u32) << 6);
    }
    Some(out)
}

/// crypt_bsdicrypt_rn: `_` + 4 count chars + 4 salt chars, 20-char output.
fn bsdicrypt(phrase: &[u8], setting: &[u8]) -> Option<Vec<u8>> {
    // Caller guarantees setting[0]=='_'; C also requires set_size >= 9.
    if setting.len() < 9 {
        return None;
    }
    let mut count = 0u32;
    for i in 0..4 {
        let x = ascii_to_bin(setting[1 + i]);
        if x < 0 {
            return None;
        }
        count |= (x as u32) << (i * 6);
    }
    let mut salt = 0u32;
    for i in 0..4 {
        let x = ascii_to_bin(setting[5 + i]);
        if x < 0 {
            return None;
        }
        salt |= (x as u32) << (i * 6);
    }

    let mut out = Vec::with_capacity(20);
    out.extend_from_slice(&setting[..9]);

    let mut ctx = DesCtx {
        keysl: [0; 16],
        keysr: [0; 16],
        saltbits: 0,
    };
    des_set_salt(&mut ctx, 0);
    let mut pkbuf = [0u8; 8];
    let mut p = Phrase {
        bytes: phrase,
        pos: 0,
    };
    loop {
        let mut keybuf = [0u8; 8];
        for i in 0..8 {
            keybuf[i] = pkbuf[i] ^ (p.at() << 1);
            p.bump_if_nonzero();
        }
        des_set_key(&mut ctx, &keybuf);
        if p.at() == 0 {
            break;
        }
        let mut out8 = [0u8; 8];
        des_crypt_block(&ctx, &mut out8, &keybuf, 1);
        pkbuf = out8;
    }

    des_set_salt(&mut ctx, salt);
    let mut cbuf = [0u8; 8];
    let h = des_gen_hash(&ctx, count, &mut cbuf);
    out.extend_from_slice(&h);
    Some(out)
}

// ---------------------------------------------------------------------------
// MD5 (RFC 1321, public domain) — streaming context
// ---------------------------------------------------------------------------

struct Md5 {
    len: u64,
    h: [u32; 4],
    buf: [u8; 64],
}

const MD5_TAB: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

#[inline]
fn md5_f(b: u32, c: u32, d: u32) -> u32 {
    d ^ (b & (c ^ d))
}
#[inline]
fn md5_g(b: u32, c: u32, d: u32) -> u32 {
    c ^ (d & (b ^ c))
}
#[inline]
fn md5_h(b: u32, c: u32, d: u32) -> u32 {
    b ^ c ^ d
}
#[inline]
fn md5_i(b: u32, c: u32, d: u32) -> u32 {
    c ^ (b | !d)
}

#[inline]
fn md5_rol(n: u32, k: u32) -> u32 {
    n.rotate_left(k)
}

macro_rules! md5_step {
    ($a:expr, $b:expr, $c:expr, $d:expr, $f:expr, $w:expr, $s:expr, $t:expr) => {{
        $a = md5_rol(
            $a.wrapping_add($f($b, $c, $d))
                .wrapping_add($w)
                .wrapping_add($t),
            $s,
        )
        .wrapping_add($b);
    }};
}

fn md5_processblock(s: &mut Md5, buf: &[u8]) {
    let mut w = [0u32; 16];
    for i in 0..16 {
        w[i] = u32::from_le_bytes([buf[4 * i], buf[4 * i + 1], buf[4 * i + 2], buf[4 * i + 3]]);
    }
    let (mut a, mut b, mut c, mut d) = (s.h[0], s.h[1], s.h[2], s.h[3]);
    let mut i = 0usize;
    while i < 16 {
        md5_step!(a, b, c, d, md5_f, w[i], 7, MD5_TAB[i]);
        i += 1;
        md5_step!(d, a, b, c, md5_f, w[i], 12, MD5_TAB[i]);
        i += 1;
        md5_step!(c, d, a, b, md5_f, w[i], 17, MD5_TAB[i]);
        i += 1;
        md5_step!(b, c, d, a, md5_f, w[i], 22, MD5_TAB[i]);
        i += 1;
    }
    while i < 32 {
        md5_step!(a, b, c, d, md5_g, w[(5 * i + 1) % 16], 5, MD5_TAB[i]);
        i += 1;
        md5_step!(d, a, b, c, md5_g, w[(5 * i + 1) % 16], 9, MD5_TAB[i]);
        i += 1;
        md5_step!(c, d, a, b, md5_g, w[(5 * i + 1) % 16], 14, MD5_TAB[i]);
        i += 1;
        md5_step!(b, c, d, a, md5_g, w[(5 * i + 1) % 16], 20, MD5_TAB[i]);
        i += 1;
    }
    while i < 48 {
        md5_step!(a, b, c, d, md5_h, w[(3 * i + 5) % 16], 4, MD5_TAB[i]);
        i += 1;
        md5_step!(d, a, b, c, md5_h, w[(3 * i + 5) % 16], 11, MD5_TAB[i]);
        i += 1;
        md5_step!(c, d, a, b, md5_h, w[(3 * i + 5) % 16], 16, MD5_TAB[i]);
        i += 1;
        md5_step!(b, c, d, a, md5_h, w[(3 * i + 5) % 16], 23, MD5_TAB[i]);
        i += 1;
    }
    while i < 64 {
        md5_step!(a, b, c, d, md5_i, w[(7 * i) % 16], 6, MD5_TAB[i]);
        i += 1;
        md5_step!(d, a, b, c, md5_i, w[(7 * i) % 16], 10, MD5_TAB[i]);
        i += 1;
        md5_step!(c, d, a, b, md5_i, w[(7 * i) % 16], 15, MD5_TAB[i]);
        i += 1;
        md5_step!(b, c, d, a, md5_i, w[(7 * i) % 16], 21, MD5_TAB[i]);
        i += 1;
    }
    s.h[0] = s.h[0].wrapping_add(a);
    s.h[1] = s.h[1].wrapping_add(b);
    s.h[2] = s.h[2].wrapping_add(c);
    s.h[3] = s.h[3].wrapping_add(d);
}

fn md5_pad(s: &mut Md5) {
    let r = (s.len % 64) as usize;
    s.buf[r] = 0x80;
    let mut r = r + 1;
    if r > 56 {
        s.buf[r..64].fill(0);
        let buf = s.buf;
        md5_processblock(s, &buf);
        r = 0;
    }
    s.buf[r..56].fill(0);
    let bits = s.len * 8;
    s.buf[56..64].copy_from_slice(&bits.to_le_bytes());
    let buf = s.buf;
    md5_processblock(s, &buf);
}

impl Md5 {
    fn new() -> Self {
        Md5 {
            len: 0,
            h: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476],
            buf: [0; 64],
        }
    }
    fn update(&mut self, m: &[u8]) {
        let mut p = m;
        let mut r = (self.len % 64) as usize;
        self.len += m.len() as u64;
        if r != 0 {
            let take = (64 - r).min(p.len());
            self.buf[r..r + take].copy_from_slice(&p[..take]);
            r += take;
            p = &p[take..];
            if r == 64 {
                let buf = self.buf;
                md5_processblock(self, &buf);
            }
            if p.is_empty() {
                return;
            }
        }
        while p.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&p[..64]);
            md5_processblock(self, &blk);
            p = &p[64..];
        }
        self.buf[..p.len()].copy_from_slice(p);
    }
    fn sum(&mut self) -> [u8; 16] {
        md5_pad(self);
        let mut md = [0u8; 16];
        for i in 0..4 {
            md[4 * i..4 * i + 4].copy_from_slice(&self.h[i].to_le_bytes());
        }
        md
    }
}

/// b64 encode `n` chars of `u` (u % 64 each step).
fn to64(out: &mut Vec<u8>, mut u: u32, n: usize) {
    for _ in 0..n {
        out.push(ASCII64[(u % 64) as usize]);
        u /= 64;
    }
}

/// crypt_md5crypt_rn (libxcrypt): $1$ + up-to-8-char salt + 22-char hash.
fn md5crypt(phrase: &[u8], setting: &[u8]) -> Option<Vec<u8>> {
    let klen = phrase.len();
    let salt = &setting[3..]; // dispatch guaranteed "$1$" prefix

    // salt_size = strcspn(salt, "$:\n"); badsalt_chars already excluded
    // ':' and '\n', so this stops at '$' or end of string.
    let mut salt_size = 0usize;
    while salt_size < salt.len() && salt[salt_size] != b'$' {
        salt_size += 1;
    }
    if salt_size > 8 {
        salt_size = 8;
    }
    let salt = &salt[..salt_size];

    // Alternate sum: md5(key salt key)
    let mut ctx = Md5::new();
    ctx.update(phrase);
    ctx.update(salt);
    ctx.update(phrase);
    let mut md = ctx.sum();

    // md5(key "$1$" salt recycled-md bit-key)
    let mut ctx = Md5::new();
    ctx.update(phrase);
    ctx.update(b"$1$");
    ctx.update(salt);
    let mut cnt = klen;
    while cnt > 16 {
        ctx.update(&md);
        cnt -= 16;
    }
    ctx.update(&md[..cnt]);
    // libxcrypt: *result = '\0' — the bit loop feeds a NUL byte, not md[0].
    md[0] = 0;
    let mut i = klen;
    while i > 0 {
        if i & 1 != 0 {
            ctx.update(&md[..1]);
        } else {
            ctx.update(&phrase[..1]);
        }
        i >>= 1;
    }
    md = ctx.sum();

    // 1000 iterations
    for i in 0..1000usize {
        let mut ctx = Md5::new();
        if i % 2 == 1 {
            ctx.update(phrase);
        } else {
            ctx.update(&md);
        }
        if i % 3 != 0 {
            ctx.update(salt);
        }
        if i % 7 != 0 {
            ctx.update(phrase);
        }
        if i % 2 == 1 {
            ctx.update(&md);
        } else {
            ctx.update(phrase);
        }
        md = ctx.sum();
    }

    // Output: $1$ + salt + $ + 22 chars
    let mut out = Vec::with_capacity(34);
    out.extend_from_slice(b"$1$");
    out.extend_from_slice(salt);
    out.push(b'$');
    const PERM: [[usize; 3]; 5] = [[0, 6, 12], [1, 7, 13], [2, 8, 14], [3, 9, 15], [4, 10, 5]];
    for p in PERM {
        let u = ((md[p[0]] as u32) << 16) | ((md[p[1]] as u32) << 8) | md[p[2]] as u32;
        to64(&mut out, u, 4);
    }
    to64(&mut out, md[11] as u32, 2);
    Some(out)
}

// ---------------------------------------------------------------------------
// SHA-256 / SHA-512 (FIPS 180-3, public domain streaming contexts)
// ---------------------------------------------------------------------------

struct Sha256 {
    len: u64,
    h: [u32; 8],
    buf: [u8; 64],
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_processblock(s: &mut Sha256, buf: &[u8]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([buf[4 * i], buf[4 * i + 1], buf[4 * i + 2], buf[4 * i + 3]]);
    }
    for i in 16..64 {
        let x = w[i - 15];
        let y = w[i - 2];
        w[i] = (x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3))
            .wrapping_add(w[i - 7])
            .wrapping_add(y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10))
            .wrapping_add(w[i - 16]);
    }
    let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) = (
        s.h[0], s.h[1], s.h[2], s.h[3], s.h[4], s.h[5], s.h[6], s.h[7],
    );
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    s.h[0] = s.h[0].wrapping_add(a);
    s.h[1] = s.h[1].wrapping_add(b);
    s.h[2] = s.h[2].wrapping_add(c);
    s.h[3] = s.h[3].wrapping_add(d);
    s.h[4] = s.h[4].wrapping_add(e);
    s.h[5] = s.h[5].wrapping_add(f);
    s.h[6] = s.h[6].wrapping_add(g);
    s.h[7] = s.h[7].wrapping_add(h);
}

impl Sha256 {
    fn new() -> Self {
        Sha256 {
            len: 0,
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0; 64],
        }
    }
    fn update(&mut self, m: &[u8]) {
        let mut p = m;
        let mut r = (self.len % 64) as usize;
        self.len += m.len() as u64;
        if r != 0 {
            let take = (64 - r).min(p.len());
            self.buf[r..r + take].copy_from_slice(&p[..take]);
            r += take;
            p = &p[take..];
            if r == 64 {
                let buf = self.buf;
                sha256_processblock(self, &buf);
            }
            if p.is_empty() {
                return;
            }
        }
        while p.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&p[..64]);
            sha256_processblock(self, &blk);
            p = &p[64..];
        }
        self.buf[..p.len()].copy_from_slice(p);
    }
    fn sum(&mut self) -> [u8; 32] {
        let r = (self.len % 64) as usize;
        self.buf[r] = 0x80;
        let mut r = r + 1;
        if r > 56 {
            self.buf[r..64].fill(0);
            let buf = self.buf;
            sha256_processblock(self, &buf);
            r = 0;
        }
        self.buf[r..56].fill(0);
        let bits = self.len * 8;
        self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
        let buf = self.buf;
        sha256_processblock(self, &buf);

        let mut md = [0u8; 32];
        for i in 0..8 {
            md[4 * i..4 * i + 4].copy_from_slice(&self.h[i].to_be_bytes());
        }
        md
    }
}

// SHA-512 (FIPS 180-4)

struct Sha512 {
    len: u64,
    h: [u64; 8],
    buf: [u8; 128],
}

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

fn sha512_processblock(s: &mut Sha512, buf: &[u8]) {
    let mut w = [0u64; 80];
    for i in 0..16 {
        w[i] = u64::from_be_bytes([
            buf[8 * i],
            buf[8 * i + 1],
            buf[8 * i + 2],
            buf[8 * i + 3],
            buf[8 * i + 4],
            buf[8 * i + 5],
            buf[8 * i + 6],
            buf[8 * i + 7],
        ]);
    }
    for i in 16..80 {
        let x = w[i - 15];
        let y = w[i - 2];
        w[i] = (x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7))
            .wrapping_add(w[i - 7])
            .wrapping_add(y.rotate_right(19) ^ y.rotate_right(61) ^ (y >> 6))
            .wrapping_add(w[i - 16]);
    }
    let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) = (
        s.h[0], s.h[1], s.h[2], s.h[3], s.h[4], s.h[5], s.h[6], s.h[7],
    );
    for i in 0..80 {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA512_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    s.h[0] = s.h[0].wrapping_add(a);
    s.h[1] = s.h[1].wrapping_add(b);
    s.h[2] = s.h[2].wrapping_add(c);
    s.h[3] = s.h[3].wrapping_add(d);
    s.h[4] = s.h[4].wrapping_add(e);
    s.h[5] = s.h[5].wrapping_add(f);
    s.h[6] = s.h[6].wrapping_add(g);
    s.h[7] = s.h[7].wrapping_add(h);
}

impl Sha512 {
    fn new() -> Self {
        Sha512 {
            len: 0,
            h: [
                0x6a09e667f3bcc908,
                0xbb67ae8584caa73b,
                0x3c6ef372fe94f82b,
                0xa54ff53a5f1d36f1,
                0x510e527fade682d1,
                0x9b05688c2b3e6c1f,
                0x1f83d9abfb41bd6b,
                0x5be0cd19137e2179,
            ],
            buf: [0; 128],
        }
    }
    fn update(&mut self, m: &[u8]) {
        let mut p = m;
        let mut r = (self.len % 128) as usize;
        self.len += m.len() as u64;
        if r != 0 {
            let take = (128 - r).min(p.len());
            self.buf[r..r + take].copy_from_slice(&p[..take]);
            r += take;
            p = &p[take..];
            if r == 128 {
                let buf = self.buf;
                sha512_processblock(self, &buf);
            }
            if p.is_empty() {
                return;
            }
        }
        while p.len() >= 128 {
            let mut blk = [0u8; 128];
            blk.copy_from_slice(&p[..128]);
            sha512_processblock(self, &blk);
            p = &p[128..];
        }
        self.buf[..p.len()].copy_from_slice(p);
    }
    fn sum(&mut self) -> [u8; 64] {
        let r = (self.len % 128) as usize;
        self.buf[r] = 0x80;
        let mut r = r + 1;
        if r > 112 {
            self.buf[r..128].fill(0);
            let buf = self.buf;
            sha512_processblock(self, &buf);
            r = 0;
        }
        self.buf[r..112].fill(0);
        // SHA-512 uses a 128-bit big-endian bit length at offset 112.
        let bits = (self.len as u128) * 8;
        self.buf[112..128].copy_from_slice(&bits.to_be_bytes());
        let buf = self.buf;
        sha512_processblock(self, &buf);

        let mut md = [0u8; 64];
        for i in 0..8 {
            md[8 * i..8 * i + 8].copy_from_slice(&self.h[i].to_be_bytes());
        }
        md
    }
}

// ---------------------------------------------------------------------------
// sha256crypt / sha512crypt (libxcrypt semantics)
// ---------------------------------------------------------------------------

const SHA_SALT_MAX: usize = 16;
const SHA_ROUNDS_DEFAULT: usize = 5000;
const SHA_ROUNDS_MIN: u64 = 1000;
const SHA_ROUNDS_MAX: u64 = 999_999_999;

/// Parse the optional "rounds=N$" prefix.  Returns (rounds, salt_start,
/// rounds_was_custom).  Rejects (None) on any deviation from
/// libxcrypt's strict rules.
fn parse_rounds(salt: &[u8]) -> Option<(u64, &[u8], bool)> {
    const PREFIX: &[u8] = b"rounds=";
    if !salt.starts_with(PREFIX) {
        return Some((SHA_ROUNDS_DEFAULT as u64, salt, false));
    }
    let num = &salt[PREFIX.len()..];
    // First char must be '1'..='9' (no zero, no sign, no space).
    if num.first().is_none_or(|&c| !(b'1'..=b'9').contains(&c)) {
        return None;
    }
    let mut val: u64 = 0;
    let mut i = 0usize;
    while i < num.len() && num[i].is_ascii_digit() {
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add((num[i] - b'0') as u64))?;
        i += 1;
    }
    if i == 0 || i >= num.len() || num[i] != b'$' {
        return None;
    }
    if !(SHA_ROUNDS_MIN..=SHA_ROUNDS_MAX).contains(&val) {
        return None;
    }
    Some((val, &num[i + 1..], true))
}

/// strcspn(salt, "$:\n") with the post-check — badsalt_chars has already
/// excluded ':' and '\n', so this is just "up to first '$' or end".
fn salt_span(salt: &[u8]) -> usize {
    salt.iter().position(|&c| c == b'$').unwrap_or(salt.len())
}

/// crypt_sha256crypt_rn.
fn sha256crypt(phrase: &[u8], setting: &[u8]) -> Option<Vec<u8>> {
    sha_crypt::<Sha256>(phrase, setting, b"$5$")
}

/// crypt_sha512crypt_rn.
fn sha512crypt(phrase: &[u8], setting: &[u8]) -> Option<Vec<u8>> {
    sha_crypt::<Sha512>(phrase, setting, b"$6$")
}

trait ShaLike {
    fn new() -> Self;
    fn update(&mut self, m: &[u8]);
    fn sum(&mut self) -> Vec<u8>;
}

impl ShaLike for Sha256 {
    fn new() -> Self {
        Sha256::new()
    }
    fn update(&mut self, m: &[u8]) {
        Sha256::update(self, m)
    }
    fn sum(&mut self) -> Vec<u8> {
        Sha256::sum(self).to_vec()
    }
}
impl ShaLike for Sha512 {
    fn new() -> Self {
        Sha512::new()
    }
    fn update(&mut self, m: &[u8]) {
        Sha512::update(self, m)
    }
    fn sum(&mut self) -> Vec<u8> {
        Sha512::sum(self).to_vec()
    }
}

/// Feed `block` (digest_len bytes) repeated `len` times into ctx.
fn update_recycled<C: ShaLike>(ctx: &mut C, block: &[u8], len: usize) {
    let mut cnt = len;
    while cnt >= block.len() {
        ctx.update(block);
        cnt -= block.len();
    }
    if cnt > 0 {
        ctx.update(&block[..cnt]);
    }
}

fn sha_crypt<C: ShaLike>(phrase: &[u8], setting: &[u8], prefix: &[u8]) -> Option<Vec<u8>> {
    let klen = phrase.len();
    let mut salt = &setting[prefix.len()..]; // dispatch guaranteed prefix

    let (rounds, rest, custom) = parse_rounds(salt)?;
    salt = rest;
    let mut salt_size = salt_span(salt);
    if salt_size > SHA_SALT_MAX {
        salt_size = SHA_SALT_MAX;
    }
    let salt = &salt[..salt_size];

    let digest_len = if prefix == &b"$5$"[..] { 32 } else { 64 };

    // Alternate sum: sha(key salt key)
    let mut ctx = C::new();
    ctx.update(phrase);
    ctx.update(salt);
    ctx.update(phrase);
    let mut md = ctx.sum();

    // sha(key salt recycled-md bit-key)
    let mut ctx = C::new();
    ctx.update(phrase);
    ctx.update(salt);
    let mut cnt = klen;
    while cnt > digest_len {
        ctx.update(&md[..digest_len]);
        cnt -= digest_len;
    }
    ctx.update(&md[..cnt]);
    let mut i = klen;
    while i > 0 {
        if i & 1 != 0 {
            ctx.update(&md[..digest_len]);
        } else {
            ctx.update(phrase);
        }
        i >>= 1;
    }
    md = ctx.sum();

    // P bytes: sha(repeat-key)
    let mut ctx = C::new();
    for _ in 0..klen {
        ctx.update(phrase);
    }
    let p_bytes = ctx.sum();

    // S bytes: sha(repeat-salt)
    let mut ctx = C::new();
    for _ in 0..16 + md[0] as usize {
        ctx.update(salt);
    }
    let s_bytes = ctx.sum();

    // Iterate
    for i in 0..rounds {
        let mut ctx = C::new();
        if i % 2 == 1 {
            update_recycled(&mut ctx, &p_bytes, klen);
        } else {
            ctx.update(&md);
        }
        if i % 3 != 0 {
            update_recycled(&mut ctx, &s_bytes, salt_size);
        }
        if i % 7 != 0 {
            update_recycled(&mut ctx, &p_bytes, klen);
        }
        if i % 2 == 1 {
            ctx.update(&md);
        } else {
            update_recycled(&mut ctx, &p_bytes, klen);
        }
        md = ctx.sum();
    }

    // Output
    let mut out = Vec::with_capacity(prefix.len() + 10 + salt_size + 1 + 86);
    out.extend_from_slice(prefix);
    if custom {
        out.extend_from_slice(b"rounds=");
        out.extend_from_slice(rounds.to_string().as_bytes());
        out.push(b'$');
    }
    out.extend_from_slice(salt);
    out.push(b'$');

    if digest_len == 32 {
        // sha256 perm: 10 groups of 4 + final group of 3 = 43 chars
        const PERM32: [[usize; 3]; 10] = [
            [0, 10, 20],
            [21, 1, 11],
            [12, 22, 2],
            [3, 13, 23],
            [24, 4, 14],
            [15, 25, 5],
            [6, 16, 26],
            [27, 7, 17],
            [18, 28, 8],
            [9, 19, 29],
        ];
        for p in PERM32 {
            let u = ((md[p[0]] as u32) << 16) | ((md[p[1]] as u32) << 8) | md[p[2]] as u32;
            to64(&mut out, u, 4);
        }
        let u = ((md[31] as u32) << 8) | md[30] as u32;
        to64(&mut out, u, 3);
    } else {
        // sha512: 21 groups of 4 + final group of 2 = 86 chars
        const PERM64: [[usize; 3]; 21] = [
            [0, 21, 42],
            [22, 43, 1],
            [44, 2, 23],
            [3, 24, 45],
            [25, 46, 4],
            [47, 5, 26],
            [6, 27, 48],
            [28, 49, 7],
            [50, 8, 29],
            [9, 30, 51],
            [31, 52, 10],
            [53, 11, 32],
            [12, 33, 54],
            [34, 55, 13],
            [56, 14, 35],
            [15, 36, 57],
            [37, 58, 16],
            [59, 17, 38],
            [18, 39, 60],
            [40, 61, 19],
            [62, 20, 41],
        ];
        for p in PERM64 {
            let u = ((md[p[0]] as u32) << 16) | ((md[p[1]] as u32) << 8) | md[p[2]] as u32;
            to64(&mut out, u, 4);
        }
        to64(&mut out, md[63] as u32, 2);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_empty() {
        let mut m = Md5::new();
        let d = m.sum();
        assert_eq!(
            d,
            [
                0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8,
                0x42, 0x7e
            ]
        );
    }

    #[test]
    fn sha256_empty() {
        let mut s = Sha256::new();
        let d = s.sum();
        // sha256("") = e3b0c44298fc1c14...
        assert_eq!(d[..4], [0xe3, 0xb0, 0xc4, 0x42][..]);
    }

    #[test]
    fn des_known() {
        // crypt("password","ab") == "abJnggxhB/yWI"
        let out = crypt(b"password", b"ab");
        assert_eq!(out, b"abJnggxhB/yWI");
    }
}

#[cfg(test)]
mod kat {
    use super::*;

    #[test]
    fn crypt_known_answers() {
        // Verified against libxcrypt 4.4.36 (Debian) — see AGENTS.md.
        assert_eq!(
            crypt(b"password", b"$1$abcdefgh$"),
            b"$1$abcdefgh$G//4keteveJp0qb8z2DxG/"
        );
        assert_eq!(
            crypt(b"password", b"$5$saltvalue$"),
            b"$5$saltvalue$rtc73UxmvUVY.aTgGqMbSvxXR7GSMnKoYEg6i3RRP0."
        );
        assert_eq!(
            crypt(b"password", b"$6$saltvalue$"),
            b"$6$saltvalue$ls6arkpP0dAN/3cJBHcjcMnbK2XWvr36Agj4la6HvC2zDlrwo887dhpdotbGwRT9D36tDWWor7JORW8xpIth1."
        );
        assert_eq!(crypt(b"password", b"ab"), b"abJnggxhB/yWI");
    }

    #[test]
    fn sha512_padding_edges() {
        // n=119 exercises the two-block padding path (0x80 at offset 119).
        let d = vec![b'x'; 119];
        let mut s = Sha512::new();
        s.update(&d);
        let h = s.sum();
        assert_eq!(h[..8], [0xc5, 0xdf, 0x60, 0xb2, 0x4c, 0x74, 0x6c, 0xda]);
    }
}

// ---------------------------------------------------------------------------
// Salt generation — libmisc/salt.c crypt_make_salt() + libxcrypt gensalt_*
// ---------------------------------------------------------------------------

const SHA_CRYPT_SALT_SIZE: usize = 16;
const MD5_CRYPT_SALT_SIZE: usize = 8;
const SHA_ROUNDS_DEFAULT_U64: u64 = 5000;
const GENSALT_SETTING_SIZE: usize = 100;

/// read_random_bytes(): /dev/urandom is the same kernel CSPRNG that
/// arc4random_buf/getentropy/getrandom all wrap; shadow exits(1) when no
/// source works, which cannot happen for /dev/urandom on a live system.
fn read_random_bytes(n: usize) -> Vec<u8> {
    use std::io::Read;
    let mut buf = vec![0u8; n];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return buf;
        }
    }
    // shadow: fprintf(shadow_logfd, "Unable to obtain random bytes.\n"); exit(1)
    eprintln!("Unable to obtain random bytes.");
    std::process::exit(1);
}

/// gensalt_sha_rn(): "$x$" or "$x$rounds=N$" + maxsalt ascii64 chars.
/// Each group of 3 random bytes yields 4 chars (24 bits, 6 bits each,
/// LSB-first — identical bit order to to64()).
fn gensalt_sha(tag: u8, maxsalt: usize, count: u64, defcount: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(GENSALT_SETTING_SIZE);
    out.push(b'$');
    out.push(tag);
    out.push(b'$');
    if count != defcount {
        out.extend_from_slice(format!("rounds={}$", count).as_bytes());
    }
    // iterations while used_rbytes*4/3 < maxsalt, 3 bytes each.
    let mut used = 0usize;
    let nbytes = {
        let mut iters = 0usize;
        while (iters * 3) * 4 / 3 < maxsalt {
            iters += 1;
        }
        iters * 3
    };
    let rb = read_random_bytes(nbytes.max(3));
    while used + 3 <= rb.len() && (used * 4 / 3) < maxsalt {
        let v = rb[used] as u32 | ((rb[used + 1] as u32) << 8) | ((rb[used + 2] as u32) << 16);
        for s in [0u32, 6, 12, 18] {
            out.push(ASCII64[((v >> s) & 0x3f) as usize]);
        }
        used += 3;
    }
    out
}

/// gensalt_md5crypt_rn(): "$1$" + 8 chars (count pinned to 1000 ==
/// defcount, so no rounds tag can ever appear).
fn gensalt_md5() -> Vec<u8> {
    gensalt_sha(b'1', MD5_CRYPT_SALT_SIZE, 1000, 1000)
}

/// gensalt_descrypt_rn() (also reached via bigcrypt when descrypt is
/// compiled in, which Debian's libxcrypt does): 2 ascii64 chars.
fn gensalt_des() -> Vec<u8> {
    let rb = read_random_bytes(2);
    vec![
        ASCII64[(rb[0] & 0x3f) as usize],
        ASCII64[(rb[1] & 0x3f) as usize],
    ]
}

/// shadow_random(min, max): (double)(rand & RAND_MAX)/RAND_MAX biased
/// toward the high end; RAND_MAX = 0x7fffffff on glibc.
fn shadow_random(min: i64, max: i64) -> i64 {
    let rb = read_random_bytes(8);
    let randval = u64::from_le_bytes(rb[..8].try_into().unwrap()) & 0x7fff_ffff;
    let drand = randval as f64 / f64::from(0x7fff_ffffu32);
    let ret = (max as f64 + 1.0 - drand * (max - min + 1) as f64) as i64;
    if ret < min || ret > max {
        max
    } else {
        ret
    }
}

/// SHA_get_salt_rounds(): prefered_rounds is the `void *arg` int* that
/// callers may pass (chpasswd -c style); None reads login.defs.
fn sha_get_salt_rounds(prefered: Option<i32>, login_defs: &Path) -> u64 {
    let rounds: i64 = match prefered {
        None => {
            let mut min_r = getdef_long("SHA_CRYPT_MIN_ROUNDS", login_defs, -1);
            let mut max_r = getdef_long("SHA_CRYPT_MAX_ROUNDS", login_defs, -1);
            if min_r == -1 && max_r == -1 {
                SHA_ROUNDS_DEFAULT_U64 as i64
            } else {
                if min_r == -1 {
                    min_r = max_r;
                }
                if max_r == -1 {
                    max_r = min_r;
                }
                if min_r > max_r {
                    max_r = min_r;
                }
                shadow_random(min_r, max_r)
            }
        }
        Some(0) => SHA_ROUNDS_DEFAULT_U64 as i64,
        Some(n) => n as i64,
    };
    rounds.clamp(1000, 999_999_999) as u64
}

/// crypt_make_salt(meth, arg): generate a setting string for crypt(3).
/// `meth` None → ENCRYPT_METHOD, else MD5_CRYPT_ENAB ? "MD5" : "DES".
pub fn crypt_make_salt(
    meth: Option<&str>,
    prefered_rounds: Option<i32>,
    login_defs: &Path,
) -> Vec<u8> {
    let method = match meth {
        Some(m) => m.to_string(),
        None => getdef_str("ENCRYPT_METHOD", login_defs).unwrap_or_else(|| {
            if getdef_bool("MD5_CRYPT_ENAB", login_defs) {
                "MD5".to_string()
            } else {
                "DES".to_string()
            }
        }),
    };

    match method.as_str() {
        "MD5" => gensalt_md5(),
        "SHA256" | "SHA512" => {
            let (tag, defcount) = if method == "SHA256" {
                (b'5', SHA_ROUNDS_DEFAULT_U64)
            } else {
                (b'6', SHA_ROUNDS_DEFAULT_U64)
            };
            let rounds = sha_get_salt_rounds(prefered_rounds, login_defs);
            gensalt_sha(tag, SHA_CRYPT_SALT_SIZE, rounds, defcount)
        }
        "DES" => gensalt_des(),
        "BCRYPT" | "YESCRYPT" => {
            // Debian libxcrypt supports these and shadow would emit a
            // valid setting; our crypt() cannot hash them, so pw_encrypt
            // will take the "method not supported" exit(1) path.  Emit a
            // well-formed setting anyway for format fidelity.
            gensalt_unsupported(&method)
        }
        other => {
            // C: fprintf(shadow_logfd=stderr, "Invalid ENCRYPT_METHOD
            // value: '%s'.\nDefaulting to DES.\n") then DES salt.
            eprintln!(
                "Invalid ENCRYPT_METHOD value: '{}'.\nDefaulting to DES.",
                other
            );
            gensalt_des()
        }
    }
}

/// Best-effort setting strings for algorithms shadow supports but this
/// port cannot hash (bcrypt $2b$, yescrypt $y$).
fn gensalt_unsupported(method: &str) -> Vec<u8> {
    match method {
        "BCRYPT" => {
            // "$2b$" + "%2.2lu$" rounds (default 13) + 22-char bcrypt salt.
            // bcrypt base64 alphabet differs; approximate with ascii64 —
            // unreachable in practice because pw_encrypt exits first.
            let mut out = b"$2b$13$".to_vec();
            let rb = read_random_bytes(17);
            let mut acc = 0u32;
            let mut nbits = 0u32;
            for &b in &rb {
                acc = (acc << 8) | b as u32;
                nbits += 8;
                while nbits >= 6 {
                    nbits -= 6;
                    out.push(ASCII64[((acc >> nbits) & 0x3f) as usize]);
                }
            }
            out.truncate(7 + 22);
            out
        }
        _ => {
            // YESCRYPT: "$y$j9T$" + 24-char salt (cost default 5 → 'j'+... )
            let mut out = b"$y$j9T$".to_vec();
            let rb = read_random_bytes(18);
            for chunk in rb.chunks(3) {
                let v = chunk[0] as u32
                    | ((*chunk.get(1).unwrap_or(&0)) as u32) << 8
                    | ((*chunk.get(2).unwrap_or(&0)) as u32) << 16;
                for s in [0u32, 6, 12, 18] {
                    out.push(ASCII64[((v >> s) & 0x3f) as usize]);
                }
            }
            out.truncate(7 + 24);
            out
        }
    }
}

/// pw_encrypt(clear, salt) — lib/encrypt.c.  crypt(3) never returns NULL
/// here (failures are the "*0"/"*1" token); a '$'-prefixed salt whose
/// result is <= 13 chars means the method is unsupported → the C code
/// logs to shadow_logfd (stderr for the acct tools) and exit(1)s.
pub fn pw_encrypt(clear: &[u8], salt: &[u8]) -> Option<Vec<u8>> {
    let cp = crypt(clear, salt);
    if salt.first() == Some(&b'$') && cp.len() <= 13 {
        let c1 = salt.get(1).copied().unwrap_or(0);
        let method = match c1 {
            b'1' => "MD5".to_string(),
            b'2' => "BCRYPT".to_string(),
            b'5' => "SHA256".to_string(),
            b'6' => "SHA512".to_string(),
            b'y' => "YESCRYPT".to_string(),
            0 => "$".to_string(),
            c => format!("${}$", c as char),
        };
        eprintln!("crypt method not supported by libcrypt? ({})", method);
        std::process::exit(1);
    }
    Some(cp)
}
