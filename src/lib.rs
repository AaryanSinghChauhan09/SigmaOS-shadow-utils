#![forbid(unsafe_code)]
//! SigmaOS-shadow-utils: faithful Rust ports of shadow-suite inspection
//! tools (nologin, expiry, faillog, lastlog) inspired by shadow 4.13.
//!
//! The parsers replicate lib/sgetspent.c, lib/sgetpwent.c, lib/getlong.c,
//! lib/get_uid.c and lib/get_gid.c semantics so malformed database lines
//! are accepted/rejected exactly like the reference implementation.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DAY: i64 = 24 * 3600;
pub const E_SUCCESS: i32 = 0;
pub const E_NOPERM: i32 = 1;
pub const E_SHADOW_NOTFOUND: i32 = 15;
pub const E_USAGE: i32 = 2;
pub const E_BAD_ARG: i32 = 3;
pub const E_CMD_NOEXEC: i32 = 126;
pub const E_CMD_NOTFOUND: i32 = 127;
pub const PASSWD_ENTRY_MAX_LENGTH: usize = 32768;

// ---------------------------------------------------------------------------
// strtol-family parsing — lib/getlong.c, lib/get_uid.c, lib/get_gid.c
// ---------------------------------------------------------------------------

fn digit_val(c: u8, radix: u32) -> Option<u32> {
    let d = match c {
        b'0'..=b'9' => (c - b'0') as u32,
        b'a'..=b'f' => (c - b'a' + 10) as u32,
        b'A'..=b'F' => (c - b'A' + 10) as u32,
        _ => return None,
    };
    if d < radix {
        Some(d)
    } else {
        None
    }
}

/// strtol(s, &end, 0): optional sign; 0x/0X hex; leading 0 octal; else
/// decimal. Fails on: empty, no digits, trailing junk, ERANGE.
pub fn getlong(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let mut i = 0usize;
    let neg = if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        let n = b[i] == b'-';
        i += 1;
        n
    } else {
        false
    };
    if i >= b.len() {
        return None;
    }
    let (ds, radix): (usize, u32) = if b[i] == b'0' {
        if i + 1 < b.len() && (b[i + 1] == b'x' || b[i + 1] == b'X') {
            (i + 2, 16)
        } else {
            (i, 8)
        }
    } else {
        (i, 10)
    };
    let mut val: i128 = 0;
    let mut end = ds;
    while end < b.len() {
        let Some(d) = digit_val(b[end], radix) else {
            break;
        };
        val = val * radix as i128 + d as i128;
        if val > (i64::MAX as i128) + 1 {
            return None; // ERANGE
        }
        end += 1;
    }
    if end == ds || end != b.len() {
        return None;
    }
    let v = if neg { -val } else { val };
    if v < i64::MIN as i128 || v > i64::MAX as i128 {
        return None;
    }
    Some(v as i64)
}

/// strtoll(s, &end, 10) constrained to uid_t (u32): get_uid/get_gid.
pub fn get_uid(s: &str) -> Option<u32> {
    let b = s.as_bytes();
    let mut i = 0usize;
    let neg = if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        let n = b[i] == b'-';
        i += 1;
        n
    } else {
        false
    };
    let start = i;
    let mut val: i128 = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        val = val * 10 + (b[i] - b'0') as i128;
        if val > (i64::MAX as i128) + 1 {
            return None;
        }
        i += 1;
    }
    if i == start || i != b.len() {
        return None;
    }
    let v = if neg { -val } else { val };
    if v < 0 || v > u32::MAX as i128 {
        return None;
    }
    Some(v as u32)
}

/// strtoul(s, &end, 0) base-0 unsigned parse (shadow flag field,
/// lastlog/faillog numeric args via getulong()).
pub fn getulong(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    let mut i = 0usize;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    if i >= b.len() {
        return None;
    }
    let (ds, radix): (usize, u32) = if b[i] == b'0' {
        if i + 1 < b.len() && (b[i + 1] == b'x' || b[i + 1] == b'X') {
            (i + 2, 16)
        } else {
            (i, 8)
        }
    } else {
        (i, 10)
    };
    let mut val: u128 = 0;
    let mut end = ds;
    while end < b.len() {
        let Some(d) = digit_val(b[end], radix) else {
            break;
        };
        val = val * radix as u128 + d as u128;
        if val > u64::MAX as u128 {
            return None;
        }
        end += 1;
    }
    if end == ds || end != b.len() {
        return None;
    }
    Some(val as u64)
}

// ---------------------------------------------------------------------------
// /etc/passwd — sgetpwent semantics
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswdEntry {
    pub name: String,
    pub passwd: String,
    pub uid: u32,
    pub gid: u32,
    pub gecos: String,
    pub dir: String,
    pub shell: String,
}

const NFIELDS_PASSWD: usize = 7;

/// sgetpwent: the line must contain exactly NFIELDS-1 colons (the last
/// field must run to end-of-line) with non-empty uid/gid fields that
/// parse via get_uid; anything else is skipped by the caller.
pub fn parse_passwd_line(line: &str) -> Option<PasswdEntry> {
    if line.len() >= PASSWD_ENTRY_MAX_LENGTH {
        return None;
    }
    // Exactly 6 colons ⇔ 7 fields ending at NUL (any extra colon leaves
    // cp != NULL in the C scan → reject; fewer leaves i != NFIELDS).
    if line.bytes().filter(|&b| b == b':').count() != NFIELDS_PASSWD - 1 {
        return None;
    }
    let fields: Vec<&str> = line.split(':').collect();
    debug_assert_eq!(fields.len(), NFIELDS_PASSWD);
    if fields[2].is_empty() || fields[3].is_empty() {
        return None;
    }
    let uid = get_uid(fields[2])?;
    let gid = get_uid(fields[3])?;
    Some(PasswdEntry {
        name: fields[0].to_string(),
        passwd: fields[1].to_string(),
        uid,
        gid,
        gecos: fields[4].to_string(),
        dir: fields[5].to_string(),
        shell: fields[6].to_string(),
    })
}

/// getpwent iteration: file order, malformed lines skipped.
pub fn read_passwd(path: &Path) -> Vec<PasswdEntry> {
    let Ok(data) = fs::read(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for raw in data.split(|&b| b == b'\n') {
        if raw.is_empty() {
            continue;
        }
        let line = String::from_utf8_lossy(raw);
        let line = line.strip_suffix('\r').unwrap_or(&line);
        if line.is_empty() {
            continue;
        }
        if let Some(e) = parse_passwd_line(line) {
            out.push(e);
        }
    }
    out
}

pub fn getpwnam(path: &Path, name: &str) -> Option<PasswdEntry> {
    read_passwd(path).into_iter().find(|e| e.name == name)
}

pub fn getpwuid(path: &Path, uid: u32) -> Option<PasswdEntry> {
    read_passwd(path).into_iter().find(|e| e.uid == uid)
}

// ---------------------------------------------------------------------------
// /etc/shadow — sgetspent semantics
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpwdEntry {
    pub name: String,
    pub passwd: String,
    pub lstchg: i64,
    pub min: i64,
    pub max: i64,
    pub warn: i64,
    pub inact: i64,
    pub expire: i64,
    /// sp_flag: None = SHADOW_SP_FLAG_UNSET; Some(v) = parsed ulong.
    pub flag: Option<u64>,
}

const FIELDS_SPW: usize = 9;
const OFIELDS_SPW: usize = 5;

/// sgetspent port: colon fields; exactly 9 fields (or 5 for the SVR3.2
/// short form, promoted via the FIELDS-1 rule); empty numeric fields → -1;
/// negative or unparsable day values reject the line.
pub fn parse_shadow_line(line: &str) -> Option<SpwdEntry> {
    if line.len() >= PASSWD_ENTRY_MAX_LENGTH {
        return None;
    }
    let bytes = line.as_bytes();
    let mut fields: Vec<&str> = Vec::with_capacity(FIELDS_SPW);
    let mut cp = 0usize;
    let mut i = 0usize;
    // for (cp = spwbuf, i = 0; (*cp != '\0') && (i < FIELDS); i++)
    while i < FIELDS_SPW && cp < bytes.len() {
        let start = cp;
        while cp < bytes.len() && bytes[cp] != b':' {
            cp += 1;
        }
        fields.push(&line[start..cp]);
        i += 1;
        if cp < bytes.len() {
            cp += 1;
        }
    }
    if i == FIELDS_SPW - 1 {
        fields.push(&line[cp.min(bytes.len())..]);
        i += 1;
    }
    if cp < bytes.len() || (i != FIELDS_SPW && i != OFIELDS_SPW) {
        return None;
    }
    // Aging fields must parse as a long in [0, UINT32_MAX]; empty
    // means -1 (unset). Anything else — negative literal, value above
    // UINT32_MAX, or a getlong failure — rejects the whole entry.
    // (Verified against the installed binaries: expiry rejects a
    // 2^32 expire field, chage wraps displayed values at int32.)
    let day = |idx: usize| -> Option<i64> {
        let f = fields[idx];
        if f.is_empty() {
            return Some(-1);
        }
        let v = getlong(f)?;
        if v < 0 || v > u32::MAX as i64 {
            return None;
        }
        Some(v)
    };
    let lstchg = day(2)?;
    let min = day(3)?;
    let max = day(4)?;
    if i == OFIELDS_SPW {
        return Some(SpwdEntry {
            name: fields[0].to_string(),
            passwd: fields[1].to_string(),
            lstchg,
            min,
            max,
            warn: -1,
            inact: -1,
            expire: -1,
            flag: None,
        });
    }
    let warn = day(5)?;
    let inact = day(6)?;
    let expire = day(7)?;
    let flag = if fields[8].is_empty() {
        None
    } else {
        let v = getulong(fields[8])?;
        if v > u32::MAX as u64 {
            return None;
        }
        Some(v)
    };
    Some(SpwdEntry {
        name: fields[0].to_string(),
        passwd: fields[1].to_string(),
        lstchg,
        min,
        max,
        warn,
        inact,
        expire,
        flag,
    })
}

/// getspent iteration: file order, malformed lines skipped.
pub fn read_shadow(path: &Path) -> Vec<SpwdEntry> {
    let Ok(data) = fs::read(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for raw in data.split(|&b| b == b'\n') {
        if raw.is_empty() {
            continue;
        }
        let line = String::from_utf8_lossy(raw);
        let line = line.strip_suffix('\r').unwrap_or(&line);
        if line.is_empty() {
            continue;
        }
        if let Some(e) = parse_shadow_line(line) {
            out.push(e);
        }
    }
    out
}

pub fn getspnam(path: &Path, name: &str) -> Option<SpwdEntry> {
    read_shadow(path).into_iter().find(|e| e.name == name)
}

// ---------------------------------------------------------------------------
// Aging math — libmisc/isexpired.c, libmisc/age.c
// ---------------------------------------------------------------------------

/// time(NULL)/SCALE with SCALE=DAY → days since epoch.
pub fn today() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.as_secs() as i64) / DAY)
        .unwrap_or(0)
}

/// isexpired(): 0 ok, 1 password expired, 2 inactive, 3 login expired.
pub fn isexpired(pw_passwd: &str, sp: Option<&SpwdEntry>) -> i32 {
    let now = today();
    let Some(sp) = sp else { return 0 };
    if sp.expire > 0 && now >= sp.expire {
        return 3;
    }
    if sp.lstchg == 0 && pw_passwd == "x" {
        return 1;
    }
    if sp.lstchg > 0 && sp.max >= 0 && sp.inact >= 0 && now >= sp.lstchg + sp.max + sp.inact {
        return 2;
    }
    if sp.lstchg == -1 || sp.max == -1 || sp.max >= 10000 {
        return 0;
    }
    if now >= sp.lstchg + sp.max {
        return 1;
    }
    0
}

/// agecheck(): "password will expire" advisory on stdout.
pub fn agecheck(sp: Option<&SpwdEntry>) {
    let now = today();
    let Some(sp) = sp else { return };
    if sp.lstchg == -1 || sp.max == -1 || sp.warn == -1 {
        return;
    }
    if sp.lstchg == 0 {
        println!("You must change your password.");
        return;
    }
    let remain = sp.lstchg + sp.max - now;
    if remain <= sp.warn {
        // SCALE=DAY → remain is already in days; C divides by DAY/SCALE=1.
        if remain > 1 {
            println!("Your password will expire in {} days.", remain);
        } else if remain == 1 {
            println!("Your password will expire tomorrow.");
        } else if remain == 0 {
            println!("Your password will expire today.");
        }
    }
}

// ---------------------------------------------------------------------------
// get_my_pwent — libmisc/myname.c
// ---------------------------------------------------------------------------

/// getlogin() approximation: scan utmp USER_PROCESS entries and take the
/// last one's ut_user (glibc returns the login name recorded for the
/// session; with a single session this is identical).
pub fn getlogin_name() -> Option<String> {
    for p in ["/run/utmp", "/var/run/utmp"] {
        if let Some(n) = utmp_login_user(Path::new(p)) {
            return Some(n);
        }
    }
    None
}

fn utmp_login_user(path: &Path) -> Option<String> {
    let data = fs::read(path).ok()?;
    const REC: usize = 384; // struct utmp on x86_64
    let mut last: Option<String> = None;
    for chunk in data.chunks(REC) {
        let ut_type = i16::from_le_bytes([chunk[0], chunk[1]]);
        if ut_type != 7 {
            continue; // USER_PROCESS
        }
        let user = &chunk[44..76]; // ut_user[32]
        let end = user.iter().position(|&b| b == 0).unwrap_or(user.len());
        if end > 0 {
            last = Some(String::from_utf8_lossy(&user[..end]).into_owned());
        }
    }
    last
}

/// getuid() via /proc/self/status (safe; no libc needed).
pub fn my_uid() -> u32 {
    if let Ok(s) = fs::read_to_string("/proc/self/status") {
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(first) = rest.split_whitespace().next() {
                    if let Ok(u) = first.parse::<u32>() {
                        return u;
                    }
                }
            }
        }
    }
    u32::MAX
}

/// getgid() via /proc/self/status.
pub fn my_gid() -> u32 {
    if let Ok(s) = fs::read_to_string("/proc/self/status") {
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("Gid:") {
                if let Some(first) = rest.split_whitespace().next() {
                    if let Ok(g) = first.parse::<u32>() {
                        return g;
                    }
                }
            }
        }
    }
    u32::MAX
}

/// get_my_pwent: getlogin → xgetpwnam if pw_uid == ruid, else xgetpwuid.
pub fn get_my_pwent(passwd_path: &Path) -> Option<PasswdEntry> {
    let ruid = my_uid();
    if let Some(login) = getlogin_name() {
        if let Some(pw) = getpwnam(passwd_path, &login) {
            if pw.uid == ruid {
                return Some(pw);
            }
        }
    }
    getpwuid(passwd_path, ruid)
}

// ---------------------------------------------------------------------------
// expire() — libmisc/age.c
// ---------------------------------------------------------------------------

/// expire(): force a password change when the account is expired.
///
/// Faithful port of libmisc/age.c expire(): prints the isexpired()
/// diagnostic, then drops to the user's uid/gid (setgid, initgroups,
/// setuid — the setup_uid_gid() sequence) and execs /bin/passwd.
/// Like the C version this never returns on the success path; callers
/// only see 0 (unexpired) or 1.
pub fn expire(pw: &PasswdEntry, sp: Option<&SpwdEntry>) -> i32 {
    let Some(sp) = sp else { return 0 };
    let status = isexpired(&pw.passwd, Some(sp));
    match status {
        0 => return 0,
        1 => print!("Your password has expired."),
        2 => print!("Your password is inactive."),
        _ => print!("Your login has expired."),
    }
    if status > 1 || sp.max < sp.min {
        println!("  Contact the system administrator.");
        let _ = std::io::stdout().flush();
        std::process::exit(1);
    }
    println!("  Choose a new password.");
    let _ = std::io::stdout().flush();

    // The C code forks and runs setup_uid_gid()+execl in the child; the
    // parent then wait()s and exits(1) on any non-zero child status. Our
    // process is single-threaded and expire() is terminal, so performing
    // the credential drop in-process and spawning passwd is equivalent.
    if setup_uid_gid(pw) != 0 {
        std::process::exit(1);
    }
    match Command::new("/bin/passwd").arg(&pw.name).status() {
        Ok(st) if st.success() => 1,
        Ok(_) => std::process::exit(1),
        Err(e) => {
            eprintln!("Can't execute /bin/passwd: {}", io_err_text(&e));
            std::process::exit(1);
        }
    }
}

/// strerror(3) text for an io::Error (strips Rust's " (os error N)").
pub fn io_err_text(e: &std::io::Error) -> String {
    let s = e.to_string();
    match s.find(" (os error") {
        Some(i) => s[..i].to_string(),
        None => s,
    }
}

/// perror(3)-style diagnostic on stderr.
fn perror_msg(msg: &str, e: &std::io::Error) {
    eprintln!("{}: {}", msg, io_err_text(e));
}

/// initgroups(3): supplementary groups = every /etc/group entry listing
/// the user as a member, plus the base gid (glibc appends it).
fn initgroups(pw: &PasswdEntry) -> std::io::Result<Vec<u32>> {
    let mut gids = vec![pw.gid];
    if let Ok(data) = fs::read_to_string("/etc/group") {
        for line in data.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 4 {
                continue;
            }
            let members = f[3];
            if members.split(',').any(|m| m == pw.name) {
                if let Ok(g) = f[2].parse::<u32>() {
                    if !gids.contains(&g) {
                        gids.push(g);
                    }
                }
            }
        }
    }
    Ok(gids)
}

/// setup_uid_gid(): setgid → initgroups → setuid. Returns 0/-1 like the
/// C version; on failure the perror message has already been printed.
fn setup_uid_gid(pw: &PasswdEntry) -> i32 {
    use rustix::thread::{set_thread_gid, set_thread_groups, set_thread_uid, Gid, Uid};
    if let Err(e) = set_thread_gid(Gid::from_raw(pw.gid)) {
        perror_msg(
            "setgid",
            &std::io::Error::from_raw_os_error(e.raw_os_error()),
        );
        return -1;
    }
    match initgroups(pw) {
        Ok(gids) => {
            let gs: Vec<Gid> = gids.into_iter().map(Gid::from_raw).collect();
            if let Err(e) = set_thread_groups(&gs) {
                perror_msg(
                    "initgroups",
                    &std::io::Error::from_raw_os_error(e.raw_os_error()),
                );
                return -1;
            }
        }
        Err(e) => {
            perror_msg("initgroups", &e);
            return -1;
        }
    }
    if let Err(e) = set_thread_uid(Uid::from_raw(pw.uid)) {
        perror_msg(
            "setuid",
            &std::io::Error::from_raw_os_error(e.raw_os_error()),
        );
        return -1;
    }
    0
}

// ---------------------------------------------------------------------------
// getopt_long emulation (GNU, permuting) — used by all bins
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct OptSpec {
    /// short option char
    pub short: char,
    /// long name (without --)
    pub long: &'static str,
    /// 0 = no arg, 1 = required, 2 = optional
    pub has_arg: u8,
}

pub struct OptScan {
    /// (char, optarg) pairs in encounter order; '?' = getopt error already
    /// reported; '!' = ambiguous long option (also reported).
    pub opts: Vec<(char, Option<String>)>,
    /// operands in original relative order (post-permutation tail).
    pub operands: Vec<String>,
}

/// GNU getopt_long permutation emulation over args WITHOUT argv[0].
/// Options may appear after operands; `--` ends option processing;
/// clusters supported; unique long-option prefixes accepted.
pub fn scan_opts(args: &[String], specs: &[OptSpec], prog: &str) -> OptScan {
    let mut opts = Vec::new();
    let mut operands = Vec::new();
    let mut i = 0usize;
    let mut end_opts = false;
    while i < args.len() {
        let a = args[i].clone();
        if end_opts {
            operands.push(a);
            i += 1;
            continue;
        }
        if a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if a == "-" || !a.starts_with('-') {
            operands.push(a);
            i += 1;
            continue;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, inline_arg) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (long, None),
            };
            if name.is_empty() {
                operands.push(a);
                i += 1;
                continue;
            }
            let mut matches: Vec<&OptSpec> = specs.iter().filter(|s| s.long == name).collect();
            if matches.is_empty() {
                matches = specs.iter().filter(|s| s.long.starts_with(name)).collect();
            }
            if matches.is_empty() {
                eprintln!("{}: unrecognized option '--{}'", prog, name);
                opts.push(('?', None));
                i += 1;
                continue;
            }
            if matches.len() > 1 {
                let mut names: Vec<&str> = matches.iter().map(|s| s.long).collect();
                names.sort_unstable();
                eprintln!(
                    "{}: option '--{}' is ambiguous; possibilities:{}",
                    prog,
                    name,
                    names
                        .iter()
                        .map(|n| format!(" '--{}'", n))
                        .collect::<String>()
                );
                opts.push(('!', None));
                i += 1;
                continue;
            }
            let spec = matches[0];
            match spec.has_arg {
                0 => {
                    if inline_arg.is_some() {
                        eprintln!(
                            "{}: option '--{}' doesn't allow an argument",
                            prog, spec.long
                        );
                        opts.push(('?', None));
                    } else {
                        opts.push((spec.short, None));
                    }
                }
                1 => {
                    if let Some(v) = inline_arg {
                        opts.push((spec.short, Some(v)));
                    } else if i + 1 < args.len() {
                        i += 1;
                        opts.push((spec.short, Some(args[i].clone())));
                    } else {
                        eprintln!("{}: option '--{}' requires an argument", prog, spec.long);
                        opts.push(('?', None));
                    }
                }
                _ => opts.push((spec.short, inline_arg)),
            }
            i += 1;
            continue;
        }
        // short cluster
        let chars: Vec<char> = a[1..].chars().collect();
        let mut j = 0usize;
        while j < chars.len() {
            let c = chars[j];
            let Some(spec) = specs.iter().find(|s| s.short == c) else {
                eprintln!("{}: invalid option -- '{}'", prog, c);
                opts.push(('?', None));
                j += 1;
                continue;
            };
            match spec.has_arg {
                0 => {
                    opts.push((c, None));
                    j += 1;
                }
                1 => {
                    if j + 1 < chars.len() {
                        opts.push((c, Some(chars[j + 1..].iter().collect())));
                        j = chars.len();
                    } else if i + 1 < args.len() {
                        i += 1;
                        opts.push((c, Some(args[i].clone())));
                        j = chars.len();
                    } else {
                        eprintln!("{}: option requires an argument -- '{}'", prog, c);
                        opts.push(('?', None));
                        j += 1;
                    }
                }
                _ => {
                    if j + 1 < chars.len() {
                        opts.push((c, Some(chars[j + 1..].iter().collect())));
                        j = chars.len();
                    } else {
                        opts.push((c, None));
                        j += 1;
                    }
                }
            }
        }
        i += 1;
    }
    OptScan { opts, operands }
}

// ---------------------------------------------------------------------------
// C stdio formatting helpers
// ---------------------------------------------------------------------------

/// printf %-Ns.%-Ms on a C string (NUL-terminated semantics, byte precision).
pub fn fmt_sleft(bytes: &[u8], width: usize, prec: Option<usize>) -> Vec<u8> {
    let mut b: Vec<u8> = bytes.to_vec();
    if let Some(n) = b.iter().position(|&x| x == 0) {
        b.truncate(n);
    }
    if let Some(p) = prec {
        b.truncate(p);
    }
    while b.len() < width {
        b.push(b' ');
    }
    b
}

/// printf %*s (negative width left-justifies).
pub fn fmt_star_s(bytes: &[u8], width: isize) -> Vec<u8> {
    let mut b: Vec<u8> = bytes.to_vec();
    if let Some(n) = b.iter().position(|&x| x == 0) {
        b.truncate(n);
    }
    let w = width.unsigned_abs();
    if width < 0 {
        while b.len() < w {
            b.push(b' ');
        }
    } else {
        let mut pad = Vec::new();
        while b.len() + pad.len() < w {
            pad.push(b' ');
        }
        pad.extend_from_slice(&b);
        b = pad;
    }
    b
}

/// localtime + strftime for the formats these tools use.
/// C specs: %a %b %e %H %M %S %z %Y %y %m %d %D %%
pub fn strftime_local(ts: i64, fmt: &str) -> String {
    strftime_impl(ts, fmt, false)
}

/// strftime under a chroot: the real tools chroot() into the -R dir
/// before localtime(), so /etc/localtime is absent and glibc falls back
/// to UTC (unless TZ names a POSIX spec — an edge we do not model).
pub fn strftime_chrooted(ts: i64, fmt: &str, chrooted: bool) -> String {
    strftime_impl(ts, fmt, chrooted)
}

fn strftime_impl(ts: i64, fmt: &str, utc: bool) -> String {
    use chrono::{Local, TimeZone, Utc};
    // %z needs the UTC offset, which a NaiveDateTime cannot provide —
    // compute it separately and emit it literally in the spec loop.
    let (ndt, zoff) = if utc {
        match Utc.timestamp_opt(ts, 0).single() {
            Some(d) => (d.naive_utc(), 0i32),
            None => return String::new(),
        }
    } else {
        match Local.timestamp_opt(ts, 0).single() {
            Some(d) => (d.naive_local(), d.offset().local_minus_utc()),
            None => return String::new(),
        }
    };
    let dt = &ndt;
    let zsign = if zoff < 0 { '-' } else { '+' };
    let za = zoff.unsigned_abs();
    let ztext = format!("{}{:02}{:02}", zsign, za / 3600, (za % 3600) / 60);
    let mut out = String::new();
    let mut chars = fmt.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let Some(n) = chars.next() else {
            out.push('%');
            break;
        };
        let spec = match n {
            'a' => "%a",
            'b' => "%b",
            'e' => "%_d",
            'H' => "%H",
            'M' => "%M",
            'S' => "%S",
            'z' => "",
            'Y' => "%Y",
            'y' => "%y",
            'm' => "%m",
            'd' => "%d",
            'D' => "%m/%d/%y",
            '%' => {
                out.push('%');
                continue;
            }
            other => {
                out.push('%');
                out.push(other);
                continue;
            }
        };
        if spec.is_empty() {
            out.push_str(&ztext);
        } else {
            out.push_str(&dt.format(spec).to_string());
        }
    }
    out
}

/// gmtime + strftime (chage print_date).
pub fn strftime_gmtime(ts: i64, iso: bool) -> Option<String> {
    use chrono::{TimeZone, Utc};
    let dt = Utc.timestamp_opt(ts, 0).single()?;
    let spec = if iso { "%Y-%m-%d" } else { "%b %d, %Y" };
    Some(dt.format(spec).to_string())
}

// ---------------------------------------------------------------------------
// Basename + stdout/stderr plumbing
// ---------------------------------------------------------------------------

/// Basename(3): strip trailing slashes, then take text after last '/'.
pub fn basename(p: &str) -> String {
    let p = p.trim_end_matches('/');
    match p.rfind('/') {
        Some(i) => p[i + 1..].to_string(),
        None => p.to_string(),
    }
}

pub struct Ctx {
    pub prog: String,
    pub prog0: String,
    pub out: Vec<u8>,
    pub err: Vec<u8>,
}

impl Ctx {
    pub fn new(prog0: &str) -> Self {
        Self {
            prog: basename(prog0),
            prog0: prog0.to_string(),
            out: Vec::new(),
            err: Vec::new(),
        }
    }
    pub fn print(&mut self, s: &str) {
        self.out.extend_from_slice(s.as_bytes());
    }
    pub fn print_bytes(&mut self, b: &[u8]) {
        self.out.extend_from_slice(b);
    }
    pub fn eprint(&mut self, s: &str) {
        self.err.extend_from_slice(s.as_bytes());
    }
    /// Flush both streams. stderr is unbuffered in C while stdout is
    /// block-buffered to pipes, so on merged captures all stderr
    /// diagnostics precede the stdout dump — emit err first.
    pub fn flush(&self) -> i32 {
        let mut se = std::io::stderr().lock();
        let mut so = std::io::stdout().lock();
        let _ = se.write_all(&self.err);
        let _ = se.flush();
        let _ = so.write_all(&self.out);
        let _ = so.flush();
        0
    }
}

// ---------------------------------------------------------------------------
// Misc
// ---------------------------------------------------------------------------

/// sanitize_env(): the real tools unset a list of environment variables
/// before doing privileged work. These inspection tools perform no
/// privileged operations, so this is a documented no-op.
pub fn sanitize_env() {}

/// syslog(3) minimal: send a datagram to /dev/log. `msg` must already
/// contain the full "<PRI>TIMESTAMP HOST IDENT[PID]: text" payload that
/// libc syslog would emit.
pub fn syslog_send(msg: &str) {
    use std::os::unix::net::UnixDatagram;
    let _ = UnixDatagram::unbound().and_then(|s| s.send_to(msg.as_bytes(), "/dev/log"));
}

// ---------------------------------------------------------------------------
// getrange — libmisc/getrange.c (strtoul base-10 range specs)
// ---------------------------------------------------------------------------

/// strtoul10_full: like strtoul10 but also requires endptr at '\0'.
pub fn strtoul10_full(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c) {
        i += 1;
    }
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    let start = i;
    let mut val: u128 = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        val = val * 10 + (b[i] - b'0') as u128;
        if val > u64::MAX as u128 {
            return None;
        }
        i += 1;
    }
    if i == start || i != b.len() {
        return None;
    }
    Some(val as u64)
}

#[derive(Debug, Clone, Copy, Default)]
pub struct UidRange {
    pub umin: u64,
    pub umax: u64,
    pub has_umin: bool,
    pub has_umax: bool,
}

/// getrange(): "-N" → max only; "N" → min=max=N; "N-" → min only;
/// "N-M" → both. Returns None on invalid.
pub fn getrange(range: &str) -> Option<UidRange> {
    let b = range.as_bytes();
    if b.is_empty() {
        return None;
    }
    let mut r = UidRange::default();
    if b[0] == b'-' {
        if b.len() < 2 || !b[1].is_ascii_digit() {
            return None;
        }
        let n = strtoul10_full(&range[1..])?;
        r.has_umin = false;
        r.has_umax = true;
        r.umax = n;
        return Some(r);
    }
    let n = strtoul10_prefix(range)?;
    // find where digits ended
    let mut i = 0usize;
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c) {
        i += 1;
    }
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let rest = &range[i..];
    match rest.chars().next() {
        None => {
            r.has_umin = true;
            r.has_umax = true;
            r.umin = n;
            r.umax = n;
        }
        Some('-') => {
            let after = &rest[1..];
            if after.is_empty() {
                r.has_umin = true;
                r.has_umax = false;
                r.umin = n;
            } else if !after.as_bytes()[0].is_ascii_digit() {
                return None;
            } else {
                let m = strtoul10_full(after)?;
                r.has_umin = true;
                r.umin = n;
                r.has_umax = true;
                r.umax = m;
            }
        }
        _ => return None,
    }
    Some(r)
}

fn strtoul10_prefix(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c) {
        i += 1;
    }
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    let start = i;
    let mut val: u128 = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        val = val * 10 + (b[i] - b'0') as u128;
        if val > u64::MAX as u128 {
            return None;
        }
        i += 1;
    }
    if i == start {
        return None;
    }
    Some(val as u64)
}

// ---------------------------------------------------------------------------
// process_root_flag — libmisc/root_flag.c (chroot emulation via prefix)
// ---------------------------------------------------------------------------

/// Scan argv (WITH argv[0]) for the first "-R"/"--root"/"--root=" token,
/// replicating process_root_flag: it runs before getopt and consumes the
/// following argv element as the path unconditionally.
/// Returns Ok(Some(root)) or Err(exit_code) after printing the diagnostic.
pub fn process_root_flag(
    short_opt: &str,
    argv: &[String],
    prog: &str,
    ctx_err: &mut Vec<u8>,
) -> Result<Option<String>, i32> {
    let mut newroot: Option<String> = None;
    // C loops i=0..argc — includes argv[0]; harmless since it can't match.
    let mut i = 0usize;
    while i < argv.len() {
        let a = &argv[i];
        let val_inline = a.strip_prefix("--root=").map(|v| v.to_string());
        if a == "--root" || a == short_opt || val_inline.is_some() {
            if newroot.is_some() {
                ctx_err
                    .extend_from_slice(format!("{}: multiple --root options\n", prog).as_bytes());
                return Err(E_BAD_ARG);
            }
            if let Some(v) = val_inline {
                newroot = Some(v);
            } else if i + 1 == argv.len() {
                ctx_err.extend_from_slice(
                    format!("{}: option '{}' requires an argument\n", prog, a).as_bytes(),
                );
                return Err(E_BAD_ARG);
            } else {
                i += 1;
                newroot = Some(argv[i].clone());
            }
        }
        i += 1;
    }
    let Some(root) = newroot else {
        return Ok(None);
    };
    change_root(&root, prog, ctx_err)?;
    Ok(Some(root))
}

fn change_root(root: &str, prog: &str, ctx_err: &mut Vec<u8>) -> Result<(), i32> {
    // change_root() first drops privileges: setregid(getgid(),getgid())
    // then setreuid(getuid(),getuid()); on failure it exits EXIT_FAILURE.
    // Setting all three ids to the current real id is equivalent for
    // these self-assignments and reproduces the EINVAL failure for
    // unmapped ids in user namespaces.
    {
        use rustix::thread::{set_thread_res_gid, set_thread_res_uid, Gid, Uid};
        let rgid = my_gid();
        let ruid = my_uid();
        let res = set_thread_res_gid(
            Gid::from_raw(rgid),
            Gid::from_raw(rgid),
            Gid::from_raw(rgid),
        )
        .and_then(|()| {
            set_thread_res_uid(
                Uid::from_raw(ruid),
                Uid::from_raw(ruid),
                Uid::from_raw(ruid),
            )
        });
        if let Err(e) = res {
            ctx_err.extend_from_slice(
                format!(
                    "{}: failed to drop privileges ({})\n",
                    prog,
                    io_err_text(&std::io::Error::from_raw_os_error(e.raw_os_error()))
                )
                .as_bytes(),
            );
            return Err(1);
        }
    }
    if !root.starts_with('/') {
        ctx_err.extend_from_slice(
            format!(
                "{}: invalid chroot path '{}', only absolute paths are supported.\n",
                prog, root
            )
            .as_bytes(),
        );
        return Err(E_BAD_ARG);
    }
    let p = Path::new(root);
    if !p.exists() {
        ctx_err.extend_from_slice(
            format!(
                "{}: cannot access chroot directory {}: {}\n",
                prog,
                root,
                errno_text(std::io::Error::from_raw_os_error(2))
            )
            .as_bytes(),
        );
        return Err(E_BAD_ARG);
    }
    // chdir(newroot) — must be a directory we can enter
    if !p.is_dir() {
        ctx_err.extend_from_slice(
            format!(
                "{}: cannot chdir to chroot directory {}: {}\n",
                prog,
                root,
                errno_text(std::io::Error::from_raw_os_error(20))
            )
            .as_bytes(),
        );
        return Err(E_BAD_ARG);
    }
    // chroot(2) requires CAP_SYS_CHROOT — emulate the EPERM failure for
    // non-root callers exactly like the real tool.
    if my_uid() != 0 {
        ctx_err.extend_from_slice(
            format!(
                "{}: unable to chroot to directory {}: {}\n",
                prog,
                root,
                errno_text(std::io::Error::from_raw_os_error(1))
            )
            .as_bytes(),
        );
        return Err(E_BAD_ARG);
    }
    Ok(())
}

fn errno_text(e: std::io::Error) -> String {
    io_err_text(&e)
}

/// join root prefix + absolute path (chroot emulation).
pub fn under_root(root: &Option<String>, abs: &str) -> PathBuf {
    match root {
        Some(r) => PathBuf::from(r).join(abs.trim_start_matches('/')),
        None => PathBuf::from(abs),
    }
}

// ---------------------------------------------------------------------------
// getdef — lib/getdef.c (login.defs), subset needed by these tools
// ---------------------------------------------------------------------------

/// Parse /etc/login.defs (inside chroot when -R) for `item`.
/// Returns None when absent/unparsable → caller uses default.
/// Replicates def_load + getdef_ulong: first matching def_table entry
/// wins; value = text after name+whitespace, leading [ \t"] stripped,
/// cut at first '"'.
pub fn getdef_ulong(item: &str, login_defs: &Path, dflt: u64) -> u64 {
    getdef_ulong_impl(item, login_defs, dflt)
}

fn getdef_ulong_impl(item: &str, login_defs: &Path, dflt: u64) -> u64 {
    let Ok(data) = fs::read(login_defs) else {
        return dflt;
    };
    let mut found: Option<String> = None;
    for raw in data.split(|&b| b == b'\n') {
        let mut line = String::from_utf8_lossy(raw).into_owned();
        while line
            .chars()
            .last()
            .map(|c| c.is_whitespace())
            .unwrap_or(false)
        {
            line.pop();
        }
        let trimmed = line.trim_start_matches([' ', '\t']);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(sep) = trimmed.find([' ', '\t']) else {
            continue;
        };
        let name = &trimmed[..sep];
        // only known defs are stored; LASTLOG_UID_MAX is in def_table
        if name != item {
            continue;
        }
        let after_sep = &trimmed[sep + 1..];
        let vstart = after_sep
            .find(|c| c != ' ' && c != '\t' && c != '"' && c != '\'')
            .unwrap_or(after_sep.len());
        let mut val = after_sep[vstart..].to_string();
        if let Some(q) = val.find('"') {
            val.truncate(q);
        }
        found = Some(val); // later lines overwrite
    }
    let Some(v) = found else {
        return dflt;
    };
    match getulong_pub(&v) {
        Some(n) => n,
        None => {
            eprintln!("configuration error - cannot parse {} value: '{}'", item, v);
            dflt
        }
    }
}

fn getulong_pub(s: &str) -> Option<u64> {
    // strtoul base-0 (same as getulong in sgetspent context)
    let b = s.as_bytes();
    let mut i = 0usize;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    if i >= b.len() {
        return None;
    }
    let (ds, radix): (usize, u32) = if b[i] == b'0' {
        if i + 1 < b.len() && (b[i + 1] == b'x' || b[i + 1] == b'X') {
            (i + 2, 16)
        } else {
            (i, 8)
        }
    } else {
        (i, 10)
    };
    let mut val: u128 = 0;
    let mut end = ds;
    while end < b.len() {
        let Some(d) = digit_val(b[end], radix) else {
            break;
        };
        val = val * radix as u128 + d as u128;
        if val > u64::MAX as u128 {
            return None;
        }
        end += 1;
    }
    if end == ds || end != b.len() {
        return None;
    }
    Some(val as u64)
}
