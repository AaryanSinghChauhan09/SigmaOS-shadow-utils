#![forbid(unsafe_code)]
//! SigmaOS-shadow-utils: faithful Rust ports of shadow-suite inspection
//! tools (nologin, expiry, faillog, lastlog) inspired by shadow 4.13.
//!
//! The parsers replicate lib/sgetspent.c, lib/sgetpwent.c, lib/getlong.c,
//! lib/get_uid.c and lib/get_gid.c semantics so malformed database lines
//! are accepted/rejected exactly like the reference implementation.

pub mod crypt;
mod crypt_des_tables;
pub mod getdate;

use std::fs;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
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
    // strtol skips leading isspace before the optional sign.
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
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

/// getuid() — the real syscall (works inside a chroot, unlike /proc).
pub fn my_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

/// getgid() — the real syscall.
pub fn my_gid() -> u32 {
    rustix::process::getgid().as_raw()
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
/// Lazy getopt_long(3) emulation — one option per `next()` call, with
/// diagnostics printed to stderr (unbuffered, like real getopt) exactly
/// when the offending option is reached. This mirrors Debian's patched
/// shadow-utils where process_root_flag() runs a full getopt pass and
/// process_flags() runs a second one: laziness matters because a `-h`
/// (or other early-exit option) truncates the second pass before later
/// bad options are ever diagnosed.
pub struct Getopt<'a> {
    args: &'a [String],
    specs: &'a [OptSpec],
    /// argv[0] verbatim — getopt diagnostics use it unmodified.
    prog: &'a str,
    i: usize,
    end_opts: bool,
    /// Remaining chars of the current short-option cluster.
    cluster: std::collections::VecDeque<char>,
    /// Non-option arguments collected so far (getopt permutation).
    pub operands: Vec<String>,
}

impl<'a> Getopt<'a> {
    pub fn new(args: &'a [String], specs: &'a [OptSpec], prog: &'a str) -> Self {
        Self {
            args,
            specs,
            prog,
            i: 0,
            end_opts: false,
            cluster: std::collections::VecDeque::new(),
            operands: Vec::new(),
        }
    }

    /// Next option as (val, optarg); '?' on any getopt diagnostic
    /// (already printed). Returns None at end of options.
    fn next_opt(&mut self) -> Option<(char, Option<String>)> {
        loop {
            if let Some(c) = self.cluster.pop_front() {
                return Some(self.finish_short(c));
            }
            if self.i >= self.args.len() {
                return None;
            }
            let a = self.args[self.i].clone();
            self.i += 1;
            if self.end_opts {
                self.operands.push(a);
                continue;
            }
            if a == "--" {
                self.end_opts = true;
                continue;
            }
            if a == "-" || !a.starts_with('-') {
                self.operands.push(a);
                continue;
            }
            if let Some(long) = a.strip_prefix("--") {
                let (name, inline_arg) = match long.split_once('=') {
                    Some((n, v)) => (n, Some(v.to_string())),
                    None => (long, None),
                };
                if name.is_empty() {
                    self.operands.push(a);
                    continue;
                }
                let mut matches: Vec<&OptSpec> =
                    self.specs.iter().filter(|s| s.long == name).collect();
                if matches.is_empty() {
                    matches = self
                        .specs
                        .iter()
                        .filter(|s| s.long.starts_with(name))
                        .collect();
                }
                if matches.is_empty() {
                    eprintln!("{}: unrecognized option '--{}'", self.prog, name);
                    return Some(('?', None));
                }
                if matches.len() > 1 {
                    let mut names: Vec<&str> = matches.iter().map(|s| s.long).collect();
                    names.sort_unstable();
                    eprintln!(
                        "{}: option '--{}' is ambiguous; possibilities:{}",
                        self.prog,
                        name,
                        names
                            .iter()
                            .map(|n| format!(" '--{}'", n))
                            .collect::<String>()
                    );
                    return Some(('?', None));
                }
                let spec = matches[0];
                return Some(match spec.has_arg {
                    0 => {
                        if inline_arg.is_some() {
                            eprintln!(
                                "{}: option '--{}' doesn't allow an argument",
                                self.prog, spec.long
                            );
                            ('?', None)
                        } else {
                            (spec.short, None)
                        }
                    }
                    1 => {
                        if let Some(v) = inline_arg {
                            (spec.short, Some(v))
                        } else if self.i < self.args.len() {
                            let v = self.args[self.i].clone();
                            self.i += 1;
                            (spec.short, Some(v))
                        } else {
                            eprintln!(
                                "{}: option '--{}' requires an argument",
                                self.prog, spec.long
                            );
                            ('?', None)
                        }
                    }
                    _ => (spec.short, inline_arg),
                });
            }
            // short cluster: queue remaining chars; the loop's cluster
            // branch emits them one per next() call.
            self.cluster = a[1..].chars().collect();
        }
    }

    /// Resolve one short-option char against the specs.
    fn finish_short(&mut self, c: char) -> (char, Option<String>) {
        let Some(spec) = self.specs.iter().find(|s| s.short == c) else {
            eprintln!("{}: invalid option -- '{}'", self.prog, c);
            return ('?', None);
        };
        match spec.has_arg {
            0 => (c, None),
            1 => {
                if !self.cluster.is_empty() {
                    let v: String = self.cluster.drain(..).collect();
                    (c, Some(v))
                } else if self.i < self.args.len() {
                    let v = self.args[self.i].clone();
                    self.i += 1;
                    (c, Some(v))
                } else {
                    eprintln!("{}: option requires an argument -- '{}'", self.prog, c);
                    ('?', None)
                }
            }
            // Optional-arg short options take no argument; the rest of
            // the cluster continues as further options.
            _ => (c, None),
        }
    }
}

impl<'a> Iterator for Getopt<'a> {
    type Item = (char, Option<String>);
    fn next(&mut self) -> Option<Self::Item> {
        self.next_opt()
    }
}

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
                return OptScan { opts, operands };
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
                return OptScan { opts, operands };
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
                        return OptScan { opts, operands };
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
                        return OptScan { opts, operands };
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
                return OptScan { opts, operands };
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
                        return OptScan { opts, operands };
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
    /// C stderr is unbuffered: diagnostics appear at their program
    /// point, ahead of the block-buffered stdout dump on merged
    /// captures. Write through immediately (the err buffer stays for
    /// API compatibility but is unused).
    pub fn eprint(&mut self, s: &str) {
        use std::io::Write;
        let mut se = std::io::stderr().lock();
        let _ = se.write_all(s.as_bytes());
        let _ = se.flush();
    }
    /// Flush both streams, draining the buffers (C stdio flush empties
    /// the buffer). stderr is unbuffered in C while stdout is
    /// block-buffered to pipes, so on merged captures all stderr
    /// diagnostics precede the stdout dump — emit err first.
    pub fn flush(&mut self) -> i32 {
        let mut se = std::io::stderr().lock();
        let mut so = std::io::stdout().lock();
        let _ = se.write_all(&self.err);
        let _ = se.flush();
        let _ = so.write_all(&self.out);
        let _ = so.flush();
        self.out.clear();
        self.err.clear();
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

/// Debian-patched process_root_flag(): runs a full getopt_long pass
/// over the tool's own option specs (argv[0] verbatim for diagnostics),
/// collecting only the --root option's argument. getopt errors are
/// printed during the scan and '?' results ignored; a second root
/// option exits E_BAD_ARG immediately. Afterwards optind resets and the
/// caller's process_flags() runs getopt a second time — reproducing the
/// observed double diagnostics. `prog` is the basename used by
/// log_get_progname() messages; `prog0` is argv[0] for getopt.
pub fn process_root_flag(
    specs: &[OptSpec],
    argv: &[String],
    prog: &str,
    prog0: &str,
    ctx_err: &mut Vec<u8>,
) -> Result<Option<String>, i32> {
    // shortopt(lopts, "root"): the short char bound to long "root".
    let Some(sopt) = specs.iter().find(|s| s.long == "root").map(|s| s.short) else {
        ctx_err.extend_from_slice(format!("{}: shortopt: ENOENT\n", prog).as_bytes());
        return Err(1);
    };
    let mut newroot: Option<String> = None;
    let mut g = Getopt::new(&argv[1..], specs, prog0);
    for (c, arg) in &mut g {
        if c == sopt {
            if newroot.is_some() {
                ctx_err
                    .extend_from_slice(format!("{}: multiple --root options\n", prog).as_bytes());
                return Err(E_BAD_ARG);
            }
            if let Some(v) = arg {
                newroot = Some(v);
            }
        }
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
    // -K overrides replace the file value (putdef_str).
    if let Some(v) = gdef_override(item) {
        return match getulong_pub(&v) {
            Some(n) => n,
            None => {
                eprint!("configuration error - cannot parse {} value: '{}'", item, v);
                dflt
            }
        };
    }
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
            // C: fprintf(shadow_logfd, "configuration error ...") — no \n.
            eprint!("configuration error - cannot parse {} value: '{}'", item, v);
            dflt
        }
    }
}

/// getdef_str(): raw string value of a login.defs item (None if unset).
pub fn getdef_str(item: &str, login_defs: &Path) -> Option<String> {
    def_value(item, login_defs)
}

/// getdef_bool(): true iff the item's value case-insensitively equals "yes".
pub fn getdef_bool(item: &str, login_defs: &Path) -> bool {
    match def_value(item, login_defs) {
        Some(v) => v.eq_ignore_ascii_case("yes"),
        None => false,
    }
}

/// getdef_long(): getlong parse with no int32 clamp (unlike getdef_num);
/// on failure prints the "configuration error" diagnostic to stderr
/// (shadow_logfd == stderr in the acct tools) and returns dflt.
pub fn getdef_long(item: &str, login_defs: &Path, dflt: i64) -> i64 {
    let Some(v) = def_value(item, login_defs) else {
        return dflt;
    };
    match getlong(&v) {
        Some(n) => n,
        None => {
            eprint!("configuration error - cannot parse {} value: '{}'", item, v);
            dflt
        }
    }
}

/// getdef_num(): getlong parse, must fit in int; on failure prints the
/// "configuration error" diagnostic (no trailing newline, like C) to
/// stderr and returns dflt.
pub fn getdef_num(item: &str, login_defs: &Path, dflt: i64) -> i64 {
    let Some(v) = def_value(item, login_defs) else {
        return dflt;
    };
    match getlong(&v) {
        Some(n) if n >= i32::MIN as i64 && n <= i32::MAX as i64 => n,
        _ => {
            eprint!("configuration error - cannot parse {} value: '{}'", item, v);
            dflt
        }
    }
}

/// Shared login.defs lookup: last matching `name value` line wins;
/// value = text after name+whitespace with leading [ \t"'] stripped and
/// cut at the first '"'.
fn def_value(item: &str, login_defs: &Path) -> Option<String> {
    if let Some(v) = gdef_override(item) {
        return Some(v);
    }
    let data = fs::read(login_defs).ok()?;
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
        if &trimmed[..sep] != item {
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
        found = Some(val);
    }
    found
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

// ---------------------------------------------------------------------------
// chkname — libmisc/chkname.c
// ---------------------------------------------------------------------------

static ALLOW_BAD_NAMES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_allow_bad_names(v: bool) {
    ALLOW_BAD_NAMES.store(v, std::sync::atomic::Ordering::SeqCst);
}

/// isspace() in the C locale.
fn c_isspace(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// is_valid_name(): Debian rule — reject empty, leading '-'/`~`/`+`,
/// any ':'/','/isspace, and names that are entirely numeric, entirely
/// hex (0x…), or entirely octal (0o…). `allow_bad_names` bypasses all
/// character rules (length caps still apply in the callers).
fn is_valid_name(name: &str) -> bool {
    if ALLOW_BAD_NAMES.load(std::sync::atomic::Ordering::SeqCst) {
        return true;
    }
    let b = name.as_bytes();
    if b.is_empty() || matches!(b[0], b'-' | b'~' | b'+') {
        return false;
    }
    let mut is_numeric = true;
    let mut is_hex = b.len() >= 2 && b[0] == b'0' && b[1] == b'x';
    let mut is_octal = b.len() >= 2 && b[0] == b'0' && b[1] == b'o';
    for (i, &c) in b.iter().enumerate() {
        if c == b':' || c == b',' || c_isspace(c) {
            return false;
        }
        if !c.is_ascii_digit() {
            is_numeric = false;
        }
        if i >= 2
            && !(c.is_ascii_digit() || (b'A'..=b'F').contains(&c) || (b'a'..=b'f').contains(&c))
        {
            is_hex = false;
        }
        if i >= 2 && !(b'0'..=b'7').contains(&c) {
            is_octal = false;
        }
    }
    !(is_numeric || is_hex || is_octal)
}

/// is_valid_user_name(): length cap (utmp ut_user = 32) applies even
/// with --badname; the character rules are bypassed by --badname.
pub fn is_valid_user_name(name: &str) -> bool {
    if name.len() > 32 {
        return false;
    }
    is_valid_name(name)
}

// ---------------------------------------------------------------------------
// group lookup — getgrgid() files backend (/etc/group)
// ---------------------------------------------------------------------------

/// Does `group_path` contain an entry whose gid field equals `gid`?
/// nss_files parsing: name:passwd:gid:members — needs >= 3 fields and a
/// numeric gid; extra colons in the member list are tolerated by glibc
/// but a missing gid field rejects the line.
pub fn getgrgid_exists(group_path: &Path, gid: u32) -> bool {
    let Ok(data) = fs::read(group_path) else {
        return false;
    };
    for raw in data.split(|&b| b == b'\n') {
        if raw.is_empty() {
            continue;
        }
        let line = String::from_utf8_lossy(raw);
        let line = line.strip_suffix('\r').unwrap_or(&line);
        let mut it = line.splitn(4, ':');
        let (_name, _passwd, gidf) = match (it.next(), it.next(), it.next()) {
            (Some(a), Some(b), Some(c)) => (a, b, c),
            _ => continue,
        };
        // nss_files uses strtoul and requires the whole field to parse.
        if get_uid(gidf) == Some(gid) {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// commonio — lib/commonio.c entry-list model for pwck/grpck
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DbKind {
    Passwd,
    Shadow,
    Group,
    Gshadow,
    SubUid,
    SubGid,
}

/// subordinate_range (lib/subordinateio.c): "owner:start:count".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubRange {
    pub owner: String,
    pub start: u64,
    pub count: u64,
}

/// One commonio_entry: raw line plus parsed eptr. `line == None` marks a
/// newly added entry (always `changed`). Exactly one of pw/sp/gr/sg/sub
/// is set, matching the db kind; all None = unparseable line.
#[derive(Clone)]
pub struct DbEntry {
    pub line: Option<Vec<u8>>,
    pub pw: Option<PasswdEntry>,
    pub sp: Option<SpwdEntry>,
    pub gr: Option<GrpEntry>,
    pub sg: Option<SgrpEntry>,
    pub sub: Option<SubRange>,
    pub changed: bool,
}

impl DbEntry {
    fn nis(&self) -> bool {
        // name_is_nis(): first byte of (eptr name if present else raw
        // line) is '+' or '-'.
        if let Some(p) = &self.pw {
            return matches!(p.name.as_bytes().first(), Some(b'+') | Some(b'-'));
        }
        if let Some(s) = &self.sp {
            return matches!(s.name.as_bytes().first(), Some(b'+') | Some(b'-'));
        }
        if let Some(g) = &self.gr {
            return matches!(g.name.as_bytes().first(), Some(b'+') | Some(b'-'));
        }
        if let Some(s) = &self.sg {
            return matches!(s.name.as_bytes().first(), Some(b'+') | Some(b'-'));
        }
        match &self.line {
            Some(l) => matches!(l.first(), Some(b'+') | Some(b'-')),
            None => false,
        }
    }
}

pub struct CommonioDb {
    pub kind: DbKind,
    /// dbname(): logical filename shown in diagnostics.
    pub filename: String,
    /// Resolved filesystem path actually opened.
    pub path: PathBuf,
    pub entries: Vec<DbEntry>,
    pub changed: bool,
    pub readonly: bool,
    pub locked: bool,
    pub isopen: bool,
    /// commonio_setname(): true when the user supplied a filename
    /// operand (changes the locking strategy).
    pub setname: bool,
    /// MAX_MEMBERS_PER_GROUP (group_close_hook); 0 disables split_groups.
    pub group_max_members: usize,
    /// fstat() of the file at open time. None when the file did not
    /// exist (O_CREAT path) — commonio_close then uses the per-kind
    /// default mode with uid 0 and the "shadow" group's gid.
    pub file_stat: Option<FileStat>,
    /// Resolved /etc/group path for the getgrnam("shadow") gid lookup
    /// commonio_close performs on the O_CREAT new-file path.
    pub nss_group_file: PathBuf,
}

/// stat(2) fields commonio_close() needs from the open file.
#[derive(Clone, Copy)]
pub struct FileStat {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub atime: i64,
    pub atime_nsec: i64,
    pub mtime: i64,
    pub mtime_nsec: i64,
}

fn db_eptr_name(e: &DbEntry) -> Option<&str> {
    if let Some(p) = &e.pw {
        Some(&p.name)
    } else if let Some(s) = &e.sp {
        Some(s.name.as_str())
    } else if let Some(g) = &e.gr {
        Some(g.name.as_str())
    } else if let Some(s) = &e.sg {
        Some(s.name.as_str())
    } else {
        e.sub.as_ref().map(|r| r.owner.as_str())
    }
}

impl CommonioDb {
    /// commonio_open(): read + parse every line into self.entries.
    /// Returns Err on open/read failure (caller prints "cannot open").
    pub fn load(&mut self) -> std::io::Result<()> {
        let data = read_db_file(&self.path)?;
        self.file_stat = file_stat(&self.path);
        self.parse_data(&data);
        Ok(())
    }

    /// commonio_open() with O_CREAT|O_RDWR: a missing file yields an
    /// empty database (the file itself is created by commonio_close()
    /// only when something changed).
    pub fn load_create(&mut self) -> std::io::Result<()> {
        match read_db_file(&self.path) {
            Ok(data) => {
                self.file_stat = file_stat(&self.path);
                self.parse_data(&data);
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.entries.clear();
                self.changed = false;
                self.isopen = true;
                self.file_stat = None;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn parse_data(&mut self, data: &[u8]) {
        let mut entries = Vec::new();
        // Split into lines on '\n'; a trailing '\n' does not create a
        // final empty entry, but interior empty lines do.
        let mut parts: Vec<&[u8]> = data.split(|&b| b == b'\n').collect();
        if data.is_empty() || data.last() == Some(&b'\n') {
            parts.pop();
        }
        // sgetgrent's static grpfields[]: a line with only 3 fields
        // reuses the previous line's 4th field (upstream quirk).
        let mut prev_gfield3: Option<String> = None;
        for raw in parts {
            let line = raw.to_vec();
            let nis = matches!(line.first(), Some(b'+') | Some(b'-'));
            let mut pw = None;
            let mut sp = None;
            let mut gr = None;
            let mut sg = None;
            let mut sub = None;
            if !nis {
                let text = String::from_utf8_lossy(&line);
                match self.kind {
                    DbKind::Passwd => pw = parse_passwd_line(&text),
                    DbKind::Shadow => sp = parse_shadow_line(&text),
                    DbKind::Group => gr = parse_group_line(&text, &mut prev_gfield3),
                    DbKind::Gshadow => sg = parse_sgroup_line(&text),
                    DbKind::SubUid | DbKind::SubGid => sub = parse_sub_line(&text),
                }
            }
            entries.push(DbEntry {
                line: Some(line),
                pw,
                sp,
                gr,
                sg,
                sub,
                changed: false,
            });
        }
        self.entries = entries;
        self.changed = false;
        self.isopen = true;
        self.readonly = false;
    }

    /// commonio_locate(): first entry whose eptr name matches.
    pub fn locate(&self, name: &str) -> Option<usize> {
        self.entries
            .iter()
            .position(|e| db_eptr_name(e) == Some(name))
    }

    /// commonio_del_entry().
    pub fn del_entry(&mut self, idx: usize) {
        self.entries.remove(idx);
        self.changed = true;
    }

    /// commonio_update(): replace first matching eptr or append a new
    /// entry before the first NIS entry. Returns false (and prints the
    /// "Multiple entries" diagnostic) on duplicate names.
    pub fn update(&mut self, pw: &PasswdEntry) -> bool {
        let name = pw.name.clone();
        if let Some(idx) = self.locate(&name) {
            return self.replace_at(idx, &name, |e| e.pw = Some(pw.clone()));
        }
        self.insert_new(DbEntry {
            line: None,
            pw: Some(pw.clone()),
            sp: None,
            gr: None,
            sg: None,
            sub: None,
            changed: true,
        })
    }

    pub fn update_sp(&mut self, sp: &SpwdEntry) -> bool {
        let name = sp.name.clone();
        if let Some(idx) = self.locate(&name) {
            return self.replace_at(idx, &name, |e| e.sp = Some(sp.clone()));
        }
        self.insert_new(DbEntry {
            line: None,
            pw: None,
            sp: Some(sp.clone()),
            gr: None,
            sg: None,
            sub: None,
            changed: true,
        })
    }

    /// commonio_remove(): delete the first entry named `name`; prints
    /// the "Multiple entries" diagnostic and fails when a later
    /// duplicate exists.
    pub fn remove_name(&mut self, name: &str) -> bool {
        let Some(idx) = self.locate(name) else {
            return false;
        };
        if self.entries[idx + 1..]
            .iter()
            .any(|e| db_eptr_name(e) == Some(name))
        {
            eprintln!(
                "Multiple entries named '{}' in {}. Please fix this with pwck or grpck.",
                name, self.filename
            );
            return false;
        }
        self.entries.remove(idx);
        self.changed = true;
        true
    }

    /// Per-kind st_mode default used by commonio_close() when the file
    /// did not exist at open time (pwio/groupio 0644, shadowio/sgroupio
    /// 0440).
    fn default_st_mode(&self) -> u32 {
        match self.kind {
            DbKind::Passwd | DbKind::Group | DbKind::SubUid | DbKind::SubGid => 0o644,
            DbKind::Shadow | DbKind::Gshadow => 0o440,
        }
    }

    /// commonio_update() found-entry path: fail on a later duplicate.
    fn replace_at(&mut self, idx: usize, name: &str, set: impl Fn(&mut DbEntry)) -> bool {
        if self.entries[idx + 1..]
            .iter()
            .any(|e| db_eptr_name(e) == Some(name))
        {
            eprintln!(
                "Multiple entries named '{}' in {}. Please fix this with pwck or grpck.",
                name, self.filename
            );
            return false;
        }
        set(&mut self.entries[idx]);
        self.entries[idx].changed = true;
        self.changed = true;
        true
    }

    /// commonio_update() not-found path: insert before the first NIS
    /// entry (KEEP_NIS_AT_END), else append.
    fn insert_new(&mut self, entry: DbEntry) -> bool {
        let nis_idx = self.entries.iter().position(|e| e.nis());
        match nis_idx {
            Some(i) => self.entries.insert(i, entry),
            None => self.entries.push(entry),
        }
        self.changed = true;
        true
    }

    /// commonio_sort() with pw_cmp: stable sort of the non-NIS prefix by
    /// uid, entries without eptr last. (glibc qsort is not stable for
    /// equal uids; equal-uid order is a documented approximation.)
    pub fn sort_pw(&mut self) {
        let end = self
            .entries
            .iter()
            .position(|e| {
                matches!(
                    e.line.as_ref().and_then(|l| l.first()),
                    Some(b'+') | Some(b'-')
                )
            })
            .unwrap_or(self.entries.len());
        if end <= 1 {
            return;
        }
        self.entries[..end].sort_by(|a, b| {
            let ua = a.pw.as_ref().map(|p| p.uid);
            let ub = b.pw.as_ref().map(|p| p.uid);
            match (ua, ub) {
                (None, None) => std::cmp::Ordering::Equal,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (Some(_), None) => std::cmp::Ordering::Less,
                (Some(x), Some(y)) => x.cmp(&y),
            }
        });
        self.changed = true;
    }

    /// commonio_sort_wrt(): reorder shadow entries to passwd order.
    /// Matched entries move to the front in passwd order; unmatched keep
    /// their relative order after them. Sets changed even with zero
    /// matches (but returns early when the shadow db is empty).
    pub fn sort_wrt(&mut self, passwd: &CommonioDb) {
        if self.entries.is_empty() {
            return;
        }
        let mut matched: Vec<DbEntry> = Vec::new();
        for pe in &passwd.entries {
            let Some(pw) = &pe.pw else { continue };
            // find first sp entry with this name in the CURRENT list
            if let Some(idx) = self
                .entries
                .iter()
                .position(|e| e.sp.as_ref().map(|s| s.name.as_str()) == Some(pw.name.as_str()))
            {
                matched.push(self.entries.remove(idx));
            }
        }
        // C prepends each discovered entry onto a chain then re-links
        // front-first, yielding passwd order at the front.
        let mut rest = std::mem::take(&mut self.entries);
        rest.splice(0..0, matched);
        self.entries = rest;
        self.changed = true;
    }

    /// commonio_close() write path: backup `name-`, write `name+`,
    /// rename over `name`. Returns false on any failure (caller prints
    /// "failure while writing changes"). No-op when unchanged/readonly.
    pub fn commit(&mut self) -> bool {
        if !self.isopen {
            return true;
        }
        self.isopen = false;
        if self.readonly || !self.changed {
            return true;
        }
        // group_close_hook() runs before the backup/write in
        // commonio_close().
        if self.kind == DbKind::Group && self.group_max_members > 0 {
            self.split_groups(self.group_max_members);
        }
        write_db_file(self)
    }
}

// ---------------------------------------------------------------------------
// pwio/shadowio serializers — putpwent/putspent + valid_field
// ---------------------------------------------------------------------------

/// valid_field(): field must not contain an illegal char (sep bytes or,
/// since Debian 4ubuntu3.4, any iscntrl() byte — \x00-\x1f and \x7f).
fn valid_field(s: &str, sep: &str) -> bool {
    !s.bytes()
        .any(|b| sep.as_bytes().contains(&b) || b < 0x20 || b == 0x7f)
}

/// passwd_put() + putpwent(): "name:passwd:uid:gid:gecos:dir:shell\n".
/// uid/gid print as unsigned decimal.
pub fn serialize_passwd(p: &PasswdEntry) -> Option<Vec<u8>> {
    let total = p.name.len() + p.passwd.len() + p.gecos.len() + p.dir.len() + p.shell.len() + 100;
    if !valid_field(&p.name, ":\n")
        || !valid_field(&p.passwd, ":\n")
        || p.uid == u32::MAX
        || p.gid == u32::MAX
        || !valid_field(&p.gecos, ":\n")
        || !valid_field(&p.dir, ":\n")
        || !valid_field(&p.shell, ":\n")
        || total > PASSWD_ENTRY_MAX_LENGTH
    {
        return None;
    }
    Some(
        format!(
            "{}:{}:{}:{}:{}:{}:{}\n",
            p.name, p.passwd, p.uid, p.gid, p.gecos, p.dir, p.shell
        )
        .into_bytes(),
    )
}

/// glibc putspent(): always 9 colon-separated fields; negative aging
/// values print as empty strings, sp_flag prints only when set
/// (UNSET → empty final field, leaving a trailing ':').
pub fn serialize_shadow(s: &SpwdEntry) -> Option<Vec<u8>> {
    let total = s.name.len() + s.passwd.len() + 1000;
    if !valid_field(&s.name, ":\n")
        || !valid_field(&s.passwd, ":\n")
        || total > PASSWD_ENTRY_MAX_LENGTH
    {
        return None;
    }
    fn num(v: i64) -> String {
        if v < 0 {
            String::new()
        } else {
            v.to_string()
        }
    }
    let flag = s.flag.map(|f| f.to_string()).unwrap_or_default();
    Some(
        format!(
            "{}:{}:{}:{}:{}:{}:{}:{}:{}\n",
            s.name,
            s.passwd,
            num(s.lstchg),
            num(s.min),
            num(s.max),
            num(s.warn),
            num(s.inact),
            num(s.expire),
            flag
        )
        .into_bytes(),
    )
}

fn serialize_entry(e: &DbEntry) -> Option<Vec<u8>> {
    if let Some(p) = &e.pw {
        serialize_passwd(p)
    } else {
        e.sp.as_ref().and_then(serialize_shadow)
    }
}

// ---------------------------------------------------------------------------
// commonio_close() file writing — backup, temp+rename, perms
// ---------------------------------------------------------------------------

/// commonio_open()'s open(2): O_RDONLY|O_RDWR with O_NOCTTY|O_NONBLOCK|
/// O_NOFOLLOW — symlinks are not followed (ELOOP).
fn read_db_file(path: &Path) -> std::io::Result<Vec<u8>> {
    if let Ok(md) = fs::symlink_metadata(path) {
        if md.file_type().is_symlink() {
            // ELOOP on Linux.
            return Err(std::io::Error::from_raw_os_error(40));
        }
    }
    fs::read(path)
}

/// fstat() snapshot taken at open time.
fn file_stat(path: &Path) -> Option<FileStat> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).ok().map(|md| FileStat {
        mode: md.mode(),
        uid: md.uid(),
        gid: md.gid(),
        atime: md.atime(),
        atime_nsec: md.atime_nsec(),
        mtime: md.mtime(),
        mtime_nsec: md.mtime_nsec(),
    })
}

/// spw_file_present()/sgr_file_present(): FORCE_SHADOW in login.defs
/// or the file exists (access(F_OK)).
pub fn file_present(path: &Path, login_defs: &Path) -> bool {
    getdef_bool("FORCE_SHADOW", login_defs) || path.exists()
}

/// gettime() (libmisc/gettime.c): seconds since the epoch.
pub fn gettime() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// commonio_close()'s getgrnam("shadow") fallback for new files:
/// gid of the "shadow" group in the sibling group file, else 0.
fn shadow_group_gid(db_path: &Path) -> u32 {
    let Some(dir) = db_path.parent() else {
        return 0;
    };
    let group_path = dir.join("group");
    let Ok(data) = fs::read(&group_path) else {
        return 0;
    };
    for raw in data.split(|&b| b == b'\n') {
        let line = String::from_utf8_lossy(raw);
        let mut f = line.split(':');
        if f.next() == Some("shadow") {
            if let Some(g) = f.nth(1).and_then(|s| s.parse::<u32>().ok()) {
                return g;
            }
            return 0;
        }
    }
    0
}

fn write_db_file(db: &CommonioDb) -> bool {
    let name = db.path.to_string_lossy().into_owned();
    let backup = format!("{}-", name);
    let temp = format!("{}+", name);
    // fstat the open file for perms/timestamps; for a file created via
    // O_CREAT (file_stat == None) commonio_close uses the per-kind
    // default mode, uid 0 and the "shadow" group's gid.
    let st = db.file_stat;
    let (perm, uid, gid, existed) = match st {
        Some(s) => (s.mode & 0o7777, s.uid, s.gid, true),
        None => (
            db.default_st_mode(),
            0,
            shadow_group_gid(&db.nss_group_file),
            false,
        ),
    };

    // create_backup(): only when the file existed at open time (the
    // O_CREAT/ENOENT path has no fp and skips the backup entirely).
    if existed {
        let s = st.unwrap();
        let data = fs::read(&db.path).unwrap_or_default();
        let mut f = match OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&backup)
        {
            Ok(f) => f,
            Err(_) => return false,
        };
        if fchown_fchmod(&f, uid, gid, perm & 0o664).is_err() {
            return false;
        }
        {
            use std::io::Write;
            if f.write_all(&data).is_err() || f.sync_all().is_err() {
                return false;
            }
        }
        drop(f);
        // utime(backup, {atime, mtime})
        if !utime_path(&backup, s.atime, s.atime_nsec, s.mtime, s.mtime_nsec) {
            return false;
        }
    }

    // Temp file `name+`: same perms treatment, write_all, fsync.
    let write_ok = (|| -> bool {
        let mut out: Vec<u8> = Vec::new();
        for e in &db.entries {
            if e.changed {
                let Some(bytes) = serialize_entry_full(e) else {
                    return false;
                };
                out.extend_from_slice(&bytes);
            } else if let Some(line) = &e.line {
                out.extend_from_slice(line);
                out.push(b'\n');
            }
        }
        let mut f = match OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temp)
        {
            Ok(f) => f,
            Err(_) => return false,
        };
        if fchown_fchmod(&f, uid, gid, perm & 0o664).is_err() {
            return false;
        }
        use std::io::Write;
        if f.write_all(&out).is_err() || f.sync_all().is_err() {
            return false;
        }
        drop(f);
        true
    })();
    if !write_ok {
        let _ = fs::remove_file(&temp);
        return false;
    }

    // lrename(): if `name` is a symlink, rename onto its target.
    let dest = match fs::symlink_metadata(&db.path) {
        Ok(md) if md.file_type().is_symlink() => {
            fs::canonicalize(&db.path).unwrap_or_else(|_| db.path.clone())
        }
        _ => db.path.clone(),
    };
    if fs::rename(&temp, &dest).is_err() {
        return false;
    }
    NCSD_NEED_RELOAD.store(true, std::sync::atomic::Ordering::SeqCst);
    true
}

/// fopen_set_perms() tail: fchown(uid,gid) + fchmod(mode&0664) on the
/// open temp/backup file.
fn fchown_fchmod(f: &std::fs::File, uid: u32, gid: u32, mode: u32) -> std::io::Result<()> {
    use rustix::fs::{fchmod, fchown, Mode};
    use rustix::process::{Gid, Uid};
    fchown(f, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))
        .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
    fchmod(f, Mode::from_raw_mode(mode))
        .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
    Ok(())
}

fn utime_path(path: &str, atime: i64, atime_nsec: i64, mtime: i64, mtime_nsec: i64) -> bool {
    use rustix::fs::{utimensat, AtFlags, Timespec, Timestamps, CWD};
    let ts = Timestamps {
        last_access: Timespec {
            tv_sec: atime,
            tv_nsec: atime_nsec,
        },
        last_modification: Timespec {
            tv_sec: mtime,
            tv_nsec: mtime_nsec,
        },
    };
    utimensat(CWD, path, &ts, AtFlags::SYMLINK_NOFOLLOW).is_ok()
}

// ---------------------------------------------------------------------------
// commonio locking — commonio_lock/unlock, do_lock_file, lckpwdf emulation
// ---------------------------------------------------------------------------

static LOCK_COUNT: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
pub static NCSD_NEED_RELOAD: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static PWD_LOCK_FD: std::sync::Mutex<Option<std::fs::File>> = std::sync::Mutex::new(None);
/// strerror(errno) approximation for paths where C callers print the
/// errno left behind by a failed syscall inside a bool-returning helper
/// (e.g. vipw's `vipwexit(msg, errno, ret)` after a failed lock).
static LAST_ERR: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Record the strerror text of a failed syscall.
pub fn set_last_err(e: &std::io::Error) {
    *LAST_ERR.lock().unwrap() = Some(io_err_text(e));
}

/// strerror(errno) approximation: last recorded error text, or
/// "Success" (strerror(0)) when nothing failed — matching a stale or
/// unset errno.
pub fn last_err() -> String {
    LAST_ERR
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_else(|| "Success".to_string())
}

/// geteuid() != 0.
fn non_root() -> bool {
    my_uid() != 0
}

/// kill(pid, 0) == 0 — process exists and we may signal it.
fn pid_alive(pid: i32) -> bool {
    if pid <= 0 {
        // kill(0/-n,0) targets groups; not produced by get_pid for real
        // lock files in practice — treat as dead.
        return false;
    }
    let Some(p) = rustix::process::Pid::from_raw(pid) else {
        return false;
    };
    rustix::process::test_kill_process(p).is_ok()
}

/// get_pid(): strtoll base-10, whole C-string must be consumed, must fit
/// pid_t (i32).
fn parse_lock_pid(buf: &[u8]) -> Option<i32> {
    // C string semantics: content up to the first NUL.
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let s = std::str::from_utf8(&buf[..end]).ok()?;
    let s = s.trim_start_matches(|c: char| c.is_ascii_whitespace());
    // strtoll: optional sign then digits; endptr must be at '\0'.
    let bytes = s.as_bytes();
    let mut i = 0usize;
    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
        i += 1;
    }
    let start = i;
    let mut val: i128 = 0;
    let mut neg = false;
    if i > 0 && bytes[0] == b'-' {
        neg = true;
    }
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        val = val * 10 + (bytes[i] - b'0') as i128;
        i += 1;
    }
    if i == start || i != bytes.len() {
        return None;
    }
    let v = if neg { -val } else { val };
    if v < i32::MIN as i128 || v > i32::MAX as i128 {
        return None;
    }
    Some(v as i32)
}

/// do_lock_file(): create `file` (0600) containing "pid\0", hardlink it
/// to `lock`, verify link count == 2, remove `file`. On existing lock,
/// validate/remove stale locks. Diagnostics go to stderr (shadow_logfd).
fn do_lock_file(
    file: &str,
    lock: &str,
    disp_file: &str,
    disp_lock: &str,
    log: bool,
    prog: &str,
) -> bool {
    let pidstr = format!("{}\0", std::process::id());
    // open(file, O_CREAT|O_TRUNC|O_WRONLY, 0600)
    let mut f = match OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(file)
    {
        Ok(f) => f,
        Err(e) => {
            set_last_err(&e);
            if log {
                eprintln!("{}: {}: {}", prog, disp_file, io_err_text(&e));
            }
            return false;
        }
    };
    use std::io::Write;
    if f.write_all(pidstr.as_bytes()).is_err() || f.sync_all().is_err() {
        if log {
            eprintln!("{}: {} file write error", prog, disp_file);
        }
        drop(f);
        let _ = fs::remove_file(file);
        return false;
    }
    drop(f);

    if fs::hard_link(file, lock).is_ok() {
        let ok = check_link_count(file, disp_file, log, prog);
        let _ = fs::remove_file(file);
        return ok;
    }

    // Lock exists: inspect its PID.
    let mut buf = [0u8; 31];
    let n = match std::fs::File::open(lock).and_then(|mut f| {
        use std::io::Read;
        f.read(&mut buf)
    }) {
        Ok(n) => n,
        Err(e) => {
            set_last_err(&e);
            if log {
                eprintln!("{}: {}: {}", prog, disp_lock, io_err_text(&e));
            }
            let _ = fs::remove_file(file);
            return false;
        }
    };
    if n == 0 {
        if log {
            eprintln!("{}: existing lock file {} without a PID", prog, disp_lock);
        }
        let _ = fs::remove_file(file);
        return false;
    }
    let Some(pid) = parse_lock_pid(&buf[..n]) else {
        let shown = String::from_utf8_lossy(&buf[..n]).into_owned();
        if log {
            eprintln!(
                "{}: existing lock file {} with an invalid PID '{}'",
                prog, disp_lock, shown
            );
        }
        let _ = fs::remove_file(file);
        return false;
    };
    if pid_alive(pid) {
        if log {
            eprintln!("{}: lock {} already used by PID {}", prog, disp_lock, pid);
        }
        let _ = fs::remove_file(file);
        return false;
    }
    if fs::remove_file(lock).is_err() {
        if log {
            eprintln!("{}: cannot get lock {}", prog, disp_lock);
        }
        let _ = fs::remove_file(file);
        return false;
    }
    let ok = if fs::hard_link(file, lock).is_ok() {
        check_link_count(file, disp_file, log, prog)
    } else {
        if log {
            eprintln!("{}: cannot get lock {}", prog, disp_lock);
        }
        false
    };
    let _ = fs::remove_file(file);
    ok
}

/// check_link_count(): temp file must have exactly 2 links.
fn check_link_count(file: &str, disp_file: &str, log: bool, prog: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    match fs::metadata(file) {
        Ok(md) if md.nlink() == 2 => true,
        Ok(md) => {
            if log {
                eprintln!(
                    "{}: {}: lock file already used (nlink: {})",
                    prog,
                    disp_file,
                    md.nlink()
                );
            }
            false
        }
        Err(e) => {
            if log {
                eprintln!(
                    "{}: {} file stat error: {}",
                    prog,
                    disp_file,
                    io_err_text(&e)
                );
            }
            false
        }
    }
}

/// lckpwdf() emulation: /etc/.pwd.lock (chroot-resolved), created 0600 if
/// absent, fcntl-style exclusive lock held until ulckpwdf. glibc's
/// lckpwdf only touches .pwd.lock (verified via strace of pwck).
fn lckpwdf(lock_dir: &Path) -> bool {
    let path = lock_dir.join(".pwd.lock");
    // O_WRONLY|O_CREAT 0600, no truncate.
    let f = match OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) => {
            set_last_err(&e);
            return false;
        }
    };
    // flock LOCK_EX|LOCK_NB approximates glibc's fcntl lock; sufficient
    // for sequential runs (the fd is held until ulckpwdf).
    use rustix::fs::{flock, FlockOperation};
    match flock(&f, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {
            let mut g = PWD_LOCK_FD.lock().unwrap();
            *g = Some(f);
            true
        }
        Err(e) => {
            set_last_err(&std::io::Error::from_raw_os_error(e.raw_os_error()));
            false
        }
    }
}

fn ulckpwdf() {
    let mut g = PWD_LOCK_FD.lock().unwrap();
    *g = None; // drop closes the fd, releasing the flock
}

/// commonio_lock(): returns true on success. `lock_dir` is the directory
/// containing /etc/passwd inside the (emulated) chroot for lckpwdf.
pub fn commonio_lock(db: &mut CommonioDb, lock_dir: &Path, prog: &str, ctx: &mut Ctx) -> bool {
    if db.locked {
        return true;
    }
    if db.filename.starts_with("/etc/") && !db.setname {
        // HAVE_LCKPWDF path (Debian 4ubuntu3.4+: only for /etc/ dbnames):
        // lckpwdf once (lock_count == 0), then a single nowait attempt;
        // on failure ulckpwdf and bail.
        let count = LOCK_COUNT.load(std::sync::atomic::Ordering::SeqCst);
        if count == 0 && !lckpwdf(lock_dir) {
            if non_root() {
                ctx.eprint(&format!("{}: Permission denied.\n", prog));
            }
            return false;
        }
        if lock_nowait_inner(db, true, prog) {
            return true;
        }
        ulckpwdf();
        return false;
    }
    // Old way: 15 tries, 1s apart; non-root gives up after first failure
    // with "Permission denied."; only the last try logs lock details.
    for i in 0..15 {
        if i > 0 {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        if lock_nowait_inner(db, i == 14, prog) {
            return true;
        }
        if non_root() {
            ctx.eprint(&format!("{}: Permission denied.\n", prog));
            return false;
        }
    }
    false
}

fn lock_nowait_inner(db: &mut CommonioDb, log: bool, prog: &str) -> bool {
    if db.locked {
        return true;
    }
    let file = format!("{}.{}", db.path.display(), std::process::id());
    let lock = format!("{}.lock", db.path.display());
    // Diagnostics use the logical dbname (db->filename), file ops the
    // resolved path — inside a real chroot they coincide.
    let disp_file = format!("{}.{}", db.filename, std::process::id());
    let disp_lock = format!("{}.lock", db.filename);
    if do_lock_file(&file, &lock, &disp_file, &disp_lock, log, prog) {
        db.locked = true;
        LOCK_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        return true;
    }
    false
}

/// commonio_unlock(): close (committing pending changes), remove the
/// `.lock` file, decrement the global lock count; on the last unlock,
/// flush caches if anything was written and release lckpwdf.
pub fn commonio_unlock(db: &mut CommonioDb, ctx: &mut Ctx) -> bool {
    if db.isopen && !db.commit() {
        if db.locked {
            dec_lock_count(ctx);
        }
        return false;
    }
    if db.locked {
        db.locked = false;
        let lock = format!("{}.lock", db.path.display());
        let _ = fs::remove_file(&lock);
        dec_lock_count(ctx);
        return true;
    }
    false
}

/// commonio_unlock() faithful semantics: C forces `readonly = true`
/// then commonio_close()s, so staged changes are DISCARDED (only
/// commonio_close() writes). Use on failure/cleanup paths; for the
/// commit-then-unlock sequence call `commit()` then `commonio_unlock`.
pub fn commonio_unlock_discard(db: &mut CommonioDb, ctx: &mut Ctx) -> bool {
    db.readonly = true;
    commonio_unlock(db, ctx)
}

fn dec_lock_count(ctx: &mut Ctx) {
    let prev = LOCK_COUNT.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    if prev <= 1 {
        if NCSD_NEED_RELOAD.swap(false, std::sync::atomic::Ordering::SeqCst) {
            nscd_flush_cache("passwd", ctx);
            nscd_flush_cache("group", ctx);
            sssd_flush_cache(true, true, ctx);
        }
        ulckpwdf();
    }
}

// ---------------------------------------------------------------------------
// run_command + nscd/sssd cache flush — lib/spawn.c, lib/nscd.c, lib/sssd.c
// ---------------------------------------------------------------------------

/// run_command(): fork+exec with an EMPTY environment; child exits 127
/// on ENOENT, 126 (with a diagnostic) on other exec failures. Returns
/// the exit code, or None when fork/wait itself failed.
pub fn run_command(cmd: &str, args: &[&str], ctx: &mut Ctx) -> Option<i32> {
    // fflush(stdout); fflush(shadow_logfd) — emit pending buffered output
    // before the child inherits the fds.
    let _ = ctx.flush();
    match std::process::Command::new(cmd)
        .args(args)
        .env_clear()
        .status()
    {
        Ok(st) => {
            use std::os::unix::process::ExitStatusExt;
            if let Some(code) = st.code() {
                Some(code)
            } else {
                // WIFEXITED false → signal death
                let sig = st.signal().unwrap_or(0);
                Some(-sig - 128) // sentinel handled by callers? see below
            }
        }
        Err(e) => {
            use std::io::ErrorKind;
            match e.kind() {
                ErrorKind::NotFound => Some(127),
                _ => {
                    ctx.eprint(&format!(
                        "{}: cannot execute {}: {}\n",
                        ctx.prog,
                        cmd,
                        io_err_text(&e)
                    ));
                    Some(126)
                }
            }
        }
    }
}

/// nscd_flush_cache(): spawn `/usr/sbin/nscd -i <service>`.
/// Exit 127 (not installed) and 1 (inactive) are silent successes.
pub fn nscd_flush_cache(service: &str, ctx: &mut Ctx) {
    let Some(status) = run_command("/usr/sbin/nscd", &["nscd", "-i", service], ctx) else {
        ctx.eprint(&format!("{}: Failed to flush the nscd cache.\n", ctx.prog));
        return;
    };
    if status < 0 {
        // killed by signal -status-128 → WTERMSIG = -status-128
        ctx.eprint(&format!(
            "{}: nscd did not terminate normally (signal {})\n",
            ctx.prog,
            -status - 128
        ));
        return;
    }
    if status == 127 || status == 1 {
        return;
    }
    if status != 0 {
        ctx.eprint(&format!(
            "{}: nscd exited with status {}\n",
            ctx.prog, status
        ));
        ctx.eprint(&format!("{}: Failed to flush the nscd cache.\n", ctx.prog));
    }
}

/// sssd_flush_cache(): spawn `/usr/sbin/sss_cache -<flags>`; diagnostics
/// go to syslog (SYSLOG macro), not stderr.
pub fn sssd_flush_cache(passwd: bool, group: bool, ctx: &mut Ctx) {
    let mut flags = String::from("-");
    if passwd {
        flags.push('U');
    }
    if group {
        flags.push('G');
    }
    if flags == "-" {
        return;
    }
    let _ = ctx.flush();
    let status = match std::process::Command::new("/usr/sbin/sss_cache")
        .args(["sss_cache", flags.as_str()])
        .env_clear()
        .status()
    {
        Ok(st) => {
            use std::os::unix::process::ExitStatusExt;
            match st.code() {
                Some(c) => c,
                None => {
                    syslog_send(&format!(
                        "<4>{} {}: sss_cache did not terminate normally (signal {})",
                        "",
                        ctx.prog,
                        st.signal().unwrap_or(0)
                    ));
                    return;
                }
            }
        }
        Err(e) => {
            use std::io::ErrorKind;
            match e.kind() {
                ErrorKind::NotFound => 127,
                _ => {
                    ctx.eprint(&format!(
                        "{}: cannot execute /usr/sbin/sss_cache: {}\n",
                        ctx.prog,
                        io_err_text(&e)
                    ));
                    126
                }
            }
        }
    };
    if status == 127 || status == 1 {
        return;
    }
    if status != 0 {
        syslog_send(&format!(
            "<4>{} {}: Failed to flush the sssd cache.",
            "", ctx.prog
        ));
    }
}

// ---------------------------------------------------------------------------
// yes_or_no — libmisc/yesno.c
// ---------------------------------------------------------------------------

/// yes_or_no(): read-only mode answers "No" (printed to stdout); else
/// read one line from stdin (fgets 80 → up to 79 chars) and test the
/// first byte for y/Y. EOF → false.
pub fn yes_or_no(read_only: bool, ctx: &mut Ctx) -> bool {
    if read_only {
        ctx.print("No\n");
        return false;
    }
    // fflush(stdout) before reading — flush pending output now.
    let _ = ctx.flush();
    use std::io::Read;
    let stdin = std::io::stdin();
    let mut lock = stdin.lock();
    let mut buf = Vec::with_capacity(80);
    let mut byte = [0u8; 1];
    // fgets(buf, 80): at most 79 chars, stops after '\n'.
    for _ in 0..79 {
        match lock.read(&mut byte) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                buf.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
        }
    }
    if buf.is_empty() {
        return false;
    }
    buf[0] == b'y' || buf[0] == b'Y'
}

// ---------------------------------------------------------------------------
// group/gshadow — sgetgrent/sgetsgent, groupio/sgroupio for grpck
// ---------------------------------------------------------------------------

/// struct group eptr.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpEntry {
    pub name: String,
    pub passwd: String,
    pub gid: u32,
    pub mem: Vec<String>,
}

/// struct sgrp eptr.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SgrpEntry {
    pub name: String,
    pub passwd: String,
    pub adm: Vec<String>,
    pub mem: Vec<String>,
}

/// sgetgrent()/sgetsgent() list(): comma-separated members; empty
/// elements are kept ("a,,b" → [a,"",b]); a single empty field yields [].
pub fn split_members(s: &str) -> Vec<String> {
    if s.is_empty() {
        return Vec::new();
    }
    let mut v: Vec<String> = s.split(',').map(|m| m.to_string()).collect();
    // list()/build_list(): a trailing comma does not yield an empty
    // member ("a," → [a]); interior empties are kept ("a,,b" → [a,"",b]).
    if s.ends_with(',') {
        v.pop();
    }
    v
}

/// get_gid(): strtoll base-10, full-string, gid_t (u32) range.
fn parse_gid(s: &str) -> Option<u32> {
    let t = s.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c']);
    if t.is_empty() {
        return None;
    }
    let (neg, digits) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // strtoll ERANGE at i64 bounds — values beyond u64 can't appear in
    // a u32 gid anyway, but keep the check for completeness.
    let v: i128 = digits.parse().ok()?;
    let v = if neg { -v } else { v };
    if v < 0 || v > u32::MAX as i128 {
        return None;
    }
    Some(v as u32)
}

/// sgetgrent(): 4 colon fields; needs >=3 colons consumed with the gid
/// field nonempty and nothing after the 4th field. A line with only 3
/// fields reuses the previous line's member field (static grpfields[]).
/// `prev_field3` carries that static slot across calls.
pub fn parse_group_line(line: &str, prev_field3: &mut Option<String>) -> Option<GrpEntry> {
    let line = line.strip_suffix('\n').unwrap_or(line);
    // Split into up to 4 fields on ':'; track whether a 5th field exists.
    let mut fields: Vec<&str> = Vec::with_capacity(4);
    let mut rest = line;
    let mut extra = false;
    for _ in 0..4 {
        if rest.is_empty() && fields.len() < 3 {
            // ran out of colons
            break;
        }
        match rest.find(':') {
            Some(i) => {
                fields.push(&rest[..i]);
                rest = &rest[i + 1..];
            }
            None => {
                fields.push(rest);
                rest = "";
                break;
            }
        }
    }
    if !rest.is_empty() {
        extra = true;
    }
    // i = number of fields processed; valid iff i>=3, gid field nonempty,
    // and no trailing field (cp == NULL after the loop).
    if fields.len() < 3 || fields[2].is_empty() || extra {
        // fields[3] may still have been written before the failure —
        // replicate the static-slot update whenever index 3 was reached.
        if fields.len() == 4 {
            *prev_field3 = Some(fields[3].to_string());
        }
        return None;
    }
    // fields[3] present?
    let mem_src = if fields.len() == 4 {
        *prev_field3 = Some(fields[3].to_string());
        fields[3].to_string()
    } else {
        prev_field3.clone().unwrap_or_default()
    };
    let gid = parse_gid(fields[2])?;
    Some(GrpEntry {
        name: fields[0].to_string(),
        passwd: fields[1].to_string(),
        gid,
        mem: split_members(&mem_src),
    })
}

/// sgetsgent(): exactly 4 colon fields (i==4 && no trailing colon).
pub fn parse_sgroup_line(line: &str) -> Option<SgrpEntry> {
    let line = line.strip_suffix('\n').unwrap_or(line);
    let mut fields: Vec<&str> = Vec::with_capacity(4);
    let mut rest = line;
    for _ in 0..4 {
        match rest.find(':') {
            Some(i) => {
                fields.push(&rest[..i]);
                rest = &rest[i + 1..];
            }
            None => {
                fields.push(rest);
                rest = "";
                break;
            }
        }
    }
    if fields.len() != 4 || !rest.is_empty() {
        return None;
    }
    Some(SgrpEntry {
        name: fields[0].to_string(),
        passwd: fields[1].to_string(),
        adm: split_members(fields[2]),
        mem: split_members(fields[3]),
    })
}

/// putgrent(): "name:passwd:gid:m1,m2\n" (verified vs glibc).
pub fn serialize_group(g: &GrpEntry) -> Option<Vec<u8>> {
    if !valid_field(&g.name, ":\n")
        || !valid_field(&g.passwd, ":\n")
        || g.gid == u32::MAX
        || g.mem.iter().any(|m| !valid_field(m, ",:\n"))
    {
        return None;
    }
    let mut out = format!("{}:{}:{}:", g.name, g.passwd, g.gid);
    for (i, m) in g.mem.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(m);
    }
    out.push('\n');
    Some(out.into_bytes())
}

/// putsgent(): "name:passwd:adm1,adm2:mem1,mem2\n" — always a ':' after
/// the admin list even when empty.
pub fn serialize_sgroup(s: &SgrpEntry) -> Option<Vec<u8>> {
    if !valid_field(&s.name, ":\n")
        || !valid_field(&s.passwd, ":\n")
        || s.adm
            .iter()
            .chain(s.mem.iter())
            .any(|m| !valid_field(m, ",:\n"))
    {
        return None;
    }
    let mut out = format!("{}:{}:", s.name, s.passwd);
    for (i, m) in s.adm.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(m);
    }
    out.push(':');
    for (i, m) in s.mem.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(m);
    }
    out.push('\n');
    Some(out.into_bytes())
}

/// is_valid_group_name(): GROUP_NAME_MAX_LENGTH cap + is_valid_name.
pub fn is_valid_group_name(name: &str) -> bool {
    // GROUP_NAME_MAX_LENGTH: utmp ut_name size on Linux = 32; the
    // "arbitrary limit" branch only applies when > 0.
    if name.len() > GROUP_NAME_MAX_LENGTH {
        return false;
    }
    is_valid_name(name)
}

/// GROUP_NAME_MAX_LENGTH: configure default "yes" → 32.
const GROUP_NAME_MAX_LENGTH: usize = 32;

impl CommonioDb {
    /// commonio_update() for group entries.
    pub fn update_gr(&mut self, g: &GrpEntry) -> bool {
        let name = g.name.clone();
        if let Some(idx) = self.locate(&name) {
            return self.replace_at(idx, &name, |e| e.gr = Some(g.clone()));
        }
        self.insert_new(DbEntry {
            line: None,
            pw: None,
            sp: None,
            gr: Some(g.clone()),
            sg: None,
            sub: None,
            changed: true,
        })
    }

    /// commonio_update() for gshadow entries.
    pub fn update_sg(&mut self, s: &SgrpEntry) -> bool {
        let name = s.name.clone();
        if let Some(idx) = self.locate(&name) {
            return self.replace_at(idx, &name, |e| e.sg = Some(s.clone()));
        }
        self.insert_new(DbEntry {
            line: None,
            pw: None,
            sp: None,
            gr: None,
            sg: Some(s.clone()),
            sub: None,
            changed: true,
        })
    }

    /// commonio_sort() with gr_cmp: GID order, NULL-eptr entries last,
    /// NIS suffix untouched.
    pub fn sort_grp(&mut self) {
        let end = self
            .entries
            .iter()
            .position(|e| {
                matches!(
                    e.line.as_ref().and_then(|l| l.first()),
                    Some(b'+') | Some(b'-')
                )
            })
            .unwrap_or(self.entries.len());
        if end <= 1 {
            return;
        }
        self.entries[..end].sort_by(|a, b| {
            let ua = a.gr.as_ref().map(|g| g.gid);
            let ub = b.gr.as_ref().map(|g| g.gid);
            match (ua, ub) {
                (None, None) => std::cmp::Ordering::Equal,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (Some(_), None) => std::cmp::Ordering::Less,
                (Some(x), Some(y)) => x.cmp(&y),
            }
        });
        self.changed = true;
    }

    /// commonio_sort_wrt() for gshadow: reorder to group order by name.
    pub fn sort_wrt_grp(&mut self, group: &CommonioDb) {
        if self.entries.is_empty() {
            return;
        }
        let mut matched: Vec<DbEntry> = Vec::new();
        for ge in &group.entries {
            let Some(g) = &ge.gr else { continue };
            if let Some(idx) = self
                .entries
                .iter()
                .position(|e| e.sg.as_ref().map(|s| s.name.as_str()) == Some(g.name.as_str()))
            {
                matched.push(self.entries.remove(idx));
            }
        }
        let mut rest = std::mem::take(&mut self.entries);
        rest.splice(0..0, matched);
        self.entries = rest;
        self.changed = true;
    }

    /// group_open_hook(): merge entries with identical
    /// (name, passwd, gid) when MAX_MEMBERS_PER_GROUP > 0.
    /// merge_group_entries(): gr1->line becomes "l1\nl2", members union.
    pub fn merge_duplicate_groups(&mut self) {
        let mut i = 0usize;
        while i < self.entries.len() {
            let Some(g1) = self.entries[i].gr.clone() else {
                i += 1;
                continue;
            };
            let mut j = i + 1;
            while j < self.entries.len() {
                let merge = match (&self.entries[j].gr, &self.entries[i].line) {
                    (Some(g2), _) => {
                        g2.name == g1.name && g2.passwd == g1.passwd && g2.gid == g1.gid
                    }
                    _ => false,
                };
                if !merge {
                    j += 1;
                    continue;
                }
                // merge gr2 into gr1
                let g2 = self.entries[j].gr.clone().unwrap();
                let l1 = String::from_utf8_lossy(self.entries[i].line.as_deref().unwrap_or(b""))
                    .into_owned();
                let l2 = String::from_utf8_lossy(self.entries[j].line.as_deref().unwrap_or(b""))
                    .into_owned();
                self.entries[i].line = Some(format!("{}\n{}", l1, l2).into_bytes());
                let mut mem = self.entries[i].gr.as_ref().unwrap().mem.clone();
                for m in &g2.mem {
                    if !mem.contains(m) {
                        mem.push(m.clone());
                    }
                }
                if let Some(g) = self.entries[i].gr.as_mut() {
                    g.mem = mem;
                }
                self.entries.remove(j);
                // C continues inner loop at gr2->next (now index j);
                // gr1 stays — do not advance j.
                continue;
            }
            i += 1;
        }
    }

    /// group_close_hook()/split_groups(): for each CHANGED group entry
    /// with more than max_members members, split the tail into a new
    /// entry inserted right after (which is itself re-checked).
    /// Runs inside commonio_close before the backup/write.
    pub fn split_groups(&mut self, max_members: usize) {
        if max_members == 0 {
            return;
        }
        let mut i = 0usize;
        while i < self.entries.len() {
            let do_split = {
                let e = &self.entries[i];
                e.changed
                    && e.gr
                        .as_ref()
                        .map(|g| g.mem.len() > max_members)
                        .unwrap_or(false)
            };
            if !do_split {
                i += 1;
                continue;
            }
            // gptr keeps first max_members; the new entry (a dup whose
            // member list is shifted left by max_members) gets the rest.
            let full = self.entries[i].gr.as_ref().unwrap().mem.clone();
            let (keep, rest) = full.split_at(max_members);
            if let Some(g) = self.entries[i].gr.as_mut() {
                g.mem = keep.to_vec();
                g.mem.shrink_to_fit();
            }
            let new_entry = DbEntry {
                line: None,
                pw: None,
                sp: None,
                gr: Some(GrpEntry {
                    name: self.entries[i].gr.as_ref().unwrap().name.clone(),
                    passwd: self.entries[i].gr.as_ref().unwrap().passwd.clone(),
                    gid: self.entries[i].gr.as_ref().unwrap().gid,
                    mem: rest.to_vec(),
                }),
                sg: None,
                sub: None,
                changed: true,
            };
            self.entries.insert(i + 1, new_entry);
            self.changed = true;
            // C's for-loop advances to gr->next which is the NEW entry —
            // it gets split again if still over the limit.
            i += 1;
        }
    }
}

fn serialize_entry_full(e: &DbEntry) -> Option<Vec<u8>> {
    if let Some(g) = &e.gr {
        serialize_group(g)
    } else if let Some(s) = &e.sg {
        serialize_sgroup(s)
    } else if let Some(r) = &e.sub {
        serialize_sub(r)
    } else {
        serialize_entry(e)
    }
}

// ---------------------------------------------------------------------------
// NSS files backend — glibc nss_files parsing for getpwnam/getpwuid/
// getgrnam/getgrgid/getgrent, plus the nss-systemd overflow synthesis.
// Used by id(1)/groups(1)/groupmems(8)-style tools. This intentionally does
// NOT reuse parse_passwd_line/parse_group_line: those model the shadow
// library's sgetpwent/sgetgrent (exact-colon-count rules, stale-field
// quirks), while glibc's NSS parsers are field-positional and lenient.
// ---------------------------------------------------------------------------

/// strtoul(s, &end, 10) constrained to uid_t/gid_t: skips leading
/// isspace, optional '+'/'-', decimal digits, the whole field must be
/// consumed, result must fit u32. strtoul wraps negatives modulo 2^64
/// and saturates on overflow, so "-5" is huge (reject) while "-0" is 0.
fn nss_num(s: &str) -> Option<u32> {
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    let neg = i < b.len() && b[i] == b'-';
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    let ds = i;
    let mut val: u128 = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        val = val.saturating_mul(10).saturating_add((b[i] - b'0') as u128);
        if val > u64::MAX as u128 {
            val = u64::MAX as u128; // strtoul saturates at ULONG_MAX
        }
        i += 1;
    }
    if i == ds || i != b.len() {
        return None;
    }
    let v = if neg {
        // C negation in unsigned arithmetic: (0 - val) mod 2^64.
        (0u64.wrapping_sub(val as u64)) as u128
    } else {
        val
    };
    if v > u32::MAX as u128 {
        return None;
    }
    Some(v as u32)
}

/// nss_files passwd parser: name:passwd:uid:gid:gecos:dir:shell.
/// Positional fields; trailing fields may be missing (empty); extra
/// fields beyond shell are ignored. '+'/'-' NIS lines are skipped.
/// uid and gid are required and must parse via nss_num.
pub fn parse_nss_passwd_line(line: &str) -> Option<PasswdEntry> {
    if line.starts_with('+') || line.starts_with('-') || line.is_empty() {
        return None;
    }
    let fields: Vec<&str> = line.split(':').collect();
    if fields.len() < 4 {
        return None;
    }
    let uid = nss_num(fields[2])?;
    let gid = nss_num(fields[3])?;
    Some(PasswdEntry {
        name: fields[0].to_string(),
        passwd: fields[1].to_string(),
        uid,
        gid,
        gecos: fields.get(4).unwrap_or(&"").to_string(),
        dir: fields.get(5).unwrap_or(&"").to_string(),
        shell: fields.get(6).unwrap_or(&"").to_string(),
    })
}

/// getpwent() files iteration: file order, unparseable/NIS lines skipped.
pub fn read_nss_passwd(path: &Path) -> Vec<PasswdEntry> {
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
        if let Some(e) = parse_nss_passwd_line(line) {
            out.push(e);
        }
    }
    out
}

/// nss_files group parser: name:passwd:gid:members where members is the
/// remainder of the line after the third colon (colons inside it stay
/// part of the member text) split on commas with empty elements
/// dropped. Needs at least name:passwd:gid (two colons).
pub fn parse_nss_group_line(line: &str) -> Option<GrpEntry> {
    if line.starts_with('+') || line.starts_with('-') || line.is_empty() {
        return None;
    }
    let mut it = line.splitn(4, ':');
    let name = it.next()?;
    let passwd = it.next()?;
    let gidf = it.next()?;
    if name.is_empty() {
        return None;
    }
    let gid = nss_num(gidf)?;
    let memstr = it.next().unwrap_or("");
    let mem: Vec<String> = memstr
        .split(',')
        .filter(|m| !m.is_empty())
        .map(|m| m.to_string())
        .collect();
    Some(GrpEntry {
        name: name.to_string(),
        passwd: passwd.to_string(),
        gid,
        mem,
    })
}

/// getgrent() files iteration: file order, unparseable/NIS lines skipped.
pub fn read_nss_group(path: &Path) -> Vec<GrpEntry> {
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
        if let Some(e) = parse_nss_group_line(line) {
            out.push(e);
        }
    }
    out
}

/// Ordered module list for an NSS database from /etc/nsswitch.conf
/// (`db: mod1 mod2 ...`). Missing file or missing db line → ["files"],
/// matching glibc's default.
fn nss_modules(db: &str) -> Vec<String> {
    let Ok(conf) = fs::read_to_string(nss_file("/etc/nsswitch.conf")) else {
        return vec!["files".to_string()];
    };
    for line in conf.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if let Some(rest) = line.strip_prefix(db) {
            if let Some(rest) = rest.strip_prefix(':') {
                let mods: Vec<String> = rest
                    .split_whitespace()
                    .map(|m| m.trim_matches(['[', ']']).to_string())
                    .filter(|m| !m.is_empty())
                    .collect();
                if !mods.is_empty() {
                    return mods;
                }
            }
        }
    }
    vec!["files".to_string()]
}

/// nss-systemd synthesizes the root and overflow identities when the
/// files backend misses: getpwnam("root")/getpwuid(0) →
/// `root:x:0:0:Super User:/root:/usr/bin/bash`, getpwnam("nobody")/
/// getpwuid(OVERFLOW_UID=65534) → `nobody:!*:65534:65534:Kernel Overflow
/// User:/:/usr/sbin/nologin`; likewise getgrnam/getgrgid for
/// "root"/0 → `root:x:0:` and "nogroup"/65534 → `nogroup:!*:65534:`.
fn nss_systemd_synth_passwd(name: Option<&str>, uid: Option<u32>) -> Option<PasswdEntry> {
    let root = match (name, uid) {
        (Some(n), _) => n == "root",
        (None, Some(u)) => u == 0,
        _ => false,
    };
    if root {
        return Some(PasswdEntry {
            name: "root".to_string(),
            passwd: "x".to_string(),
            uid: 0,
            gid: 0,
            gecos: "Super User".to_string(),
            dir: "/root".to_string(),
            shell: "/usr/bin/bash".to_string(),
        });
    }
    let hit = match (name, uid) {
        (Some(n), _) => n == "nobody",
        (None, Some(u)) => u == 65534,
        _ => false,
    };
    if !hit {
        return None;
    }
    Some(PasswdEntry {
        name: "nobody".to_string(),
        passwd: "!*".to_string(),
        uid: 65534,
        gid: 65534,
        gecos: "Kernel Overflow User".to_string(),
        dir: "/".to_string(),
        shell: "/usr/sbin/nologin".to_string(),
    })
}

fn nss_systemd_synth_group(name: Option<&str>, gid: Option<u32>) -> Option<GrpEntry> {
    let root = match (name, gid) {
        (Some(n), _) => n == "root",
        (None, Some(g)) => g == 0,
        _ => false,
    };
    if root {
        return Some(GrpEntry {
            name: "root".to_string(),
            passwd: "x".to_string(),
            gid: 0,
            mem: Vec::new(),
        });
    }
    let hit = match (name, gid) {
        (Some(n), _) => n == "nogroup",
        (None, Some(g)) => g == 65534,
        _ => false,
    };
    if !hit {
        return None;
    }
    Some(GrpEntry {
        name: "nogroup".to_string(),
        passwd: "!*".to_string(),
        gid: 65534,
        mem: Vec::new(),
    })
}

/// NSS getpwnam(): walk the passwd module list in nsswitch.conf order;
/// "files" scans /etc/passwd, "systemd" applies overflow synthesis.
/// Unknown modules are treated as misses (ldap/sssd/etc. unsupported).
pub fn nss_getpwnam(name: &str) -> Option<PasswdEntry> {
    for m in nss_modules("passwd") {
        match m.as_str() {
            "files" => {
                if let Some(e) = read_nss_passwd(&nss_file("/etc/passwd"))
                    .into_iter()
                    .find(|e| e.name == name)
                {
                    return Some(e);
                }
            }
            "systemd" if !nss_rooted() => {
                if let Some(e) = nss_systemd_synth_passwd(Some(name), None) {
                    return Some(e);
                }
            }
            _ => {}
        }
    }
    None
}

/// NSS getpwuid().
pub fn nss_getpwuid(uid: u32) -> Option<PasswdEntry> {
    for m in nss_modules("passwd") {
        match m.as_str() {
            "files" => {
                if let Some(e) = read_nss_passwd(&nss_file("/etc/passwd"))
                    .into_iter()
                    .find(|e| e.uid == uid)
                {
                    return Some(e);
                }
            }
            "systemd" if !nss_rooted() => {
                if let Some(e) = nss_systemd_synth_passwd(None, Some(uid)) {
                    return Some(e);
                }
            }
            _ => {}
        }
    }
    None
}

/// NSS getgrnam().
pub fn nss_getgrnam(name: &str) -> Option<GrpEntry> {
    for m in nss_modules("group") {
        match m.as_str() {
            "files" => {
                if let Some(e) = read_nss_group(&nss_file("/etc/group"))
                    .into_iter()
                    .find(|e| e.name == name)
                {
                    return Some(e);
                }
            }
            "systemd" if !nss_rooted() => {
                if let Some(e) = nss_systemd_synth_group(Some(name), None) {
                    return Some(e);
                }
            }
            _ => {}
        }
    }
    None
}

/// NSS getgrgid().
pub fn nss_getgrgid(gid: u32) -> Option<GrpEntry> {
    for m in nss_modules("group") {
        match m.as_str() {
            "files" => {
                if let Some(e) = read_nss_group(&nss_file("/etc/group"))
                    .into_iter()
                    .find(|e| e.gid == gid)
                {
                    return Some(e);
                }
            }
            "systemd" if !nss_rooted() => {
                if let Some(e) = nss_systemd_synth_group(None, Some(gid)) {
                    return Some(e);
                }
            }
            _ => {}
        }
    }
    None
}

/// NSS getgrent() iteration: only the "files" module enumerates; other
/// modules (systemd synthesizes lookups only, ldap/sssd unsupported)
/// contribute nothing. File order preserved.
pub fn nss_getgrent_all() -> Vec<GrpEntry> {
    if nss_modules("group").iter().any(|m| m == "files") {
        read_nss_group(&nss_file("/etc/group"))
    } else {
        Vec::new()
    }
}

/// getgroups(2) wrapper: Ok(vec) or Err (mirrors ngroups == -1).
pub fn my_groups() -> std::io::Result<Vec<u32>> {
    rustix::process::getgroups()
        .map(|v| v.into_iter().map(|g| g.as_raw()).collect::<Vec<u32>>())
        .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))
}

/// geteuid()/getegid() raw values.
pub fn my_euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

pub fn my_egid() -> u32 {
    rustix::process::getegid().as_raw()
}

// ---------------------------------------------------------------------------
// -R chroot: NSS path resolution (real tools chroot; emulation prefixes)
// ---------------------------------------------------------------------------

/// When set (by -R/--root), NSS files-backend paths resolve under this
/// directory — matching the real tools' chroot(2) where getpwnam & co.
/// read <root>/etc/passwd, <root>/etc/group, <root>/etc/nsswitch.conf.
static NSS_ROOT: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

pub fn set_nss_root(root: Option<String>) {
    *NSS_ROOT.lock().unwrap() = root;
}

fn nss_rooted() -> bool {
    NSS_ROOT.lock().unwrap().is_some()
}

/// Resolve an absolute /etc path for NSS file access under -R.
fn nss_file(abs: &str) -> PathBuf {
    match &*NSS_ROOT.lock().unwrap() {
        Some(r) => PathBuf::from(format!("{}/{}", r, abs.trim_start_matches('/'))),
        None => PathBuf::from(abs),
    }
}

// ---------------------------------------------------------------------------
// syslog — shared SYSLOG() formatter (OPENLOG prog, LOG_PID, LOG_AUTHPRIV)
// ---------------------------------------------------------------------------

fn syslog_hostname() -> String {
    if let Ok(h) = fs::read_to_string("/proc/sys/kernel/hostname") {
        let h = h.trim_end_matches(['\n', '\r']);
        if !h.is_empty() {
            return h.to_string();
        }
    }
    "localhost".into()
}

/// syslog(LOG_x | LOG_AUTHPRIV, fmt) with LOG_PID — the datagram shape
/// glibc emits: "<PRI>Mon DD HH:MM:SS host prog[pid]: msg".
pub fn syslog_fmt(prog: &str, sev: u8, msg: &str) {
    let pri = (52u8 << 3) | sev;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let ts = strftime_local(now, "%b %e %H:%M:%S");
    syslog_send(&format!(
        "<{}>{} {} {}[{}]: {}",
        pri,
        ts,
        syslog_hostname(),
        prog,
        std::process::id(),
        msg
    ));
}

// ---------------------------------------------------------------------------
// process_prefix_flag — libmisc/prefix_flag.c (--prefix/-P parallel tree)
// ---------------------------------------------------------------------------

/// Database file paths rewritten by --prefix (libmisc/prefix_flag.c).
/// Strings keep the C snprintf("%s/%s") shape, i.e. a doubled slash
/// ("/pre//etc/group") — that exact text is dbname() in diagnostics.
#[derive(Clone)]
pub struct PrefixPaths {
    pub dir: String,
    pub passwd: String,
    pub group: String,
    pub shadow: String,
    pub gshadow: String,
    pub login_defs: String,
    pub subuid: String,
    pub subgid: String,
}

static PREFIX_PATHS: std::sync::Mutex<Option<PrefixPaths>> = std::sync::Mutex::new(None);

pub fn prefix_paths() -> Option<PrefixPaths> {
    PREFIX_PATHS.lock().unwrap().clone()
}

fn prefix_join(prefix: &str, abs_file: &str) -> String {
    format!("{}/{}", prefix, abs_file)
}

/// process_prefix_flag(argc, argv, sopts, lopts): a getopt pass that
/// collects the -P/--prefix argument (printing every diagnostic like the
/// other pre-passes), validates it, and installs the parallel-tree db
/// paths. Returns "" when unset or "/" (matching the C return used for
/// nothing observable in the ported tools).
pub fn process_prefix_flag(args: &[String], specs: &[OptSpec], prog: &str) -> String {
    // shortopt(lopts, "prefix"): the short char bound to long "prefix".
    let Some(pshort) = specs.iter().find(|s| s.long == "prefix").map(|s| s.short) else {
        eprintln!("{}: shortopt: ENOENT", basename(prog));
        std::process::exit(1);
    };
    let mut g = Getopt::new(args, specs, prog);
    // shadowlog progname is the basename; getopt diagnostics still use argv[0].
    let disp = basename(prog);
    let mut prefix: Option<String> = None;
    for (c, arg) in &mut g {
        if c == pshort {
            if prefix.is_some() {
                eprintln!("{}: multiple --prefix options", disp);
                std::process::exit(E_BAD_ARG);
            }
            prefix = arg;
        }
    }
    let Some(p) = prefix else {
        return String::new();
    };
    if p.is_empty() || p == "/" {
        return String::new();
    }
    if !p.starts_with('/') {
        eprintln!("{}: prefix must be an absolute path", disp);
        std::process::exit(E_BAD_ARG);
    }
    *PREFIX_PATHS.lock().unwrap() = Some(PrefixPaths {
        dir: p.clone(),
        passwd: prefix_join(&p, "/etc/passwd"),
        group: prefix_join(&p, "/etc/group"),
        shadow: prefix_join(&p, "/etc/shadow"),
        gshadow: prefix_join(&p, "/etc/gshadow"),
        login_defs: prefix_join(&p, "/etc/login.defs"),
        subuid: prefix_join(&p, "/etc/subuid"),
        subgid: prefix_join(&p, "/etc/subgid"),
    });
    p
}

/// The effective absolute db path for a passwd/group/shadow/gshadow kind
/// under --prefix: prefix//etc/<file>. `root` (-R) still applies on top —
/// the real tools chroot first, so the prefixed path resolves inside it.
pub fn prefixed_db_path(root: &Option<String>, abs_file: &str) -> (String, PathBuf) {
    if let Some(pp) = prefix_paths() {
        let name = prefix_join(&pp.dir, abs_file);
        (name.clone(), under_root(root, &name))
    } else {
        (abs_file.to_string(), under_root(root, abs_file))
    }
}

/// login.defs path honouring --prefix and -R.
pub fn login_defs_path(root: &Option<String>) -> PathBuf {
    if let Some(pp) = prefix_paths() {
        under_root(root, &pp.login_defs)
    } else {
        under_root(root, "/etc/login.defs")
    }
}

// ---------------------------------------------------------------------------
// prefix_get* lookups — libmisc/prefix_flag.c
// ---------------------------------------------------------------------------

/// prefix_getgrnam(): with --prefix, fgetgrent() over the prefixed group
/// file; otherwise getgrnam() (NSS).
pub fn prefix_getgrnam(name: &str, root: &Option<String>) -> Option<GrpEntry> {
    if let Some(pp) = prefix_paths() {
        let p = under_root(root, &pp.group);
        return read_nss_group(&p).into_iter().find(|g| g.name == name);
    }
    nss_getgrnam(name)
}

/// prefix_getgrgid().
pub fn prefix_getgrgid(gid: u32, root: &Option<String>) -> Option<GrpEntry> {
    if let Some(pp) = prefix_paths() {
        let p = under_root(root, &pp.group);
        return read_nss_group(&p).into_iter().find(|g| g.gid == gid);
    }
    nss_getgrgid(gid)
}

/// prefix_getpwnam().
pub fn prefix_getpwnam(name: &str, root: &Option<String>) -> Option<PasswdEntry> {
    if let Some(pp) = prefix_paths() {
        let p = under_root(root, &pp.passwd);
        return read_nss_passwd(&p).into_iter().find(|e| e.name == name);
    }
    nss_getpwnam(name)
}

/// prefix_getpwent() full iteration: with --prefix, fgetpwent() over the
/// prefixed passwd file; otherwise getpwent() — the files module's
/// enumeration (systemd synthesizes lookups only, matching
/// nss_getgrent_all).
pub fn prefix_getpwent_all(root: &Option<String>) -> Vec<PasswdEntry> {
    if let Some(pp) = prefix_paths() {
        let p = under_root(root, &pp.passwd);
        return read_nss_passwd(&p);
    }
    if nss_modules("passwd").iter().any(|m| m == "files") {
        read_nss_passwd(&nss_file("/etc/passwd"))
    } else {
        Vec::new()
    }
}

// ---------------------------------------------------------------------------
// get_gid — lib/get_gid.c
// ---------------------------------------------------------------------------

/// strtoll(s, &end, 10): leading isspace skipped, optional sign, digits,
/// whole string must be consumed, result must fit gid_t (u32).
pub fn get_gid(s: &str) -> Option<u32> {
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() && (b[i] as char).is_whitespace() {
        i += 1;
    }
    let neg = i < b.len() && b[i] == b'-';
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    let ds = i;
    let mut val: i128 = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        val = val * 10 + (b[i] - b'0') as i128;
        if val > i64::MAX as i128 {
            return None; // ERANGE
        }
        i += 1;
    }
    if i == ds || i != b.len() {
        return None;
    }
    if neg {
        val = -val;
    }
    // val != (gid_t)val  →  must be in [0, u32::MAX]
    if val < 0 || val > u32::MAX as i128 {
        return None;
    }
    Some(val as u32)
}

// ---------------------------------------------------------------------------
// -K KEY=VALUE overrides — lib/getdef.c putdef_str
// ---------------------------------------------------------------------------

/// def_table keys (lib/getdef.c): the only names putdef_str accepts.
const KNOWN_DEF_KEYS: &[&str] = &[
    "CHFN_RESTRICT",
    "CONSOLE_GROUPS",
    "CONSOLE",
    "CREATE_HOME",
    "DEFAULT_HOME",
    "ENCRYPT_METHOD",
    "ENV_PATH",
    "ENV_SUPATH",
    "ERASECHAR",
    "FAILLOG_ENAB",
    "FAKE_SHELL",
    "FTMP_FILE",
    "GID_MAX",
    "GID_MIN",
    "HOME_MODE",
    "HUSHLOGIN_FILE",
    "KILLCHAR",
    "LASTLOG_UID_MAX",
    "LOGIN_RETRIES",
    "LOGIN_TIMEOUT",
    "LOG_OK_LOGINS",
    "LOG_UNKFAIL_ENAB",
    "MAIL_DIR",
    "MAIL_FILE",
    "MAX_MEMBERS_PER_GROUP",
    "MD5_CRYPT_ENAB",
    "NONEXISTENT",
    "PASS_MAX_DAYS",
    "PASS_MIN_DAYS",
    "PASS_WARN_AGE",
    "SHA_CRYPT_MAX_ROUNDS",
    "SHA_CRYPT_MIN_ROUNDS",
    "BCRYPT_MAX_ROUNDS",
    "BCRYPT_MIN_ROUNDS",
    "YESCRYPT_COST_FACTOR",
    "SUB_GID_COUNT",
    "SUB_GID_MAX",
    "SUB_GID_MIN",
    "SUB_UID_COUNT",
    "SUB_UID_MAX",
    "SUB_UID_MIN",
    "SULOG_FILE",
    "SU_NAME",
    "SYS_GID_MAX",
    "SYS_GID_MIN",
    "SYS_UID_MAX",
    "SYS_UID_MIN",
    "TTYGROUP",
    "TTYPERM",
    "TTYTYPE_FILE",
    "UID_MAX",
    "UID_MIN",
    "UMASK",
    "USERDEL_CMD",
    "USERGROUPS_ENAB",
    "SYSLOG_SG_ENAB",
    "SYSLOG_SU_ENAB",
    "TCB_AUTH_GROUP",
    "TCB_SYMLINKS",
    "USE_TCB",
    "FORCE_SHADOW",
    "GRANT_AUX_GROUP_SUBIDS",
    "PREVENT_NO_AUTH",
];

static GDEF_OVERRIDES: std::sync::Mutex<Vec<(String, String)>> = std::sync::Mutex::new(Vec::new());

/// putdef_str(name, value): -K overrides. Unknown names print the
/// def_find diagnostics (stderr + LOG_CRIT syslog) and return false.
pub fn putdef_str(name: &str, value: &str, prog: &str) -> bool {
    if !KNOWN_DEF_KEYS.contains(&name) {
        eprintln!(
            "configuration error - unknown item '{}' (notify administrator)",
            name
        );
        syslog_fmt(prog, 2, &format!("unknown configuration item `{}'", name));
        return false;
    }
    let mut ov = GDEF_OVERRIDES.lock().unwrap();
    if let Some(e) = ov.iter_mut().find(|(k, _)| k == name) {
        e.1 = value.to_string();
    } else {
        ov.push((name.to_string(), value.to_string()));
    }
    true
}

/// -K override wins over the login.defs file value (putdef_str replaces
/// d->value after def_load).
fn gdef_override(item: &str) -> Option<String> {
    GDEF_OVERRIDES
        .lock()
        .unwrap()
        .iter()
        .find(|(k, _)| k == item)
        .map(|(_, v)| v.clone())
}

// ---------------------------------------------------------------------------
// find_new_gid — libmisc/find_new_gid.c
// ---------------------------------------------------------------------------

/// get_ranges() + search loop of find_new_gid(). `gr_db` is the locked
/// group commonio db (gr_rewind/gr_next iterate its parsed entries);
/// `gid_exists` is prefix_getgrgid().is_some(). gid_t is u32 — all
/// arithmetic wraps exactly like C.
pub fn find_new_gid(
    sys_group: bool,
    preferred: Option<u32>,
    gr_db: &CommonioDb,
    gid_exists: &dyn Fn(u32) -> bool,
    login_defs: &Path,
    prog: &str,
    ctx: &mut Ctx,
) -> Option<u32> {
    // get_ranges()
    let (gid_min, gid_max, preferred_min): (u32, u32, u32) = if sys_group {
        let min_id = getdef_ulong("SYS_GID_MIN", login_defs, 101) as u32;
        let gid_def_max = (getdef_ulong("GID_MIN", login_defs, 1000) as u32).wrapping_sub(1);
        let max_id = getdef_ulong("SYS_GID_MAX", login_defs, gid_def_max as u64) as u32;
        if max_id < min_id {
            ctx.eprint(&format!(
                "{}: Invalid configuration: SYS_GID_MIN ({}), GID_MIN ({}), SYS_GID_MAX ({})\n",
                prog,
                min_id,
                getdef_ulong("GID_MIN", login_defs, 1000),
                max_id
            ));
            return None;
        }
        let min_id = if min_id == 0 { 1 } else { min_id };
        (min_id, max_id, 1u32)
    } else {
        let min_id = getdef_ulong("GID_MIN", login_defs, 1000) as u32;
        let max_id = getdef_ulong("GID_MAX", login_defs, 60000) as u32;
        if max_id < min_id {
            ctx.eprint(&format!(
                "{}: Invalid configuration: GID_MIN ({}), GID_MAX ({})\n",
                prog, min_id, max_id
            ));
            return None;
        }
        (min_id, max_id, min_id)
    };

    // check_gid(): 0 available, 1 EEXIST, 2 ERANGE. The only other
    // possible result in C comes from getgrgid() errors, which
    // prefix_getgrgid cannot produce — the nospam diagnostics are
    // therefore unreachable and omitted.
    let in_use = |gid: u32, lo: u32, hi: u32, used_map: Option<&[bool]>| -> i32 {
        if gid < lo || gid > hi {
            return 2;
        }
        if let Some(m) = used_map {
            if m[gid as usize] {
                return 1;
            }
        }
        if gid_exists(gid) {
            return 1;
        }
        0
    };

    // preferred_gid path.
    if let Some(pg) = preferred {
        match in_use(pg, preferred_min, gid_max, None) {
            0 => {
                // gr_locate_gid(): not already queued in the db.
                let queued = gr_db
                    .entries
                    .iter()
                    .filter_map(|e| e.gr.as_ref())
                    .any(|g| g.gid == pg);
                if !queued {
                    return Some(pg);
                }
            }
            1 | 2 => {}
            _ => {
                ctx.eprint(&format!(
                    "{}: Encountered error attempting to use preferred GID: {}\n",
                    prog,
                    last_err()
                ));
                return None;
            }
        }
    }

    // gr_rewind/gr_next() scan: used-gid bitmap plus lowest/highest
    // candidate tracking (wrapping gid_t arithmetic like C).
    let mut used_gids = vec![false; gid_max as usize + 1];
    let mut highest_found = gid_min;
    let mut lowest_found = gid_max;
    for e in &gr_db.entries {
        let Some(g) = &e.gr else { continue };
        let gid = g.gid;
        if gid <= lowest_found && gid >= gid_min {
            lowest_found = gid.wrapping_sub(1);
        }
        if gid >= highest_found && gid <= gid_max {
            highest_found = gid.wrapping_add(1);
        }
        if gid >= gid_min && gid <= gid_max {
            used_gids[gid as usize] = true;
        }
    }

    // Exact C loop shapes (`for (id = x; id >=/>= bound; id-/+`)
    // including unsigned wrap semantics.
    if sys_group {
        if lowest_found < gid_min {
            lowest_found = gid_max;
        }
        let mut id = lowest_found;
        while id >= gid_min {
            if in_use(id, gid_min, gid_max, Some(&used_gids)) == 0 {
                return Some(id);
            }
            id = id.wrapping_sub(1);
        }
        if lowest_found != gid_max {
            let mut id = gid_max;
            while id >= gid_min {
                if in_use(id, gid_min, gid_max, Some(&used_gids)) == 0 {
                    return Some(id);
                }
                id = id.wrapping_sub(1);
            }
        }
    } else {
        if highest_found > gid_max {
            highest_found = gid_min;
        }
        let mut id = highest_found;
        while id <= gid_max {
            if in_use(id, gid_min, gid_max, Some(&used_gids)) == 0 {
                return Some(id);
            }
            id = id.wrapping_add(1);
        }
        if highest_found != gid_min {
            let mut id = gid_min;
            while id <= gid_max {
                if in_use(id, gid_min, gid_max, Some(&used_gids)) == 0 {
                    return Some(id);
                }
                id = id.wrapping_add(1);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// subordinateio — /etc/subuid|subgid "owner:start:count" ranges
// (lib/subordinateio.c), needed by userdel's range removal.
// ---------------------------------------------------------------------------

/// getulong() as used by subordinateio's subordinate_parse():
/// strtoul(numstr, &end, 0) — decimal/hex/octal, full consume,
/// ERANGE rejects, '-' wraps modulo 2^64.
fn getulong_sub(s: &str) -> Option<u64> {
    let t = s.trim_start();
    if t.is_empty() {
        return None;
    }
    let (digits, radix) = if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        (h, 16)
    } else if t.len() > 1 && t.starts_with('0') {
        (&t[1..], 8)
    } else {
        (t, 10)
    };
    if digits.is_empty() {
        return None;
    }
    let mut val: u64 = 0;
    for c in digits.chars() {
        let d = c.to_digit(radix)? as u64;
        val = val.checked_mul(radix as u64)?.checked_add(d)?;
    }
    // strtoul accepts a leading sign: "-1" wraps to ULONG_MAX.
    if t.starts_with('-') {
        val = val.wrapping_neg();
    }
    Some(val)
}

/// subordinate_parse(): exactly 3 non-empty ':'-separated fields,
/// owner:start:count via getulong.
pub fn parse_sub_line(line: &str) -> Option<SubRange> {
    let f: Vec<&str> = line.split(':').collect();
    if f.len() != 3 || f.iter().any(|x| x.is_empty()) {
        return None;
    }
    Some(SubRange {
        owner: f[0].to_string(),
        start: getulong_sub(f[1])?,
        count: getulong_sub(f[2])?,
    })
}

/// subordinate_put(): "owner:start:count\n".
pub fn serialize_sub(r: &SubRange) -> Option<Vec<u8>> {
    Some(format!("{}:{}:{}\n", r.owner, r.start, r.count).into_bytes())
}

/// sub_uid_file_present()/sub_gid_file_present(): commonio_present().
pub fn sub_file_present(path: &std::path::Path) -> bool {
    path.exists()
}

/// remove_range() (lib/subordinateio.c): remove [start, start+count-1]
/// from every entry owned by `owner`, splitting ranges as needed.
/// Appended tails go through insert_new (before NIS, like
/// commonio_append). Returns false only when the tail append fails.
pub fn remove_subuid_range(db: &mut CommonioDb, owner: &str, start: u64, count: u64) -> bool {
    if count == 0 {
        return true;
    }
    let end = start.wrapping_add(count).wrapping_sub(1);
    let mut i = 0usize;
    while i < db.entries.len() {
        let ent_owner = db.entries[i].sub.as_ref().map(|r| r.owner.clone());
        let Some(r) = db.entries[i].sub.as_ref() else {
            i += 1;
            continue;
        };
        if ent_owner.as_deref() != Some(owner) {
            i += 1;
            continue;
        }
        let first = r.start;
        let last = r.start.wrapping_add(r.count).wrapping_sub(1);
        // Skip entries outside the range to remove.
        if end < first || start > last {
            i += 1;
            continue;
        }
        if start <= first {
            if end >= last {
                // entry completely contained: delete it
                db.entries.remove(i);
                db.changed = true;
                continue; // do not advance: next entry shifted into i
            }
            // remove only the start of the entry
            let e = &mut db.entries[i];
            if let Some(r) = e.sub.as_mut() {
                r.start = end.wrapping_add(1);
                r.count = last.wrapping_sub(r.start).wrapping_add(1);
            }
            e.changed = true;
            db.changed = true;
        } else if end >= last {
            // remove only the end of the entry
            let e = &mut db.entries[i];
            if let Some(r) = e.sub.as_mut() {
                r.count = start.wrapping_sub(r.start);
            }
            e.changed = true;
            db.changed = true;
        } else {
            // remove the middle: append a tail range, shrink head
            let tail = SubRange {
                owner: owner.to_string(),
                start: end.wrapping_add(1),
                count: last.wrapping_sub(end.wrapping_add(1)).wrapping_add(1),
            };
            if !db.insert_new(DbEntry {
                line: None,
                pw: None,
                sp: None,
                gr: None,
                sg: None,
                sub: Some(tail),
                changed: true,
            }) {
                return false;
            }
            let e = &mut db.entries[i];
            if let Some(r) = e.sub.as_mut() {
                r.count = start.wrapping_sub(r.start);
            }
            e.changed = true;
            db.changed = true;
        }
        i += 1;
    }
    true
}

/// have_range() (lib/subordinateio.c): does `owner` own a contiguous
/// coverage of [start, start+count-1]? Iterates ranges sorted by start
/// (find_range semantics: first range with last >= val).
pub fn have_subuid_range(db: &CommonioDb, owner: &str, start: u64, count: u64) -> bool {
    if count == 0 {
        return false;
    }
    let end = start.wrapping_add(count).wrapping_sub(1);
    let mut cur = start;
    loop {
        // find_range(db, owner, cur): first entry (file order is not
        // guaranteed sorted; C's find_range scans for owner+overlap)
        // — subordinateio keeps entries sorted by start via
        // commonio_append? It appends unsorted; find_range returns
        // the first range whose [start,last] contains-or-follows.
        // Faithful approximation: first owner range with last >= cur.
        let mut found: Option<&SubRange> = None;
        for e in &db.entries {
            let Some(r) = &e.sub else { continue };
            if r.owner != owner {
                continue;
            }
            let last = r.start.wrapping_add(r.count).wrapping_sub(1);
            if last >= cur {
                found = Some(r);
                break;
            }
        }
        let Some(range) = found else { return false };
        let last = range.start.wrapping_add(range.count).wrapping_sub(1);
        if last >= end {
            return true;
        }
        // advance past this range (end stays fixed, like C's
        // count = end - last; start = last + 1)
        cur = last.wrapping_add(1);
    }
}

// ---------------------------------------------------------------------------
// run_part/run_parts — lib/run_part.c (userdel-pre/post.d hooks)
// ---------------------------------------------------------------------------

/// run_part(): fork+exec script with ACTION/SUBJECT env; returns the
/// raw wait status semantics as an exit code (0 = clean exit).
fn run_part(script: &std::path::Path, name: &str, action: &str, ctx: &mut Ctx) -> i32 {
    use std::os::unix::process::CommandExt;
    match std::process::Command::new(script)
        .arg0(script.to_string_lossy().as_ref())
        .env("ACTION", action)
        .env("SUBJECT", name)
        .status()
    {
        Ok(st) => {
            st.code().unwrap_or(1) // signaled: wait status nonzero
        }
        Err(e) => {
            // child perror("execv") then exit(1)
            ctx.eprint(&format!("execv: {}\n", io_err_text(&e)));
            1
        }
    }
}

/// run_parts(): scandir(directory) alphasort; run every regular file
/// (stat follows symlinks) via run_part; on the first nonzero result
/// print "<d_name>: did not exit cleanly." to the log fd and stop.
/// Returns true when the last executed part failed (caller exits 1).
pub fn run_parts(directory: &std::path::Path, name: &str, action: &str, ctx: &mut Ctx) -> bool {
    let rd = match fs::read_dir(directory) {
        Ok(r) => r,
        Err(_) => return false, // scandir <= 0 → return 0
    };
    let mut names: Vec<String> = rd
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    let mut result = 0i32;
    for dname in names {
        let path = directory.join(&dname);
        // stat() follows symlinks; S_ISREG || S_ISLNK (lstat never
        // consulted, so symlink-to-regular counts as regular).
        let md = match fs::metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                // perror("stat") then return 1.
                ctx.eprint(&format!("stat: {}\n", io_err_text(&e)));
                return true;
            }
        };
        if !md.is_file() {
            continue;
        }
        result = run_part(&path, name, action, ctx);
        if result != 0 {
            ctx.eprint(&format!("{}: did not exit cleanly.\n", dname));
            break;
        }
    }
    result != 0
}

// ---------------------------------------------------------------------------
// remove_tree — libmisc/remove_tree.c (fd-relative, no symlink follow)
// ---------------------------------------------------------------------------

fn remove_tree_at(path: &std::path::Path, remove_root: bool) -> bool {
    // openat(path, O_RDONLY|O_DIRECTORY|O_NOFOLLOW): symlinks rejected.
    let md = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return false,
    };
    if md.file_type().is_symlink() || !md.is_dir() {
        return false;
    }
    let ents: Vec<_> = match fs::read_dir(path) {
        Ok(r) => r.flatten().collect(),
        Err(_) => return false,
    };
    let mut ok = true;
    for ent in ents {
        let child = ent.path();
        // fstatat(AT_SYMLINK_NOFOLLOW): recurse into real dirs only.
        let cmd = match fs::symlink_metadata(&child) {
            Ok(m) => m,
            Err(_) => {
                ok = false;
                break;
            }
        };
        if cmd.is_dir() && !cmd.file_type().is_symlink() {
            if !remove_tree_at(&child, true) {
                ok = false;
                break;
            }
        } else if fs::remove_file(&child).is_err() {
            ok = false;
            break;
        }
    }
    if remove_root && ok && fs::remove_dir(path).is_err() {
        return false;
    }
    ok
}

/// remove_tree(root, remove_root).
pub fn remove_tree(root: &str, remove_root: bool) -> bool {
    remove_tree_at(std::path::Path::new(root), remove_root)
}

// ---------------------------------------------------------------------------
// user_busy — libmisc/user_busy.c (Linux /proc scan)
// ---------------------------------------------------------------------------

/// get_pid(): strtoul full-string pid parse (digits only after the
/// caller's '.' skip).
fn proc_pid(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok().and_then(|v| u32::try_from(v).ok())
}

/// check_status(): /proc/<pid>/status "Uid:\truid\teuid\tsuid" —
/// returns true when any of the three equals uid, or (ENABLE_SUBIDS)
/// when the process lives in a different user namespace and any of
/// ruid/euid/suid falls inside one of `name`'s subuid ranges.
fn check_status(name: &str, pid_str: &str, uid: u32, subuid: Option<&CommonioDb>) -> bool {
    let path = format!("/proc/{}/status", pid_str);
    let Ok(data) = fs::read_to_string(&path) else {
        return false;
    };
    for line in data.lines() {
        if let Some(rest) = line.strip_prefix("Uid:\t") {
            let f: Vec<&str> = rest.split('\t').collect();
            if f.len() >= 3 {
                let ids: Vec<u64> = f[..3]
                    .iter()
                    .filter_map(|x| x.trim().parse::<u64>().ok())
                    .collect();
                if ids.len() == 3 {
                    if ids.contains(&(uid as u64)) {
                        return true;
                    }
                    if let Some(db) = subuid {
                        // different_namespace(): /proc/<pid>/ns/user
                        // link target differs from ours.
                        let pid_path = format!("/proc/{}/ns/user", pid_str);
                        let self_path = "/proc/self/ns/user";
                        let diff = match (fs::read_link(&pid_path), fs::read_link(self_path)) {
                            (Ok(a), Ok(b)) => a != b,
                            _ => false,
                        };
                        if diff && ids.iter().any(|&v| have_subuid_range(db, name, v, 1)) {
                            return true;
                        }
                    }
                }
            }
            return false;
        }
    }
    false
}

/// user_busy(): true when a process (in this mount namespace —
/// /proc/<pid>/root must stat-equal "/") runs with uid/euid/suid ==
/// uid or a subuid of `name` in another user namespace.
/// The /proc/<pid>/task/<tid> loop is an upstream no-op
/// ("/proc/<pid>/task/status" never exists) and is not replicated.
pub fn user_busy(name: &str, uid: u32, ctx: &mut Ctx) -> bool {
    // ENABLE_SUBIDS: sub_uid_open(O_RDONLY) for have_sub_uids.
    let subuid = {
        let p = nss_file("/etc/subuid");
        if p.exists() {
            let mut db = CommonioDb {
                kind: DbKind::SubUid,
                filename: "/etc/subuid".to_string(),
                path: p,
                entries: Vec::new(),
                changed: false,
                readonly: true,
                locked: false,
                isopen: false,
                setname: false,
                group_max_members: 0,
                file_stat: None,
                nss_group_file: PathBuf::new(),
            };
            if db.load().is_ok() {
                Some(db)
            } else {
                None
            }
        } else {
            None
        }
    };
    let sbroot = match fs::metadata("/") {
        Ok(m) => m,
        Err(e) => {
            ctx.eprint(&format!("stat (\"/\"): {}\n", io_err_text(&e)));
            return false;
        }
    };
    let rd = match fs::read_dir("/proc") {
        Ok(r) => r,
        Err(e) => {
            ctx.eprint(&format!("opendir /proc: {}\n", io_err_text(&e)));
            return false;
        }
    };
    for ent in rd.flatten() {
        let dname = ent.file_name().to_string_lossy().into_owned();
        if dname == "." || dname == ".." {
            continue;
        }
        let tmp = dname.strip_prefix('.').unwrap_or(&dname);
        let Some(pid) = proc_pid(tmp) else { continue };
        // /proc/<pid>/root must be the same filesystem object as "/".
        let root_path = format!("/proc/{}/root", pid);
        let Ok(pm) = fs::metadata(&root_path) else {
            continue;
        };
        use std::os::unix::fs::MetadataExt;
        if sbroot.dev() != pm.dev() || sbroot.ino() != pm.ino() {
            continue;
        }
        if check_status(name, tmp, uid, subuid.as_ref()) {
            ctx.eprint(&format!(
                "{}: user {} is currently used by process {}\n",
                ctx.prog, name, pid
            ));
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// btrfs subvolume helpers — libmisc/btrfs.c (Debian builds with WITH_BTRFS)
// ---------------------------------------------------------------------------

const BTRFS_SUPER_MAGIC: i64 = 0x9123_683e;
const BTRFS_FIRST_FREE_OBJECTID: u64 = 256;

/// is_btrfs(): statfs f_type == BTRFS_SUPER_MAGIC. 1/0/-1.
pub fn is_btrfs(path: &str) -> i32 {
    use rustix::fs::statfs;
    match statfs(path) {
        Ok(s) => {
            if s.f_type == BTRFS_SUPER_MAGIC {
                1
            } else {
                0
            }
        }
        Err(_) => -1,
    }
}

/// btrfs_is_subvolume(): 1 subvolume, 0 not, -1 error.
pub fn btrfs_is_subvolume(path: &str) -> i32 {
    let ret = is_btrfs(path);
    if ret <= 0 {
        return ret;
    }
    use std::os::unix::fs::MetadataExt;
    match fs::metadata(path) {
        Ok(st) => {
            if st.ino() == BTRFS_FIRST_FREE_OBJECTID && st.is_dir() {
                1
            } else {
                0
            }
        }
        Err(_) => -1,
    }
}

/// btrfs_cmd(): first existing path among the candidates (stat only).
fn btrfs_cmd() -> Option<&'static str> {
    [
        "/sbin/btrfs",
        "/bin/btrfs",
        "/usr/sbin/btrfs",
        "/usr/bin/btrfs",
    ]
    .into_iter()
    .find(|p| fs::metadata(p).is_ok())
}

/// btrfs_remove_subvolume(): run `btrfs subvolume delete -C <path>`.
/// Returns 0 on success, nonzero on any failure (mirrors the raw
/// waitpid-status truthiness the caller tests).
pub fn btrfs_remove_subvolume(path: &str, ctx: &mut Ctx) -> i32 {
    let Some(cmd) = btrfs_cmd() else {
        return 1; // access(cmd, X_OK) on NULL path fails → 1
    };
    // access(cmd, X_OK)
    let Ok(md) = fs::metadata(cmd) else { return 1 };
    use std::os::unix::fs::PermissionsExt;
    if md.permissions().mode() & 0o111 == 0 {
        return 1;
    }
    match run_command(cmd, &["btrfs", "subvolume", "delete", "-C", path], ctx) {
        Some(0) => 0,
        _ => 1,
    }
}

// ---------------------------------------------------------------------------
// useradd support — prefix_flag lookups, find_new_uid, subordinateio
// add/find_free_range, copydir (libmisc/{prefix_flag,find_new_uid,
// subordinateio,copydir,btrfs}.c)
// ---------------------------------------------------------------------------

/// prefix_getpwuid(): with --prefix, fgetpwent() over the prefixed
/// passwd file; otherwise getpwuid() (NSS).
pub fn prefix_getpwuid(uid: u32, root: &Option<String>) -> Option<PasswdEntry> {
    if let Some(pp) = prefix_paths() {
        let p = under_root(root, &pp.passwd);
        return read_nss_passwd(&p).into_iter().find(|e| e.uid == uid);
    }
    nss_getpwuid(uid)
}

/// getgr_nam_gid()/prefix_getgr_nam_gid(): the string is a GID when it
/// is a fully-consumed strtoll fitting gid_t, else a group name lookup.
pub fn prefix_getgr_nam_gid(name: &str, root: &Option<String>) -> Option<GrpEntry> {
    if name.is_empty() {
        return None;
    }
    if let Some(gid) = get_gid(name) {
        return prefix_getgrgid(gid, root);
    }
    prefix_getgrnam(name, root)
}

/// find_new_uid() (libmisc/find_new_uid.c): mirror of find_new_gid()
/// over the passwd db. `pw_db` is the locked passwd commonio db
/// (pw_rewind/pw_next iterate its entries); `uid_exists` is
/// prefix_getpwuid().is_some(). uid_t is u32 — arithmetic wraps like C.
pub fn find_new_uid(
    sys_user: bool,
    preferred: Option<u32>,
    pw_db: &CommonioDb,
    uid_exists: &dyn Fn(u32) -> bool,
    login_defs: &Path,
    prog: &str,
    ctx: &mut Ctx,
) -> Option<u32> {
    // get_ranges()
    let (uid_min, uid_max, preferred_min): (u32, u32, u32) = if sys_user {
        let min_id = getdef_ulong("SYS_UID_MIN", login_defs, 101) as u32;
        let uid_def_max = (getdef_ulong("UID_MIN", login_defs, 1000) as u32).wrapping_sub(1);
        let max_id = getdef_ulong("SYS_UID_MAX", login_defs, uid_def_max as u64) as u32;
        if max_id < min_id {
            ctx.eprint(&format!(
                "{}: Invalid configuration: SYS_UID_MIN ({}), UID_MIN ({}), SYS_UID_MAX ({})\n",
                prog,
                min_id,
                getdef_ulong("UID_MIN", login_defs, 1000),
                max_id
            ));
            return None;
        }
        let min_id = if min_id == 0 { 1 } else { min_id };
        (min_id, max_id, 1u32)
    } else {
        let min_id = getdef_ulong("UID_MIN", login_defs, 1000) as u32;
        let max_id = getdef_ulong("UID_MAX", login_defs, 60000) as u32;
        if max_id < min_id {
            ctx.eprint(&format!(
                "{}: Invalid configuration: UID_MIN ({}), UID_MAX ({})\n",
                prog, min_id, max_id
            ));
            return None;
        }
        (min_id, max_id, min_id)
    };

    // check_uid(): 0 available, 1 EEXIST, 2 ERANGE. prefix_getpwuid
    // cannot produce other errnos, so the nospam diagnostics are
    // unreachable and omitted (same as find_new_gid).
    let in_use = |uid: u32, lo: u32, hi: u32, used_map: Option<&[bool]>| -> i32 {
        if uid < lo || uid > hi {
            return 2;
        }
        if let Some(m) = used_map {
            if m[uid as usize] {
                return 1;
            }
        }
        if uid_exists(uid) {
            return 1;
        }
        0
    };

    // preferred_uid path.
    if let Some(pu) = preferred {
        match in_use(pu, preferred_min, uid_max, None) {
            0 => {
                // pw_locate_uid(): not already queued in the db.
                let queued = pw_db
                    .entries
                    .iter()
                    .filter_map(|e| e.pw.as_ref())
                    .any(|p| p.uid == pu);
                if !queued {
                    return Some(pu);
                }
            }
            1 | 2 => {}
            _ => {
                ctx.eprint(&format!(
                    "{}: Encountered error attempting to use preferred UID: {}\n",
                    prog,
                    last_err()
                ));
                return None;
            }
        }
    }

    // pw_rewind/pw_next() scan: used-uid bitmap plus lowest/highest
    // candidate tracking (wrapping uid_t arithmetic like C).
    let mut used_uids = vec![false; uid_max as usize + 1];
    let mut highest_found = uid_min;
    let mut lowest_found = uid_max;
    for e in &pw_db.entries {
        let Some(p) = &e.pw else { continue };
        let uid = p.uid;
        if uid <= lowest_found && uid >= uid_min {
            lowest_found = uid.wrapping_sub(1);
        }
        if uid >= highest_found && uid <= uid_max {
            highest_found = uid.wrapping_add(1);
        }
        if uid >= uid_min && uid <= uid_max {
            used_uids[uid as usize] = true;
        }
    }

    if sys_user {
        if lowest_found < uid_min {
            lowest_found = uid_max;
        }
        let mut id = lowest_found;
        while id >= uid_min {
            if in_use(id, uid_min, uid_max, Some(&used_uids)) == 0 {
                return Some(id);
            }
            id = id.wrapping_sub(1);
        }
        if lowest_found != uid_max {
            let mut id = uid_max;
            while id >= uid_min {
                if in_use(id, uid_min, uid_max, Some(&used_uids)) == 0 {
                    return Some(id);
                }
                id = id.wrapping_sub(1);
            }
        }
    } else {
        if highest_found > uid_max {
            highest_found = uid_min;
        }
        let mut id = highest_found;
        while id <= uid_max {
            if in_use(id, uid_min, uid_max, Some(&used_uids)) == 0 {
                return Some(id);
            }
            id = id.wrapping_add(1);
        }
        if highest_found != uid_min {
            let mut id = uid_min;
            while id <= uid_max {
                if in_use(id, uid_min, uid_max, Some(&used_uids)) == 0 {
                    return Some(id);
                }
                id = id.wrapping_add(1);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// subordinateio range search/alloc — lib/subordinateio.c
// ---------------------------------------------------------------------------

/// subordinate_range_cmp ordering key: (start, count, owner). Entries
/// without a parsed range sort last (cmp returns 1 for NULL eptr).
fn sub_range_key(e: &DbEntry) -> Option<(u64, u64, &str)> {
    e.sub.as_ref().map(|r| (r.start, r.count, r.owner.as_str()))
}

/// commonio_sort(db, subordinate_range_cmp): stable sort of the non-NIS
/// prefix; unparseable entries go last. (C's qsort is unstable, but
/// equal keys are identical ranges so order is unobservable.)
pub fn sub_sort_ranges(db: &mut CommonioDb) {
    let end = db
        .entries
        .iter()
        .position(|e| e.nis())
        .unwrap_or(db.entries.len());
    if end <= 1 {
        return;
    }
    db.entries[..end].sort_by(|a, b| match (sub_range_key(a), sub_range_key(b)) {
        (None, None) => std::cmp::Ordering::Equal,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (Some(_), None) => std::cmp::Ordering::Less,
        (Some(x), Some(y)) => x.cmp(&y),
    });
}

/// find_range() (lib/subordinateio.c): first owner range containing
/// `val`, then — only when db->filename is literally "/etc/subuid" or
/// "/etc/subgid" — the owner-UID alias pass via getpwnam().
/// `getpwnam_uid` resolves a name to a uid (nss_getpwnam); `is_sub_db`
/// is the filename check result computed by the caller from db.filename.
fn sub_find_range(
    db: &CommonioDb,
    owner: &str,
    val: u64,
    is_sub_db: bool,
    getpwnam_uid: &dyn Fn(&str) -> Option<u32>,
) -> Option<SubRange> {
    // Exact owner scan: val within [start, start+count-1].
    for e in &db.entries {
        let Some(r) = &e.sub else { continue };
        if r.owner != owner {
            continue;
        }
        let first = r.start;
        let last = r.start.wrapping_add(r.count).wrapping_sub(1);
        if val >= first && val <= last {
            return Some(r.clone());
        }
    }

    if !is_sub_db {
        return None;
    }

    // UID-alias pass.
    let owner_uid = getpwnam_uid(owner)?;
    let owner_uid_string = owner_uid.to_string();
    for e in &db.entries {
        let Some(r) = &e.sub else { continue };
        let first = r.start;
        let last = r.start.wrapping_add(r.count).wrapping_sub(1);
        if val < first || val > last {
            continue;
        }
        if r.owner == owner_uid_string {
            return Some(r.clone());
        }
        if let Some(range_uid) = getpwnam_uid(&r.owner) {
            if range_uid == owner_uid {
                return Some(r.clone());
            }
        }
    }
    None
}

/// have_range() (lib/subordinateio.c): owner covers [start, start+count-1]
/// through a chain of find_range() hits.
pub fn have_sub_range(
    db: &CommonioDb,
    owner: &str,
    start: u64,
    count: u64,
    getpwnam_uid: &dyn Fn(&str) -> Option<u32>,
) -> bool {
    if count == 0 {
        return false;
    }
    let end = start.wrapping_add(count).wrapping_sub(1);
    let is_sub_db = db.filename == "/etc/subuid" || db.filename == "/etc/subgid";
    let mut cur = start;
    loop {
        let Some(range) = sub_find_range(db, owner, cur, is_sub_db, getpwnam_uid) else {
            return false;
        };
        let last = range.start.wrapping_add(range.count).wrapping_sub(1);
        if last >= end {
            return true;
        }
        cur = last.wrapping_add(1);
    }
}

/// add_range() (lib/subordinateio.c): 1 when the range is already
/// present, else commonio_append() at the end of the db.
pub fn sub_add_range(
    db: &mut CommonioDb,
    owner: &str,
    start: u64,
    count: u64,
    getpwnam_uid: &dyn Fn(&str) -> Option<u32>,
) -> bool {
    let range = SubRange {
        owner: owner.to_string(),
        start,
        count,
    };
    if have_sub_range(db, owner, start, count, getpwnam_uid) {
        return true;
    }
    // commonio_append(): push at end (not before NIS), mark changed.
    db.entries.push(DbEntry {
        line: None,
        pw: None,
        sp: None,
        gr: None,
        sg: None,
        sub: Some(range),
        changed: true,
    });
    db.changed = true;
    true
}

/// find_free_range() (lib/subordinateio.c): lowest `count`-sized hole
/// inside [min, max] after sorting the db. Returns None on ULONG_MAX.
pub fn find_free_range_sub(db: &mut CommonioDb, min: u64, max: u64, count: u64) -> Option<u64> {
    if count == 0 || max < min {
        return None;
    }
    sub_sort_ranges(db);

    let mut low = min;
    for e in &db.entries {
        let Some(r) = &e.sub else { continue };
        let first = r.start;
        let last = first.wrapping_add(r.count).wrapping_sub(1);
        // Find the top end of the hole before this range.
        let mut high = first;
        if high > max.wrapping_add(1) {
            high = max.wrapping_add(1);
        }
        if high > low && high.wrapping_sub(low) >= count {
            return Some(low);
        }
        // Compute the low end of the next hole.
        if low < last.wrapping_add(1) {
            low = last.wrapping_add(1);
        }
        if low > max {
            return None;
        }
    }
    if max.wrapping_sub(low).wrapping_add(1) >= count {
        return Some(low);
    }
    None // ULONG_MAX
}

/// find_new_sub_uids()/find_new_sub_gids() (libmisc): validate the
/// SUB_{UID,GID}_{MIN,MAX,COUNT} triple then find_free_range on `db`.
/// Returns (start, count) or None after printing the C diagnostics.
pub fn find_new_sub_ids(
    db: &mut CommonioDb,
    is_uid: bool,
    login_defs: &Path,
    prog: &str,
    ctx: &mut Ctx,
) -> Option<(u64, u64)> {
    let (pfx, kind) = if is_uid {
        ("SUB_UID", "UID")
    } else {
        ("SUB_GID", "GID")
    };
    let min = getdef_ulong(&format!("{}_MIN", pfx), login_defs, 100000);
    let max = getdef_ulong(&format!("{}_MAX", pfx), login_defs, 600100000);
    let count = getdef_ulong(&format!("{}_COUNT", pfx), login_defs, 65536);
    if min > max || count >= max || min.wrapping_add(count).wrapping_sub(1) > max {
        ctx.eprint(&format!(
            "{}: Invalid configuration: {}_MIN ({}), {}_MAX ({}), {}_COUNT ({})\n",
            prog, pfx, min, pfx, max, pfx, count
        ));
        return None;
    }
    match find_free_range_sub(db, min, max, count) {
        Some(start) => Some((start, count)),
        None => {
            ctx.eprint(&format!(
                "{}: Can't get unique subordinate {} range\n",
                prog, kind
            ));
            None
        }
    }
}

// ---------------------------------------------------------------------------
// copydir — libmisc/copydir.c (useradd's skel copy; Debian builds
// --without-acl --without-attr, and SELinux calls are no-ops when
// disabled, so only the plain copy paths are ported)
// ---------------------------------------------------------------------------

/// (uid_t)-1 / (gid_t)-1 sentinels used by copy_tree().
pub const COPY_OWNER_KEEP: u32 = u32::MAX;

struct CopyLink {
    dev: u64,
    ino: u64,
    count: u64,
    name: String,
}

struct CopyCtx {
    prog: String,
    src_orig: String,
    dst_orig: String,
    links: Vec<CopyLink>,
    old_uid: u32,
    new_uid: u32,
    old_gid: u32,
    new_gid: u32,
}

/// copy_tree() entry point. old/new uid/gid use COPY_OWNER_KEEP (-1)
/// semantics. Returns 0 on success, -1 on the first error (callers of
/// useradd ignore the result, matching C).
pub fn copy_tree(
    src_root: &str,
    dst_root: &str,
    copy_root: bool,
    old_uid: u32,
    new_uid: u32,
    old_gid: u32,
    new_gid: u32,
) -> i32 {
    let mut cx = CopyCtx {
        prog: "useradd".into(),
        src_orig: String::new(),
        dst_orig: String::new(),
        links: Vec::new(),
        old_uid,
        new_uid,
        old_gid,
        new_gid,
    };
    copy_tree_impl(src_root, dst_root, copy_root, &mut cx)
}

fn copy_tree_impl(src: &str, dst: &str, copy_root: bool, cx: &mut CopyCtx) -> i32 {
    if copy_root {
        // fstatat(dst)==0 || errno != ENOENT → -1; only a clean ENOENT
        // lets the copy proceed.
        match fs::symlink_metadata(dst) {
            Ok(_) => return -1,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return -1,
        }
        let Ok(md) = fs::symlink_metadata(src) else {
            return -1;
        };
        if !md.file_type().is_dir() {
            // "%s: %s is not a directory" goes to the log fd (stderr).
            eprintln!("{}: {} is not a directory", cx.prog, src);
            return -1;
        }
        return copy_entry(src, dst, cx);
    }

    // Both directories must exist and be real directories.
    let Ok(smd) = fs::symlink_metadata(src) else {
        return -1;
    };
    if !smd.file_type().is_dir() {
        return -1;
    }
    let Ok(dmd) = fs::symlink_metadata(dst) else {
        return -1;
    };
    if !dmd.file_type().is_dir() {
        return -1;
    }

    if cx.src_orig.is_empty() {
        cx.src_orig = src.to_string();
        cx.dst_orig = dst.to_string();
    }

    let rd = match fs::read_dir(src) {
        Ok(r) => r,
        Err(_) => return -1,
    };
    for ent in rd {
        let Ok(ent) = ent else { return -1 };
        let name = ent.file_name();
        let Some(name) = name.to_str() else { continue };
        if name == "." || name == ".." {
            continue;
        }
        let sname = format!("{}/{}", src, name);
        let dname = format!("{}/{}", dst, name);
        if copy_entry(&sname, &dname, cx) != 0 {
            return -1;
        }
    }
    0
}

fn copy_entry(src: &str, dst: &str, cx: &mut CopyCtx) -> i32 {
    use std::os::unix::fs::MetadataExt;
    let Ok(md) = fs::symlink_metadata(src) else {
        // If we cannot stat the file, do not care.
        return 0;
    };
    let mode = md.mode();
    let mt = (md.atime(), md.atime_nsec(), md.mtime(), md.mtime_nsec());
    let fmt = mode & 0o170000;
    if fmt == 0o040000 {
        copy_dir(src, dst, &md, mt, cx)
    } else if fmt == 0o120000 {
        copy_symlink(src, dst, &md, mt, cx)
    } else if let Some(lp_idx) = check_link(src, &md, cx) {
        copy_hardlink(dst, cx, lp_idx)
    } else if fmt != 0o100000 {
        copy_special(src, dst, &md, mt, cx)
    } else {
        copy_file(src, dst, &md, mt, cx)
    }
}

/// chown_if_needed()/fchown_if_needed() shared tail: compute the
/// (uid, gid) pair then perform the chown. `st` is the lstat of src.
fn chown_targets(md: &fs::Metadata, cx: &CopyCtx) -> (u32, u32) {
    use std::os::unix::fs::MetadataExt;
    let mut tmpuid = if cx.old_uid == COPY_OWNER_KEEP || md.uid() == cx.old_uid {
        cx.new_uid
    } else {
        COPY_OWNER_KEEP
    };
    if tmpuid == COPY_OWNER_KEEP {
        tmpuid = md.uid();
    }
    let mut tmpgid = if cx.old_gid == COPY_OWNER_KEEP || md.gid() == cx.old_gid {
        cx.new_gid
    } else {
        COPY_OWNER_KEEP
    };
    if tmpgid == COPY_OWNER_KEEP {
        tmpgid = md.gid();
    }
    (tmpuid, tmpgid)
}

fn chownat_path(path: &str, uid: u32, gid: u32) -> bool {
    use rustix::fs::{chownat, AtFlags, CWD};
    use rustix::process::{Gid, Uid};
    chownat(
        CWD,
        path,
        Some(Uid::from_raw(uid)),
        Some(Gid::from_raw(gid)),
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .is_ok()
}

fn chownat_if_needed(dst: &str, md: &fs::Metadata, cx: &CopyCtx) -> i32 {
    let (u, g) = chown_targets(md, cx);
    if chownat_path(dst, u, g) {
        0
    } else {
        -1
    }
}

fn chmod_path(path: &str, mode: u32) -> bool {
    use rustix::fs::{chmodat, AtFlags, Mode, CWD};
    chmodat(
        CWD,
        path,
        Mode::from_raw_mode(mode),
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .is_ok()
}

fn utime_path_full(path: &str, mt: (i64, i64, i64, i64)) -> bool {
    use rustix::fs::{utimensat, AtFlags, Timespec, Timestamps, CWD};
    let ts = Timestamps {
        last_access: Timespec {
            tv_sec: mt.0,
            tv_nsec: mt.1,
        },
        last_modification: Timespec {
            tv_sec: mt.2,
            tv_nsec: mt.3,
        },
    };
    utimensat(CWD, path, &ts, AtFlags::SYMLINK_NOFOLLOW).is_ok()
}

fn copy_dir(
    src: &str,
    dst: &str,
    md: &fs::Metadata,
    mt: (i64, i64, i64, i64),
    cx: &mut CopyCtx,
) -> i32 {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    // mkdirat(dst_dir, name, 0700)
    if fs::DirBuilder::new().mode(0o700).create(dst).is_err() {
        return -1;
    }
    if chownat_if_needed(dst, md, cx) != 0 {
        return -1;
    }
    use std::os::unix::fs::MetadataExt;
    if fs::set_permissions(dst, fs::Permissions::from_mode(md.mode() & 0o7777)).is_err() {
        return -1;
    }
    if copy_tree_impl(src, dst, false, cx) != 0 {
        return -1;
    }
    if !utime_path_full(dst, mt) {
        return -1;
    }
    0
}

fn copy_symlink(
    src: &str,
    dst: &str,
    md: &fs::Metadata,
    mt: (i64, i64, i64, i64),
    cx: &mut CopyCtx,
) -> i32 {
    let Ok(oldlink) = fs::read_link(src) else {
        return -1;
    };
    let oldlink = oldlink.to_string_lossy().into_owned();
    // Links pointing inside src_orig are rewritten to dst_orig
    // (strncmp prefix match, like C).
    let newlink = if oldlink.starts_with(&cx.src_orig) {
        format!("{}{}", cx.dst_orig, &oldlink[cx.src_orig.len()..])
    } else {
        oldlink
    };
    if std::os::unix::fs::symlink(&newlink, dst).is_err() {
        return -1;
    }
    if chownat_if_needed(dst, md, cx) != 0 {
        return -1;
    }
    if !utime_path_full(dst, mt) {
        return -1;
    }
    0
}

fn check_link(src: &str, md: &fs::Metadata, cx: &mut CopyCtx) -> Option<usize> {
    use std::os::unix::fs::MetadataExt;
    let (dev, ino, nlink) = (md.dev(), md.ino(), md.nlink());
    for (i, lp) in cx.links.iter().enumerate() {
        if lp.dev == dev && lp.ino == ino {
            return Some(i);
        }
    }
    if nlink == 1 {
        return None;
    }
    // ln_name = dst_orig + (src - src_orig)
    let suffix = src.strip_prefix(&cx.src_orig).unwrap_or("");
    cx.links.push(CopyLink {
        dev,
        ino,
        count: nlink,
        name: format!("{}{}", cx.dst_orig, suffix),
    });
    None
}

fn copy_hardlink(dst: &str, cx: &mut CopyCtx, lp_idx: usize) -> i32 {
    let name = cx.links[lp_idx].name.clone();
    if fs::hard_link(&name, dst).is_err() {
        return -1;
    }
    // If the file could be unlinked, decrement the links counter,
    // and forget about this link if it was the last reference.
    cx.links[lp_idx].count -= 1;
    if cx.links[lp_idx].count == 0 {
        cx.links.remove(lp_idx);
    }
    0
}

fn copy_special(
    _src: &str,
    dst: &str,
    md: &fs::Metadata,
    mt: (i64, i64, i64, i64),
    cx: &mut CopyCtx,
) -> i32 {
    use rustix::fs::{mknodat, FileType, Mode, CWD};
    use std::os::unix::fs::MetadataExt;
    let ftype = FileType::from_raw_mode(md.mode());
    let mode = Mode::from_raw_mode(md.mode() & !0o7777);
    let dev = md.rdev();
    if mknodat(CWD, dst, ftype, mode, dev).is_err() {
        return -1;
    }
    if chownat_if_needed(dst, md, cx) != 0 {
        return -1;
    }
    if !chmod_path(dst, md.mode() & 0o7777) {
        return -1;
    }
    if !utime_path_full(dst, mt) {
        return -1;
    }
    0
}

fn fchown_if_needed_file(f: &std::fs::File, md: &fs::Metadata, cx: &CopyCtx) -> i32 {
    let (u, g) = chown_targets(md, cx);
    use rustix::fs::fchown;
    use rustix::process::{Gid, Uid};
    if fchown(f, Some(Uid::from_raw(u)), Some(Gid::from_raw(g))).is_ok() {
        0
    } else {
        -1
    }
}

fn copy_file(
    src: &str,
    dst: &str,
    md: &fs::Metadata,
    mt: (i64, i64, i64, i64),
    cx: &mut CopyCtx,
) -> i32 {
    use std::io::{Read, Write};
    use std::os::unix::fs::OpenOptionsExt;
    // src: O_RDONLY|O_NOFOLLOW|O_CLOEXEC
    const O_NOFOLLOW: i32 = 0o400000;
    let ifd = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(src)
    {
        Ok(f) => f,
        Err(_) => return -1,
    };
    // dst: O_WRONLY|O_CREAT|O_EXCL|O_TRUNC|O_NOFOLLOW|O_CLOEXEC, 0600
    let ofd = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .truncate(true)
        .custom_flags(O_NOFOLLOW)
        .mode(0o600)
        .open(dst)
    {
        Ok(f) => f,
        Err(_) => return -1,
    };
    if fchown_if_needed_file(&ofd, md, cx) != 0 {
        return -1;
    }
    use rustix::fs::fchmod;
    use rustix::fs::Mode as RMode;
    use std::os::unix::fs::MetadataExt;
    if fchmod(&ofd, RMode::from_raw_mode(md.mode() & 0o7777)).is_err() {
        return -1;
    }
    let mut r = ifd;
    let mut w = ofd;
    let mut buf = [0u8; 8192];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if w.write_all(&buf[..n]).is_err() {
                    return -1;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return -1,
        }
    }
    drop(r);
    if w.sync_all().is_err() {
        // close(ofd) failure path: C checks close() result.
        return -1;
    }
    drop(w);
    if !utime_path_full(dst, mt) {
        return -1;
    }
    0
}

/// btrfs_create_subvolume(): `btrfs subvolume create <path>`.
/// Returns the raw wait-status truthiness like btrfs_remove_subvolume.
pub fn btrfs_create_subvolume(path: &str, ctx: &mut Ctx) -> i32 {
    let Some(cmd) = btrfs_cmd() else {
        return 1;
    };
    let Ok(md) = fs::metadata(cmd) else { return 1 };
    use std::os::unix::fs::PermissionsExt;
    if md.permissions().mode() & 0o111 == 0 {
        return 1;
    }
    match run_command(cmd, &["btrfs", "subvolume", "create", path], ctx) {
        Some(0) => 0,
        _ => 1,
    }
}
