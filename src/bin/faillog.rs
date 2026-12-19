//! faillog — faithful port of shadow's faillog(8) (faillog.c).
//!
//! Reads/writes /var/log/faillog (struct faillog records indexed by uid).
//! -a includes non-existent users on write ops; -r reset, -m set max,
//! -l set locktime, -t time filter, -u user/range, -R chroot.

use shadow_utils::{
    getpwnam, getrange, process_root_flag, read_passwd, scan_opts, strftime_chrooted, under_root,
    Ctx, OptSpec, PasswdEntry, DAY, E_BAD_ARG, E_NOPERM, E_SUCCESS, E_USAGE,
};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

const FAILLOG_FILE: &str = "/var/log/faillog";

#[derive(Default, Clone, Copy)]
struct FaillogRec {
    fail_cnt: i16,
    fail_max: i16,
    fail_line: [u8; 12],
    fail_time: i64,
    fail_locktime: i64,
}

impl FaillogRec {
    fn decode(b: &[u8]) -> Self {
        FaillogRec {
            fail_cnt: i16::from_le_bytes([b[0], b[1]]),
            fail_max: i16::from_le_bytes([b[2], b[3]]),
            fail_line: b[4..16].try_into().unwrap(),
            fail_time: i64::from_le_bytes(b[16..24].try_into().unwrap()),
            fail_locktime: i64::from_le_bytes(b[24..32].try_into().unwrap()),
        }
    }
    fn encode(&self) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[0..2].copy_from_slice(&self.fail_cnt.to_le_bytes());
        b[2..4].copy_from_slice(&self.fail_max.to_le_bytes());
        b[4..16].copy_from_slice(&self.fail_line);
        b[16..24].copy_from_slice(&self.fail_time.to_le_bytes());
        b[24..32].copy_from_slice(&self.fail_locktime.to_le_bytes());
        b
    }
    /// fail_line as a C string: bytes until NUL, bounded by the field —
    /// real printf would read past into fail_time if unterminated; that
    /// edge is not replicated (documented approximation).
    fn line_str(&self) -> &[u8] {
        let end = self
            .fail_line
            .iter()
            .position(|&x| x == 0)
            .unwrap_or(self.fail_line.len());
        &self.fail_line[..end]
    }
}

const SPECS: &[OptSpec] = &[
    OptSpec {
        short: 'a',
        long: "all",
        has_arg: 0,
    },
    OptSpec {
        short: 'h',
        long: "help",
        has_arg: 0,
    },
    OptSpec {
        short: 'l',
        long: "lock-secs",
        has_arg: 1,
    },
    OptSpec {
        short: 'm',
        long: "maximum",
        has_arg: 1,
    },
    OptSpec {
        short: 'r',
        long: "reset",
        has_arg: 0,
    },
    OptSpec {
        short: 'R',
        long: "root",
        has_arg: 1,
    },
    OptSpec {
        short: 't',
        long: "time",
        has_arg: 1,
    },
    OptSpec {
        short: 'u',
        long: "user",
        has_arg: 1,
    },
];

struct State {
    aflg: bool,
    tflg: bool,
    lflg: bool,
    mflg: bool,
    rflg: bool,
    uflg: bool,
    has_umin: bool,
    has_umax: bool,
    umin: u64,
    umax: u64,
    seconds: i64,
    fail_locktime: i64,
    fail_max: i16,
    errors: bool,
}

fn usage(ctx: &mut Ctx, status: i32) -> ! {
    let text = format!(
        "Usage: {} [options]\n\nOptions:\n  -a, --all                     display faillog records for all users\n  -h, --help                    display this help message and exit\n  -l, --lock-secs SEC           after failed login lock account for SEC seconds\n  -m, --maximum MAX             set maximum failed login counters to MAX\n  -r, --reset                   reset the counters of login failures\n  -R, --root CHROOT_DIR         directory to chroot into\n  -t, --time DAYS               display faillog records more recent than DAYS\n  -u, --user LOGIN/RANGE        display faillog record or maintains failure\n                                counters and limits (if used with -r, -m,\n                                or -l) only for the specified LOGIN(s)\n\n",
        ctx.prog
    );
    if status != E_SUCCESS {
        ctx.eprint(&text);
    } else {
        ctx.print(&text);
    }
    let _ = ctx.flush();
    std::process::exit(status);
}

fn main() -> std::process::ExitCode {
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let argv0 = argv.first().cloned().unwrap_or_else(|| "faillog".into());
    let mut ctx = Ctx::new(&argv0);
    let prog = ctx.prog.clone();

    // process_root_flag runs before getopt and scans raw argv.
    let mut errbuf: Vec<u8> = Vec::new();
    let root = match process_root_flag("-R", &argv, &prog, &mut errbuf) {
        Ok(r) => r,
        Err(code) => {
            std::io::stderr().write_all(&errbuf).ok();
            return std::process::ExitCode::from(code as u8);
        }
    };

    let scan = scan_opts(&argv[1..], SPECS, &argv0);
    let mut st = State {
        aflg: false,
        tflg: false,
        lflg: false,
        mflg: false,
        rflg: false,
        uflg: false,
        has_umin: false,
        has_umax: false,
        umin: 0,
        umax: 0,
        seconds: 0,
        fail_locktime: 0,
        fail_max: 0,
        errors: false,
    };
    let mut bad = false;
    for (c, arg) in &scan.opts {
        match *c {
            'a' => st.aflg = true,
            'h' => usage(&mut ctx, E_SUCCESS),
            'l' => {
                let a = arg.clone().unwrap_or_default();
                match shadow_utils::getlong(&a) {
                    Some(v) => {
                        st.fail_locktime = v;
                        st.lflg = true;
                    }
                    None => {
                        ctx.eprint(&format!("{}: invalid numeric argument '{}'\n", prog, a));
                        let _ = ctx.flush();
                        std::process::exit(E_BAD_ARG);
                    }
                }
            }
            'm' => {
                let a = arg.clone().unwrap_or_default();
                let ok = match shadow_utils::getlong(&a) {
                    Some(v) => {
                        // (long)(short)v == v check
                        let sv = v as i16 as i64;
                        if sv == v {
                            st.fail_max = v as i16;
                            st.mflg = true;
                            true
                        } else {
                            false
                        }
                    }
                    None => false,
                };
                if !ok {
                    ctx.eprint(&format!("{}: invalid numeric argument '{}'\n", prog, a));
                    let _ = ctx.flush();
                    std::process::exit(E_BAD_ARG);
                }
            }
            'r' => st.rflg = true,
            'R' => {} // no-op, handled in process_root_flag
            't' => {
                let a = arg.clone().unwrap_or_default();
                match shadow_utils::getlong(&a) {
                    Some(v) => {
                        st.seconds = v.saturating_mul(DAY);
                        st.tflg = true;
                    }
                    None => {
                        ctx.eprint(&format!("{}: invalid numeric argument '{}'\n", prog, a));
                        let _ = ctx.flush();
                        std::process::exit(E_BAD_ARG);
                    }
                }
            }
            'u' => {
                let a = arg.clone().unwrap_or_default();
                let passwd_path = under_root(&root, "/etc/passwd");
                st.uflg = true;
                if let Some(pw) = getpwnam(&passwd_path, &a) {
                    st.umin = pw.uid as u64;
                    st.has_umin = true;
                    st.umax = st.umin;
                    st.has_umax = true;
                } else {
                    match getrange(&a) {
                        Some(r) => {
                            st.umin = r.umin;
                            st.has_umin = r.has_umin;
                            st.umax = r.umax;
                            st.has_umax = r.has_umax;
                        }
                        None => {
                            ctx.eprint(&format!("{}: Unknown user or range: {}\n", prog, a));
                            let _ = ctx.flush();
                            std::process::exit(E_BAD_ARG);
                        }
                    }
                }
            }
            _ => bad = true,
        }
    }
    if bad {
        usage(&mut ctx, E_USAGE);
    }
    if !scan.operands.is_empty() {
        ctx.eprint(&format!(
            "{}: unexpected argument: {}\n",
            prog, scan.operands[0]
        ));
        usage(&mut ctx, 1); // EXIT_FAILURE
    }
    if st.tflg && (st.lflg || st.mflg || st.rflg) {
        usage(&mut ctx, E_USAGE);
    }

    let faillog_path = under_root(&root, FAILLOG_FILE);
    let write_mode = st.lflg || st.mflg || st.rflg;
    let mut file = match OpenOptions::new()
        .read(true)
        .write(write_mode)
        .open(&faillog_path)
    {
        Ok(f) => f,
        Err(e) => {
            ctx.eprint(&format!(
                "{}: Cannot open {}: {}\n",
                prog,
                FAILLOG_FILE,
                errno_str(&e)
            ));
            let _ = ctx.flush();
            std::process::exit(E_NOPERM);
        }
    };
    let st_size = file.metadata().map(|m| m.len()).unwrap_or(0);

    let passwd_path = under_root(&root, "/etc/passwd");
    let users: Vec<PasswdEntry> = read_passwd(&passwd_path);

    if st.lflg {
        set_locktime(
            &mut file,
            st_size,
            &st,
            &users,
            st.fail_locktime,
            &prog,
            &mut ctx,
        );
    }
    if st.mflg {
        setmax(
            &mut file,
            st_size,
            &st,
            &users,
            st.fail_max,
            &prog,
            &mut ctx,
        );
    }
    if st.rflg {
        reset(&mut file, st_size, &st, &users, &prog, &mut ctx);
    }
    if !(st.lflg || st.mflg || st.rflg) {
        print_records(&file, st_size, &st, &users, &prog, &mut ctx, root.is_some());
    }

    if write_mode {
        let _ = file.flush();
        let _ = file.sync_all();
        if file.metadata().is_err() {
            ctx.eprint(&format!(
                "{}: Failed to write {}: {}\n",
                prog,
                FAILLOG_FILE,
                errno_str(&std::io::Error::last_os_error())
            ));
            st.errors = true;
        }
    }
    drop(file);
    let _ = ctx.flush();
    std::process::ExitCode::from(if st.errors { E_NOPERM } else { E_SUCCESS } as u8)
}

fn errno_str(e: &std::io::Error) -> String {
    shadow_utils::io_err_text(e)
}

fn read_rec(file: &File, size: u64, uid: u64) -> Result<FaillogRec, ()> {
    let offset = uid * 32;
    if offset + 32 <= size {
        let mut buf = [0u8; 32];
        let mut f = file;
        f.seek(SeekFrom::Start(offset)).map_err(|_| ())?;
        f.read_exact(&mut buf).map_err(|_| ())?;
        Ok(FaillogRec::decode(&buf))
    } else {
        Ok(FaillogRec::default())
    }
}

fn write_rec(file: &mut File, uid: u64, rec: &FaillogRec) -> bool {
    file.seek(SeekFrom::Start(uid * 32)).is_ok() && file.write_all(&rec.encode()).is_ok()
}

fn print_records(
    file: &File,
    size: u64,
    st: &State,
    users: &[PasswdEntry],
    prog: &str,
    ctx: &mut Ctx,
    chrooted: bool,
) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut once = false;

    let mut print_one = |pw: &PasswdEntry, force: bool, once: &mut bool| {
        let rec = match read_rec(file, size, pw.uid as u64) {
            Ok(r) => r,
            Err(()) => {
                ctx.eprint(&format!(
                    "{}: Failed to get the entry for UID {}\n",
                    prog, pw.uid
                ));
                return;
            }
        };
        if !force && rec.fail_time == 0 {
            return;
        }
        if st.tflg && now - rec.fail_time > st.seconds {
            return;
        }
        if !*once {
            ctx.print("Login       Failures Maximum Latest                   On\n\n");
            *once = true;
        }
        let ptime = strftime_chrooted(rec.fail_time, "%D %H:%M:%S %z", chrooted);
        if ptime.is_empty() {
            ctx.eprint("Cannot read time from faillog.\n");
            return;
        }
        let mut line = Vec::new();
        line.extend_from_slice(&shadow_utils::fmt_sleft(pw.name.as_bytes(), 9, None));
        line.extend_from_slice(b"   ");
        line.extend_from_slice(format!("{:>5}", rec.fail_cnt).as_bytes());
        line.extend_from_slice(b"    ");
        line.extend_from_slice(format!("{:>5}", rec.fail_max).as_bytes());
        line.extend_from_slice(b"   ");
        line.extend_from_slice(ptime.as_bytes());
        line.extend_from_slice(b"  ");
        line.extend_from_slice(rec.line_str());
        if rec.fail_locktime != 0 {
            if rec.fail_time + rec.fail_locktime > now && rec.fail_cnt != 0 {
                line.extend_from_slice(
                    format!(" [{}s left]", rec.fail_time + rec.fail_locktime - now).as_bytes(),
                );
            } else {
                line.extend_from_slice(format!(" [{}s lock]", rec.fail_locktime).as_bytes());
            }
        }
        line.push(b'\n');
        ctx.print_bytes(&line);
    };

    if st.uflg && st.has_umin && st.has_umax && st.umin == st.umax {
        if let Some(pw) = users.iter().find(|p| p.uid as u64 == st.umin) {
            print_one(pw, true, &mut once);
        }
    } else {
        for pw in users {
            if st.uflg
                && ((st.has_umin && (pw.uid as u64) < st.umin)
                    || (st.has_umax && (pw.uid as u64) > st.umax))
            {
                continue;
            }
            print_one(pw, st.aflg, &mut once);
        }
    }
}

fn reset_one(file: &mut File, size: u64, uid: u64, prog: &str, ctx: &mut Ctx) -> bool {
    let rec = match read_rec(file, size, uid) {
        Ok(r) => r,
        Err(()) => {
            ctx.eprint(&format!(
                "{}: Failed to get the entry for UID {}\n",
                prog, uid
            ));
            return true;
        }
    };
    if rec.fail_cnt == 0 {
        return false;
    }
    let mut rec = rec;
    rec.fail_cnt = 0;
    if !write_rec(file, uid, &rec) {
        ctx.eprint(&format!(
            "{}: Failed to reset fail count for UID {}\n",
            prog, uid
        ));
        return true;
    }
    let _ = file.flush();
    false
}

fn uidmax_for_write(size: u64, st: &State) -> u64 {
    let mut uidmax = size / 32;
    if uidmax > 1 {
        uidmax -= 1;
    }
    if st.has_umax && st.umax < uidmax {
        uidmax = st.umax;
    }
    uidmax
}

fn reset(file: &mut File, size: u64, st: &State, users: &[PasswdEntry], prog: &str, ctx: &mut Ctx) {
    let mut errors = false;
    if st.uflg && st.has_umin && st.has_umax && st.umin == st.umax {
        if reset_one(file, size, st.umin, prog, ctx) {
            errors = true;
        }
    } else if st.aflg {
        let uidmax = uidmax_for_write(size, st);
        let mut uid = if st.has_umin { st.umin } else { 0 };
        while uid <= uidmax {
            if reset_one(file, size, uid, prog, ctx) {
                errors = true;
            }
            uid += 1;
        }
    } else {
        let uidmax = size / 32;
        let uidmax = if uidmax > 1 { uidmax - 1 } else { uidmax };
        for pw in users {
            if st.uflg && ((st.has_umin && (pw.uid as u64) < st.umin) || (pw.uid as u64) > uidmax) {
                continue;
            }
            if reset_one(file, size, pw.uid as u64, prog, ctx) {
                errors = true;
            }
        }
    }
    let _ = errors;
}

fn setmax_one(file: &mut File, size: u64, uid: u64, max: i16, prog: &str, ctx: &mut Ctx) -> bool {
    let rec = match read_rec(file, size, uid) {
        Ok(r) => r,
        Err(()) => {
            ctx.eprint(&format!(
                "{}: Failed to get the entry for UID {}\n",
                prog, uid
            ));
            return true;
        }
    };
    if max == rec.fail_max {
        return false;
    }
    let mut rec = rec;
    rec.fail_max = max;
    if !write_rec(file, uid, &rec) {
        ctx.eprint(&format!("{}: Failed to set max for UID {}\n", prog, uid));
        return true;
    }
    let _ = file.flush();
    false
}

fn setmax(
    file: &mut File,
    size: u64,
    st: &State,
    users: &[PasswdEntry],
    max: i16,
    prog: &str,
    ctx: &mut Ctx,
) {
    if st.uflg && st.has_umin && st.has_umax && st.umin == st.umax {
        let _ = setmax_one(file, size, st.umin, max, prog, ctx);
    } else if st.aflg {
        let uidmax = uidmax_for_write(size, st);
        let mut uid = if st.has_umin { st.umin } else { 0 };
        while uid <= uidmax {
            let _ = setmax_one(file, size, uid, max, prog, ctx);
            uid += 1;
        }
    } else {
        for pw in users {
            if st.uflg
                && ((st.has_umin && (pw.uid as u64) < st.umin)
                    || (st.has_umax && (pw.uid as u64) > st.umax))
            {
                continue;
            }
            let _ = setmax_one(file, size, pw.uid as u64, max, prog, ctx);
        }
    }
}

fn set_locktime_one(
    file: &mut File,
    size: u64,
    uid: u64,
    locktime: i64,
    prog: &str,
    ctx: &mut Ctx,
) -> bool {
    let rec = match read_rec(file, size, uid) {
        Ok(r) => r,
        Err(()) => {
            ctx.eprint(&format!(
                "{}: Failed to get the entry for UID {}\n",
                prog, uid
            ));
            return true;
        }
    };
    if locktime == rec.fail_locktime {
        return false;
    }
    let mut rec = rec;
    rec.fail_locktime = locktime;
    if !write_rec(file, uid, &rec) {
        ctx.eprint(&format!(
            "{}: Failed to set locktime for UID {}\n",
            prog, uid
        ));
        return true;
    }
    let _ = file.flush();
    false
}

fn set_locktime(
    file: &mut File,
    size: u64,
    st: &State,
    users: &[PasswdEntry],
    locktime: i64,
    prog: &str,
    ctx: &mut Ctx,
) {
    if st.uflg && st.has_umin && st.has_umax && st.umin == st.umax {
        let _ = set_locktime_one(file, size, st.umin, locktime, prog, ctx);
    } else if st.aflg {
        let uidmax = uidmax_for_write(size, st);
        let mut uid = if st.has_umin { st.umin } else { 0 };
        while uid <= uidmax {
            let _ = set_locktime_one(file, size, uid, locktime, prog, ctx);
            uid += 1;
        }
    } else {
        for pw in users {
            if st.uflg
                && ((st.has_umin && (pw.uid as u64) < st.umin)
                    || (st.has_umax && (pw.uid as u64) > st.umax))
            {
                continue;
            }
            let _ = set_locktime_one(file, size, pw.uid as u64, locktime, prog, ctx);
        }
    }
}
