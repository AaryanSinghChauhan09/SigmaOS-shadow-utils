//! lastlog — faithful port of shadow's lastlog(8) (lastlog.c).
//!
//! Reads/writes /var/log/lastlog (struct lastlog records indexed by uid).
//! -b before, -t time, -u user/range, -C clear, -S set, -R chroot.

use shadow_utils::{
    getdef_ulong, getpwnam, getrange, process_root_flag, read_passwd, scan_opts, strftime_chrooted,
    under_root, Ctx, OptSpec, PasswdEntry, DAY,
};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

const LASTLOG_FILE: &str = "/var/log/lastlog";
const LL_SIZE: usize = 292; // int32 ll_time + char[32] ll_line + char[256] ll_host (Debian time64-compat layout)

#[derive(Clone)]
struct LastlogRec {
    ll_time: i32,
    ll_line: [u8; 32],
    ll_host: [u8; 256],
}

impl Default for LastlogRec {
    fn default() -> Self {
        Self {
            ll_time: 0,
            ll_line: [0; 32],
            ll_host: [0; 256],
        }
    }
}

impl LastlogRec {
    fn decode(b: &[u8]) -> Self {
        LastlogRec {
            ll_time: i32::from_le_bytes(b[0..4].try_into().unwrap()),
            ll_line: b[4..36].try_into().unwrap(),
            ll_host: b[36..292].try_into().unwrap(),
        }
    }
    fn encode(&self) -> [u8; LL_SIZE] {
        let mut b = [0u8; LL_SIZE];
        b[0..4].copy_from_slice(&self.ll_time.to_le_bytes());
        b[4..36].copy_from_slice(&self.ll_line);
        b[36..292].copy_from_slice(&self.ll_host);
        b
    }
    fn line_str(&self) -> &[u8] {
        let end = self.ll_line.iter().position(|&x| x == 0).unwrap_or(32);
        &self.ll_line[..end]
    }
    fn host_str(&self) -> &[u8] {
        let end = self.ll_host.iter().position(|&x| x == 0).unwrap_or(256);
        &self.ll_host[..end]
    }
}

const SPECS: &[OptSpec] = &[
    OptSpec {
        short: 'b',
        long: "before",
        has_arg: 1,
    },
    OptSpec {
        short: 'C',
        long: "clear",
        has_arg: 0,
    },
    OptSpec {
        short: 'h',
        long: "help",
        has_arg: 0,
    },
    OptSpec {
        short: 'R',
        long: "root",
        has_arg: 1,
    },
    OptSpec {
        short: 'S',
        long: "set",
        has_arg: 0,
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
    uflg: bool,
    tflg: bool,
    bflg: bool,
    cflg: bool,
    sflg: bool,
    has_umin: bool,
    has_umax: bool,
    umin: u64,
    umax: u64,
    seconds: i64,
    inverse_seconds: i64,
}

fn usage(ctx: &mut Ctx, status: i32) -> ! {
    let text = format!(
        "Usage: {} [options]\n\nOptions:\n  -b, --before DAYS             print only lastlog records older than DAYS\n  -C, --clear                   clear lastlog record of an user (usable only with -u)\n  -h, --help                    display this help message and exit\n  -R, --root CHROOT_DIR         directory to chroot into\n  -S, --set                     set lastlog record to current time (usable only with -u)\n  -t, --time DAYS               print only lastlog records more recent than DAYS\n  -u, --user LOGIN              print lastlog record of the specified LOGIN\n\n",
        ctx.prog
    );
    if status == 0 {
        ctx.print(&text);
    } else {
        ctx.eprint(&text);
    }
    let _ = ctx.flush();
    std::process::exit(status);
}

fn main() -> std::process::ExitCode {
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let argv0 = argv.first().cloned().unwrap_or_else(|| "lastlog".into());
    let mut ctx = Ctx::new(&argv0);
    let prog = ctx.prog.clone();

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
        uflg: false,
        tflg: false,
        bflg: false,
        cflg: false,
        sflg: false,
        has_umin: false,
        has_umax: false,
        umin: 0,
        umax: 0,
        seconds: 0,
        inverse_seconds: 0,
    };
    let mut bad = false;
    for (c, arg) in &scan.opts {
        match *c {
            'b' => {
                let a = arg.clone().unwrap_or_default();
                match shadow_utils::getulong(&a) {
                    Some(v) => {
                        st.inverse_seconds = (v as i64).saturating_mul(DAY);
                        st.bflg = true;
                    }
                    None => {
                        ctx.eprint(&format!("{}: invalid numeric argument '{}'\n", prog, a));
                        let _ = ctx.flush();
                        std::process::exit(1);
                    }
                }
            }
            'C' => st.cflg = true,
            'h' => usage(&mut ctx, 0),
            'R' => {}
            'S' => st.sflg = true,
            't' => {
                let a = arg.clone().unwrap_or_default();
                match shadow_utils::getulong(&a) {
                    Some(v) => {
                        st.seconds = (v as i64).saturating_mul(DAY);
                        st.tflg = true;
                    }
                    None => {
                        ctx.eprint(&format!("{}: invalid numeric argument '{}'\n", prog, a));
                        let _ = ctx.flush();
                        std::process::exit(1);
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
                            std::process::exit(1);
                        }
                    }
                }
            }
            _ => bad = true,
        }
    }
    if bad {
        usage(&mut ctx, 1);
    }
    if !scan.operands.is_empty() {
        ctx.eprint(&format!(
            "{}: unexpected argument: {}\n",
            prog, scan.operands[0]
        ));
        usage(&mut ctx, 1);
    }
    if st.cflg && st.sflg {
        ctx.eprint(&format!(
            "{}: Option -C cannot be used together with option -S\n",
            prog
        ));
        usage(&mut ctx, 1);
    }
    if (st.cflg || st.sflg) && !st.uflg {
        ctx.eprint(&format!(
            "{}: Options -C and -S require option -u to specify the user\n",
            prog
        ));
        usage(&mut ctx, 1);
    }

    let ll_path = under_root(&root, LASTLOG_FILE);
    let mut file = match OpenOptions::new()
        .read(true)
        .write(st.cflg || st.sflg)
        .open(&ll_path)
    {
        Ok(f) => f,
        Err(e) => {
            // perror(LASTLOG_FILE): "<path>: <errno>"
            ctx.eprint(&format!("{}: {}\n", LASTLOG_FILE, errno_str(&e)));
            let _ = ctx.flush();
            std::process::exit(1);
        }
    };
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);

    let passwd_path = under_root(&root, "/etc/passwd");
    let users: Vec<PasswdEntry> = read_passwd(&passwd_path);
    let login_defs = under_root(&root, "/etc/login.defs");

    if st.cflg || st.sflg {
        update(
            &mut file,
            size,
            &st,
            &users,
            &login_defs,
            st.sflg,
            &prog,
            &mut ctx,
        );
    } else {
        print_records(
            &file,
            size,
            &st,
            &users,
            &login_defs,
            &prog,
            &mut ctx,
            root.is_some(),
        );
    }
    drop(file);
    let _ = ctx.flush();
    std::process::ExitCode::from(0)
}

fn errno_str(e: &std::io::Error) -> String {
    shadow_utils::io_err_text(e)
}

fn read_rec(file: &File, size: u64, uid: u64) -> Result<LastlogRec, ()> {
    let offset = uid * LL_SIZE as u64;
    if offset + LL_SIZE as u64 <= size {
        let mut buf = [0u8; LL_SIZE];
        let mut f = file;
        f.seek(SeekFrom::Start(offset)).map_err(|_| ())?;
        f.read_exact(&mut buf).map_err(|_| ())?;
        Ok(LastlogRec::decode(&buf))
    } else {
        Ok(LastlogRec::default())
    }
}

fn write_rec(file: &mut File, uid: u64, rec: &LastlogRec) -> bool {
    file.seek(SeekFrom::Start(uid * LL_SIZE as u64)).is_ok()
        && file.write_all(&rec.encode()).is_ok()
}

fn ll_uid_max(login_defs: &std::path::Path) -> u64 {
    getdef_ulong("LASTLOG_UID_MAX", login_defs, 0xFFFF_FFFF)
}

#[allow(clippy::too_many_arguments)]
fn print_records(
    file: &File,
    size: u64,
    st: &State,
    users: &[PasswdEntry],
    login_defs: &std::path::Path,
    prog: &str,
    ctx: &mut Ctx,
    chrooted: bool,
) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let uid_max = ll_uid_max(login_defs);
    if (st.has_umin && st.umin > uid_max) || (st.has_umax && st.umax > uid_max) {
        ctx.eprint(&format!(
            "{}: Selected uid(s) are higher than LASTLOG_UID_MAX ({}),\n\tthe output might be incorrect.\n",
            prog, uid_max
        ));
    }
    let mut once = false;

    let mut print_one = |pw: &PasswdEntry, once: &mut bool| {
        let rec = match read_rec(file, size, pw.uid as u64) {
            Ok(r) => r,
            Err(()) => {
                ctx.eprint(&format!(
                    "{}: Failed to get the entry for UID {}\n",
                    prog, pw.uid
                ));
                std::process::exit(1);
            }
        };
        if st.tflg && (now - rec.ll_time as i64) > st.seconds {
            return;
        }
        if st.bflg && (now - rec.ll_time as i64) < st.inverse_seconds {
            return;
        }
        if !*once {
            // maxIPv6Addrlen = 25+1+IFNAMSIZ(16) = 42; %*s width 39 arg " "
            ctx.print("Username         Port     From");
            ctx.print(&" ".repeat(39));
            ctx.print("Latest\n");
            *once = true;
        }
        let cp = if rec.ll_time == 0 {
            "**Never logged in**".to_string()
        } else {
            let t = strftime_chrooted(rec.ll_time as i64, "%a %b %e %H:%M:%S %z %Y", chrooted);
            if t.is_empty() {
                "(unknown)".to_string()
            } else {
                t
            }
        };
        let mut line = Vec::new();
        line.extend_from_slice(&shadow_utils::fmt_sleft(pw.name.as_bytes(), 16, None));
        line.push(b' ');
        line.extend_from_slice(&shadow_utils::fmt_sleft(rec.line_str(), 8, Some(8)));
        line.push(b' ');
        line.extend_from_slice(&shadow_utils::fmt_star_s(rec.host_str(), -(42isize)));
        line.extend_from_slice(cp.as_bytes());
        line.push(b'\n');
        ctx.print_bytes(&line);
    };

    if st.uflg && st.has_umin && st.has_umax && st.umin == st.umax {
        if let Some(pw) = users.iter().find(|p| p.uid as u64 == st.umin) {
            print_one(pw, &mut once);
        }
    } else {
        for pw in users {
            if (st.uflg
                && ((st.has_umin && (pw.uid as u64) < st.umin)
                    || (st.has_umax && (pw.uid as u64) > st.umax)))
                || (!st.uflg && (pw.uid as u64) > uid_max)
            {
                continue;
            }
            print_one(pw, &mut once);
        }
    }
}

fn update_one(file: &mut File, pw: &PasswdEntry, sflg: bool) -> bool {
    let mut rec = LastlogRec::default();
    if sflg {
        rec.ll_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i32)
            .unwrap_or(0);
        rec.ll_host[..9].copy_from_slice(b"localhost");
        rec.ll_line[..7].copy_from_slice(b"lastlog");
    }
    write_rec(file, pw.uid as u64, &rec)
}

#[allow(clippy::too_many_arguments)]
fn update(
    file: &mut File,
    _size: u64,
    st: &State,
    users: &[PasswdEntry],
    login_defs: &std::path::Path,
    sflg: bool,
    prog: &str,
    ctx: &mut Ctx,
) {
    if !st.uflg {
        return; // safety measure
    }
    let uid_max = ll_uid_max(login_defs);
    if (st.has_umin && st.umin > uid_max) || (st.has_umax && st.umax > uid_max) {
        ctx.eprint(&format!(
            "{}: Selected uid(s) are higher than LASTLOG_UID_MAX ({}),\n\tthey will not be updated.\n",
            prog, uid_max
        ));
        return;
    }
    if st.has_umin && st.has_umax && st.umin == st.umax {
        if let Some(pw) = users.iter().find(|p| p.uid as u64 == st.umin) {
            if !update_one(file, pw, sflg) {
                ctx.eprint(&format!(
                    "{}: Failed to update the entry for UID {}\n",
                    prog, pw.uid
                ));
                std::process::exit(1);
            }
        }
    } else {
        for pw in users {
            if (st.has_umin && (pw.uid as u64) < st.umin)
                || (st.has_umax && (pw.uid as u64) > st.umax)
            {
                continue;
            }
            if !update_one(file, pw, sflg) {
                ctx.eprint(&format!(
                    "{}: Failed to update the entry for UID {}\n",
                    prog, pw.uid
                ));
                std::process::exit(1);
            }
        }
    }
    let _ = file.flush();
    if file.sync_all().is_err() {
        ctx.eprint(&format!("{}: Failed to update the lastlog file\n", prog));
        std::process::exit(1);
    }
}
