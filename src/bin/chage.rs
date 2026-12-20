//! chage — faithful port of shadow's chage(8), list (`-l`) mode.
//!
//! Only the read-only aging-report path is implemented: `-l/--list`
//! with `-i/--iso8601`, `-R/--root`, and the -d/-E/-I/-m/-M/-W argument
//! validation that getopt performs before the "do not include l with
//! other flags" conflict check. Write modes are out of scope.

use shadow_utils::getdate::strtoday;
use shadow_utils::{
    commonio_lock, commonio_unlock, file_present, getlong, getpwnam, getspnam, io_err_text,
    process_root_flag, syslog_fmt, CommonioDb, Ctx, DbKind, Getopt, OptSpec, PasswdEntry,
    SpwdEntry, E_BAD_ARG, E_NOPERM, E_SHADOW_NOTFOUND, E_USAGE,
};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

const PASSWD_FILE: &str = "/etc/passwd";
const SHADOW_FILE: &str = "/etc/shadow";
const SCALE: i64 = 24 * 3600; // DAY

const SPECS: &[OptSpec] = &[
    OptSpec {
        short: 'd',
        long: "lastday",
        has_arg: 1,
    },
    OptSpec {
        short: 'E',
        long: "expiredate",
        has_arg: 1,
    },
    OptSpec {
        short: 'h',
        long: "help",
        has_arg: 0,
    },
    OptSpec {
        short: 'i',
        long: "iso8601",
        has_arg: 0,
    },
    OptSpec {
        short: 'I',
        long: "inactive",
        has_arg: 1,
    },
    OptSpec {
        short: 'l',
        long: "list",
        has_arg: 0,
    },
    OptSpec {
        short: 'm',
        long: "mindays",
        has_arg: 1,
    },
    OptSpec {
        short: 'M',
        long: "maxdays",
        has_arg: 1,
    },
    OptSpec {
        short: 'R',
        long: "root",
        has_arg: 1,
    },
    OptSpec {
        short: 'W',
        long: "warndays",
        has_arg: 1,
    },
];

#[derive(Default)]
struct Fields {
    lstchgdate: i64,
    expdate: i64,
    mindays: i64,
    maxdays: i64,
    warndays: i64,
    inactdays: i64,
}

fn usage(ctx: &mut Ctx, status: i32) -> ! {
    let text = format!(
        "Usage: {} [options] LOGIN\n\nOptions:\n  -d, --lastday LAST_DAY        set date of last password change to LAST_DAY\n  -E, --expiredate EXPIRE_DATE  set account expiration date to EXPIRE_DATE\n  -h, --help                    display this help message and exit\n  -i, --iso8601                 use YYYY-MM-DD when printing dates\n  -I, --inactive INACTIVE       set password inactive after expiration\n                                to INACTIVE\n  -l, --list                    show account aging information\n  -m, --mindays MIN_DAYS        set minimum number of days before password\n                                change to MIN_DAYS\n  -M, --maxdays MAX_DAYS        set maximum number of days before password\n                                change to MAX_DAYS\n  -R, --root CHROOT_DIR         directory to chroot into\n  -W, --warndays WARN_DAYS      set expiration warning days to WARN_DAYS\n\n",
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

fn invalid_numeric(ctx: &mut Ctx, arg: &str) -> ! {
    ctx.eprint(&format!(
        "{}: invalid numeric argument '{}'\n",
        ctx.prog, arg
    ));
    usage(ctx, E_USAGE);
}

fn invalid_date(ctx: &mut Ctx, arg: &str) -> ! {
    ctx.eprint(&format!("{}: invalid date '{}'\n", ctx.prog, arg));
    usage(ctx, E_USAGE);
}
fn mkdb(kind: DbKind, file: &str) -> CommonioDb {
    CommonioDb {
        kind,
        filename: file.to_string(),
        path: PathBuf::from(file),
        entries: Vec::new(),
        changed: false,
        readonly: false,
        locked: false,
        isopen: false,
        setname: false,
        group_max_members: 0,
        file_stat: None,
        nss_group_file: PathBuf::from("/etc/group"),
    }
}

/// Open passwd/shadow db handles plus their lock state.
struct DbFiles {
    pwdb: Option<CommonioDb>,
    spwdb: Option<CommonioDb>,
    pw_locked: bool,
    spw_locked: bool,
}

/// fail_exit(): unlock shadow then passwd (committing pending changes,
/// like C's spw_unlock/pw_unlock -> commonio_close), then exit.
fn fail_exit(dbs: &mut DbFiles, ctx: &mut Ctx, code: i32) -> ! {
    if dbs.spw_locked {
        if let Some(s) = dbs.spwdb.as_mut() {
            if !commonio_unlock(s, ctx) {
                ctx.eprint(&format!("{}: failed to unlock {}\n", ctx.prog, s.filename));
                syslog_fmt(&ctx.prog, 3, &format!("failed to unlock {}", s.filename));
            }
        }
        dbs.spw_locked = false;
    }
    if dbs.pw_locked {
        if let Some(p) = dbs.pwdb.as_mut() {
            if !commonio_unlock(p, ctx) {
                ctx.eprint(&format!("{}: failed to unlock {}\n", ctx.prog, p.filename));
                syslog_fmt(&ctx.prog, 3, &format!("failed to unlock {}", p.filename));
            }
        }
        dbs.pw_locked = false;
    }
    let _ = ctx.flush();
    std::process::exit(code);
}

/// close_files(): commit shadow then passwd, then unlock shadow, passwd.
fn close_files(dbs: &mut DbFiles, ctx: &mut Ctx) {
    let spw = dbs.spwdb.as_mut().unwrap();
    if !spw.commit() {
        ctx.eprint(&format!(
            "{}: failure while writing changes to {}\n",
            ctx.prog, spw.filename
        ));
        syslog_fmt(
            &ctx.prog,
            3,
            &format!("failure while writing changes to {}", spw.filename),
        );
        fail_exit(dbs, ctx, E_NOPERM);
    }
    let pw = dbs.pwdb.as_mut().unwrap();
    if !pw.commit() {
        ctx.eprint(&format!(
            "{}: failure while writing changes to {}\n",
            ctx.prog, pw.filename
        ));
        syslog_fmt(
            &ctx.prog,
            3,
            &format!("failure while writing changes to {}", pw.filename),
        );
        fail_exit(dbs, ctx, E_NOPERM);
    }
    if !commonio_unlock(dbs.spwdb.as_mut().unwrap(), ctx) {
        let f = dbs.spwdb.as_ref().unwrap().filename.clone();
        ctx.eprint(&format!("{}: failed to unlock {}\n", ctx.prog, f));
        syslog_fmt(&ctx.prog, 3, &format!("failed to unlock {}", f));
    }
    dbs.spw_locked = false;
    if !commonio_unlock(dbs.pwdb.as_mut().unwrap(), ctx) {
        let f = dbs.pwdb.as_ref().unwrap().filename.clone();
        ctx.eprint(&format!("{}: failed to unlock {}\n", ctx.prog, f));
        syslog_fmt(&ctx.prog, 3, &format!("failed to unlock {}", f));
    }
    dbs.pw_locked = false;
}

/// update_age(): write the merged aging fields back to the shadow db,
/// creating the shadow entry (and flipping passwd to "x") when absent.
fn update_age(
    dbs: &mut DbFiles,
    f: &Fields,
    pw: &PasswdEntry,
    sp: Option<&SpwdEntry>,
    ctx: &mut Ctx,
) {
    let spwent = if let Some(sp) = sp {
        SpwdEntry {
            name: sp.name.clone(),
            passwd: sp.passwd.clone(),
            lstchg: sp.lstchg,
            min: sp.min,
            max: sp.max,
            warn: sp.warn,
            inact: sp.inact,
            expire: sp.expire,
            flag: sp.flag,
        }
    } else {
        // No shadow entry: move the passwd password into shadow and
        // leave "x" behind in passwd.
        let mut pwent = pw.clone();
        pwent.passwd = "x".to_string();
        let pwdbm = dbs.pwdb.as_mut().unwrap();
        if !pwdbm.update(&pwent) {
            let fname = pwdbm.filename.clone();
            ctx.eprint(&format!(
                "{}: failed to prepare the new {} entry '{}'\n",
                ctx.prog, fname, pwent.name
            ));
            fail_exit(dbs, ctx, E_NOPERM);
        }
        SpwdEntry {
            name: pw.name.clone(),
            passwd: pw.passwd.clone(),
            lstchg: -1,
            min: -1,
            max: -1,
            warn: -1,
            inact: -1,
            expire: -1,
            flag: None,
        }
    };
    let spwent = SpwdEntry {
        lstchg: f.lstchgdate,
        min: f.mindays,
        max: f.maxdays,
        warn: f.warndays,
        inact: f.inactdays,
        expire: f.expdate,
        ..spwent
    };
    let spwdbm = dbs.spwdb.as_mut().unwrap();
    if !spwdbm.update_sp(&spwent) {
        let fname = spwdbm.filename.clone();
        ctx.eprint(&format!(
            "{}: failed to prepare the new {} entry '{}'\n",
            ctx.prog, fname, spwent.name
        ));
        fail_exit(dbs, ctx, E_NOPERM);
    }
}

// ---------------------------------------------------------------------------
// Interactive mode — new_fields()/change_field() (lib/fields.c)
// ---------------------------------------------------------------------------

fn c_isspace(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// fgets(newf, 200, stdin): up to 199 bytes, stopping after a '\n'.
/// Returns the chunk (which may lack '\n' at EOF or when 199 bytes were
/// read first — change_field then leaves the field unchanged).
fn fgets200(stdin: &mut impl std::io::Read, out: &mut Vec<u8>) -> bool {
    out.clear();
    let mut b = [0u8; 1];
    loop {
        match stdin.read(&mut b) {
            Ok(0) => return !out.is_empty(),
            Ok(_) => {
                out.push(b[0]);
                if b[0] == b'\n' || out.len() == 199 {
                    return true;
                }
            }
            Err(_) => return !out.is_empty(),
        }
    }
}

/// change_field(): prompt "\tPROMPT [buf]: ", read one fgets-sized
/// line; a line without '\n' or EOF leaves buf untouched. Non-empty
/// input is whitespace-trimmed and copied back (max 199 bytes).
fn change_field(buf: &mut String, stdin: &mut impl std::io::Read, prompt: &str) {
    print!("\t{} [{}]: ", prompt, buf);
    let _ = std::io::stdout().flush();
    let mut chunk = Vec::new();
    if !fgets200(stdin, &mut chunk) {
        return;
    }
    let Some(nl) = chunk.iter().position(|&b| b == b'\n') else {
        return;
    };
    chunk.truncate(nl);
    while chunk.last().is_some_and(|&b| c_isspace(b)) {
        chunk.pop();
    }
    let start = chunk
        .iter()
        .position(|&b| !c_isspace(b))
        .unwrap_or(chunk.len());
    chunk.drain(..start);
    chunk.truncate(199);
    *buf = String::from_utf8_lossy(&chunk).into_owned();
}

/// new_fields(): interactive aging edit. Returns false on the first
/// invalid response (caller prints "error changing fields").
fn new_fields(f: &mut Fields, stdin: &mut impl std::io::Read) -> bool {
    println!("Enter the new value, or press ENTER for the default\n");

    let mut buf = f.mindays.to_string();
    change_field(&mut buf, stdin, "Minimum Password Age");
    match getlong(&buf) {
        Some(v) if v >= -1 => f.mindays = v,
        _ => return false,
    }

    buf = f.maxdays.to_string();
    change_field(&mut buf, stdin, "Maximum Password Age");
    match getlong(&buf) {
        Some(v) if v >= -1 => f.maxdays = v,
        _ => return false,
    }

    buf = if f.lstchgdate == -1 || f.lstchgdate > LONG_MAX_OVER_SCALE {
        "-1".to_string()
    } else {
        shadow_utils::getdate::date_to_str(f.lstchgdate * SCALE)
    };
    change_field(&mut buf, stdin, "Last Password Change (YYYY-MM-DD)");
    if buf == "-1" {
        f.lstchgdate = -1;
    } else {
        f.lstchgdate = strtoday(&buf, false);
        if f.lstchgdate <= -1 {
            return false;
        }
    }

    buf = f.warndays.to_string();
    change_field(&mut buf, stdin, "Password Expiration Warning");
    match getlong(&buf) {
        Some(v) if v >= -1 => f.warndays = v,
        _ => return false,
    }

    buf = f.inactdays.to_string();
    change_field(&mut buf, stdin, "Password Inactive");
    match getlong(&buf) {
        Some(v) if v >= -1 => f.inactdays = v,
        _ => return false,
    }

    buf = if f.expdate == -1 || LONG_MAX_OVER_SCALE < f.expdate {
        "-1".to_string()
    } else {
        shadow_utils::getdate::date_to_str(f.expdate * SCALE)
    };
    change_field(&mut buf, stdin, "Account Expiration Date (YYYY-MM-DD)");
    if buf == "-1" {
        f.expdate = -1;
    } else {
        f.expdate = strtoday(&buf, false);
        if f.expdate <= -1 {
            return false;
        }
    }
    true
}

fn main() -> std::process::ExitCode {
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let argv0 = argv.first().cloned().unwrap_or_else(|| "chage".into());
    let mut ctx = Ctx::new(&argv0);
    let prog = ctx.prog.clone();
    let ruid = shadow_utils::my_uid();
    let rgid = shadow_utils::my_gid();
    let amroot = ruid == 0;

    let mut errbuf: Vec<u8> = Vec::new();
    let root = match process_root_flag(SPECS, &argv, &prog, &argv0, &mut errbuf) {
        Ok(r) => r,
        Err(code) => {
            std::io::stderr().write_all(&errbuf).ok();
            return std::process::ExitCode::from(code as u8);
        }
    };
    // change_root(): real chroot(2); afterwards all paths are
    // chroot-relative.
    if let Some(r) = root {
        if let Err(e) = rustix::process::chdir(&r) {
            ctx.eprint(&format!(
                "{}: cannot chdir to chroot directory {}: {}\n",
                prog,
                r,
                io_err_text(&std::io::Error::from_raw_os_error(e.raw_os_error()))
            ));
            let _ = ctx.flush();
            return std::process::ExitCode::from(E_BAD_ARG as u8);
        }
        if let Err(e) = rustix::process::chroot(&r) {
            ctx.eprint(&format!(
                "{}: unable to chroot to directory {}: {}\n",
                prog,
                r,
                io_err_text(&std::io::Error::from_raw_os_error(e.raw_os_error()))
            ));
            let _ = ctx.flush();
            return std::process::ExitCode::from(E_BAD_ARG as u8);
        }
    }

    // process_flags: getopt loop; field flags validate their argument
    // immediately (getlong / strtoday) before later checks run.
    let mut f = Fields {
        lstchgdate: -1,
        expdate: -1,
        mindays: -1,
        maxdays: -1,
        warndays: -1,
        inactdays: -1,
    };
    let (mut dflg, mut eflg2, mut iflg, mut iflg2, mut lflg, mut mflg, mut mflg2, mut wflg2) =
        (false, false, false, false, false, false, false, false);
    let mut g = Getopt::new(&argv[1..], SPECS, &argv0);
    let mut bad = false;
    for (c, arg) in &mut g {
        let a = arg.unwrap_or_default();
        match c {
            'd' => {
                dflg = true;
                f.lstchgdate = strtoday(&a, false);
                if f.lstchgdate < -1 {
                    invalid_date(&mut ctx, &a);
                }
            }
            'E' => {
                eflg2 = true;
                f.expdate = strtoday(&a, false);
                if f.expdate < -1 {
                    invalid_date(&mut ctx, &a);
                }
            }
            'h' => usage(&mut ctx, 0),
            'i' => iflg = true,
            'I' => {
                iflg2 = true;
                match getlong(&a) {
                    Some(v) if v >= -1 => f.inactdays = v,
                    _ => invalid_numeric(&mut ctx, &a),
                }
            }
            'l' => lflg = true,
            'm' => {
                mflg = true;
                match getlong(&a) {
                    Some(v) if v >= -1 => f.mindays = v,
                    _ => invalid_numeric(&mut ctx, &a),
                }
            }
            'M' => {
                mflg2 = true;
                match getlong(&a) {
                    Some(v) if v >= -1 => f.maxdays = v,
                    _ => invalid_numeric(&mut ctx, &a),
                }
            }
            'R' => {}
            'W' => {
                wflg2 = true;
                match getlong(&a) {
                    Some(v) if v >= -1 => f.warndays = v,
                    _ => invalid_numeric(&mut ctx, &a),
                }
            }
            _ => bad = true,
        }
    }
    if bad {
        usage(&mut ctx, E_USAGE);
    }
    // check_flags: exactly one operand, then the -l conflict check.
    if g.operands.len() != 1 {
        usage(&mut ctx, E_USAGE);
    }
    if lflg && (mflg || mflg2 || dflg || wflg2 || iflg2 || eflg2) {
        ctx.eprint(&format!(
            "{}: do not include \"l\" with other flags\n",
            prog
        ));
        usage(&mut ctx, E_USAGE);
    }

    // check_perms: non-root may list but not modify. (The PAM
    // authentication block compiled into the setuid Debian binary is
    // not reproducible without libpam; for root it succeeds silently
    // and for non-root writes the permission check above already
    // fired — the only divergence is interactive non-root `-l`.)
    if !amroot && !lflg {
        ctx.eprint(&format!("{}: Permission denied.\n", prog));
        let _ = ctx.flush();
        std::process::exit(E_NOPERM);
    }

    // spw_file_present(): FORCE_SHADOW or the shadow file exists.
    let login_defs = Path::new("/etc/login.defs");
    if !file_present(Path::new(SHADOW_FILE), login_defs) {
        ctx.eprint(&format!(
            "{}: the shadow password file is not present\n",
            prog
        ));
        syslog_fmt(&prog, 4, "can't find the shadow password file");
        let _ = ctx.flush();
        std::process::exit(E_SHADOW_NOTFOUND);
    }

    // open_files(readonly): -l opens both dbs O_RDONLY without locks;
    // write mode locks and O_CREAT|O_RDWR loads them.
    let mut dbs = DbFiles {
        pwdb: None,
        spwdb: None,
        pw_locked: false,
        spw_locked: false,
    };
    if lflg {
        for f in ["/etc/passwd", "/etc/shadow"] {
            if File::open(f).is_err() {
                ctx.eprint(&format!("{}: cannot open {}\n", prog, f));
                syslog_fmt(&prog, 4, &format!("cannot open {}", f));
                let _ = ctx.flush();
                std::process::exit(E_NOPERM);
            }
        }
    } else {
        let mut p = mkdb(DbKind::Passwd, PASSWD_FILE);
        if !commonio_lock(&mut p, Path::new("/etc"), &prog, &mut ctx) {
            ctx.eprint(&format!(
                "{}: cannot lock {}; try again later.\n",
                prog, p.filename
            ));
            fail_exit(&mut dbs, &mut ctx, E_NOPERM);
        }
        dbs.pw_locked = true;
        if p.load_create().is_err() {
            ctx.eprint(&format!("{}: cannot open {}\n", prog, p.filename));
            syslog_fmt(&prog, 4, &format!("cannot open {}", p.filename));
            fail_exit(&mut dbs, &mut ctx, E_NOPERM);
        }
        dbs.pwdb = Some(p);

        let mut s = mkdb(DbKind::Shadow, SHADOW_FILE);
        if !commonio_lock(&mut s, Path::new("/etc"), &prog, &mut ctx) {
            ctx.eprint(&format!(
                "{}: cannot lock {}; try again later.\n",
                prog, s.filename
            ));
            fail_exit(&mut dbs, &mut ctx, E_NOPERM);
        }
        dbs.spw_locked = true;
        if s.load_create().is_err() {
            ctx.eprint(&format!("{}: cannot open {}\n", prog, s.filename));
            syslog_fmt(&prog, 4, &format!("cannot open {}", s.filename));
            fail_exit(&mut dbs, &mut ctx, E_NOPERM);
        }
        dbs.spwdb = Some(s);
    }

    // Drop privileges for the read-only list path (the binary is
    // setuid; C does setregid/setreuid to the real ids after open).
    if lflg {
        use rustix::thread::{set_thread_res_gid, set_thread_res_uid, Gid, Uid};
        let _ = set_thread_res_gid(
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
    }

    let user = g.operands[0].clone();

    // pw_locate / spw_locate.
    let (pw, sp) = if lflg {
        let Some(pw) = getpwnam(Path::new(PASSWD_FILE), &user) else {
            ctx.eprint(&format!(
                "{}: user '{}' does not exist in {}\n",
                prog, user, PASSWD_FILE
            ));
            fail_exit(&mut dbs, &mut ctx, E_NOPERM);
        };
        let sp = getspnam(Path::new(SHADOW_FILE), &pw.name);
        (pw, sp)
    } else {
        let pwdb_ref = dbs.pwdb.as_ref().unwrap();
        let Some(idx) = pwdb_ref.locate(&user) else {
            ctx.eprint(&format!(
                "{}: user '{}' does not exist in {}\n",
                prog, user, pwdb_ref.filename
            ));
            fail_exit(&mut dbs, &mut ctx, E_NOPERM);
        };
        let pw = pwdb_ref.entries[idx].pw.clone().expect("pw entry");
        let sp = dbs
            .spwdb
            .as_ref()
            .and_then(|s| s.locate(&user).map(|i| s.entries[i].sp.clone()))
            .flatten();
        (pw, sp)
    };

    // get_defaults(): unset fields inherit the shadow entry, or -1.
    // chage stores the aging fields in int-sized globals, so values
    // above INT32_MAX wrap to negative (verified vs the installed
    // binary: sp_min=2147483648 displays as -2147483648).
    let wrap = |v: i64| (v as i32) as i64;
    let mut f2 = f;
    if let Some(sp) = &sp {
        if !dflg {
            f2.lstchgdate = wrap(sp.lstchg);
        }
        if !eflg2 {
            f2.expdate = wrap(sp.expire);
        }
        if !mflg {
            f2.mindays = wrap(sp.min);
        }
        if !mflg2 {
            f2.maxdays = wrap(sp.max);
        }
        if !wflg2 {
            f2.warndays = wrap(sp.warn);
        }
        if !iflg2 {
            f2.inactdays = wrap(sp.inact);
        }
    }

    if lflg {
        if !amroot && ruid != pw.uid {
            ctx.eprint(&format!("{}: Permission denied.\n", prog));
            fail_exit(&mut dbs, &mut ctx, E_NOPERM);
        }
        list_fields(&mut ctx, &f2, iflg);
        fail_exit(&mut dbs, &mut ctx, 0);
    }

    // Interactive mode when no aging field was set on the command line.
    if !mflg && !mflg2 && !dflg && !wflg2 && !iflg2 && !eflg2 {
        println!("Changing the aging information for {}", pw.name);
        let stdin = std::io::stdin();
        let mut lock = stdin.lock();
        if !new_fields(&mut f2, &mut lock) {
            ctx.eprint(&format!("{}: error changing fields\n", prog));
            fail_exit(&mut dbs, &mut ctx, E_NOPERM);
        }
    }

    update_age(&mut dbs, &f2, &pw, sp.as_ref(), &mut ctx);
    close_files(&mut dbs, &mut ctx);

    syslog_fmt(
        &prog,
        6,
        &format!("changed password expiry for {}", pw.name),
    );
    let _ = ctx.flush();
    std::process::ExitCode::from(0)
}

// ---------------------------------------------------------------------------
// list_fields() — chage.c aging report
// ---------------------------------------------------------------------------

fn print_date(ctx: &mut Ctx, date: i64, iso: bool) {
    // gmtime() + strftime("%Y-%m-%d" | "%b %d, %Y")
    use chrono::{TimeZone, Utc};
    match Utc.timestamp_opt(date, 0).single() {
        None => ctx.print(&format!("time_t: {}\n", date as u64)),
        Some(dt) => {
            let s = if iso {
                dt.format("%Y-%m-%d").to_string()
            } else {
                dt.format("%b %d, %Y").to_string()
            };
            ctx.print(&s);
            ctx.print("\n");
        }
    }
}

const LONG_MAX_OVER_SCALE: i64 = i64::MAX / SCALE;

fn list_fields(ctx: &mut Ctx, f: &Fields, iso: bool) {
    // `changed` is only assigned inside the first branch, exactly like the
    // C code — a huge positive lstchgdate (> LONG_MAX/SCALE) leaves it 0
    // for the expires/inactive computations.
    let mut changed: i64 = 0;

    // Last password change
    ctx.print("Last password change\t\t\t\t\t: ");
    if f.lstchgdate < 0 || f.lstchgdate > LONG_MAX_OVER_SCALE {
        ctx.print("never\n");
    } else if f.lstchgdate == 0 {
        ctx.print("password must be changed\n");
    } else {
        changed = f.lstchgdate * SCALE;
        print_date(ctx, changed, iso);
    }

    // Password expires
    ctx.print("Password expires\t\t\t\t\t: ");
    if f.lstchgdate == 0 {
        ctx.print("password must be changed\n");
    } else if f.lstchgdate < 0
        || f.maxdays >= 10000
        || f.maxdays < 0
        || (i64::MAX - changed) / SCALE < f.maxdays
    {
        ctx.print("never\n");
    } else {
        print_date(ctx, changed + f.maxdays * SCALE, iso);
    }

    // Password inactive
    ctx.print("Password inactive\t\t\t\t\t: ");
    if f.lstchgdate == 0 {
        ctx.print("password must be changed\n");
    } else if f.lstchgdate < 0
        || f.inactdays < 0
        || f.maxdays >= 10000
        || f.maxdays < 0
        || f.maxdays > i64::MAX - f.inactdays
        || (i64::MAX - changed) / SCALE < f.maxdays + f.inactdays
    {
        ctx.print("never\n");
    } else {
        print_date(ctx, changed + (f.maxdays + f.inactdays) * SCALE, iso);
    }

    // Account expires
    ctx.print("Account expires\t\t\t\t\t\t: ");
    if f.expdate < 0 || LONG_MAX_OVER_SCALE < f.expdate {
        ctx.print("never\n");
    } else {
        print_date(ctx, f.expdate * SCALE, iso);
    }

    ctx.print(&format!(
        "Minimum number of days between password change\t\t: {}\n",
        f.mindays
    ));
    ctx.print(&format!(
        "Maximum number of days between password change\t\t: {}\n",
        f.maxdays
    ));
    ctx.print(&format!(
        "Number of days of warning before password expires\t: {}\n",
        f.warndays
    ));
}
