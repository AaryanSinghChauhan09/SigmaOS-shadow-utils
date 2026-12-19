//! pwck — faithful port of shadow's pwck(8) (pwck.c).
//!
//! Verifies /etc/passwd (+ /etc/shadow when present): invalid/duplicate
//! entries, bad names, missing groups/dirs/shells, shadow pairing.
//! `-r` read-only, `-s` sort, `-b` allow bad names, `-q`/`-e` quiet,
//! `-R` chroot (path-prefix emulation).

use shadow_utils::{
    basename, commonio_lock, commonio_unlock, getdef_bool, getdef_num, getdef_str, getdef_ulong,
    getgrgid_exists, is_valid_user_name, nscd_flush_cache, process_root_flag, set_allow_bad_names,
    sssd_flush_cache, syslog_send, today, under_root, yes_or_no, CommonioDb, Ctx, DbKind, Getopt,
    OptSpec, SpwdEntry, E_SUCCESS,
};

// pwck.c local exit codes (exitcodes.h defaults overridden in pwck.c).
const E_USAGE_LOCAL: i32 = 1;
const E_BADENTRY: i32 = 2;
const E_CANTLOCK: i32 = 4;
const E_CANTOPEN: i32 = 3;
const E_CANTUPDATE: i32 = 5;

const SPECS: &[OptSpec] = &[
    OptSpec {
        short: 'b',
        long: "badname",
        has_arg: 0,
    },
    OptSpec {
        short: 'h',
        long: "help",
        has_arg: 0,
    },
    OptSpec {
        short: 'e',
        long: "",
        has_arg: 0,
    },
    OptSpec {
        short: 'q',
        long: "quiet",
        has_arg: 0,
    },
    OptSpec {
        short: 'r',
        long: "read-only",
        has_arg: 0,
    },
    OptSpec {
        short: 'R',
        long: "root",
        has_arg: 1,
    },
    OptSpec {
        short: 's',
        long: "sort",
        has_arg: 0,
    },
];

fn usage(ctx: &mut Ctx, status: i32) -> ! {
    let text = format!(
        "Usage: {} [options] [passwd [shadow]]\n\nOptions:\n  -b, --badname                 allow bad names\n  -h, --help                    display this help message and exit\n  -q, --quiet                   report errors only\n  -r, --read-only               display errors and warnings\n                                but do not change files\n  -R, --root CHROOT_DIR         directory to chroot into\n  -s, --sort                    sort entries by UID\n\n",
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

struct Flags {
    read_only: bool,
    sort_mode: bool,
    quiet: bool,
}

struct Files {
    pw: CommonioDb,
    spw: Option<CommonioDb>,
    is_shadow: bool,
    use_system_pw: bool,
    use_system_spw: bool,
}

fn hostname() -> String {
    if let Ok(h) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let h = h.trim_end_matches(['\n', '\r']);
        if !h.is_empty() {
            return h.to_string();
        }
    }
    "localhost".into()
}

/// SYSLOG(): OPENLOG("pwck", LOG_PID, LOG_AUTHPRIV) — glibc syslog()
/// datagram format <PRI>ts host ident[pid]: msg, LOG_AUTHPRIV == LOG_AUTH.
fn syslog_msg(sev: u8, prog: &str, msg: &str) {
    let pri = (52u8 << 3) | sev;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let ts = shadow_utils::strftime_local(now, "%b %e %H:%M:%S");
    syslog_send(&format!(
        "<{}>{} {} {}[{}]: {}",
        pri,
        ts,
        hostname(),
        prog,
        std::process::id(),
        msg
    ));
}

/// fail_exit(): unlock both dbs (commonio_unlock commits pending
/// changes), print unlock failures, then exit.
fn fail_exit(code: i32, files: &mut Files, ctx: &mut Ctx) -> ! {
    if let Some(s) = files.spw.as_mut() {
        if s.locked && !commonio_unlock(s, ctx) {
            ctx.eprint(&format!("{}: failed to unlock {}\n", ctx.prog, s.filename));
            if files.use_system_spw {
                syslog_msg(3, &ctx.prog, &format!("failed to unlock {}", s.filename));
            }
        }
    }
    if files.pw.locked && !commonio_unlock(&mut files.pw, ctx) {
        ctx.eprint(&format!(
            "{}: failed to unlock {}\n",
            ctx.prog, files.pw.filename
        ));
        if files.use_system_pw {
            syslog_msg(
                3,
                &ctx.prog,
                &format!("failed to unlock {}", files.pw.filename),
            );
        }
    }
    let _ = ctx.flush();
    std::process::exit(code);
}

fn open_files(
    flg: &Flags,
    root: &Option<String>,
    operands: &[String],
    prog: &str,
    ctx: &mut Ctx,
) -> Files {
    let pw_name = operands
        .first()
        .map(|s| s.as_str())
        .unwrap_or("/etc/passwd");
    let pw = CommonioDb {
        kind: DbKind::Passwd,
        filename: pw_name.to_string(),
        path: under_root(root, pw_name),
        entries: Vec::new(),
        changed: false,
        readonly: flg.read_only,
        locked: false,
        isopen: false,
        setname: !operands.is_empty(),
        group_max_members: 0,
        file_stat: None,
        nss_group_file: under_root(root, "/etc/group"),
    };

    let login_defs = under_root(root, "/etc/login.defs");
    // is_shadow: two operands → true; zero operands → spw_file_present()
    // (FORCE_SHADOW or /etc/shadow exists); one operand → false.
    let (is_shadow, spw_name, spw_setname) = if operands.len() == 2 {
        (true, operands[1].clone(), true)
    } else if operands.is_empty() {
        let p = under_root(root, "/etc/shadow");
        (
            getdef_bool("FORCE_SHADOW", &login_defs) || p.exists(),
            "/etc/shadow".to_string(),
            false,
        )
    } else {
        (false, String::new(), false)
    };
    let spw = is_shadow.then(|| CommonioDb {
        kind: DbKind::Shadow,
        filename: spw_name.clone(),
        path: under_root(root, &spw_name),
        entries: Vec::new(),
        changed: false,
        readonly: flg.read_only,
        locked: false,
        isopen: false,
        setname: spw_setname,
        group_max_members: 0,
        file_stat: None,
        nss_group_file: under_root(root, "/etc/group"),
    });

    let mut files = Files {
        pw,
        spw,
        is_shadow,
        use_system_pw: operands.is_empty(),
        use_system_spw: operands.len() < 2,
    };

    // Lock (unless read-only), then open — pw first, then shadow.
    let lock_dir = under_root(root, "/etc");
    if !flg.read_only {
        if !commonio_lock(&mut files.pw, &lock_dir, prog, ctx) {
            ctx.eprint(&format!(
                "{}: cannot lock {}; try again later.\n",
                prog, files.pw.filename
            ));
            fail_exit(E_CANTLOCK, &mut files, ctx);
        }
        if let Some(s) = files.spw.as_mut() {
            if !commonio_lock(s, &lock_dir, prog, ctx) {
                ctx.eprint(&format!(
                    "{}: cannot lock {}; try again later.\n",
                    prog, s.filename
                ));
                fail_exit(E_CANTLOCK, &mut files, ctx);
            }
        }
    }

    if files.pw.load().is_err() {
        ctx.eprint(&format!("{}: cannot open {}\n", prog, files.pw.filename));
        if files.use_system_pw {
            syslog_msg(4, prog, &format!("cannot open {}", files.pw.filename));
        }
        fail_exit(E_CANTOPEN, &mut files, ctx);
    }
    if let Some(s) = files.spw.as_mut() {
        if s.load().is_err() {
            let name = s.filename.clone();
            ctx.eprint(&format!("{}: cannot open {}\n", prog, name));
            if files.use_system_spw {
                syslog_msg(4, prog, &format!("cannot open {}", name));
            }
            fail_exit(E_CANTOPEN, &mut files, ctx);
        }
    }
    files
}

/// Prompt + delete helper: prints "delete line '..'? ", asks
/// yes_or_no, emits the SYSLOG on approval. Returns true on delete.
fn prompt_delete(line: &[u8], sys: bool, is_spw: bool, read_only: bool, ctx: &mut Ctx) -> bool {
    ctx.print_bytes(b"delete line '");
    ctx.print_bytes(line);
    ctx.print("'? ");
    if !yes_or_no(read_only, ctx) {
        return false;
    }
    if sys {
        syslog_msg(
            6,
            &ctx.prog,
            &format!(
                "delete {} line '{}'",
                if is_spw { "shadow" } else { "passwd" },
                String::from_utf8_lossy(line)
            ),
        );
    }
    true
}

fn check_pw_file(files: &mut Files, flg: &Flags, root: &Option<String>, ctx: &mut Ctx) -> i32 {
    let login_defs = under_root(root, "/etc/login.defs");
    let group_path = under_root(root, "/etc/group");
    let min_sys = getdef_ulong("SYS_UID_MIN", &login_defs, 101) as u32;
    let max_sys = getdef_ulong("SYS_UID_MAX", &login_defs, 999) as u32;
    let mut errors = 0i32;
    let mut i = 0usize;
    while i < files.pw.entries.len() {
        // NIS lines are skipped on the raw first byte.
        let nis = files.pw.entries[i]
            .line
            .as_ref()
            .map(|l| matches!(l.first(), Some(b'+') | Some(b'-')))
            .unwrap_or(false);
        if nis {
            i += 1;
            continue;
        }
        let line = files.pw.entries[i].line.clone().unwrap_or_default();
        let Some(pwd) = files.pw.entries[i].pw.clone() else {
            ctx.print("invalid password file entry\n");
            errors += 1;
            if prompt_delete(&line, files.use_system_pw, false, flg.read_only, ctx) {
                files.pw.del_entry(i);
                continue;
            }
            i += 1;
            continue;
        };

        // Duplicate-name scan: EVERY other parsed entry with the same
        // name prompts separately.
        let mut deleted = false;
        for j in 0..files.pw.entries.len() {
            if j == i {
                continue;
            }
            let same = files.pw.entries[j]
                .pw
                .as_ref()
                .map(|e| e.name == pwd.name)
                .unwrap_or(false);
            if !same {
                continue;
            }
            ctx.print("duplicate password entry\n");
            errors += 1;
            if prompt_delete(&line, files.use_system_pw, false, flg.read_only, ctx) {
                files.pw.del_entry(i);
                deleted = true;
                break;
            }
        }
        if deleted {
            continue;
        }

        if !is_valid_user_name(&pwd.name) {
            ctx.print(&format!(
                "invalid user name '{}': use --badname to ignore\n",
                pwd.name
            ));
            errors += 1;
        }
        if pwd.uid == u32::MAX {
            ctx.print(&format!("invalid user ID '{}'\n", pwd.uid));
            errors += 1;
        }
        if !flg.quiet && !getgrgid_exists(&group_path, pwd.gid) {
            ctx.print(&format!("user '{}': no group {}\n", pwd.name, pwd.gid));
            errors += 1;
        }
        let sys_acct = pwd.uid >= min_sys && pwd.uid <= max_sys;
        if !sys_acct && !pwd.dir.is_empty() && !flg.quiet && !under_root(root, &pwd.dir).exists() {
            let nonexistent = getdef_str("NONEXISTENT", &login_defs);
            if nonexistent.as_deref() != Some(pwd.dir.as_str()) {
                ctx.print(&format!(
                    "user '{}': directory '{}' does not exist\n",
                    pwd.name, pwd.dir
                ));
                errors += 1;
            }
        }
        if !flg.quiet && !pwd.shell.is_empty() && !under_root(root, &pwd.shell).exists() {
            ctx.print(&format!(
                "user '{}': program '{}' does not exist\n",
                pwd.name, pwd.shell
            ));
            errors += 1;
        }

        if files.is_shadow {
            let missing = files
                .spw
                .as_ref()
                .map(|s| s.locate(&pwd.name).is_none())
                .unwrap_or(false);
            if missing {
                let spw_name = files.spw.as_ref().unwrap().filename.clone();
                ctx.print(&format!(
                    "no matching password file entry in {}\n",
                    spw_name
                ));
                ctx.print(&format!("add user '{}' in {}? ", pwd.name, spw_name));
                errors += 1;
                if yes_or_no(flg.read_only, ctx) {
                    let t = today();
                    let sp = SpwdEntry {
                        name: pwd.name.clone(),
                        passwd: pwd.passwd.clone(),
                        lstchg: if t == 0 { -1 } else { t },
                        min: getdef_num("PASS_MIN_DAYS", &login_defs, -1),
                        max: getdef_num("PASS_MAX_DAYS", &login_defs, -1),
                        warn: getdef_num("PASS_WARN_AGE", &login_defs, -1),
                        inact: -1,
                        expire: -1,
                        flag: None,
                    };
                    let spw_ok = files.spw.as_mut().unwrap().update_sp(&sp);
                    if !spw_ok {
                        ctx.eprint(&format!(
                            "{}: failed to prepare the new {} entry '{}'\n",
                            ctx.prog, spw_name, sp.name
                        ));
                        fail_exit(E_CANTUPDATE, files, ctx);
                    }
                    let mut pw2 = pwd.clone();
                    pw2.passwd = "x".to_string();
                    if !files.pw.update(&pw2) {
                        ctx.eprint(&format!(
                            "{}: failed to prepare the new {} entry '{}'\n",
                            ctx.prog, files.pw.filename, pw2.name
                        ));
                        fail_exit(E_CANTUPDATE, files, ctx);
                    }
                }
            } else if !flg.quiet && pwd.passwd != "x" {
                let spw_name = files.spw.as_ref().unwrap().filename.clone();
                ctx.print(&format!(
                    "user {} has an entry in {}, but its password field in {} is not set to 'x'\n",
                    pwd.name, spw_name, files.pw.filename
                ));
                errors += 1;
            }
        }
        i += 1;
    }
    errors
}

fn check_spw_file(files: &mut Files, flg: &Flags, ctx: &mut Ctx) -> i32 {
    let now_days = today();
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut errors = 0i32;
    let mut i = 0usize;
    while i < files.spw.as_ref().map(|s| s.entries.len()).unwrap_or(0) {
        // Entries added during this run have line == None: skip.
        let line = match &files.spw.as_ref().unwrap().entries[i].line {
            None => {
                i += 1;
                continue;
            }
            Some(l) => l.clone(),
        };
        if matches!(line.first(), Some(b'+') | Some(b'-')) {
            i += 1;
            continue;
        }
        let spw = match files.spw.as_ref().unwrap().entries[i].sp.clone() {
            Some(s) => s,
            None => {
                ctx.print("invalid shadow password file entry\n");
                errors += 1;
                if prompt_delete(&line, files.use_system_spw, true, flg.read_only, ctx) {
                    files.spw.as_mut().unwrap().del_entry(i);
                    continue;
                }
                i += 1;
                continue;
            }
        };

        // Duplicate-name scan.
        let mut deleted = false;
        for j in 0..files.spw.as_ref().unwrap().entries.len() {
            if j == i {
                continue;
            }
            let same = files.spw.as_ref().unwrap().entries[j]
                .sp
                .as_ref()
                .map(|e| e.name == spw.name)
                .unwrap_or(false);
            if !same {
                continue;
            }
            ctx.print("duplicate shadow password entry\n");
            errors += 1;
            if prompt_delete(&line, files.use_system_spw, true, flg.read_only, ctx) {
                files.spw.as_mut().unwrap().del_entry(i);
                deleted = true;
                break;
            }
        }
        if deleted {
            continue;
        }

        if files.pw.locate(&spw.name).is_none() {
            ctx.print(&format!(
                "no matching password file entry in {}\n",
                files.pw.filename
            ));
            ctx.print_bytes(b"delete line '");
            ctx.print_bytes(&line);
            ctx.print("'? ");
            errors += 1;
            if yes_or_no(flg.read_only, ctx) {
                if files.use_system_spw {
                    syslog_msg(
                        6,
                        &ctx.prog,
                        &format!("delete shadow line '{}'", String::from_utf8_lossy(&line)),
                    );
                }
                files.spw.as_mut().unwrap().del_entry(i);
                continue;
            }
        }

        if !flg.quiet && now_secs != 0 && spw.lstchg > now_days {
            ctx.print(&format!(
                "user {}: last password change in the future\n",
                spw.name
            ));
            errors += 1;
        }
        i += 1;
    }
    errors
}

fn main() -> std::process::ExitCode {
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let argv0 = argv.first().cloned().unwrap_or_else(|| "pwck".into());
    let mut ctx = Ctx::new(&argv0);
    let prog = basename(&argv0);

    let mut errbuf: Vec<u8> = Vec::new();
    let root = match process_root_flag(SPECS, &argv, &prog, &argv0, &mut errbuf) {
        Ok(r) => r,
        Err(code) => {
            use std::io::Write;
            std::io::stderr().write_all(&errbuf).ok();
            return std::process::ExitCode::from(code as u8);
        }
    };

    let mut g = Getopt::new(&argv[1..], SPECS, &argv0);
    let mut flg = Flags {
        read_only: false,
        sort_mode: false,
        quiet: false,
    };
    for (c, _arg) in &mut g {
        match c {
            'b' => set_allow_bad_names(true),
            'h' => usage(&mut ctx, E_SUCCESS),
            'e' | 'q' => flg.quiet = true,
            'r' => flg.read_only = true,
            'R' => {}
            's' => flg.sort_mode = true,
            _ => usage(&mut ctx, E_USAGE_LOCAL),
        }
    }
    if flg.sort_mode && flg.read_only {
        ctx.eprint(&format!("{}: -s and -r are incompatible\n", prog));
        let _ = ctx.flush();
        std::process::exit(E_USAGE_LOCAL);
    }
    if g.operands.len() > 2 {
        usage(&mut ctx, E_USAGE_LOCAL);
    }

    let mut files = open_files(&flg, &root, &g.operands, &prog, &mut ctx);

    let (errors, changed) = if flg.sort_mode {
        files.pw.sort_pw();
        if let Some(s) = files.spw.as_mut() {
            s.sort_wrt(&files.pw);
        }
        (0, true)
    } else {
        let e = check_pw_file(&mut files, &flg, &root, &mut ctx);
        let e2 = if files.is_shadow {
            check_spw_file(&mut files, &flg, &mut ctx)
        } else {
            0
        };
        (e + e2, false)
    };
    let changed =
        changed || files.pw.changed || files.spw.as_ref().map(|s| s.changed).unwrap_or(false);

    // close_files(changed): commit changed dbs, then unlock.
    if changed {
        if !files.pw.commit() {
            ctx.eprint(&format!(
                "{}: failure while writing changes to {}\n",
                prog, files.pw.filename
            ));
            if files.use_system_pw {
                syslog_msg(
                    3,
                    &prog,
                    &format!("failure while writing changes to {}", files.pw.filename),
                );
            }
            fail_exit(E_CANTUPDATE, &mut files, &mut ctx);
        }
        if let Some(s) = files.spw.as_mut() {
            if s.isopen && !s.commit() {
                let name = s.filename.clone();
                ctx.eprint(&format!(
                    "{}: failure while writing changes to {}\n",
                    prog, name
                ));
                if files.use_system_spw {
                    syslog_msg(
                        3,
                        &prog,
                        &format!("failure while writing changes to {}", name),
                    );
                }
                fail_exit(E_CANTUPDATE, &mut files, &mut ctx);
            }
        }
    }
    if let Some(s) = files.spw.as_mut() {
        if s.locked && !commonio_unlock(s, &mut ctx) {
            ctx.eprint(&format!("{}: failed to unlock {}\n", prog, s.filename));
            if files.use_system_spw {
                syslog_msg(3, &prog, &format!("failed to unlock {}", s.filename));
            }
        }
    }
    if files.pw.locked && !commonio_unlock(&mut files.pw, &mut ctx) {
        ctx.eprint(&format!(
            "{}: failed to unlock {}\n",
            prog, files.pw.filename
        ));
        if files.use_system_pw {
            syslog_msg(3, &prog, &format!("failed to unlock {}", files.pw.filename));
        }
    }

    if !flg.read_only {
        nscd_flush_cache("passwd", &mut ctx);
        sssd_flush_cache(true, false, &mut ctx);
    }

    if errors != 0 {
        ctx.print(&format!(
            "{}: {}\n",
            prog,
            if changed {
                "the files have been updated"
            } else {
                "no changes"
            }
        ));
    }
    let _ = ctx.flush();
    std::process::ExitCode::from(if errors != 0 { E_BADENTRY } else { E_SUCCESS } as u8)
}
