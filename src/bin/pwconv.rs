//! pwconv — faithful port of shadow's pwconv(8) (pwconv.c).
//!
//! Creates or updates /etc/shadow from /etc/passwd: shadow entries for
//! users missing from passwd are removed; passwd entries whose password
//! is not "x" get their password moved into shadow (with aging defaults
//! from login.defs) and /etc/passwd is rewritten with "x".

use shadow_utils::{
    basename, commonio_lock, commonio_unlock, getdef_num, gettime, nscd_flush_cache,
    process_root_flag, sssd_flush_cache, syslog_send, under_root, CommonioDb, Ctx, DbKind, Getopt,
    OptSpec, SpwdEntry, E_SUCCESS,
};

// pwconv.c local exit codes.
const E_USAGE_LOCAL: i32 = 2;
const E_FAILURE: i32 = 3;
const E_MISSING: i32 = 4;
const E_PWDBUSY: i32 = 5;

const SPECS: &[OptSpec] = &[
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
];

fn usage(ctx: &mut Ctx, status: i32) -> ! {
    let text = format!(
        "Usage: {} [options]\n\nOptions:\n  -h, --help                    display this help message and exit\n  -R, --root CHROOT_DIR         directory to chroot into\n\n",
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
        "localhost",
        prog,
        std::process::id(),
        msg
    ));
}

struct Files {
    pw: CommonioDb,
    spw: CommonioDb,
}

/// fail_exit(): unlock pw then spw (commonio_unlock commits pending
/// changes), print unlock failures, then exit.
fn fail_exit(code: i32, files: &mut Files, ctx: &mut Ctx) -> ! {
    if files.pw.locked && !commonio_unlock(&mut files.pw, ctx) {
        ctx.eprint(&format!(
            "{}: failed to unlock {}\n",
            ctx.prog, files.pw.filename
        ));
        syslog_msg(
            3,
            &ctx.prog,
            &format!("failed to unlock {}", files.pw.filename),
        );
    }
    if files.spw.locked && !commonio_unlock(&mut files.spw, ctx) {
        ctx.eprint(&format!(
            "{}: failed to unlock {}\n",
            ctx.prog, files.spw.filename
        ));
        syslog_msg(
            3,
            &ctx.prog,
            &format!("failed to unlock {}", files.spw.filename),
        );
    }
    let _ = ctx.flush();
    std::process::exit(code);
}

fn main() -> std::process::ExitCode {
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let argv0 = argv.first().cloned().unwrap_or_else(|| "pwconv".into());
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
    for (c, _arg) in &mut g {
        match c {
            'h' => usage(&mut ctx, E_SUCCESS),
            'R' => {}
            _ => usage(&mut ctx, E_USAGE_LOCAL),
        }
    }
    if !g.operands.is_empty() {
        usage(&mut ctx, E_USAGE_LOCAL);
    }

    let mut files = Files {
        pw: CommonioDb {
            kind: DbKind::Passwd,
            filename: "/etc/passwd".into(),
            path: under_root(&root, "/etc/passwd"),
            entries: Vec::new(),
            changed: false,
            readonly: false,
            locked: false,
            isopen: false,
            setname: false,
            group_max_members: 0,
            file_stat: None,
            nss_group_file: under_root(&root, "/etc/group"),
        },
        spw: CommonioDb {
            kind: DbKind::Shadow,
            filename: "/etc/shadow".into(),
            path: under_root(&root, "/etc/shadow"),
            entries: Vec::new(),
            changed: false,
            readonly: false,
            locked: false,
            isopen: false,
            setname: false,
            group_max_members: 0,
            file_stat: None,
            nss_group_file: under_root(&root, "/etc/group"),
        },
    };

    let lock_dir = under_root(&root, "/etc");

    if !commonio_lock(&mut files.pw, &lock_dir, &prog, &mut ctx) {
        ctx.eprint(&format!(
            "{}: cannot lock {}; try again later.\n",
            prog, files.pw.filename
        ));
        fail_exit(E_PWDBUSY, &mut files, &mut ctx);
    }
    if files.pw.load_create().is_err() {
        ctx.eprint(&format!("{}: cannot open {}\n", prog, files.pw.filename));
        fail_exit(E_MISSING, &mut files, &mut ctx);
    }

    if !commonio_lock(&mut files.spw, &lock_dir, &prog, &mut ctx) {
        ctx.eprint(&format!(
            "{}: cannot lock {}; try again later.\n",
            prog, files.spw.filename
        ));
        fail_exit(E_PWDBUSY, &mut files, &mut ctx);
    }
    if files.spw.load_create().is_err() {
        ctx.eprint(&format!("{}: cannot open {}\n", prog, files.spw.filename));
        fail_exit(E_FAILURE, &mut files, &mut ctx);
    }

    let login_defs = under_root(&root, "/etc/login.defs");

    // Remove /etc/shadow entries for users not in /etc/passwd.
    // spw_remove()+rewind per hit == removing every orphan entry.
    let mut i = 0usize;
    while i < files.spw.entries.len() {
        let name = match &files.spw.entries[i].sp {
            Some(s) => s.name.clone(),
            None => {
                i += 1;
                continue;
            }
        };
        if files.pw.locate(&name).is_some() {
            i += 1;
            continue;
        }
        if !files.spw.remove_name(&name) {
            ctx.eprint(&format!(
                "{}: cannot remove entry '{}' from {}\n",
                prog, name, files.spw.filename
            ));
            fail_exit(E_FAILURE, &mut files, &mut ctx);
        }
        // rewind() restarts the scan at the first entry.
        i = 0;
    }

    // Update shadow entries whose passwd password is not "x"; add
    // missing shadow entries; rewrite passwd passwords to "x".
    let mut i = 0usize;
    while i < files.pw.entries.len() {
        let (pw_name, pw_passwd) = match &files.pw.entries[i].pw {
            Some(p) => (p.name.clone(), p.passwd.clone()),
            None => {
                i += 1;
                continue;
            }
        };
        let sp_idx = files.spw.locate(&pw_name);
        let mut spent = if let Some(si) = sp_idx {
            let sp = files.spw.entries[si].sp.clone().unwrap();
            if pw_passwd == "x" {
                i += 1;
                continue;
            }
            sp
        } else {
            SpwdEntry {
                name: pw_name.clone(),
                passwd: String::new(),
                lstchg: -1,
                min: getdef_num("PASS_MIN_DAYS", &login_defs, -1),
                max: getdef_num("PASS_MAX_DAYS", &login_defs, -1),
                warn: getdef_num("PASS_WARN_AGE", &login_defs, -1),
                inact: -1,
                expire: -1,
                flag: None,
            }
        };
        spent.passwd = pw_passwd;
        spent.lstchg = gettime() / 86400;
        if spent.lstchg == 0 {
            spent.lstchg = -1;
        }
        if !files.spw.update_sp(&spent) {
            ctx.eprint(&format!(
                "{}: failed to prepare the new {} entry '{}'\n",
                prog, files.spw.filename, spent.name
            ));
            fail_exit(E_FAILURE, &mut files, &mut ctx);
        }
        // remove password from /etc/passwd (pw_update → commonio_update,
        // including the duplicate-name check)
        let mut pwent = files.pw.entries[i].pw.clone().unwrap();
        pwent.passwd = "x".into();
        if !files.pw.update(&pwent) {
            ctx.eprint(&format!(
                "{}: failed to prepare the new {} entry '{}'\n",
                prog, files.pw.filename, pwent.name
            ));
            fail_exit(E_FAILURE, &mut files, &mut ctx);
        }
        i += 1;
    }

    if !files.spw.commit() {
        ctx.eprint(&format!(
            "{}: failure while writing changes to {}\n",
            prog, files.spw.filename
        ));
        syslog_msg(
            4,
            &prog,
            &format!("failure while writing changes to {}", files.spw.filename),
        );
        fail_exit(E_FAILURE, &mut files, &mut ctx);
    }
    files.spw.isopen = false;
    if !files.pw.commit() {
        ctx.eprint(&format!(
            "{}: failure while writing changes to {}\n",
            prog, files.pw.filename
        ));
        syslog_msg(
            4,
            &prog,
            &format!("failure while writing changes to {}", files.pw.filename),
        );
        fail_exit(E_FAILURE, &mut files, &mut ctx);
    }
    files.pw.isopen = false;

    // /etc/passwd- (backup file): chmod 0600, ignore ENOENT only.
    let backup = under_root(&root, "/etc/passwd-");
    {
        use std::os::unix::fs::PermissionsExt;
        match std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o600)) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(2) => {}
            Err(_) => {
                ctx.eprint(&format!(
                    "{}: failed to change the mode of {} to 0600\n",
                    prog, "/etc/passwd-"
                ));
                syslog_msg(
                    4,
                    &prog,
                    "failed to change the mode of /etc/passwd- to 0600",
                );
            }
        }
    }

    if !commonio_unlock(&mut files.pw, &mut ctx) {
        ctx.eprint(&format!(
            "{}: failed to unlock {}\n",
            prog, files.pw.filename
        ));
        syslog_msg(3, &prog, &format!("failed to unlock {}", files.pw.filename));
    }
    if !commonio_unlock(&mut files.spw, &mut ctx) {
        ctx.eprint(&format!(
            "{}: failed to unlock {}\n",
            prog, files.spw.filename
        ));
        syslog_msg(
            3,
            &prog,
            &format!("failed to unlock {}", files.spw.filename),
        );
    }

    nscd_flush_cache("passwd", &mut ctx);
    sssd_flush_cache(true, false, &mut ctx);

    let _ = ctx.flush();
    std::process::ExitCode::SUCCESS
}
