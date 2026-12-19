//! pwunconv — faithful port of shadow's pwunconv(8) (pwunconv.c).
//!
//! Converts /etc/shadow passwords back into /etc/passwd and deletes
//! /etc/shadow. Does nothing when the shadow file is absent.

use shadow_utils::{
    basename, commonio_lock, commonio_unlock, file_present, nscd_flush_cache, process_root_flag,
    sssd_flush_cache, syslog_send, under_root, CommonioDb, Ctx, DbKind, Getopt, OptSpec, E_SUCCESS,
};

// pwunconv.c exit codes.
const E_USAGE_LOCAL: i32 = 2;
const E_NOPERM: i32 = 1;
const E_FAILURE: i32 = 3;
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

/// fail_exit(): unlock spw then pw (pwunconv.c order), print failures.
fn fail_exit(code: i32, files: &mut Files, ctx: &mut Ctx) -> ! {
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
    let _ = ctx.flush();
    std::process::exit(code);
}

fn main() -> std::process::ExitCode {
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let argv0 = argv.first().cloned().unwrap_or_else(|| "pwunconv".into());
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

    let login_defs = under_root(&root, "/etc/login.defs");
    let shadow_path = under_root(&root, "/etc/shadow");
    if !file_present(&shadow_path, &login_defs) {
        // shadow not installed, do nothing
        return std::process::ExitCode::SUCCESS;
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
            path: shadow_path,
            entries: Vec::new(),
            changed: false,
            readonly: true, // opened O_RDONLY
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
        fail_exit(E_NOPERM, &mut files, &mut ctx);
    }

    if !commonio_lock(&mut files.spw, &lock_dir, &prog, &mut ctx) {
        ctx.eprint(&format!(
            "{}: cannot lock {}; try again later.\n",
            prog, files.spw.filename
        ));
        fail_exit(E_PWDBUSY, &mut files, &mut ctx);
    }
    // spw_open(O_RDONLY): no O_CREAT — a missing file is an error here,
    // but spw_file_present() already guaranteed it exists.
    if files.spw.load().is_err() {
        ctx.eprint(&format!("{}: cannot open {}\n", prog, files.spw.filename));
        fail_exit(E_NOPERM, &mut files, &mut ctx);
    }

    // For every passwd entry that has a shadow counterpart, restore the
    // shadow password when passwd holds "x"; pw_update is unconditional
    // (marks the entry changed even when nothing differs).
    let mut i = 0usize;
    while i < files.pw.entries.len() {
        let pw_name = match &files.pw.entries[i].pw {
            Some(p) => p.name.clone(),
            None => {
                i += 1;
                continue;
            }
        };
        let sp_passwd = match files.spw.locate(&pw_name) {
            Some(si) => files.spw.entries[si].sp.as_ref().map(|s| s.passwd.clone()),
            None => None,
        };
        let Some(sp_pwdp) = sp_passwd else {
            i += 1;
            continue;
        };
        let mut pwent = files.pw.entries[i].pw.clone().unwrap();
        if pwent.passwd == "x" {
            pwent.passwd = sp_pwdp;
        }
        if !files.pw.update(&pwent) {
            ctx.eprint(&format!(
                "{}: failed to prepare the new {} entry '{}'\n",
                prog, files.pw.filename, pwent.name
            ));
            fail_exit(E_FAILURE, &mut files, &mut ctx);
        }
        i += 1;
    }

    // spw_close() — was only open O_RDONLY, nothing to write.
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

    // unlink(SHADOW) — the logical "/etc/shadow" path inside the chroot.
    if std::fs::remove_file(under_root(&root, "/etc/shadow")).is_err() {
        ctx.eprint(&format!("{}: cannot delete {}\n", prog, "/etc/shadow"));
        syslog_msg(4, &prog, "cannot delete /etc/shadow");
        fail_exit(E_FAILURE, &mut files, &mut ctx);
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
    if !commonio_unlock(&mut files.pw, &mut ctx) {
        ctx.eprint(&format!(
            "{}: failed to unlock {}\n",
            prog, files.pw.filename
        ));
        syslog_msg(3, &prog, &format!("failed to unlock {}", files.pw.filename));
    }

    nscd_flush_cache("passwd", &mut ctx);
    sssd_flush_cache(true, false, &mut ctx);

    let _ = ctx.flush();
    std::process::ExitCode::SUCCESS
}
