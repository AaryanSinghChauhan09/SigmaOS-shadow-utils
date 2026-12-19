//! grpunconv — faithful port of shadow's grpunconv(8) (grpunconv.c).
//!
//! Converts /etc/gshadow passwords back into /etc/group and deletes
//! /etc/gshadow. Does nothing when the gshadow file is absent.

use shadow_utils::{
    basename, commonio_lock, commonio_unlock, file_present, nscd_flush_cache, process_root_flag,
    sssd_flush_cache, syslog_send, under_root, CommonioDb, Ctx, DbKind, Getopt, OptSpec, E_SUCCESS,
};

// grpunconv.c exit codes.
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
    gr: CommonioDb,
    sgr: CommonioDb,
}

/// fail_exit(): unlock gr then sgr (grpunconv.c order), print failures.
fn fail_exit(code: i32, files: &mut Files, ctx: &mut Ctx) -> ! {
    if files.gr.locked && !commonio_unlock(&mut files.gr, ctx) {
        ctx.eprint(&format!(
            "{}: failed to unlock {}\n",
            ctx.prog, files.gr.filename
        ));
        syslog_msg(
            3,
            &ctx.prog,
            &format!("failed to unlock {}", files.gr.filename),
        );
    }
    if files.sgr.locked && !commonio_unlock(&mut files.sgr, ctx) {
        ctx.eprint(&format!(
            "{}: failed to unlock {}\n",
            ctx.prog, files.sgr.filename
        ));
        syslog_msg(
            3,
            &ctx.prog,
            &format!("failed to unlock {}", files.sgr.filename),
        );
    }
    let _ = ctx.flush();
    std::process::exit(code);
}

fn main() -> std::process::ExitCode {
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let argv0 = argv.first().cloned().unwrap_or_else(|| "grpunconv".into());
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
    let gshadow_path = under_root(&root, "/etc/gshadow");
    if !file_present(&gshadow_path, &login_defs) {
        // no /etc/gshadow, nothing to do
        return std::process::ExitCode::SUCCESS;
    }

    let mut files = Files {
        gr: CommonioDb {
            kind: DbKind::Group,
            filename: "/etc/group".into(),
            path: under_root(&root, "/etc/group"),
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
        sgr: CommonioDb {
            kind: DbKind::Gshadow,
            filename: "/etc/gshadow".into(),
            path: gshadow_path,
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

    if !commonio_lock(&mut files.gr, &lock_dir, &prog, &mut ctx) {
        ctx.eprint(&format!(
            "{}: cannot lock {}; try again later.\n",
            prog, files.gr.filename
        ));
        fail_exit(E_PWDBUSY, &mut files, &mut ctx);
    }
    if files.gr.load_create().is_err() {
        ctx.eprint(&format!("{}: cannot open {}\n", prog, files.gr.filename));
        fail_exit(E_NOPERM, &mut files, &mut ctx);
    }

    if !commonio_lock(&mut files.sgr, &lock_dir, &prog, &mut ctx) {
        ctx.eprint(&format!(
            "{}: cannot lock {}; try again later.\n",
            prog, files.sgr.filename
        ));
        fail_exit(E_PWDBUSY, &mut files, &mut ctx);
    }
    // sgr_open(O_RDONLY).
    if files.sgr.load().is_err() {
        ctx.eprint(&format!("{}: cannot open {}\n", prog, files.sgr.filename));
        fail_exit(E_NOPERM, &mut files, &mut ctx);
    }

    // For every group with a gshadow counterpart whose group password
    // is "x", restore the gshadow password into /etc/group.
    let mut i = 0usize;
    while i < files.gr.entries.len() {
        let gr_name = match &files.gr.entries[i].gr {
            Some(g) => g.name.clone(),
            None => {
                i += 1;
                continue;
            }
        };
        let sg_passwd = match files.sgr.locate(&gr_name) {
            Some(si) => files.sgr.entries[si].sg.as_ref().map(|s| s.passwd.clone()),
            None => None,
        };
        let Some(sg_pwdp) = sg_passwd else {
            i += 1;
            continue;
        };
        let cur = files.gr.entries[i].gr.clone().unwrap();
        if cur.passwd != "x" {
            i += 1;
            continue;
        }
        let mut grent = cur;
        grent.passwd = sg_pwdp;
        if !files.gr.update_gr(&grent) {
            ctx.eprint(&format!(
                "{}: failed to prepare the new {} entry '{}'\n",
                prog, files.gr.filename, grent.name
            ));
            fail_exit(E_FAILURE, &mut files, &mut ctx);
        }
        i += 1;
    }

    // sgr_close() — was only open O_RDONLY.
    files.sgr.isopen = false;

    if !files.gr.commit() {
        ctx.eprint(&format!(
            "{}: failure while writing changes to {}\n",
            prog, files.gr.filename
        ));
        syslog_msg(
            4,
            &prog,
            &format!("failure while writing changes to {}", files.gr.filename),
        );
        fail_exit(E_FAILURE, &mut files, &mut ctx);
    }
    files.gr.isopen = false;

    // unlink(SGROUP_FILE).
    if std::fs::remove_file(under_root(&root, "/etc/gshadow")).is_err() {
        ctx.eprint(&format!("{}: cannot delete {}\n", prog, "/etc/gshadow"));
        syslog_msg(4, &prog, "cannot delete /etc/gshadow");
        fail_exit(E_FAILURE, &mut files, &mut ctx);
    }

    if !commonio_unlock(&mut files.gr, &mut ctx) {
        ctx.eprint(&format!(
            "{}: failed to unlock {}\n",
            prog, files.gr.filename
        ));
        syslog_msg(3, &prog, &format!("failed to unlock {}", files.gr.filename));
    }
    if !commonio_unlock(&mut files.sgr, &mut ctx) {
        ctx.eprint(&format!(
            "{}: failed to unlock {}\n",
            prog, files.sgr.filename
        ));
        syslog_msg(
            3,
            &prog,
            &format!("failed to unlock {}", files.sgr.filename),
        );
    }

    nscd_flush_cache("group", &mut ctx);
    sssd_flush_cache(false, true, &mut ctx);

    let _ = ctx.flush();
    std::process::ExitCode::SUCCESS
}
