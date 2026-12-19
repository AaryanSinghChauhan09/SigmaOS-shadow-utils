//! grpconv — faithful port of shadow's grpconv(8) (grpconv.c).
//!
//! Creates or updates /etc/gshadow from /etc/group: gshadow entries for
//! groups missing from group are removed; group entries whose password
//! is not "x" get their password moved into gshadow and /etc/group is
//! rewritten with "x".

use shadow_utils::{
    basename, commonio_lock, commonio_unlock, nscd_flush_cache, process_root_flag,
    sssd_flush_cache, syslog_send, under_root, CommonioDb, Ctx, DbKind, Getopt, OptSpec, SgrpEntry,
    E_SUCCESS,
};

// grpconv.c exit codes (literals in the source).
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

/// fail_exit(): unlock gr then sgr, print unlock failures, exit.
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
    let argv0 = argv.first().cloned().unwrap_or_else(|| "grpconv".into());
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
            path: under_root(&root, "/etc/gshadow"),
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
    if files.sgr.load_create().is_err() {
        ctx.eprint(&format!("{}: cannot open {}\n", prog, files.sgr.filename));
        fail_exit(E_NOPERM, &mut files, &mut ctx);
    }

    // Remove /etc/gshadow entries for groups not in /etc/group.
    let mut i = 0usize;
    while i < files.sgr.entries.len() {
        let name = match &files.sgr.entries[i].sg {
            Some(s) => s.name.clone(),
            None => {
                i += 1;
                continue;
            }
        };
        if files.gr.locate(&name).is_some() {
            i += 1;
            continue;
        }
        if !files.sgr.remove_name(&name) {
            ctx.eprint(&format!(
                "{}: cannot remove entry '{}' from {}\n",
                prog, name, files.sgr.filename
            ));
            fail_exit(E_FAILURE, &mut files, &mut ctx);
        }
        i = 0;
    }

    // Update gshadow entries whose group password is not "x"; add
    // missing gshadow entries; rewrite group passwords to "x".
    let mut i = 0usize;
    while i < files.gr.entries.len() {
        let grent = match &files.gr.entries[i].gr {
            Some(g) => g.clone(),
            None => {
                i += 1;
                continue;
            }
        };
        let sg_idx = files.sgr.locate(&grent.name);
        let sgent = if let Some(si) = sg_idx {
            let mut sg = files.sgr.entries[si].sg.clone().unwrap();
            if grent.passwd != "x" {
                sg.passwd = grent.passwd.clone();
            }
            sg
        } else {
            // sg_adm = &empty (a NULL member list); sg_mem = gr_mem.
            SgrpEntry {
                name: grent.name.clone(),
                passwd: grent.passwd.clone(),
                adm: Vec::new(),
                mem: grent.mem.clone(),
            }
        };
        if !files.sgr.update_sg(&sgent) {
            ctx.eprint(&format!(
                "{}: failed to prepare the new {} entry '{}'\n",
                prog, files.sgr.filename, sgent.name
            ));
            fail_exit(E_FAILURE, &mut files, &mut ctx);
        }
        // remove password from /etc/group
        let mut gr_new = grent.clone();
        gr_new.passwd = "x".into();
        if !files.gr.update_gr(&gr_new) {
            ctx.eprint(&format!(
                "{}: failed to prepare the new {} entry '{}'\n",
                prog, files.gr.filename, gr_new.name
            ));
            fail_exit(E_FAILURE, &mut files, &mut ctx);
        }
        i += 1;
    }

    if !files.sgr.commit() {
        ctx.eprint(&format!(
            "{}: failure while writing changes to {}\n",
            prog, files.sgr.filename
        ));
        syslog_msg(
            4,
            &prog,
            &format!("failure while writing changes to {}", files.sgr.filename),
        );
        fail_exit(E_FAILURE, &mut files, &mut ctx);
    }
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
    if !commonio_unlock(&mut files.gr, &mut ctx) {
        ctx.eprint(&format!(
            "{}: failed to unlock {}\n",
            prog, files.gr.filename
        ));
        syslog_msg(3, &prog, &format!("failed to unlock {}", files.gr.filename));
    }

    nscd_flush_cache("group", &mut ctx);
    sssd_flush_cache(false, true, &mut ctx);

    let _ = ctx.flush();
    std::process::ExitCode::SUCCESS
}
