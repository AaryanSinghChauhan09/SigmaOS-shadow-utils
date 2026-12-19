//! groupdel — faithful port of shadow 4.13 groupdel (Debian
//! 4ubuntu3.4 semantics): getopt pre-passes (-R root, -P prefix),
//! primary-group busy check over the passwd db, group/gshadow
//! commonio removal with the cleanup-stack semantics (error exits
//! still run registered unlocks, which close WITHOUT writing —
//! commonio_unlock sets readonly first).

use shadow_utils::*;
use std::io::Write;
use std::process::ExitCode;

const E_SUCCESS: i32 = 0;
const E_USAGE: i32 = 2;
const E_NOTFOUND: i32 = 6;
const E_GROUP_BUSY: i32 = 8;
const E_GRP_UPDATE: i32 = 10;

static SPECS: &[OptSpec] = &[
    OptSpec {
        short: 'h',
        long: "help",
        has_arg: 0,
    },
    OptSpec {
        short: 'f',
        long: "force",
        has_arg: 0,
    },
    OptSpec {
        short: 'R',
        long: "root",
        has_arg: 1,
    },
    OptSpec {
        short: 'P',
        long: "prefix",
        has_arg: 1,
    },
    // long-only --extrausers (EXTRAUSERS_OPT = 100000)
    OptSpec {
        short: '\u{186a0}',
        long: "extrausers",
        has_arg: 0,
    },
];

fn usage(ctx: &mut Ctx, status: i32) -> ! {
    let out = if status == E_SUCCESS {
        &mut ctx.out
    } else {
        &mut ctx.err
    };
    let _ = writeln!(out, "Usage: {} [options] GROUP", ctx.prog);
    let _ = writeln!(out);
    let _ = writeln!(out, "Options:");
    for l in [
        "  -h, --help                    display this help message and exit",
        "  -R, --root CHROOT_DIR         directory to chroot into",
        "  -P, --prefix PREFIX_DIR       prefix directory where are located the /etc/* files",
        "  -f, --force                   delete group even if it is the primary group of a user",
        "      --extrausers              Use the extra users database",
        "",
    ] {
        let _ = writeln!(out, "{}", l);
    }
    let _ = ctx.flush();
    std::process::exit(status);
}

/// cleanup_functions stack entries (libmisc/cleanup*.c).
#[derive(Clone, Debug, PartialEq)]
enum Cl {
    UnlockGr,
    UnlockSgr,
    RepDelGrp,
    RepDelGrpDb,
    RepDelSgrDb,
}

struct Dbs {
    gr: CommonioDb,
    sgr: Option<CommonioDb>,
}

struct App {
    prog: String,
    ctx: Ctx,
    gname: String,
    dbs: Dbs,
    stack: Vec<Cl>,
}

impl App {
    /// do_cleanups(): run remaining cleanups LIFO.
    fn bail(&mut self, code: i32) -> i32 {
        while let Some(c) = self.stack.pop() {
            self.exec(c);
        }
        code
    }

    fn exec(&mut self, c: Cl) {
        match c {
            Cl::UnlockGr => self.unlock_gr(),
            Cl::UnlockSgr => {
                if self.dbs.sgr.is_some() {
                    let mut s = self.dbs.sgr.take().unwrap();
                    let ok = commonio_unlock(&mut s, &mut self.ctx);
                    self.dbs.sgr = Some(s);
                    if !ok {
                        let fname = self.dbs.sgr.as_ref().unwrap().filename.clone();
                        self.ctx
                            .eprint(&format!("{}: failed to unlock {}\n", self.prog, fname));
                        syslog_fmt(&self.prog, 3, &format!("failed to unlock {}", fname));
                    }
                }
            }
            Cl::RepDelGrp => syslog_fmt(
                &self.prog,
                3,
                &format!("failed to remove group {}", self.gname),
            ),
            Cl::RepDelGrpDb => syslog_fmt(
                &self.prog,
                3,
                &format!(
                    "failed to remove group {} from {}",
                    self.gname, self.dbs.gr.filename
                ),
            ),
            Cl::RepDelSgrDb => {
                if let Some(s) = &self.dbs.sgr {
                    syslog_fmt(
                        &self.prog,
                        3,
                        &format!("failed to remove group {} from {}", self.gname, s.filename),
                    );
                }
            }
        }
    }

    /// cleanup_unlock_group(): gr_unlock + diagnostics on failure.
    fn unlock_gr(&mut self) {
        let fname = self.dbs.gr.filename.clone();
        if !commonio_unlock(&mut self.dbs.gr, &mut self.ctx) {
            self.ctx
                .eprint(&format!("{}: failed to unlock {}\n", self.prog, fname));
            syslog_fmt(&self.prog, 3, &format!("failed to unlock {}", fname));
        }
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let argv0 = argv.first().cloned().unwrap_or_else(|| "groupdel".into());
    let prog = basename(&argv0);
    let mut ctx = Ctx::new(&argv0);

    let mut errbuf: Vec<u8> = Vec::new();
    let root = match process_root_flag(SPECS, &argv, &prog, &argv0, &mut errbuf) {
        Ok(r) => r,
        Err(code) => {
            let _ = std::io::stderr().write_all(&errbuf);
            return ExitCode::from(code as u8);
        }
    };
    set_nss_root(root.clone());
    let _prefix = process_prefix_flag(&argv[1..], SPECS, &argv0);

    // ---- process_flags ----
    let mut check_group_busy = true;
    let mut use_extrausers = false;
    let group_name: String;

    {
        let mut g = Getopt::new(&argv[1..], SPECS, &argv0);
        for (c, _arg) in &mut g {
            match c {
                'h' => usage(&mut ctx, E_SUCCESS),
                'f' => check_group_busy = false,
                'R' | 'P' => {}
                '\u{186a0}' => use_extrausers = true,
                _ => usage(&mut ctx, E_USAGE),
            }
        }
        if g.operands.len() != 1 {
            usage(&mut ctx, E_USAGE);
        }
        group_name = g.operands[0].clone();
    }

    // ---- is_shadow_grp = sgr_file_present() (pre-extrausers dbs) ----
    let login_defs = login_defs_path(&root);
    let (_, def_sgr_path) = prefixed_db_path(&root, "/etc/gshadow");
    let is_shadow_grp = getdef_bool("FORCE_SHADOW", &login_defs) || def_sgr_path.exists();

    // ---- quick existence check: prefix_getgrnam ----
    let Some(grp) = prefix_getgrnam(&group_name, &root) else {
        ctx.eprint(&format!(
            "{}: group '{}' does not exist\n",
            prog, group_name
        ));
        let _ = ctx.flush();
        return ExitCode::from(E_NOTFOUND as u8);
    };
    let group_id = grp.gid;
    let gname = group_name.clone();

    // ---- group_busy: primary group of any user? ----
    if check_group_busy {
        for pwd in prefix_getpwent_all(&root) {
            if pwd.gid == group_id {
                ctx.eprint(&format!(
                    "{}: cannot remove the primary group of user '{}'\n",
                    prog, pwd.name
                ));
                let _ = ctx.flush();
                return ExitCode::from(E_GROUP_BUSY as u8);
            }
        }
    }

    // ---- --extrausers: switch db names ----
    let (gr_fname, gr_path) = if use_extrausers {
        (
            "/var/lib/extrausers/group".to_string(),
            under_root(&root, "/var/lib/extrausers/group"),
        )
    } else {
        prefixed_db_path(&root, "/etc/group")
    };
    let (sgr_fname, sgr_path) = if use_extrausers {
        (
            "/var/lib/extrausers/gshadow".to_string(),
            under_root(&root, "/var/lib/extrausers/gshadow"),
        )
    } else {
        prefixed_db_path(&root, "/etc/gshadow")
    };

    // ---- db handles ----
    let max_members = getdef_ulong("MAX_MEMBERS_PER_GROUP", &login_defs, 0) as usize;
    let gr = CommonioDb {
        kind: DbKind::Group,
        filename: gr_fname,
        path: gr_path,
        entries: Vec::new(),
        changed: false,
        readonly: false,
        locked: false,
        isopen: false,
        setname: false,
        group_max_members: max_members,
        file_stat: None,
        nss_group_file: under_root(&root, "/etc/group"),
    };
    let sgr = is_shadow_grp.then(|| CommonioDb {
        kind: DbKind::Gshadow,
        filename: sgr_fname,
        path: sgr_path,
        entries: Vec::new(),
        changed: false,
        readonly: false,
        locked: false,
        isopen: false,
        setname: false,
        group_max_members: 0,
        file_stat: None,
        nss_group_file: under_root(&root, "/etc/group"),
    });
    let mut app = App {
        prog: prog.clone(),
        ctx,
        gname: gname.clone(),
        dbs: Dbs { gr, sgr },
        stack: Vec::new(),
    };

    // ---- open_files ----
    let lock_dir = under_root(&root, "/etc");
    if !commonio_lock(&mut app.dbs.gr, &lock_dir, &app.prog, &mut app.ctx) {
        app.ctx.eprint(&format!(
            "{}: cannot lock {}; try again later.\n",
            app.prog, app.dbs.gr.filename
        ));
        let code = app.bail(E_GRP_UPDATE);
        let _ = app.ctx.flush();
        return ExitCode::from(code as u8);
    }
    app.stack.push(Cl::UnlockGr);
    if is_shadow_grp {
        if let Some(s) = app.dbs.sgr.as_mut() {
            if !commonio_lock(s, &lock_dir, &app.prog, &mut app.ctx) {
                let fname = s.filename.clone();
                app.ctx.eprint(&format!(
                    "{}: cannot lock {}; try again later.\n",
                    app.prog, fname
                ));
                let code = app.bail(E_GRP_UPDATE);
                let _ = app.ctx.flush();
                return ExitCode::from(code as u8);
            }
        }
        app.stack.push(Cl::UnlockSgr);
    }
    app.stack.push(Cl::RepDelGrp);

    if app.dbs.gr.load_create().is_err() {
        let fname = app.dbs.gr.filename.clone();
        app.ctx
            .eprint(&format!("{}: cannot open {}\n", app.prog, fname));
        syslog_fmt(&app.prog, 4, &format!("cannot open {}", fname));
        let code = app.bail(E_GRP_UPDATE);
        let _ = app.ctx.flush();
        return ExitCode::from(code as u8);
    }
    // group_open_hook(): merge split groups when MAX_MEMBERS_PER_GROUP > 0.
    if max_members > 0 {
        app.dbs.gr.merge_duplicate_groups();
    }
    if let Some(s) = app.dbs.sgr.as_mut() {
        if s.load_create().is_err() {
            let fname = s.filename.clone();
            app.ctx
                .eprint(&format!("{}: cannot open {}\n", app.prog, fname));
            syslog_fmt(&app.prog, 4, &format!("cannot open {}", fname));
            let code = app.bail(E_GRP_UPDATE);
            let _ = app.ctx.flush();
            return ExitCode::from(code as u8);
        }
    }

    // ---- grp_update ----
    app.stack.push(Cl::RepDelGrpDb);
    if is_shadow_grp {
        app.stack.push(Cl::RepDelSgrDb);
    }
    if !app.dbs.gr.remove_name(&gname) {
        app.ctx.eprint(&format!(
            "{}: cannot remove entry '{}' from {}\n",
            app.prog, gname, app.dbs.gr.filename
        ));
        let code = app.bail(E_GRP_UPDATE);
        let _ = app.ctx.flush();
        return ExitCode::from(code as u8);
    }
    if is_shadow_grp {
        if let Some(s) = app.dbs.sgr.as_mut() {
            if s.locate(&gname).is_some() && !s.remove_name(&gname) {
                let fname = s.filename.clone();
                app.ctx.eprint(&format!(
                    "{}: cannot remove entry '{}' from {}\n",
                    app.prog, gname, fname
                ));
                let code = app.bail(E_GRP_UPDATE);
                let _ = app.ctx.flush();
                return ExitCode::from(code as u8);
            }
        }
    }

    // ---- close_files ----
    if !app.dbs.gr.commit() {
        app.ctx.eprint(&format!(
            "{}: failure while writing changes to {}\n",
            app.prog, app.dbs.gr.filename
        ));
        let code = app.bail(E_GRP_UPDATE);
        let _ = app.ctx.flush();
        return ExitCode::from(code as u8);
    }
    syslog_fmt(
        &app.prog,
        6,
        &format!("group '{}' removed from {}", gname, app.dbs.gr.filename),
    );
    app.stack.retain(|c| *c != Cl::RepDelGrpDb);
    app.unlock_gr();
    app.stack.retain(|c| *c != Cl::UnlockGr);
    if is_shadow_grp {
        if let Some(s) = app.dbs.sgr.as_mut() {
            if !s.commit() {
                app.ctx.eprint(&format!(
                    "{}: failure while writing changes to {}\n",
                    app.prog, s.filename
                ));
                let code = app.bail(E_GRP_UPDATE);
                let _ = app.ctx.flush();
                return ExitCode::from(code as u8);
            }
            let fname = s.filename.clone();
            syslog_fmt(
                &app.prog,
                6,
                &format!("group '{}' removed from {}", gname, fname),
            );
        }
        app.stack.retain(|c| *c != Cl::RepDelSgrDb);
        if app.dbs.sgr.is_some() {
            let mut s = app.dbs.sgr.take().unwrap();
            let fname = s.filename.clone();
            let ok = commonio_unlock(&mut s, &mut app.ctx);
            app.dbs.sgr = Some(s);
            if !ok {
                app.ctx
                    .eprint(&format!("{}: failed to unlock {}\n", app.prog, fname));
                syslog_fmt(&app.prog, 3, &format!("failed to unlock {}", fname));
            }
        }
        app.stack.retain(|c| *c != Cl::UnlockSgr);
    }
    syslog_fmt(&app.prog, 6, &format!("group '{}' removed", gname));
    app.stack.retain(|c| *c != Cl::RepDelGrp);

    nscd_flush_cache("group", &mut app.ctx);
    sssd_flush_cache(false, true, &mut app.ctx);
    let _ = app.ctx.flush();
    ExitCode::SUCCESS
}
