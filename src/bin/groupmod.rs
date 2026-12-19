//! groupmod — faithful port of shadow 4.13 groupmod (Debian
//! 4ubuntu3.4 semantics): getopt pre-passes (-R root, -P prefix),
//! rename-via-update+remove, GID change with passwd primary-group
//! rewrite (pw db locked only when -g), gshadow update only when
//! -p/-n and a shadow entry exists (or is synthesized for -p on a
//! shadowed group), member-list replace/append (-U/-a), cleanup-stack
//! commit semantics.

use shadow_utils::*;
use std::io::Write;
use std::process::ExitCode;

const E_SUCCESS: i32 = 0;
const E_USAGE: i32 = 2;
const E_BAD_ARG: i32 = 3;
const E_GID_IN_USE: i32 = 4;
const E_NOTFOUND: i32 = 6;
const E_NAME_IN_USE: i32 = 9;
const E_GRP_UPDATE: i32 = 10;

static SPECS: &[OptSpec] = &[
    OptSpec {
        short: 'a',
        long: "append",
        has_arg: 0,
    },
    OptSpec {
        short: 'g',
        long: "gid",
        has_arg: 1,
    },
    OptSpec {
        short: 'h',
        long: "help",
        has_arg: 0,
    },
    OptSpec {
        short: 'n',
        long: "new-name",
        has_arg: 1,
    },
    OptSpec {
        short: 'o',
        long: "non-unique",
        has_arg: 0,
    },
    OptSpec {
        short: 'p',
        long: "password",
        has_arg: 1,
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
    OptSpec {
        short: 'U',
        long: "users",
        has_arg: 1,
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
        "  -a, --append                  append the users mentioned by -U option to the group ",
        "                                without removing existing user members",
        "  -g, --gid GID                 change the group ID to GID",
        "  -h, --help                    display this help message and exit",
        "  -n, --new-name NEW_GROUP      change the name to NEW_GROUP",
        "  -o, --non-unique              allow to use a duplicate (non-unique) GID",
        "  -p, --password PASSWORD       change the password to this (encrypted)",
        "                                PASSWORD",
        "  -R, --root CHROOT_DIR         directory to chroot into",
        "  -P, --prefix PREFIX_DIR       prefix directory where are located the /etc/* files",
        "  -U, --users USERS             list of user members of this group",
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
    UnlockPw,
    RepModGrp,
    RepModSgr,
    RepModPw,
}

struct Dbs {
    gr: CommonioDb,
    sgr: Option<CommonioDb>,
    pw: Option<CommonioDb>,
}

struct App {
    prog: String,
    ctx: Ctx,
    group_name: String,
    action_grp: String,
    action_sgr: String,
    action_pw: String,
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
            Cl::UnlockSgr => self.unlock_db_sgr(),
            Cl::UnlockPw => self.unlock_db_pw(),
            Cl::RepModGrp => syslog_fmt(
                &self.prog,
                3,
                &format!(
                    "failed to change {} ({})",
                    self.dbs.gr.filename, self.action_grp
                ),
            ),
            Cl::RepModSgr => {
                if let Some(s) = &self.dbs.sgr {
                    syslog_fmt(
                        &self.prog,
                        3,
                        &format!("failed to change {} ({})", s.filename, self.action_sgr),
                    );
                }
            }
            Cl::RepModPw => {
                if let Some(p) = &self.dbs.pw {
                    syslog_fmt(
                        &self.prog,
                        3,
                        &format!("failed to change {} ({})", p.filename, self.action_pw),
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

    fn unlock_db_sgr(&mut self) {
        if self.dbs.sgr.is_some() {
            let mut s = self.dbs.sgr.take().unwrap();
            let fname = s.filename.clone();
            let ok = commonio_unlock(&mut s, &mut self.ctx);
            self.dbs.sgr = Some(s);
            if !ok {
                self.ctx
                    .eprint(&format!("{}: failed to unlock {}\n", self.prog, fname));
                syslog_fmt(&self.prog, 3, &format!("failed to unlock {}", fname));
            }
        }
    }

    fn unlock_db_pw(&mut self) {
        if self.dbs.pw.is_some() {
            let mut p = self.dbs.pw.take().unwrap();
            let fname = p.filename.clone();
            let ok = commonio_unlock(&mut p, &mut self.ctx);
            self.dbs.pw = Some(p);
            if !ok {
                self.ctx
                    .eprint(&format!("{}: failed to unlock {}\n", self.prog, fname));
                syslog_fmt(&self.prog, 3, &format!("failed to unlock {}", fname));
            }
        }
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let argv0 = argv.first().cloned().unwrap_or_else(|| "groupmod".into());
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
    let mut aflg = false;
    let mut oflg = false;
    let mut gflg = false;
    let mut nflg = false;
    let mut pflg = false;
    let mut group_newid: u32 = 0;
    let mut group_newname: Option<String> = None;
    let mut group_passwd: Option<String> = None;
    let mut user_list: Option<String> = None;
    let group_name: String;

    {
        let mut g = Getopt::new(&argv[1..], SPECS, &argv0);
        for (c, arg) in &mut g {
            match c {
                'a' => aflg = true,
                'g' => {
                    gflg = true;
                    let bad = match &arg {
                        Some(a) => match get_gid(a) {
                            Some(v) if v != u32::MAX => {
                                group_newid = v;
                                false
                            }
                            _ => true,
                        },
                        None => true,
                    };
                    if bad {
                        ctx.eprint(&format!(
                            "{}: invalid group ID '{}'\n",
                            prog,
                            arg.as_deref().unwrap_or("")
                        ));
                        let _ = ctx.flush();
                        return ExitCode::from(E_BAD_ARG as u8);
                    }
                }
                'h' => usage(&mut ctx, E_SUCCESS),
                'n' => {
                    nflg = true;
                    group_newname = arg;
                }
                'o' => oflg = true,
                'p' => {
                    pflg = true;
                    group_passwd = arg;
                }
                'R' | 'P' => {}
                'U' => user_list = arg,
                _ => usage(&mut ctx, E_USAGE),
            }
        }
        if oflg && !gflg {
            usage(&mut ctx, E_USAGE);
        }
        if g.operands.len() != 1 {
            usage(&mut ctx, E_USAGE);
        }
        group_name = g.operands[0].clone();
    }

    // ---- is_shadow_grp = sgr_file_present() ----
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

    // ---- check_new_gid (uses getgrgid — NSS, NOT the prefixed file) ----
    if gflg {
        if group_newid == group_id {
            gflg = false;
        } else if !oflg && nss_getgrgid(group_newid).is_some() {
            ctx.eprint(&format!("{}: GID '{}' already exists\n", prog, group_newid));
            let _ = ctx.flush();
            return ExitCode::from(E_GID_IN_USE as u8);
        }
    }

    // ---- check_new_name ----
    if nflg {
        let newname = group_newname.clone().unwrap_or_default();
        if group_name == newname {
            nflg = false;
        } else if !is_valid_group_name(&newname) {
            ctx.eprint(&format!("{}: invalid group name '{}'\n", prog, newname));
            let _ = ctx.flush();
            return ExitCode::from(E_BAD_ARG as u8);
        } else if prefix_getgrnam(&newname, &root).is_some() {
            ctx.eprint(&format!("{}: group '{}' already exists\n", prog, newname));
            let _ = ctx.flush();
            return ExitCode::from(E_NAME_IN_USE as u8);
        }
    }

    // ---- db paths ----
    let (gr_fname, gr_path) = prefixed_db_path(&root, "/etc/group");
    let (sgr_fname, sgr_path) = prefixed_db_path(&root, "/etc/gshadow");
    let (pw_fname, pw_path) = prefixed_db_path(&root, "/etc/passwd");

    let need_sgr = is_shadow_grp && (pflg || nflg);
    let max_members = getdef_ulong("MAX_MEMBERS_PER_GROUP", &login_defs, 0) as usize;
    let mkdb = |kind: DbKind, filename: String, path: std::path::PathBuf, mm: usize| CommonioDb {
        kind,
        filename,
        path,
        entries: Vec::new(),
        changed: false,
        readonly: false,
        locked: false,
        isopen: false,
        setname: false,
        group_max_members: mm,
        file_stat: None,
        nss_group_file: under_root(&root, "/etc/group"),
    };
    let dbs = Dbs {
        gr: mkdb(DbKind::Group, gr_fname, gr_path, max_members),
        sgr: need_sgr.then(|| mkdb(DbKind::Gshadow, sgr_fname, sgr_path, 0)),
        pw: gflg.then(|| mkdb(DbKind::Passwd, pw_fname, pw_path, 0)),
    };

    // ---- prepare_failure_reports: build the syslog action strings ----
    let mut action_grp = format!("group {}/{}", group_name, group_id);
    let mut action_sgr = format!("group {}", group_name);
    let mut action_pw = format!("group {}/{}", group_name, group_id);
    if nflg {
        let nn = group_newname.clone().unwrap_or_default();
        action_grp.push_str(&format!(", new name: {}", nn));
        action_sgr.push_str(&format!(", new name: {}", nn));
        action_pw.push_str(&format!(", new name: {}", nn));
    }
    if pflg {
        action_grp.push_str(", new password");
        action_sgr.push_str(", new password");
    }
    if gflg {
        action_grp.push_str(&format!(", new gid: {}", group_newid));
        action_pw.push_str(&format!(", new gid: {}", group_newid));
    }

    let mut app = App {
        prog: prog.clone(),
        ctx,
        group_name: group_name.clone(),
        action_grp,
        action_sgr,
        action_pw,
        dbs,
        stack: Vec::new(),
    };

    // ---- lock_files ----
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
    if need_sgr {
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
    if gflg {
        if let Some(p) = app.dbs.pw.as_mut() {
            if !commonio_lock(p, &lock_dir, &app.prog, &mut app.ctx) {
                let fname = p.filename.clone();
                app.ctx.eprint(&format!(
                    "{}: cannot lock {}; try again later.\n",
                    app.prog, fname
                ));
                let code = app.bail(E_GRP_UPDATE);
                let _ = app.ctx.flush();
                return ExitCode::from(code as u8);
            }
        }
        app.stack.push(Cl::UnlockPw);
    }

    // ---- prepare_failure_reports: register report cleanups ----
    app.stack.push(Cl::RepModGrp);
    if need_sgr {
        app.stack.push(Cl::RepModSgr);
    }
    if gflg {
        app.stack.push(Cl::RepModPw);
    }

    // ---- open_files ----
    if app.dbs.gr.load_create().is_err() {
        let fname = app.dbs.gr.filename.clone();
        app.ctx
            .eprint(&format!("{}: cannot open {}\n", app.prog, fname));
        syslog_fmt(&app.prog, 4, &format!("cannot open {}", fname));
        let code = app.bail(E_GRP_UPDATE);
        let _ = app.ctx.flush();
        return ExitCode::from(code as u8);
    }
    if max_members > 0 {
        app.dbs.gr.merge_duplicate_groups();
    }
    if need_sgr {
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
    }
    if gflg {
        if let Some(p) = app.dbs.pw.as_mut() {
            if p.load_create().is_err() {
                let fname = p.filename.clone();
                app.ctx
                    .eprint(&format!("{}: cannot open {}\n", app.prog, fname));
                syslog_fmt(&app.prog, 4, &format!("cannot open {}", fname));
                let code = app.bail(E_GRP_UPDATE);
                let _ = app.ctx.flush();
                return ExitCode::from(code as u8);
            }
        }
    }

    // ---- grp_update ----
    // ogrp = gr_locate(group_name)
    let Some(oidx) = app.dbs.gr.locate(&app.group_name) else {
        app.ctx.eprint(&format!(
            "{}: group '{}' does not exist in {}\n",
            app.prog, app.group_name, app.dbs.gr.filename
        ));
        let code = app.bail(E_GRP_UPDATE);
        let _ = app.ctx.flush();
        return ExitCode::from(code as u8);
    };
    let ogrp = app.dbs.gr.entries[oidx].gr.clone().expect("group entry");
    let mut grp = ogrp.clone();

    // new_grent: name → gid → passwd (in that order).
    if nflg {
        grp.name = group_newname.clone().unwrap_or_default();
    }
    if gflg {
        grp.gid = group_newid;
    }
    if pflg && (!is_shadow_grp || grp.passwd != "x") {
        grp.passwd = group_passwd.clone().unwrap_or_default();
    }

    // gshadow side: locate old-name entry, or synthesize for -p on a
    // shadowed group with no gshadow entry.
    let mut osgrp: Option<SgrpEntry> = None;
    if need_sgr {
        if let Some(s) = app.dbs.sgr.as_mut() {
            if let Some(sidx) = s.locate(&app.group_name) {
                let mut sgrp = s.entries[sidx].sg.clone().expect("sgrp entry");
                // new_sgent
                if nflg {
                    sgrp.name = grp.name.clone();
                }
                if pflg {
                    sgrp.passwd = group_passwd.clone().unwrap_or_default();
                }
                osgrp = Some(sgrp);
            } else if pflg && grp.passwd == "x" {
                // synthesize: sg_name = grp.gr_name (post-new_grent),
                // sg_passwd = grp.gr_passwd ("x"), adm empty, mem = old
                // group members, then new_sgent.
                let mut sgrp = SgrpEntry {
                    name: grp.name.clone(),
                    passwd: grp.passwd.clone(),
                    adm: Vec::new(),
                    mem: grp.mem.clone(),
                };
                if nflg {
                    sgrp.name = grp.name.clone();
                }
                if pflg {
                    sgrp.passwd = group_passwd.clone().unwrap_or_default();
                }
                osgrp = Some(sgrp);
            }
        }
    }

    // update_primary_groups(ogid, ngid)
    if gflg {
        for pwd in prefix_getpwent_all(&root) {
            if pwd.gid == ogrp.gid {
                let pwdb = app.dbs.pw.as_mut().expect("pw db");
                let Some(pidx) = pwdb.locate(&pwd.name) else {
                    app.ctx.eprint(&format!(
                        "{}: user '{}' does not exist in {}\n",
                        app.prog, pwd.name, pwdb.filename
                    ));
                    let code = app.bail(E_GRP_UPDATE);
                    let _ = app.ctx.flush();
                    return ExitCode::from(code as u8);
                };
                let mut npwd = pwdb.entries[pidx].pw.clone().expect("pw entry");
                npwd.gid = group_newid;
                if !pwdb.update(&npwd) {
                    let fname = pwdb.filename.clone();
                    app.ctx.eprint(&format!(
                        "{}: failed to prepare the new {} entry '{}'\n",
                        app.prog, fname, npwd.name
                    ));
                    let code = app.bail(E_GRP_UPDATE);
                    let _ = app.ctx.flush();
                    return ExitCode::from(code as u8);
                }
            }
        }
    }

    // user_list: replace or append members.
    if let Some(ul) = user_list.clone() {
        if !aflg {
            grp.mem.clear();
        }
        // strtok(ul, ","): consecutive delimiters collapse.
        for token in ul.split(',').filter(|t| !t.is_empty()) {
            if prefix_getpwnam(token, &root).is_none() {
                app.ctx
                    .eprint(&format!("Invalid member username {}\n", token));
                let code = app.bail(E_GRP_UPDATE);
                let _ = app.ctx.flush();
                return ExitCode::from(code as u8);
            }
            // add_list: append if not already present.
            if !grp.mem.iter().any(|m| m == token) {
                grp.mem.push(token.to_string());
            }
        }
    }

    // gr_update(&grp)
    if !app.dbs.gr.update_gr(&grp) {
        app.ctx.eprint(&format!(
            "{}: failed to prepare the new {} entry '{}'\n",
            app.prog, app.dbs.gr.filename, grp.name
        ));
        let code = app.bail(E_GRP_UPDATE);
        let _ = app.ctx.flush();
        return ExitCode::from(code as u8);
    }
    if nflg && !app.dbs.gr.remove_name(&app.group_name) {
        app.ctx.eprint(&format!(
            "{}: cannot remove entry '{}' from {}\n",
            app.prog, grp.name, app.dbs.gr.filename
        ));
        let code = app.bail(E_GRP_UPDATE);
        let _ = app.ctx.flush();
        return ExitCode::from(code as u8);
    }

    // sgr_update + optional remove
    if let Some(sgrp) = osgrp {
        let sname = sgrp.name.clone();
        if let Some(s) = app.dbs.sgr.as_mut() {
            if !s.update_sg(&sgrp) {
                let fname = s.filename.clone();
                app.ctx.eprint(&format!(
                    "{}: failed to prepare the new {} entry '{}'\n",
                    app.prog, fname, sname
                ));
                let code = app.bail(E_GRP_UPDATE);
                let _ = app.ctx.flush();
                return ExitCode::from(code as u8);
            }
            if nflg && !s.remove_name(&app.group_name) {
                let fname = s.filename.clone();
                app.ctx.eprint(&format!(
                    "{}: cannot remove entry '{}' from {}\n",
                    app.prog, app.group_name, fname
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
        &format!(
            "group changed in {} ({})",
            app.dbs.gr.filename, app.action_grp
        ),
    );
    app.stack.retain(|c| *c != Cl::RepModGrp);
    app.unlock_gr();
    app.stack.retain(|c| *c != Cl::UnlockGr);

    if need_sgr {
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
                &format!("group changed in {} ({})", fname, app.action_sgr),
            );
        }
        app.stack.retain(|c| *c != Cl::RepModSgr);
        app.unlock_db_sgr();
        app.stack.retain(|c| *c != Cl::UnlockSgr);
    }

    if gflg {
        if let Some(p) = app.dbs.pw.as_mut() {
            if !p.commit() {
                app.ctx.eprint(&format!(
                    "{}: failure while writing changes to {}\n",
                    app.prog, p.filename
                ));
                let code = app.bail(E_GRP_UPDATE);
                let _ = app.ctx.flush();
                return ExitCode::from(code as u8);
            }
            let fname = p.filename.clone();
            syslog_fmt(
                &app.prog,
                6,
                &format!("group changed in {} ({})", fname, app.action_pw),
            );
        }
        app.stack.retain(|c| *c != Cl::RepModPw);
        app.unlock_db_pw();
        app.stack.retain(|c| *c != Cl::UnlockPw);
    }

    nscd_flush_cache("group", &mut app.ctx);
    sssd_flush_cache(false, true, &mut app.ctx);
    let _ = app.ctx.flush();
    ExitCode::SUCCESS
}
