//! groupadd — faithful port of shadow 4.13 groupadd (Debian
//! 4ubuntu3.4 semantics): getopt pre-passes (-R root, -P prefix),
//! login.defs -K overrides, GID auto-allocation (find_new_gid),
//! group/gshadow commonio updates with the cleanup-stack commit
//! semantics (error exits still run registered unlocks, which close
//! WITHOUT writing — commonio_unlock sets readonly first).

use shadow_utils::*;
use std::io::Write;
use std::process::ExitCode;

const E_SUCCESS: i32 = 0;
const E_USAGE: i32 = 2;
const E_BAD_ARG: i32 = 3;
const E_GID_IN_USE: i32 = 4;
const E_NAME_IN_USE: i32 = 9;
const E_GRP_UPDATE: i32 = 10;

static SPECS: &[OptSpec] = &[
    OptSpec {
        short: 'f',
        long: "force",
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
        short: 'K',
        long: "key",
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
        short: 'r',
        long: "system",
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
    OptSpec {
        short: 'U',
        long: "users",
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
        "  -f, --force                   exit successfully if the group already exists,",
        "                                and cancel -g if the GID is already used",
        "  -g, --gid GID                 use GID for the new group",
        "  -h, --help                    display this help message and exit",
        "  -K, --key KEY=VALUE           override /etc/login.defs defaults",
        "  -o, --non-unique              allow to create groups with duplicate",
        "                                (non-unique) GID",
        "  -p, --password PASSWORD       use this encrypted password for the new group",
        "  -r, --system                  create a system account",
        "  -R, --root CHROOT_DIR         directory to chroot into",
        "  -P, --prefix PREFIX_DI        directory prefix",
        "  -U, --users USERS             list of user members of this group",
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
    RepAddGrp,
    RepAddGrpDb,
    RepAddSgrDb,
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
            Cl::RepAddGrp => syslog_fmt(
                &self.prog,
                3,
                &format!("failed to add group {}", self.gname),
            ),
            Cl::RepAddGrpDb => syslog_fmt(
                &self.prog,
                3,
                &format!(
                    "failed to add group {} to {}",
                    self.gname, self.dbs.gr.filename
                ),
            ),
            Cl::RepAddSgrDb => {
                if let Some(s) = &self.dbs.sgr {
                    syslog_fmt(
                        &self.prog,
                        3,
                        &format!("failed to add group {} to {}", self.gname, s.filename),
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
    let argv0 = argv.first().cloned().unwrap_or_else(|| "groupadd".into());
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
    let mut oflg = false;
    let mut gflg = false;
    let mut fflg = false;
    let mut rflg = false;
    let mut pflg = false;
    let group_name: String;
    let mut group_id: u32 = 0;
    let mut group_passwd: Option<String> = None;
    let mut user_list: Option<String> = None;
    let mut use_extrausers = false;

    {
        let mut g = Getopt::new(&argv[1..], SPECS, &argv0);
        for (c, arg) in &mut g {
            match c {
                'f' => fflg = true,
                'g' => {
                    gflg = true;
                    let bad = match &arg {
                        Some(a) => match get_gid(a) {
                            Some(v) if v != u32::MAX => {
                                group_id = v;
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
                'K' => {
                    let a = arg.unwrap_or_default();
                    match a.split_once('=') {
                        None => {
                            ctx.eprint(&format!("{}: -K requires KEY=VALUE\n", prog));
                            let _ = ctx.flush();
                            return ExitCode::from(E_BAD_ARG as u8);
                        }
                        Some((k, v)) => {
                            if !putdef_str(k, v, &prog) {
                                let _ = ctx.flush();
                                return ExitCode::from(E_BAD_ARG as u8);
                            }
                        }
                    }
                }
                'o' => oflg = true,
                'p' => {
                    pflg = true;
                    group_passwd = arg;
                }
                'r' => rflg = true,
                'R' | 'P' => {}
                'U' => user_list = arg,
                '\u{186a0}' => use_extrausers = true,
                _ => usage(&mut ctx, E_USAGE),
            }
        }
        if g.operands.len() != 1 {
            usage(&mut ctx, E_USAGE);
        }
        group_name = g.operands[0].clone();
    }

    // ---- check_flags ----
    if oflg && !gflg {
        usage(&mut ctx, E_USAGE);
    }
    let gname = group_name.clone();
    if !is_valid_group_name(&gname) {
        ctx.eprint(&format!(
            "{}: '{}' is not a valid group name\n",
            prog, gname
        ));
        let _ = ctx.flush();
        return ExitCode::from(E_BAD_ARG as u8);
    }
    if prefix_getgrnam(&gname, &root).is_some() {
        if fflg {
            let _ = ctx.flush();
            return ExitCode::SUCCESS;
        }
        ctx.eprint(&format!("{}: group '{}' already exists\n", prog, gname));
        let _ = ctx.flush();
        return ExitCode::from(E_NAME_IN_USE as u8);
    }
    if gflg && prefix_getgrgid(group_id, &root).is_some() {
        if oflg {
            // keep the requested gid
        } else if fflg {
            gflg = false;
        } else {
            ctx.eprint(&format!("{}: GID '{}' already exists\n", prog, group_id));
            let _ = ctx.flush();
            return ExitCode::from(E_GID_IN_USE as u8);
        }
    }

    // ---- --extrausers: switch group db names (Debian debug prints) ----
    let (gr_fname, gr_path) = if use_extrausers {
        ctx.eprint("ENTER EXTRAUSERS_GROUP_FILE");
        ctx.eprint("EXIT EXTRAUSERS_GROUP_FILE");
        (
            "/var/lib/extrausers/group".to_string(),
            under_root(&root, "/var/lib/extrausers/group"),
        )
    } else {
        prefixed_db_path(&root, "/etc/group")
    };
    let (sgr_fname, sgr_path) = if use_extrausers {
        ctx.eprint("ENTER EXTRAUSERS_SHADOWGROUP_FILE");
        ctx.eprint("EXIT EXTRAUSERS_SHADOWGROUP_FILE");
        (
            "/var/lib/extrausers/gshadow".to_string(),
            under_root(&root, "/var/lib/extrausers/gshadow"),
        )
    } else {
        prefixed_db_path(&root, "/etc/gshadow")
    };

    // ---- is_shadow_grp = sgr_file_present() ----
    let login_defs = login_defs_path(&root);
    let is_shadow_grp =
        getdef_bool("FORCE_SHADOW", &login_defs) || under_root(&root, &sgr_fname).exists();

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
    app.stack.push(Cl::RepAddGrp);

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

    // ---- find_new_gid ----
    if !gflg {
        let root2 = root.clone();
        let gid_exists = move |gid: u32| prefix_getgrgid(gid, &root2).is_some();
        match find_new_gid(
            rflg,
            None,
            &app.dbs.gr,
            &gid_exists,
            &login_defs,
            &app.prog,
            &mut app.ctx,
        ) {
            Some(g) => group_id = g,
            None => {
                let code = app.bail(E_GID_IN_USE);
                let _ = app.ctx.flush();
                return ExitCode::from(code as u8);
            }
        }
    }

    // ---- grp_update ----
    app.stack.push(Cl::RepAddGrpDb);
    if is_shadow_grp {
        app.stack.push(Cl::RepAddSgrDb);
    }
    {
        // new_grent / new_sgent
        let mut members: Vec<String> = Vec::new();
        if let Some(ul) = &user_list {
            for token in ul.split(',').filter(|t| !t.is_empty()) {
                if prefix_getpwnam(token, &root).is_none() {
                    app.ctx
                        .eprint(&format!("Invalid member username {}\n", token));
                    let code = app.bail(E_GRP_UPDATE);
                    let _ = app.ctx.flush();
                    return ExitCode::from(code as u8);
                }
                if !members.iter().any(|m| m == token) {
                    members.push(token.to_string());
                }
            }
        }
        let gentry = GrpEntry {
            name: gname.clone(),
            passwd: if pflg {
                group_passwd.clone().unwrap_or_default()
            } else {
                "x".to_string()
            },
            gid: group_id,
            mem: members,
        };
        // is_shadow_grp && pflg → gr_passwd = "x"
        let gentry = if is_shadow_grp && pflg {
            GrpEntry {
                passwd: "x".to_string(),
                ..gentry
            }
        } else {
            gentry
        };
        if !app.dbs.gr.update_gr(&gentry) {
            app.ctx.eprint(&format!(
                "{}: failed to prepare the new {} entry '{}'\n",
                app.prog, app.dbs.gr.filename, gentry.name
            ));
            let code = app.bail(E_GRP_UPDATE);
            let _ = app.ctx.flush();
            return ExitCode::from(code as u8);
        }
        if is_shadow_grp {
            let sentry = SgrpEntry {
                name: gname.clone(),
                passwd: if pflg {
                    group_passwd.clone().unwrap_or_default()
                } else {
                    "!".to_string()
                },
                adm: Vec::new(),
                mem: Vec::new(),
            };
            if let Some(s) = app.dbs.sgr.as_mut() {
                if !s.update_sg(&sentry) {
                    let fname = s.filename.clone();
                    app.ctx.eprint(&format!(
                        "{}: failed to prepare the new {} entry '{}'\n",
                        app.prog, fname, sentry.name
                    ));
                    let code = app.bail(E_GRP_UPDATE);
                    let _ = app.ctx.flush();
                    return ExitCode::from(code as u8);
                }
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
            "group added to {}: name={}, GID={}",
            app.dbs.gr.filename, gname, group_id
        ),
    );
    app.stack.retain(|c| *c != Cl::RepAddGrpDb);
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
                &format!("group added to {}: name={}", fname, gname),
            );
        }
        app.stack.retain(|c| *c != Cl::RepAddSgrDb);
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
    syslog_fmt(
        &app.prog,
        6,
        &format!("new group: name={}, GID={}", gname, group_id),
    );
    app.stack.retain(|c| *c != Cl::RepAddGrp);

    nscd_flush_cache("group", &mut app.ctx);
    sssd_flush_cache(false, true, &mut app.ctx);
    let _ = app.ctx.flush();
    ExitCode::SUCCESS
}
