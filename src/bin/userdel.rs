//! userdel — faithful port of shadow 4.13 userdel (Debian
//! 4ubuntu3.4 semantics): -f/-h/-r/-R/-P/-Z/--extrausers, local-file
//! existence check (pw db, not NSS), /proc user_busy scan, group +
//! gshadow membership removal (USERGROUPS_ENAB usergroup cleanup),
//! subuid/subgid range removal, -r home/mailbox removal
//! (is_owner/remove_tree), ZSys dissociate hook, USERDEL_CMD,
//! userdel-pre/post.d run_parts hooks, explicit *_locked flags +
//! fail_exit (no cleanup stack).

use shadow_utils::*;
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::ExitCode;

const E_SUCCESS: i32 = 0;
const E_PW_UPDATE: i32 = 1;
const E_USAGE: i32 = 2;
const E_BAD_ARG: i32 = 3;
const E_NOTFOUND: i32 = 6;
const E_USER_BUSY: i32 = 8;
const E_GRP_UPDATE: i32 = 10;
const E_HOMEDIR: i32 = 12;
const E_SE_UPDATE: i32 = 14;
const E_SUB_UID_UPDATE: i32 = 16;
const E_SUB_GID_UPDATE: i32 = 18;

static SPECS: &[OptSpec] = &[
    OptSpec {
        short: 'f',
        long: "force",
        has_arg: 0,
    },
    OptSpec {
        short: 'h',
        long: "help",
        has_arg: 0,
    },
    OptSpec {
        short: 'r',
        long: "remove",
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
    OptSpec {
        short: 'Z',
        long: "selinux-user",
        has_arg: 0,
    },
];

fn usage(ctx: &mut Ctx, status: i32) -> ! {
    let out = if status == E_SUCCESS {
        &mut ctx.out
    } else {
        &mut ctx.err
    };
    let _ = writeln!(out, "Usage: {} [options] LOGIN", ctx.prog);
    let _ = writeln!(out);
    let _ = writeln!(out, "Options:");
    for l in [
        "  -f, --force                   force some actions that would fail otherwise",
        "                                e.g. removal of user still logged in",
        "                                or files, even if not owned by the user",
        "  -h, --help                    display this help message and exit",
        "  -r, --remove                  remove home directory and mail spool",
        "  -R, --root CHROOT_DIR         directory to chroot into",
        "  -P, --prefix PREFIX_DIR       prefix directory where are located the /etc/* files",
        "      --extrausers              Use the extra users database",
        "  -Z, --selinux-user            remove any SELinux user mapping for the user",
        "",
    ] {
        let _ = writeln!(out, "{}", l);
    }
    let _ = ctx.flush();
    std::process::exit(status);
}

/// is_on_list() (libmisc/list.c).
fn is_on_list(list: &[String], member: &str) -> bool {
    list.iter().any(|m| m == member)
}

/// del_list() (libmisc/list.c): remove ALL occurrences of member.
fn del_list(list: &[String], member: &str) -> Vec<String> {
    list.iter()
        .filter(|m| m.as_str() != member)
        .cloned()
        .collect()
}

/// Dbs held open during the update phase.
struct Dbs {
    pw: CommonioDb,
    spw: Option<CommonioDb>,
    gr: CommonioDb,
    sgr: Option<CommonioDb>,
    sub_uid: Option<CommonioDb>,
    sub_gid: Option<CommonioDb>,
}

fn mkdb(kind: DbKind, filename: String, path: PathBuf, root: &Option<String>) -> CommonioDb {
    CommonioDb {
        kind,
        filename,
        path,
        entries: Vec::new(),
        changed: false,
        readonly: false,
        locked: false,
        isopen: false,
        setname: false,
        group_max_members: 0,
        file_stat: None,
        nss_group_file: under_root(root, "/etc/group"),
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let argv0 = argv.first().cloned().unwrap_or_else(|| "userdel".into());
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
    // change_root() performs a real chroot(2): chdir(newroot) then
    // chroot(newroot). Afterwards every path is chroot-relative, so the
    // root prefix is dropped and logical "/etc/..." paths are used
    // verbatim — exactly like the real tool (run_parts hooks, the
    // zsysctl child, btrfs, NSS, and home removal all resolve inside
    // the chroot too).
    let root = match root {
        Some(r) => {
            if let Err(e) = rustix::process::chdir(&r) {
                ctx.eprint(&format!(
                    "{}: cannot chdir to chroot directory {}: {}\n",
                    prog,
                    r,
                    io_err_text(&std::io::Error::from_raw_os_error(e.raw_os_error()))
                ));
                let _ = ctx.flush();
                return ExitCode::from(E_BAD_ARG as u8);
            }
            if let Err(e) = rustix::process::chroot(&r) {
                ctx.eprint(&format!(
                    "{}: unable to chroot to directory {}: {}\n",
                    prog,
                    r,
                    io_err_text(&std::io::Error::from_raw_os_error(e.raw_os_error()))
                ));
                let _ = ctx.flush();
                return ExitCode::from(E_BAD_ARG as u8);
            }
            None
        }
        None => None,
    };
    set_nss_root(root.clone());
    let prefix = process_prefix_flag(&argv[1..], SPECS, &argv0);

    // ---- getopt loop (inline in main in C) ----
    let mut fflg = false;
    let mut rflg = false;
    let mut r_flg = false; // -R seen (skips user_busy)
    let mut zflg = false;
    let mut use_extrausers = false;
    let user_name: String;

    {
        let mut g = Getopt::new(&argv[1..], SPECS, &argv0);
        for (c, _arg) in &mut g {
            match c {
                'f' => fflg = true,
                'h' => usage(&mut ctx, E_SUCCESS),
                'r' => rflg = true,
                'R' => r_flg = true,
                'P' => {}
                '\u{186a0}' => use_extrausers = true,
                'Z' => {
                    if !prefix.is_empty() {
                        ctx.eprint(&format!("{}: -Z cannot be used with --prefix\n", prog));
                        let _ = ctx.flush();
                        return ExitCode::from(E_BAD_ARG as u8);
                    }
                    // is_selinux_enabled(): selinuxfs mounted?
                    let enabled = under_root(&root, "/sys/fs/selinux").exists();
                    if enabled {
                        zflg = true;
                    } else {
                        ctx.eprint(&format!("{}: -Z requires SELinux enabled kernel\n", prog));
                        let _ = ctx.flush();
                        return ExitCode::from(E_BAD_ARG as u8);
                    }
                }
                _ => usage(&mut ctx, E_USAGE),
            }
        }
        if g.operands.len() != 1 {
            usage(&mut ctx, E_USAGE);
        }
        user_name = g.operands[0].clone();
    }

    let login_defs = login_defs_path(&root);
    // is_shadow_pwd/grp, is_sub_uid/gid — computed on the DEFAULT
    // (pre-extrausers) db names.
    let def_spw = prefixed_db_path(&root, "/etc/shadow");
    let def_sgr = prefixed_db_path(&root, "/etc/gshadow");
    let def_subuid = prefixed_db_path(&root, "/etc/subuid");
    let def_subgid = prefixed_db_path(&root, "/etc/subgid");
    let is_shadow_pwd = getdef_bool("FORCE_SHADOW", &login_defs) || def_spw.1.exists();
    let is_shadow_grp = getdef_bool("FORCE_SHADOW", &login_defs) || def_sgr.1.exists();
    let is_sub_uid = def_subuid.1.exists();
    let is_sub_gid = def_subgid.1.exists();
    let _ = (def_spw.0, def_sgr.0, def_subuid.0, def_subgid.0);

    // ---- --extrausers: switch db names ----
    let (pw_fname, pw_path, spw_fname, spw_path, gr_fname, gr_path, sgr_fname, sgr_path) =
        if use_extrausers {
            (
                "/var/lib/extrausers/passwd".to_string(),
                under_root(&root, "/var/lib/extrausers/passwd"),
                "/var/lib/extrausers/shadow".to_string(),
                under_root(&root, "/var/lib/extrausers/shadow"),
                "/var/lib/extrausers/group".to_string(),
                under_root(&root, "/var/lib/extrausers/group"),
                "/var/lib/extrausers/gshadow".to_string(),
                under_root(&root, "/var/lib/extrausers/gshadow"),
            )
        } else {
            let (a, b) = prefixed_db_path(&root, "/etc/passwd");
            let (c, d) = prefixed_db_path(&root, "/etc/shadow");
            let (e, f) = prefixed_db_path(&root, "/etc/group");
            let (g2, h) = prefixed_db_path(&root, "/etc/gshadow");
            (a, b, c, d, e, f, g2, h)
        };
    let (subuid_fname, subuid_path, subgid_fname, subgid_path) = if use_extrausers {
        (
            "/var/lib/extrausers/subuid".to_string(),
            under_root(&root, "/var/lib/extrausers/subuid"),
            "/var/lib/extrausers/subgid".to_string(),
            under_root(&root, "/var/lib/extrausers/subgid"),
        )
    } else {
        let (a, b) = prefixed_db_path(&root, "/etc/subuid");
        let (c, d) = prefixed_db_path(&root, "/etc/subgid");
        (a, b, c, d)
    };

    // ---- userdel-pre.d hook ----
    let pre_dir = under_root(&root, "/etc/shadow-maint/userdel-pre.d");
    if run_parts(&pre_dir, &user_name, "userdel", &mut ctx) {
        let _ = ctx.flush();
        return ExitCode::from(1);
    }

    // ---- existence check: pw_open(O_RDONLY) + pw_locate (local file,
    //      NOT NSS) ----
    let mut pw_ro = mkdb(DbKind::Passwd, pw_fname.clone(), pw_path.clone(), &root);
    let found = pw_ro.load().is_ok()
        && pw_ro
            .entries
            .iter()
            .any(|e| e.pw.as_ref().map(|p| p.name == user_name).unwrap_or(false));
    let (user_id, user_gid, user_home);
    if !found {
        ctx.eprint(&format!("{}: user '{}' does not exist\n", prog, user_name));
        let _ = ctx.flush();
        return ExitCode::from(E_NOTFOUND as u8);
    }
    {
        let p = pw_ro
            .entries
            .iter()
            .find_map(|e| e.pw.as_ref().filter(|p| p.name == user_name))
            .expect("pw entry");
        user_id = p.uid;
        user_gid = p.gid;
        user_home = if !prefix.is_empty() {
            format!("{}/{}", prefix, p.dir)
        } else {
            p.dir.clone()
        };
    }
    // -R emulation: fs ops resolve under root; messages use logical.
    let home_fs = under_root(&root, &user_home).to_string_lossy().into_owned();
    pw_ro.entries.clear();

    // ---- user_busy (skipped under --prefix or -R) ----
    if prefix.is_empty() && !r_flg && user_busy(&user_name, user_id, &mut ctx) && !fflg {
        let _ = ctx.flush();
        return ExitCode::from(E_USER_BUSY as u8);
    }

    // ---- open_files ----
    let lock_dir = under_root(&root, "/etc");
    let mut dbs = Dbs {
        pw: mkdb(DbKind::Passwd, pw_fname, pw_path, &root),
        spw: is_shadow_pwd.then(|| mkdb(DbKind::Shadow, spw_fname, spw_path, &root)),
        gr: mkdb(DbKind::Group, gr_fname, gr_path, &root),
        sgr: is_shadow_grp.then(|| mkdb(DbKind::Gshadow, sgr_fname, sgr_path, &root)),
        sub_uid: is_sub_uid.then(|| mkdb(DbKind::SubUid, subuid_fname, subuid_path, &root)),
        sub_gid: is_sub_gid.then(|| mkdb(DbKind::SubGid, subgid_fname, subgid_path, &root)),
    };

    let mut pw_locked;
    let mut spw_locked = false;
    let mut gr_locked = false;
    let mut sgr_locked = false;
    let mut sub_uid_locked = false;
    let mut sub_gid_locked = false;

    // pw
    if !commonio_lock(&mut dbs.pw, &lock_dir, &prog, &mut ctx) {
        ctx.eprint(&format!(
            "{}: cannot lock {}; try again later.\n",
            prog, dbs.pw.filename
        ));
        let _ = ctx.flush();
        return ExitCode::from(E_PW_UPDATE as u8);
    }
    pw_locked = true;
    if dbs.pw.load_create().is_err() {
        ctx.eprint(&format!("{}: cannot open {}\n", prog, dbs.pw.filename));
        unlock_quiet(&mut dbs.pw, &prog, &mut ctx);
        let _ = ctx.flush();
        return ExitCode::from(E_PW_UPDATE as u8);
    }
    if is_shadow_pwd {
        let s = dbs.spw.as_mut().unwrap();
        if !commonio_lock(s, &lock_dir, &prog, &mut ctx) {
            ctx.eprint(&format!(
                "{}: cannot lock {}; try again later.\n",
                prog, s.filename
            ));
            unlock_quiet(&mut dbs.pw, &prog, &mut ctx);
            let _ = ctx.flush();
            return ExitCode::from(E_PW_UPDATE as u8);
        }
        spw_locked = true;
        if s.load_create().is_err() {
            ctx.eprint(&format!("{}: cannot open {}\n", prog, s.filename));
            unlock_quiet(&mut dbs.pw, &prog, &mut ctx);
            unlock_quiet(s, &prog, &mut ctx);
            let _ = ctx.flush();
            return ExitCode::from(E_PW_UPDATE as u8);
        }
    }
    if !commonio_lock(&mut dbs.gr, &lock_dir, &prog, &mut ctx) {
        ctx.eprint(&format!(
            "{}: cannot lock {}; try again later.\n",
            prog, dbs.gr.filename
        ));
        fail_unlock_all(
            &mut dbs,
            pw_locked,
            gr_locked,
            spw_locked,
            sgr_locked,
            sub_uid_locked,
            sub_gid_locked,
            &prog,
            &mut ctx,
        );
        let _ = ctx.flush();
        return ExitCode::from(E_GRP_UPDATE as u8);
    }
    gr_locked = true;
    if dbs.gr.load_create().is_err() {
        ctx.eprint(&format!("{}: cannot open {}\n", prog, dbs.gr.filename));
        fail_unlock_all(
            &mut dbs,
            pw_locked,
            gr_locked,
            spw_locked,
            sgr_locked,
            sub_uid_locked,
            sub_gid_locked,
            &prog,
            &mut ctx,
        );
        let _ = ctx.flush();
        return ExitCode::from(E_GRP_UPDATE as u8);
    }
    if is_shadow_grp {
        let s = dbs.sgr.as_mut().unwrap();
        if !commonio_lock(s, &lock_dir, &prog, &mut ctx) {
            ctx.eprint(&format!(
                "{}: cannot lock {}; try again later.\n",
                prog, s.filename
            ));
            fail_unlock_all(
                &mut dbs,
                pw_locked,
                gr_locked,
                spw_locked,
                sgr_locked,
                sub_uid_locked,
                sub_gid_locked,
                &prog,
                &mut ctx,
            );
            let _ = ctx.flush();
            return ExitCode::from(E_GRP_UPDATE as u8);
        }
        sgr_locked = true;
        if s.load_create().is_err() {
            ctx.eprint(&format!("{}: cannot open {}\n", prog, s.filename));
            fail_unlock_all(
                &mut dbs,
                pw_locked,
                gr_locked,
                spw_locked,
                sgr_locked,
                sub_uid_locked,
                sub_gid_locked,
                &prog,
                &mut ctx,
            );
            let _ = ctx.flush();
            return ExitCode::from(E_GRP_UPDATE as u8);
        }
    }
    if is_sub_uid {
        let s = dbs.sub_uid.as_mut().unwrap();
        if !commonio_lock(s, &lock_dir, &prog, &mut ctx) {
            ctx.eprint(&format!(
                "{}: cannot lock {}; try again later.\n",
                prog, s.filename
            ));
            fail_unlock_all(
                &mut dbs,
                pw_locked,
                gr_locked,
                spw_locked,
                sgr_locked,
                sub_uid_locked,
                sub_gid_locked,
                &prog,
                &mut ctx,
            );
            let _ = ctx.flush();
            return ExitCode::from(E_SUB_UID_UPDATE as u8);
        }
        sub_uid_locked = true;
        if s.load_create().is_err() {
            ctx.eprint(&format!("{}: cannot open {}\n", prog, s.filename));
            fail_unlock_all(
                &mut dbs,
                pw_locked,
                gr_locked,
                spw_locked,
                sgr_locked,
                sub_uid_locked,
                sub_gid_locked,
                &prog,
                &mut ctx,
            );
            let _ = ctx.flush();
            return ExitCode::from(E_SUB_UID_UPDATE as u8);
        }
    }
    if is_sub_gid {
        let s = dbs.sub_gid.as_mut().unwrap();
        if !commonio_lock(s, &lock_dir, &prog, &mut ctx) {
            ctx.eprint(&format!(
                "{}: cannot lock {}; try again later.\n",
                prog, s.filename
            ));
            fail_unlock_all(
                &mut dbs,
                pw_locked,
                gr_locked,
                spw_locked,
                sgr_locked,
                sub_uid_locked,
                sub_gid_locked,
                &prog,
                &mut ctx,
            );
            let _ = ctx.flush();
            return ExitCode::from(E_SUB_GID_UPDATE as u8);
        }
        sub_gid_locked = true;
        if s.load_create().is_err() {
            ctx.eprint(&format!("{}: cannot open {}\n", prog, s.filename));
            fail_unlock_all(
                &mut dbs,
                pw_locked,
                gr_locked,
                spw_locked,
                sgr_locked,
                sub_uid_locked,
                sub_gid_locked,
                &prog,
                &mut ctx,
            );
            let _ = ctx.flush();
            return ExitCode::from(E_SUB_GID_UPDATE as u8);
        }
    }

    // ---- update_user ----
    macro_rules! fail_exit {
        ($code:expr) => {{
            fail_unlock_all(
                &mut dbs,
                pw_locked,
                gr_locked,
                spw_locked,
                sgr_locked,
                sub_uid_locked,
                sub_gid_locked,
                &prog,
                &mut ctx,
            );
            let _ = ctx.flush();
            return ExitCode::from($code as u8);
        }};
    }

    if !dbs.pw.remove_name(&user_name) {
        ctx.eprint(&format!(
            "{}: cannot remove entry '{}' from {}\n",
            prog, user_name, dbs.pw.filename
        ));
        fail_exit!(E_PW_UPDATE);
    }
    if is_shadow_pwd {
        if let Some(s) = dbs.spw.as_mut() {
            if s.locate(&user_name).is_some() && !s.remove_name(&user_name) {
                ctx.eprint(&format!(
                    "{}: cannot remove entry '{}' from {}\n",
                    prog, user_name, s.filename
                ));
                fail_exit!(E_PW_UPDATE);
            }
        }
    }
    if is_sub_uid {
        if let Some(s) = dbs.sub_uid.as_mut() {
            if !remove_subuid_range(s, &user_name, 0, u64::MAX) {
                ctx.eprint(&format!(
                    "{}: cannot remove entry {} from {}\n",
                    prog, user_id, s.filename
                ));
                fail_exit!(E_SUB_UID_UPDATE);
            }
        }
    }
    if is_sub_gid {
        if let Some(s) = dbs.sub_gid.as_mut() {
            if !remove_subuid_range(s, &user_name, 0, u64::MAX) {
                ctx.eprint(&format!(
                    "{}: cannot remove entry {} from {}\n",
                    prog, user_id, s.filename
                ));
                fail_exit!(E_SUB_GID_UPDATE);
            }
        }
    }
    syslog_fmt(&prog, 6, &format!("delete user '{}'\n", user_name));

    // ---- update_groups ----
    {
        // gr member sweep (file order, in-place eptr replace).
        let mut i = 0usize;
        while i < dbs.gr.entries.len() {
            let hit = dbs.gr.entries[i]
                .gr
                .as_ref()
                .map(|g| is_on_list(&g.mem, &user_name))
                .unwrap_or(false);
            if !hit {
                i += 1;
                continue;
            }
            let mut ngrp = dbs.gr.entries[i].gr.clone().unwrap();
            ngrp.mem = del_list(&ngrp.mem, &user_name);
            if !dbs.gr.update_gr(&ngrp) {
                ctx.eprint(&format!(
                    "{}: failed to prepare the new {} entry '{}'\n",
                    prog, dbs.gr.filename, ngrp.name
                ));
                fail_exit!(E_GRP_UPDATE);
            }
            syslog_fmt(
                &prog,
                6,
                &format!("delete '{}' from group '{}'\n", user_name, ngrp.name),
            );
            i += 1;
        }
    }
    // USERGROUPS_ENAB → remove_usergroup()
    if getdef_bool("USERGROUPS_ENAB", &login_defs) {
        if let Some(code) =
            remove_usergroup(&mut dbs, &user_name, user_gid, fflg, &root, &prog, &mut ctx)
        {
            fail_exit!(code);
        }
    }
    // gshadow member/admin sweep
    if is_shadow_grp {
        if let Some(s) = dbs.sgr.as_mut() {
            let mut i = 0usize;
            while i < s.entries.len() {
                let (was_member, was_admin, sname) = match &s.entries[i].sg {
                    Some(g) => (
                        is_on_list(&g.mem, &user_name),
                        is_on_list(&g.adm, &user_name),
                        g.name.clone(),
                    ),
                    None => (false, false, String::new()),
                };
                if !was_member && !was_admin {
                    i += 1;
                    continue;
                }
                let mut nsgrp = s.entries[i].sg.clone().unwrap();
                if was_member {
                    nsgrp.mem = del_list(&nsgrp.mem, &user_name);
                }
                if was_admin {
                    nsgrp.adm = del_list(&nsgrp.adm, &user_name);
                }
                if !s.update_sg(&nsgrp) {
                    ctx.eprint(&format!(
                        "{}: failed to prepare the new {} entry '{}'\n",
                        prog, s.filename, nsgrp.name
                    ));
                    fail_exit!(E_GRP_UPDATE);
                }
                syslog_fmt(
                    &prog,
                    6,
                    &format!("delete '{}' from shadow group '{}'\n", user_name, sname),
                );
                i += 1;
            }
        }
    }

    let mut errors: i32 = 0;

    // ---- -r: mailbox + home ----
    if rflg {
        errors += remove_mailbox(
            &user_name,
            user_id,
            &prefix,
            &login_defs,
            fflg,
            &root,
            &prog,
            &mut ctx,
        );
    }
    let mut rflg_now = rflg;
    if rflg_now {
        match is_owner(user_id, &home_fs) {
            -1 => {
                ctx.eprint(&format!(
                    "{}: {} home directory ({}) not found\n",
                    prog, user_name, user_home
                ));
                rflg_now = false;
            }
            0 if !fflg => {
                ctx.eprint(&format!(
                    "{}: {} not owned by {}, not removing\n",
                    prog, user_home, user_name
                ));
                rflg_now = false;
                errors += 1;
            }
            _ => {}
        }
    }

    // ---- ZSys dissociate (user_id >= 1000): fork+exec zsysctl with
    //      stdout/stderr → /dev/null. Emulated: the child's observable
    //      output is only the /dev/null open failure and the execl
    //      perror; a present zsysctl is exec'd with null stdio. ----
    if user_id >= 1000 {
        zsys_dissociate(&user_name, rflg_now, &root, &mut ctx);
    }

    if rflg_now {
        // WITH_BTRFS: subvolume-aware removal.
        let is_subvol = btrfs_is_subvolume(&home_fs);
        let removed = if is_subvol > 0 {
            if btrfs_remove_subvolume(&home_fs, &mut ctx) != 0 {
                ctx.eprint(&format!(
                    "{}: error removing subvolume {}\n",
                    prog, user_home
                ));
                errors += 1;
                true
            } else {
                true
            }
        } else if is_subvol < 0 {
            errors += 1;
            false
        } else {
            if !remove_tree(&home_fs, true) {
                ctx.eprint(&format!(
                    "{}: error removing directory {}\n",
                    prog, user_home
                ));
                errors += 1;
                false
            } else {
                true
            }
        };
        let _ = removed;
    }

    // ---- -Z: del_seuser (SELinux) — libselinux is not reachable under
    //      forbid(unsafe_code); emulate the failure path. ----
    if zflg {
        ctx.eprint(&format!(
            "{}: warning: the user name {} to SELinux user mapping removal failed.\n",
            prog, user_name
        ));
        fail_unlock_all(
            &mut dbs,
            pw_locked,
            gr_locked,
            spw_locked,
            sgr_locked,
            sub_uid_locked,
            sub_gid_locked,
            &prog,
            &mut ctx,
        );
        let _ = ctx.flush();
        return ExitCode::from(E_SE_UPDATE as u8);
    }

    // ---- user_cancel ----
    if prefix.is_empty() {
        if let Some(ucmd) = getdef_str("USERDEL_CMD", &login_defs) {
            let u = user_name.clone();
            let _ = run_command(&ucmd, &[ucmd.as_str(), u.as_str()], &mut ctx);
        }
    }

    // ---- close_files ----
    macro_rules! close_db {
        ($db:expr, $lk:expr, $code:expr) => {{
            if !$db.commit() {
                ctx.eprint(&format!(
                    "{}: failure while writing changes to {}\n",
                    prog, $db.filename
                ));
                syslog_fmt(
                    &prog,
                    3,
                    &format!("failure while writing changes to {}", $db.filename),
                );
                fail_exit!($code);
            }
            if !commonio_unlock($db, &mut ctx) {
                ctx.eprint(&format!("{}: failed to unlock {}\n", prog, $db.filename));
                syslog_fmt(&prog, 3, &format!("failed to unlock {}", $db.filename));
            }
            $lk = false;
        }};
    }
    close_db!(&mut dbs.pw, pw_locked, E_PW_UPDATE);
    if is_shadow_pwd {
        if let Some(s) = dbs.spw.as_mut() {
            close_db!(s, spw_locked, E_PW_UPDATE);
        }
    }
    close_db!(&mut dbs.gr, gr_locked, E_GRP_UPDATE);
    if is_shadow_grp {
        if let Some(s) = dbs.sgr.as_mut() {
            close_db!(s, sgr_locked, E_GRP_UPDATE);
        }
    }
    if is_sub_uid {
        if let Some(s) = dbs.sub_uid.as_mut() {
            close_db!(s, sub_uid_locked, E_SUB_UID_UPDATE);
        }
    }
    if is_sub_gid {
        if let Some(s) = dbs.sub_gid.as_mut() {
            close_db!(s, sub_gid_locked, E_SUB_GID_UPDATE);
        }
    }

    let _ = (
        pw_locked,
        spw_locked,
        gr_locked,
        sgr_locked,
        sub_uid_locked,
        sub_gid_locked,
    );
    // ---- userdel-post.d ----
    let post_dir = under_root(&root, "/etc/shadow-maint/userdel-post.d");
    if run_parts(&post_dir, &user_name, "userdel", &mut ctx) {
        let _ = ctx.flush();
        return ExitCode::from(1);
    }

    nscd_flush_cache("passwd", &mut ctx);
    nscd_flush_cache("group", &mut ctx);
    sssd_flush_cache(true, true, &mut ctx);
    let _ = ctx.flush();
    ExitCode::from(if errors != 0 {
        E_HOMEDIR as u8
    } else {
        E_SUCCESS as u8
    })
}

/// fail_exit()'s unlock sweep: pw, gr, spw, sgr, sub_uid, sub_gid —
/// C order (note: differs from close_files order).
#[allow(clippy::too_many_arguments)]
fn fail_unlock_all(
    dbs: &mut Dbs,
    pw: bool,
    _gr: bool,
    spw: bool,
    sgr: bool,
    sub_uid: bool,
    sub_gid: bool,
    prog: &str,
    ctx: &mut Ctx,
) {
    if pw {
        unlock_quiet(&mut dbs.pw, prog, ctx);
    }
    if _gr {
        unlock_quiet(&mut dbs.gr, prog, ctx);
    }
    if spw {
        if let Some(s) = dbs.spw.as_mut() {
            unlock_quiet(s, prog, ctx);
        }
    }
    if sgr {
        if let Some(s) = dbs.sgr.as_mut() {
            unlock_quiet(s, prog, ctx);
        }
    }
    if sub_uid {
        if let Some(s) = dbs.sub_uid.as_mut() {
            unlock_quiet(s, prog, ctx);
        }
    }
    if sub_gid {
        if let Some(s) = dbs.sub_gid.as_mut() {
            unlock_quiet(s, prog, ctx);
        }
    }
}

/// commonio_unlock + the "failed to unlock" diagnostic pair.
fn unlock_quiet(db: &mut CommonioDb, prog: &str, ctx: &mut Ctx) {
    let fname = db.filename.clone();
    if !commonio_unlock(db, ctx) {
        ctx.eprint(&format!("{}: failed to unlock {}\n", prog, fname));
        syslog_fmt(prog, 3, &format!("failed to unlock {}", fname));
    }
}

/// is_owner(): 1 owned, 0 not-owned/error, -1 does not exist.
fn is_owner(uid: u32, path: &str) -> i32 {
    match std::fs::metadata(path) {
        Ok(md) => {
            use std::os::unix::fs::MetadataExt;
            if md.uid() == uid {
                1
            } else {
                0
            }
        }
        Err(e) => {
            use std::io::ErrorKind;
            match e.kind() {
                ErrorKind::NotFound => -1,
                _ => {
                    // ENOTDIR also maps to -1 in C; io::ErrorKind has no
                    // NotADirectory on all versions — check raw_os_error.
                    if e.raw_os_error() == Some(20) {
                        -1
                    } else {
                        0
                    }
                }
            }
        }
    }
}

/// remove_mailbox(): MAIL_DIR login.defs (+MAIL_FILE/MAIL_SPOOL_DIR
/// fallback), prefix-aware path, -f force unlink, else is_owner gate.
#[allow(clippy::too_many_arguments)]
fn remove_mailbox(
    user_name: &str,
    user_id: u32,
    prefix: &str,
    login_defs: &std::path::Path,
    fflg: bool,
    root: &Option<String>,
    prog: &str,
    ctx: &mut Ctx,
) -> i32 {
    let mut maildir = getdef_str("MAIL_DIR", login_defs);
    if maildir.is_none() && getdef_str("MAIL_FILE", login_defs).is_none() {
        maildir = Some("/var/mail".to_string()); // MAIL_SPOOL_DIR
    }
    let Some(maildir) = maildir else {
        return 0;
    };
    let mailfile = if !prefix.is_empty() {
        format!("{}/{}/{}", prefix, maildir, user_name)
    } else {
        format!("{}/{}", maildir, user_name)
    };
    let mailfile_fs = under_root(root, &mailfile).to_string_lossy().into_owned();

    if let Err(e) = std::fs::metadata(&mailfile_fs) {
        use std::io::ErrorKind;
        if e.kind() == ErrorKind::NotFound || e.raw_os_error() == Some(20) {
            ctx.eprint(&format!(
                "{}: {} mail spool ({}) not found\n",
                prog, user_name, mailfile
            ));
            return 0;
        }
        ctx.eprint(&format!(
            "{}: warning: can't remove {}: {}\n",
            prog,
            mailfile,
            io_err_text(&e)
        ));
        syslog_fmt(
            prog,
            3,
            &format!("Cannot remove {}: {}", mailfile, io_err_text(&e)),
        );
        return -1;
    }

    if fflg {
        if std::fs::remove_file(&mailfile_fs).is_err() {
            let e = std::io::Error::last_os_error();
            ctx.eprint(&format!(
                "{}: warning: can't remove {}: {}\n",
                prog,
                mailfile,
                io_err_text(&e)
            ));
            syslog_fmt(
                prog,
                3,
                &format!("Cannot remove {}: {}", mailfile, io_err_text(&e)),
            );
            return 1;
        }
        return 0;
    }
    match is_owner(user_id, &mailfile_fs) {
        0 => {
            ctx.eprint(&format!(
                "{}: {} not owned by {}, not removing\n",
                prog, mailfile, user_name
            ));
            syslog_fmt(
                prog,
                3,
                &format!("{} not owned by {}, not removed", mailfile, user_name),
            );
            1
        }
        -1 => 0,
        _ => {
            if std::fs::remove_file(&mailfile_fs).is_err() {
                let e = std::io::Error::last_os_error();
                ctx.eprint(&format!(
                    "{}: warning: can't remove {}: {}\n",
                    prog,
                    mailfile,
                    io_err_text(&e)
                ));
                syslog_fmt(
                    prog,
                    3,
                    &format!("Cannot remove {}: {}", mailfile, io_err_text(&e)),
                );
                return 1;
            }
            0
        }
    }
}

/// remove_usergroup(): delete the group named after the user when it
/// is the user's primary group with no other members and (unless -f)
/// no other user's primary group. Returns Some(exit code) on the
/// fail_exit paths.
fn remove_usergroup(
    dbs: &mut Dbs,
    user_name: &str,
    user_gid: u32,
    fflg: bool,
    root: &Option<String>,
    prog: &str,
    ctx: &mut Ctx,
) -> Option<i32> {
    let grp = dbs
        .gr
        .entries
        .iter()
        .find_map(|e| e.gr.as_ref().filter(|g| g.name == user_name))
        .cloned();
    let Some(grp) = grp else {
        return None; // no usergroup
    };
    if grp.gid != user_gid {
        ctx.eprint(&format!(
            "{}: group {} not removed because it is not the primary group of user {}.\n",
            prog, grp.name, user_name
        ));
        return None;
    }
    if !grp.mem.is_empty() {
        ctx.eprint(&format!(
            "{}: group {} not removed because it has other members.\n",
            prog, grp.name
        ));
        return None;
    }
    // !fflg: scan passwd for another user with this primary gid
    // (prefix_getpwent — NSS enumeration).
    let mut other = false;
    if !fflg {
        for p in prefix_getpwent_all(root) {
            if p.name == user_name {
                continue;
            }
            if p.gid == grp.gid {
                ctx.eprint(&format!(
                    "{}: group {} is the primary group of another user and is not removed.\n",
                    prog, grp.name
                ));
                other = true;
                break;
            }
        }
    }
    if !other {
        if !dbs.gr.remove_name(user_name) {
            ctx.eprint(&format!(
                "{}: cannot remove entry '{}' from {}\n",
                prog, user_name, dbs.gr.filename
            ));
            return Some(E_GRP_UPDATE);
        }
        syslog_fmt(
            prog,
            6,
            &format!("removed group '{}' owned by '{}'\n", user_name, user_name),
        );
        if let Some(s) = dbs.sgr.as_mut() {
            if s.locate(user_name).is_some() {
                if !s.remove_name(user_name) {
                    ctx.eprint(&format!(
                        "{}: cannot remove entry '{}' from {}\n",
                        prog, user_name, s.filename
                    ));
                    return Some(E_GRP_UPDATE);
                }
                syslog_fmt(
                    prog,
                    6,
                    &format!(
                        "removed shadow group '{}' owned by '{}'\n",
                        user_name, user_name
                    ),
                );
            }
        }
    }
    None
}

/// zsysctl fork emulation (userdel.c:1284-1318). The child opens
/// <root>/dev/null O_WRONLY (perror+exit3 on failure), dup2's it onto
/// stdout/stderr, then execl("/sbin/zsysctl", "zsysctl", "userdata",
/// "dissociate", ["--remove" if rflg], user_name). execl failure →
/// perror("/sbin/zsysctl") + exit(42). Parent waitpids silently.
fn zsys_dissociate(user_name: &str, rflg: bool, root: &Option<String>, ctx: &mut Ctx) {
    let devnull = under_root(root, "/dev/null");
    // open("/dev/null", O_WRONLY) — a directory or missing file fails.
    let devnull_ok = std::fs::OpenOptions::new()
        .write(true)
        .open(&devnull)
        .is_ok();
    if !devnull_ok {
        let e = std::io::Error::last_os_error();
        ctx.eprint(&format!("can't open /dev/null: {}\n", io_err_text(&e)));
        return; // child exit(3); parent continues
    }
    let zsys = under_root(root, "/sbin/zsysctl");
    // execl resolves inside the chroot for -R; emulate by checking the
    // resolved path's executability.
    let exec_ok = fs_metadata_exec(zsys.to_string_lossy().as_ref());
    if !exec_ok {
        // perror(zsys) prints "<zsys>: <strerror(errno)>" — ENOENT.
        ctx.eprint(&format!(
            "/sbin/zsysctl: {}\n",
            io_err_text(&std::io::Error::from_raw_os_error(2))
        ));
        return; // child exit(42)
    }
    // zsysctl present: exec it with null stdio (argv[0] = "zsysctl").
    let mut cmd = std::process::Command::new(zsys.to_string_lossy().as_ref());
    cmd.arg0("zsysctl").arg("userdata").arg("dissociate");
    if rflg {
        cmd.arg("--remove");
    }
    cmd.arg(user_name);
    let _ = cmd
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

fn fs_metadata_exec(path: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}
