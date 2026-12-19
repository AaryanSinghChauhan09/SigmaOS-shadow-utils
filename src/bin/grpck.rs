//! grpck — faithful port of shadow's grpck(8) (grpck.c, SHADOWGRP build).
//!
//! Verifies /etc/group (+ /etc/gshadow when present or forced):
//! invalid/duplicate entries, bad names, missing members, gshadow
//! pairing and member-list consistency. `-r` read-only, `-s` sort,
//! `-S` silence warnings, `-q` accepted but ignored, `-R` chroot
//! (path-prefix emulation).

use shadow_utils::{
    basename, commonio_lock, commonio_unlock, getdef_bool, getdef_ulong, getpwnam,
    is_valid_group_name, nscd_flush_cache, process_root_flag, sssd_flush_cache, syslog_send,
    under_root, yes_or_no, CommonioDb, Ctx, DbKind, Getopt, OptSpec, SgrpEntry, E_SUCCESS,
};

// grpck.c local exit codes (exitcodes.h defaults overridden in grpck.c).
const E_USAGE_LOCAL: i32 = 1;
const E_BAD_ENTRY: i32 = 2;
const E_CANT_OPEN: i32 = 3;
const E_CANT_LOCK: i32 = 4;
const E_CANT_UPDATE: i32 = 5;

const SPECS: &[OptSpec] = &[
    OptSpec {
        short: 'h',
        long: "help",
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
    OptSpec {
        short: 'S',
        long: "silence-warnings",
        has_arg: 0,
    },
];

fn usage(ctx: &mut Ctx, status: i32) -> ! {
    let text = format!(
        "Usage: {} [options] [group [gshadow]]\n\nOptions:\n  -h, --help                    display this help message and exit\n  -r, --read-only               display errors and warnings\n                                but do not change files\n  -R, --root CHROOT_DIR         directory to chroot into\n  -s, --sort                    sort entries by UID\n  -S, --silence-warnings        silence controversial/paranoid warnings\n\n",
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
    silence_warnings: bool,
}

struct Files {
    gr: CommonioDb,
    sgr: Option<CommonioDb>,
    is_shadow: bool,
    use_system_gr: bool,
    use_system_sgr: bool,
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

/// SYSLOG(): OPENLOG("grpck", LOG_PID, LOG_AUTHPRIV).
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

/// fail_exit(): unlock sgr then gr, print failures, then exit.
fn fail_exit(code: i32, files: &mut Files, ctx: &mut Ctx) -> ! {
    if let Some(s) = files.sgr.as_mut() {
        if s.locked && !commonio_unlock(s, ctx) {
            ctx.eprint(&format!("{}: failed to unlock {}\n", ctx.prog, s.filename));
            syslog_msg(3, &ctx.prog, &format!("failed to unlock {}", s.filename));
        }
    }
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
    let gr_name = operands.first().map(|s| s.as_str()).unwrap_or("/etc/group");
    let mut gr = CommonioDb {
        kind: DbKind::Group,
        filename: gr_name.to_string(),
        path: under_root(root, gr_name),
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
    // MAX_MEMBERS_PER_GROUP drives group_open_hook (merge) and
    // group_close_hook (split).
    let max_members = getdef_ulong("MAX_MEMBERS_PER_GROUP", &login_defs, 0) as usize;
    gr.group_max_members = max_members;

    // is_shadow: two operands → true; zero operands → sgr_file_present()
    // (FORCE_SHADOW or /etc/gshadow exists); one operand → false.
    let (is_shadow, sgr_name, sgr_setname) = if operands.len() == 2 {
        (true, operands[1].clone(), true)
    } else if operands.is_empty() {
        let p = under_root(root, "/etc/gshadow");
        (
            getdef_bool("FORCE_SHADOW", &login_defs) || p.exists(),
            "/etc/gshadow".to_string(),
            false,
        )
    } else {
        (false, String::new(), false)
    };
    let sgr = is_shadow.then(|| CommonioDb {
        kind: DbKind::Gshadow,
        filename: sgr_name.clone(),
        path: under_root(root, &sgr_name),
        entries: Vec::new(),
        changed: false,
        readonly: flg.read_only,
        locked: false,
        isopen: false,
        setname: sgr_setname,
        group_max_members: 0,
        file_stat: None,
        nss_group_file: under_root(root, "/etc/group"),
    });

    let mut files = Files {
        gr,
        sgr,
        is_shadow,
        use_system_gr: operands.is_empty(),
        use_system_sgr: operands.len() < 2,
    };

    let lock_dir = under_root(root, "/etc");
    if !flg.read_only {
        if !commonio_lock(&mut files.gr, &lock_dir, prog, ctx) {
            ctx.eprint(&format!(
                "{}: cannot lock {}; try again later.\n",
                prog, files.gr.filename
            ));
            fail_exit(E_CANT_LOCK, &mut files, ctx);
        }
        if let Some(s) = files.sgr.as_mut() {
            if !commonio_lock(s, &lock_dir, prog, ctx) {
                ctx.eprint(&format!(
                    "{}: cannot lock {}; try again later.\n",
                    prog, s.filename
                ));
                fail_exit(E_CANT_LOCK, &mut files, ctx);
            }
        }
    }

    if files.gr.load().is_err() {
        ctx.eprint(&format!("{}: cannot open {}\n", prog, files.gr.filename));
        if files.use_system_gr {
            syslog_msg(4, prog, &format!("cannot open {}", files.gr.filename));
        }
        fail_exit(E_CANT_OPEN, &mut files, ctx);
    }
    if let Some(s) = files.sgr.as_mut() {
        if s.load().is_err() {
            let name = s.filename.clone();
            ctx.eprint(&format!("{}: cannot open {}\n", prog, name));
            if files.use_system_sgr {
                syslog_msg(4, prog, &format!("cannot open {}", name));
            }
            fail_exit(E_CANT_OPEN, &mut files, ctx);
        }
    }

    // group_open_hook(): merge duplicate (name,passwd,gid) groups.
    if max_members > 0 {
        files.gr.merge_duplicate_groups();
    }
    files
}

/// Prompt "delete line '..'? " + yes_or_no + unconditional SYSLOG
/// (grpck.c logs deletes unconditionally, unlike pwck).
fn prompt_delete_line(line: &[u8], what: &str, read_only: bool, ctx: &mut Ctx) -> bool {
    ctx.print_bytes(b"delete line '");
    ctx.print_bytes(line);
    ctx.print("'? ");
    if !yes_or_no(read_only, ctx) {
        return false;
    }
    syslog_msg(
        6,
        &ctx.prog,
        &format!("delete {} line '{}'", what, String::from_utf8_lossy(line)),
    );
    true
}

#[derive(Clone, Copy, PartialEq)]
enum MemberKind {
    Group,
    SgAdm,
    SgMem,
}

fn member_list(e: &shadow_utils::DbEntry, kind: MemberKind) -> Option<&[String]> {
    match kind {
        MemberKind::Group => e.gr.as_ref().map(|g| g.mem.as_slice()),
        MemberKind::SgAdm => e.sg.as_ref().map(|s| s.adm.as_slice()),
        MemberKind::SgMem => e.sg.as_ref().map(|s| s.mem.as_slice()),
    }
}

fn member_name(e: &shadow_utils::DbEntry) -> String {
    if let Some(g) = &e.gr {
        g.name.clone()
    } else if let Some(s) = &e.sg {
        s.name.clone()
    } else {
        String::new()
    }
}

fn remove_member_at(db: &mut CommonioDb, idx: usize, kind: MemberKind, pos: usize) {
    let e = &mut db.entries[idx];
    let list = match kind {
        MemberKind::Group => e.gr.as_mut().map(|g| &mut g.mem),
        MemberKind::SgAdm => e.sg.as_mut().map(|s| &mut s.adm),
        MemberKind::SgMem => e.sg.as_mut().map(|s| &mut s.mem),
    };
    if let Some(l) = list {
        if pos < l.len() {
            l.remove(pos);
        }
    }
}

/// fmt with two %s in order (a then b).
fn fmt2(t: &str, a: &str, b: &str) -> String {
    t.replacen("%s", a, 1).replacen("%s", b, 1)
}

/// check_members(): every member must exist via getpwnam (files backend
/// under the chroot root). Approval removes the member and rewinds.
/// Returns true when the member list changed.
#[allow(clippy::too_many_arguments)]
fn check_members(
    db: &mut CommonioDb,
    entry_idx: usize,
    kind: MemberKind,
    fmt_info: &str,
    fmt_prompt: &str,
    fmt_syslog: &str,
    passwd_path: &std::path::Path,
    read_only: bool,
    ctx: &mut Ctx,
) -> (bool, i32) {
    let mut changed = false;
    let mut errors = 0i32;
    let mut i = 0usize;
    while i < member_list(&db.entries[entry_idx], kind)
        .map(|l| l.len())
        .unwrap_or(0)
    {
        let member = member_list(&db.entries[entry_idx], kind).unwrap()[i].clone();
        if getpwnam(passwd_path, &member).is_some() {
            i += 1;
            continue;
        }
        errors += 1;
        let groupname = member_name(&db.entries[entry_idx]);
        ctx.print(&fmt2(fmt_info, &groupname, &member));
        ctx.print(&fmt_prompt.replace("%s", &member));
        if !yes_or_no(read_only, ctx) {
            i += 1;
            continue;
        }
        // SYSLOG args: (member, groupname).
        syslog_msg(6, &ctx.prog, &fmt2(fmt_syslog, &member, &groupname));
        remove_member_at(db, entry_idx, kind, i);
        changed = true;
    }
    (changed, errors)
}

/// compare_members_lists(): warn for each member of `members` missing
/// from `other`, unless -S.
fn compare_members_lists(
    members: &[String],
    other: &[String],
    groupname: &str,
    file: &str,
    other_file: &str,
    flg: &Flags,
    ctx: &mut Ctx,
) {
    if flg.silence_warnings {
        return;
    }
    for m in members {
        if !other.contains(m) {
            ctx.print(&format!(
                "'{}' is a member of the '{}' group in {} but not in {}\n",
                m, groupname, file, other_file
            ));
        }
    }
}

fn check_grp_file(files: &mut Files, flg: &Flags, root: &Option<String>, ctx: &mut Ctx) -> i32 {
    let passwd_path = under_root(root, "/etc/passwd");
    let mut errors = 0i32;
    let mut i = 0usize;
    while i < files.gr.entries.len() {
        // Skip NIS lines on the raw first byte.
        let nis = files.gr.entries[i]
            .line
            .as_ref()
            .map(|l| matches!(l.first(), Some(b'+') | Some(b'-')))
            .unwrap_or(false);
        if nis {
            i += 1;
            continue;
        }
        let line = files.gr.entries[i].line.clone().unwrap_or_default();
        let Some(grp) = files.gr.entries[i].gr.clone() else {
            ctx.print("invalid group file entry\n");
            errors += 1;
            if prompt_delete_line(&line, "group", flg.read_only, ctx) {
                files.gr.del_entry(i);
                continue;
            }
            i += 1;
            continue;
        };

        // Duplicate-name scan: every other parsed entry with the same
        // name prompts separately.
        let mut deleted = false;
        for j in 0..files.gr.entries.len() {
            if j == i {
                continue;
            }
            let same = files.gr.entries[j]
                .gr
                .as_ref()
                .map(|e| e.name == grp.name)
                .unwrap_or(false);
            if !same {
                continue;
            }
            ctx.print("duplicate group entry\n");
            errors += 1;
            if prompt_delete_line(&line, "group", flg.read_only, ctx) {
                files.gr.del_entry(i);
                deleted = true;
                break;
            }
        }
        if deleted {
            continue;
        }

        if !is_valid_group_name(&grp.name) {
            ctx.print(&format!("invalid group name '{}'\n", grp.name));
            errors += 1;
        }
        if grp.gid == u32::MAX {
            ctx.print(&format!("invalid group ID '{}'\n", grp.gid));
            errors += 1;
        }

        // NYS libc bug workaround: mem == [""] → empty list.
        {
            let is_single_empty = files.gr.entries[i]
                .gr
                .as_ref()
                .map(|g| matches!(g.mem.as_slice(), [m] if m.is_empty()))
                .unwrap_or(false);
            if is_single_empty {
                if let Some(g) = files.gr.entries[i].gr.as_mut() {
                    g.mem.clear();
                }
            }
        }

        let (cm_changed, cm_errors) = check_members(
            &mut files.gr,
            i,
            MemberKind::Group,
            "group %s: no user %s\n",
            "delete member '%s'? ",
            "delete member '%s' from group '%s'",
            &passwd_path,
            flg.read_only,
            ctx,
        );
        errors += cm_errors;
        if cm_changed {
            files.gr.entries[i].changed = true;
            files.gr.changed = true;
        }

        if files.is_shadow {
            let sgr_name = files.sgr.as_ref().unwrap().filename.clone();
            match files.sgr.as_ref().unwrap().locate(&grp.name) {
                None => {
                    ctx.print(&format!("no matching group file entry in {}\n", sgr_name));
                    ctx.print(&format!("add group '{}' in {}? ", grp.name, sgr_name));
                    errors += 1;
                    if yes_or_no(flg.read_only, ctx) {
                        syslog_msg(
                            6,
                            &ctx.prog,
                            &format!("add group '{}' to '{}'", grp.name, sgr_name),
                        );
                        // sg.sg_adm = {NULL} → empty admin list;
                        // sg.sg_mem = grp->gr_mem.
                        let sg = SgrpEntry {
                            name: grp.name.clone(),
                            passwd: grp.passwd.clone(),
                            adm: Vec::new(),
                            mem: files.gr.entries[i]
                                .gr
                                .as_ref()
                                .map(|g| g.mem.clone())
                                .unwrap_or_default(),
                        };
                        if !files.sgr.as_mut().unwrap().update_sg(&sg) {
                            ctx.eprint(&format!(
                                "{}: failed to prepare the new {} entry '{}'\n",
                                ctx.prog, sgr_name, sg.name
                            ));
                            fail_exit(E_CANT_UPDATE, files, ctx);
                        }
                        // remove password from /etc/group → 'x'
                        let mut gr2 = files.gr.entries[i].gr.clone().unwrap();
                        gr2.passwd = "x".to_string();
                        if !files.gr.update_gr(&gr2) {
                            ctx.eprint(&format!(
                                "{}: failed to prepare the new {} entry '{}'\n",
                                ctx.prog, files.gr.filename, gr2.name
                            ));
                            fail_exit(E_CANT_UPDATE, files, ctx);
                        }
                    }
                }
                Some(sgi) => {
                    let (sg_mem, sgr_file) = {
                        let s = &files.sgr.as_ref().unwrap().entries[sgi];
                        (
                            s.sg.as_ref().map(|x| x.mem.clone()).unwrap_or_default(),
                            files.sgr.as_ref().unwrap().filename.clone(),
                        )
                    };
                    let gr_mem = files.gr.entries[i]
                        .gr
                        .as_ref()
                        .map(|g| g.mem.clone())
                        .unwrap_or_default();
                    compare_members_lists(
                        &gr_mem,
                        &sg_mem,
                        &grp.name,
                        &files.gr.filename,
                        &sgr_file,
                        flg,
                        ctx,
                    );
                    if grp.passwd != "x" {
                        ctx.print(&format!(
                            "group {} has an entry in {}, but its password field in {} is not set to 'x'\n",
                            grp.name, sgr_file, files.gr.filename
                        ));
                        errors += 1;
                    }
                }
            }
        }
        i += 1;
    }
    errors
}

fn check_sgr_file(files: &mut Files, flg: &Flags, root: &Option<String>, ctx: &mut Ctx) -> i32 {
    let passwd_path = under_root(root, "/etc/passwd");
    let mut errors = 0i32;
    let mut i = 0usize;
    while i < files.sgr.as_ref().unwrap().entries.len() {
        let line = files.sgr.as_ref().unwrap().entries[i]
            .line
            .clone()
            .unwrap_or_default();
        let Some(sgr) = files.sgr.as_ref().unwrap().entries[i].sg.clone() else {
            ctx.print("invalid shadow group file entry\n");
            errors += 1;
            if prompt_delete_line(&line, "shadow", flg.read_only, ctx) {
                files.sgr.as_mut().unwrap().del_entry(i);
                continue;
            }
            i += 1;
            continue;
        };

        // Duplicate-name scan.
        let mut deleted = false;
        for j in 0..files.sgr.as_ref().unwrap().entries.len() {
            if j == i {
                continue;
            }
            let same = files.sgr.as_ref().unwrap().entries[j]
                .sg
                .as_ref()
                .map(|e| e.name == sgr.name)
                .unwrap_or(false);
            if !same {
                continue;
            }
            ctx.print("duplicate shadow group entry\n");
            errors += 1;
            if prompt_delete_line(&line, "shadow", flg.read_only, ctx) {
                files.sgr.as_mut().unwrap().del_entry(i);
                deleted = true;
                break;
            }
        }
        if deleted {
            continue;
        }

        match files.gr.locate(&sgr.name) {
            None => {
                ctx.print(&format!(
                    "no matching group file entry in {}\n",
                    files.gr.filename
                ));
                errors += 1;
                if prompt_delete_line(&line, "shadow", flg.read_only, ctx) {
                    files.sgr.as_mut().unwrap().del_entry(i);
                    continue;
                }
            }
            Some(gi) => {
                let (gmem, gfile) = {
                    let g = &files.gr.entries[gi];
                    (
                        g.gr.as_ref().map(|x| x.mem.clone()).unwrap_or_default(),
                        files.gr.filename.clone(),
                    )
                };
                let smem = files.sgr.as_ref().unwrap().entries[i]
                    .sg
                    .as_ref()
                    .map(|s| s.mem.clone())
                    .unwrap_or_default();
                let sfile = files.sgr.as_ref().unwrap().filename.clone();
                compare_members_lists(&smem, &gmem, &sgr.name, &sfile, &gfile, flg, ctx);
            }
        }

        {
            let (cm_changed, cm_errors) = check_members(
                files.sgr.as_mut().unwrap(),
                i,
                MemberKind::SgAdm,
                "shadow group %s: no administrative user %s\n",
                "delete administrative member '%s'? ",
                "delete admin '%s' from shadow group '%s'",
                &passwd_path,
                flg.read_only,
                ctx,
            );
            errors += cm_errors;
            if cm_changed {
                files.sgr.as_mut().unwrap().entries[i].changed = true;
                files.sgr.as_mut().unwrap().changed = true;
            }
        }
        {
            let (cm_changed, cm_errors) = check_members(
                files.sgr.as_mut().unwrap(),
                i,
                MemberKind::SgMem,
                "shadow group %s: no user %s\n",
                "delete member '%s'? ",
                "delete member '%s' from shadow group '%s'",
                &passwd_path,
                flg.read_only,
                ctx,
            );
            errors += cm_errors;
            if cm_changed {
                files.sgr.as_mut().unwrap().entries[i].changed = true;
                files.sgr.as_mut().unwrap().changed = true;
            }
        }
        i += 1;
    }
    errors
}

fn main() -> std::process::ExitCode {
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let argv0 = argv.first().cloned().unwrap_or_else(|| "grpck".into());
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
        silence_warnings: false,
    };
    for (c, _arg) in &mut g {
        match c {
            'h' => usage(&mut ctx, E_SUCCESS),
            'q' => {} // accepted, ignored
            'r' => flg.read_only = true,
            'R' => {}
            's' => flg.sort_mode = true,
            'S' => flg.silence_warnings = true,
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
        files.gr.sort_grp();
        if let Some(s) = files.sgr.as_mut() {
            s.sort_wrt_grp(&files.gr);
        }
        (0, true)
    } else {
        let e = check_grp_file(&mut files, &flg, &root, &mut ctx);
        let e2 = if files.is_shadow {
            check_sgr_file(&mut files, &flg, &root, &mut ctx)
        } else {
            0
        };
        (e + e2, false)
    };
    let changed =
        changed || files.gr.changed || files.sgr.as_ref().map(|s| s.changed).unwrap_or(false);

    // close_files(changed): commit changed dbs (gr then sgr), then unlock
    // (sgr first, then gr).
    if changed {
        if !files.gr.commit() {
            ctx.eprint(&format!(
                "{}: failure while writing changes to {}\n",
                prog, files.gr.filename
            ));
            fail_exit(E_CANT_UPDATE, &mut files, &mut ctx);
        }
        if let Some(s) = files.sgr.as_mut() {
            if s.isopen && !s.commit() {
                let name = s.filename.clone();
                ctx.eprint(&format!(
                    "{}: failure while writing changes to {}\n",
                    prog, name
                ));
                fail_exit(E_CANT_UPDATE, &mut files, &mut ctx);
            }
        }
    }
    if let Some(s) = files.sgr.as_mut() {
        if s.locked && !commonio_unlock(s, &mut ctx) {
            ctx.eprint(&format!("{}: failed to unlock {}\n", prog, s.filename));
            syslog_msg(3, &prog, &format!("failed to unlock {}", s.filename));
        }
    }
    if files.gr.locked && !commonio_unlock(&mut files.gr, &mut ctx) {
        ctx.eprint(&format!(
            "{}: failed to unlock {}\n",
            prog, files.gr.filename
        ));
        syslog_msg(3, &prog, &format!("failed to unlock {}", files.gr.filename));
    }

    if !flg.read_only {
        nscd_flush_cache("group", &mut ctx);
        sssd_flush_cache(false, true, &mut ctx);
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
    std::process::ExitCode::from(if errors != 0 { E_BAD_ENTRY } else { E_SUCCESS } as u8)
}
