//! gpasswd — faithful port of shadow 4.13 gpasswd (Debian
//! 4ubuntu3.4 semantics): getopt pre-passes (-Q root), is_shadowgrp
//! detection, get_my_pwent caller resolution, exclusive-op check_flags,
//! read-only get_group with gshadow-entry synthesis, admin/member
//! permission model, -a/-d/-M/-A/-r/-R ops, interactive change_passwd
//! (glibc getpass over /dev/tty with ECHO|ISIG off), setuid(0)+pwd_init,
//! commonio lock/open/update/close with the add_cleanup/del_cleanup
//! failure-report stack, and nscd/sssd group-cache flushes.
//!
//! Documented divergences: WITH_AUDIT audit_logger calls are no-ops
//! (no audit daemon); pwd_init()'s signal() ignores and
//! catch_signals()' terminal-restore handlers need unsafe signal APIs
//! and are omitted (getpass still saves/restores termios itself); the
//! setuid(0) call is a real setuid(2), so a non-setuid install fails
//! for non-root callers exactly like the C tool.

use shadow_utils::*;
use std::io::{IsTerminal, Write};
use std::process::ExitCode;

const E_SUCCESS: i32 = 0;
const E_NOPERM: i32 = 1;
const E_USAGE: i32 = 2;
const E_BAD_ARG: i32 = 3;
const E_GSHADOW_NOTFOUND: i32 = 17;
const SHADOW_PASSWD_STRING: &str = "x";
const RETRIES: usize = 3;

static SPECS: &[OptSpec] = &[
    OptSpec {
        short: 'a',
        long: "add",
        has_arg: 1,
    },
    OptSpec {
        short: 'A',
        long: "administrators",
        has_arg: 1,
    },
    OptSpec {
        short: 'd',
        long: "delete",
        has_arg: 1,
    },
    OptSpec {
        short: 'h',
        long: "help",
        has_arg: 0,
    },
    OptSpec {
        short: 'M',
        long: "members",
        has_arg: 1,
    },
    OptSpec {
        short: 'Q',
        long: "root",
        has_arg: 1,
    },
    OptSpec {
        short: 'r',
        long: "remove-password",
        has_arg: 0,
    },
    OptSpec {
        short: 'R',
        long: "restrict",
        has_arg: 0,
    },
    // long-only --extrausers (EXTRAUSERS_OPT = 100000, Debian patch
    // 1016_extrausers_gpasswd)
    OptSpec {
        short: '\u{186a0}',
        long: "extrausers",
        has_arg: 0,
    },
];

/// Prog is argv[0]-basename, a C global used by usage()/diagnostics.
static PROG: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

fn prog_name() -> String {
    PROG.lock().unwrap().clone()
}

/// stdout is unbuffered in gpasswd (setbuf(stdout, NULL)): write
/// through immediately so merged stdout/stderr captures keep C order.
fn out_print(s: &str) {
    let mut o = std::io::stdout().lock();
    let _ = o.write_all(s.as_bytes());
    let _ = o.flush();
}

fn usage(status: i32) -> ! {
    let p = prog_name();
    if status == E_SUCCESS {
        let mut o = std::io::stdout().lock();
        let _ = write!(o, "Usage: {} [option] GROUP\n\nOptions:\n", p);
        for l in USAGE_LINES {
            let _ = o.write_all(l.as_bytes());
        }
        let _ = o.flush();
    } else {
        let mut e = std::io::stderr().lock();
        let _ = write!(e, "Usage: {} [option] GROUP\n\nOptions:\n", p);
        for l in USAGE_LINES {
            let _ = e.write_all(l.as_bytes());
        }
        let _ = e.flush();
    }
    std::process::exit(status);
}

const USAGE_LINES: &[&str] = &[
    "  -a, --add USER                add USER to GROUP\n",
    "  -d, --delete USER             remove USER from GROUP\n",
    "  -h, --help                    display this help message and exit\n",
    "  -Q, --root CHROOT_DIR         directory to chroot into\n",
    "  -r, --remove-password         remove the GROUP's password\n",
    "  -R, --restrict                restrict access to GROUP to its members\n",
    "  -M, --members USER,...        set the list of members of GROUP\n",
    "      --extrausers              use the extra users database\n",
    "  -A, --administrators ADMIN,...\n",
    "                                set the list of administrators for GROUP\n",
    "Except for the -A and -M options, the options cannot be combined.\n",
    "",
];

// ---------------------------------------------------------------------------
// list helpers — libmisc/list.c
// ---------------------------------------------------------------------------

/// add_list(): append member unless already present (exact strcmp).
fn add_list(list: &mut Vec<String>, member: &str) {
    if !list.iter().any(|m| m == member) {
        list.push(member.to_string());
    }
}

/// del_list(): remove ALL occurrences of member.
fn del_list(list: &mut Vec<String>, member: &str) {
    list.retain(|m| m != member);
}

/// is_on_list().
fn is_on_list(list: &[String], member: &str) -> bool {
    list.iter().any(|m| m == member)
}

/// comma_to_list(): split on ',' KEEPING empty fields; the empty string
/// yields an empty list (the C special case).
fn comma_to_list(comma: &str) -> Vec<String> {
    if comma.is_empty() {
        return Vec::new();
    }
    comma.split(',').map(|s| s.to_string()).collect()
}

// ---------------------------------------------------------------------------
// cleanup_functions stack — libmisc/cleanup.c (LIFO; del removes first)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Cl {
    UnlockGr,
    UnlockSgr,
    FailSys,
    FailSgr,
    FailGrp,
    SuccGrp,
}

/// Flags threaded into the syslog reporters (C globals).
struct Flags {
    aflg: bool,
    aflg_upper: bool,
    dflg: bool,
    mflg: bool,
    rflg: bool,
    rflg_upper: bool,
    user: Option<String>,
    members: Option<String>,
    admins: Option<String>,
}

impl Flags {
    /// log_gpasswd_failure(suffix): one SYSLOG per applicable clause
    /// (Aflg and Mflg can both fire). Returns (level, messages).
    fn failure_msgs(
        &self,
        prog: &str,
        myname: &str,
        group: &str,
        suffix: &str,
    ) -> Vec<(u8, String)> {
        let _ = prog;
        let mut v = Vec::new();
        if self.aflg {
            v.push((
                3,
                format!(
                    "{} failed to add user {} to group {}{}",
                    myname,
                    self.user.as_deref().unwrap_or(""),
                    group,
                    suffix
                ),
            ));
        } else if self.dflg {
            v.push((
                3,
                format!(
                    "{} failed to remove user {} from group {}{}",
                    myname,
                    self.user.as_deref().unwrap_or(""),
                    group,
                    suffix
                ),
            ));
        } else if self.rflg {
            v.push((
                3,
                format!(
                    "{} failed to remove password of group {}{}",
                    myname, group, suffix
                ),
            ));
        } else if self.rflg_upper {
            v.push((
                3,
                format!(
                    "{} failed to restrict access to group {}{}",
                    myname, group, suffix
                ),
            ));
        } else if self.aflg_upper || self.mflg {
            if self.aflg_upper {
                v.push((
                    3,
                    format!(
                        "{} failed to set the administrators of group {} to {}{}",
                        myname,
                        group,
                        self.admins.as_deref().unwrap_or(""),
                        suffix
                    ),
                ));
            }
            if self.mflg {
                v.push((
                    3,
                    format!(
                        "{} failed to set the members of group {} to {}{}",
                        myname,
                        group,
                        self.members.as_deref().unwrap_or(""),
                        suffix
                    ),
                ));
            }
        } else {
            v.push((
                3,
                format!(
                    "{} failed to change password of group {}{}",
                    myname, group, suffix
                ),
            ));
        }
        v
    }

    /// log_gpasswd_success(suffix): same clause structure, LOG_INFO.
    fn success_msgs(&self, myname: &str, group: &str, suffix: &str) -> Vec<(u8, String)> {
        let mut v = Vec::new();
        if self.aflg {
            v.push((
                6,
                format!(
                    "user {} added by {} to group {}{}",
                    self.user.as_deref().unwrap_or(""),
                    myname,
                    group,
                    suffix
                ),
            ));
        } else if self.dflg {
            v.push((
                6,
                format!(
                    "user {} removed by {} from group {}{}",
                    self.user.as_deref().unwrap_or(""),
                    myname,
                    group,
                    suffix
                ),
            ));
        } else if self.rflg {
            v.push((
                6,
                format!(
                    "password of group {} removed by {}{}",
                    group, myname, suffix
                ),
            ));
        } else if self.rflg_upper {
            v.push((
                6,
                format!(
                    "access to group {} restricted by {}{}",
                    group, myname, suffix
                ),
            ));
        } else if self.aflg_upper || self.mflg {
            if self.aflg_upper {
                v.push((
                    6,
                    format!(
                        "administrators of group {} set by {} to {}{}",
                        group,
                        myname,
                        self.admins.as_deref().unwrap_or(""),
                        suffix
                    ),
                ));
            }
            if self.mflg {
                v.push((
                    6,
                    format!(
                        "members of group {} set by {} to {}{}",
                        group,
                        myname,
                        self.members.as_deref().unwrap_or(""),
                        suffix
                    ),
                ));
            }
        } else {
            v.push((
                6,
                format!(
                    "password of group {} changed by {}{}",
                    group, myname, suffix
                ),
            ));
        }
        v
    }
}

struct App {
    ctx: Ctx,
    prog: String,
    myname: String,
    group: String,
    gr: GrpEntry,
    sg: Option<SgrpEntry>,
    gr_db: CommonioDb,
    sg_db: Option<CommonioDb>,
    flags: Flags,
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

    /// del_cleanup(): remove the first matching entry.
    fn del(&mut self, c: Cl) {
        if let Some(i) = self.stack.iter().position(|x| *x == c) {
            self.stack.remove(i);
        }
    }

    fn exec(&mut self, c: Cl) {
        match c {
            Cl::UnlockGr => self.unlock_gr(),
            Cl::UnlockSgr => self.unlock_sgr(),
            Cl::FailSys => self.log_failure(""),
            Cl::FailSgr => {
                let dbname = self
                    .sg_db
                    .as_ref()
                    .map(|d| d.filename.clone())
                    .unwrap_or_default();
                self.log_failure(&format!(" in {}", dbname));
            }
            Cl::FailGrp => {
                let dbname = self.gr_db.filename.clone();
                self.log_failure(&format!(" in {}", dbname));
            }
            Cl::SuccGrp => {
                let dbname = self.gr_db.filename.clone();
                self.log_success(&format!(" in {}", dbname));
            }
        }
    }

    /// cleanup_unlock_group(): gr_unlock (discards staged changes —
    /// C's commonio_unlock forces readonly before close) plus the
    /// "failed to unlock" diagnostic pair on failure.
    fn unlock_gr(&mut self) {
        let fname = self.gr_db.filename.clone();
        if !commonio_unlock_discard(&mut self.gr_db, &mut self.ctx) {
            self.ctx
                .eprint(&format!("{}: failed to unlock {}\n", self.prog, fname));
            syslog_fmt(&self.prog, 3, &format!("failed to unlock {}", fname));
        }
    }

    fn unlock_sgr(&mut self) {
        if let Some(s) = self.sg_db.as_mut() {
            let fname = s.filename.clone();
            if !commonio_unlock_discard(s, &mut self.ctx) {
                self.ctx
                    .eprint(&format!("{}: failed to unlock {}\n", self.prog, fname));
                syslog_fmt(&self.prog, 3, &format!("failed to unlock {}", fname));
            }
        }
    }

    fn log_failure(&self, suffix: &str) {
        for (sev, msg) in self
            .flags
            .failure_msgs(&self.prog, &self.myname, &self.group, suffix)
        {
            syslog_fmt(&self.prog, sev, &msg);
        }
    }

    fn log_success(&self, suffix: &str) {
        for (sev, msg) in self.flags.success_msgs(&self.myname, &self.group, suffix) {
            syslog_fmt(&self.prog, sev, &msg);
        }
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let argv0 = argv.first().cloned().unwrap_or_else(|| "gpasswd".into());
    let prog = basename(&argv0);
    *PROG.lock().unwrap() = prog.clone();
    let mut ctx = Ctx::new(&argv0);

    // ---- process_root_flag("-Q") ----
    let mut errbuf: Vec<u8> = Vec::new();
    let root = match process_root_flag(SPECS, &argv, &prog, &argv0, &mut errbuf) {
        Ok(r) => r,
        Err(code) => {
            let _ = std::io::stderr().write_all(&errbuf);
            return ExitCode::from(code as u8);
        }
    };
    set_nss_root(root.clone());

    // ---- is_shadowgrp = sgr_file_present() ----
    let login_defs = login_defs_path(&root);
    let (_, def_sgr_path) = prefixed_db_path(&root, "/etc/gshadow");
    let is_shadowgrp = getdef_bool("FORCE_SHADOW", &login_defs) || def_sgr_path.exists();

    // ---- get_my_pwent(): getlogin → getpwnam if uid matches, else
    // getpwuid(ruid). NSS-aware so -Q resolves inside the chroot. ----
    let bywho = my_uid();
    let ruid = bywho;
    let mut pw = None;
    if let Some(login) = getlogin_name() {
        if !login.is_empty() {
            if let Some(p) = nss_getpwnam(&login) {
                if p.uid == ruid {
                    pw = Some(p);
                }
            }
        }
    }
    let pw = pw.or_else(|| nss_getpwuid(ruid));
    let Some(pw) = pw else {
        ctx.eprint(&format!("{}: Cannot determine your user name.\n", prog));
        syslog_fmt(
            &prog,
            4,
            &format!(
                "Cannot determine the user name of the caller (UID {})",
                bywho
            ),
        );
        let _ = ctx.flush();
        return ExitCode::from(E_NOPERM as u8);
    };
    let myname = pw.name.clone();

    // ---- process_flags ----
    let mut aflg = false;
    let mut aflg_upper = false;
    let mut dflg = false;
    let mut mflg = false;
    let mut rflg = false;
    let mut rflg_upper = false;
    let mut user: Option<String> = None;
    let mut members: Option<String> = None;
    let mut admins: Option<String> = None;
    let mut use_extrausers = false;
    let group: String;

    {
        let mut g = Getopt::new(&argv[1..], SPECS, &argv0);
        for (c, arg) in &mut g {
            match c {
                'a' => {
                    aflg = true;
                    let u = arg.unwrap_or_default();
                    if prefix_getpwnam(&u, &root).is_none() {
                        ctx.eprint(&format!("{}: user '{}' does not exist\n", prog, u));
                        let _ = ctx.flush();
                        return ExitCode::from(E_BAD_ARG as u8);
                    }
                    user = Some(u);
                }
                'A' => {
                    if !is_shadowgrp {
                        ctx.eprint(&format!(
                            "{}: shadow group passwords required for -A\n",
                            prog
                        ));
                        let _ = ctx.flush();
                        return ExitCode::from(E_GSHADOW_NOTFOUND as u8);
                    }
                    let a = arg.unwrap_or_default();
                    if !is_valid_user_list(&a, &root, &prog, &mut ctx) {
                        let _ = ctx.flush();
                        return ExitCode::from(E_BAD_ARG as u8);
                    }
                    admins = Some(a);
                    aflg_upper = true;
                }
                'd' => {
                    dflg = true;
                    user = arg;
                }
                'h' => usage(E_SUCCESS),
                'M' => {
                    let m = arg.unwrap_or_default();
                    if !is_valid_user_list(&m, &root, &prog, &mut ctx) {
                        let _ = ctx.flush();
                        return ExitCode::from(E_BAD_ARG as u8);
                    }
                    members = Some(m);
                    mflg = true;
                }
                'Q' => {}
                'r' => rflg = true,
                'R' => rflg_upper = true,
                '\u{186a0}' => use_extrausers = true,
                _ => usage(E_USAGE),
            }
        }
        // check_flags(): exclusive ops; exactly one GROUP operand.
        let mut exclusive = 0;
        if aflg {
            exclusive += 1;
        }
        if dflg {
            exclusive += 1;
        }
        if rflg {
            exclusive += 1;
        }
        if rflg_upper {
            exclusive += 1;
        }
        if aflg_upper || mflg {
            exclusive += 1;
        }
        if exclusive > 1 || g.operands.len() != 1 {
            usage(E_USAGE);
        }
        group = g.operands[0].clone();
    }

    // ---- db paths + get_group (read-only pass) ----
    // --extrausers retargets only the group/gshadow dbs; is_shadowgrp
    // still reflects /etc/gshadow (verified against the patched binary).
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

    // gr_open(O_RDONLY) + gr_locate + gr_close.
    let mut tmp_gr = mkdb(DbKind::Group, gr_fname.clone(), gr_path.clone(), 0);
    if tmp_gr.load().is_err() {
        ctx.eprint(&format!("{}: cannot open {}\n", prog, gr_fname));
        syslog_fmt(&prog, 4, &format!("cannot open {}", gr_fname));
        let _ = ctx.flush();
        return ExitCode::from(E_NOPERM as u8);
    }
    let Some(gidx) = tmp_gr.locate(&group) else {
        ctx.eprint(&format!(
            "{}: group '{}' does not exist in {}\n",
            prog, group, gr_fname
        ));
        let _ = ctx.flush();
        return ExitCode::from(E_BAD_ARG as u8);
    };
    let mut gr = tmp_gr.entries[gidx].gr.clone().expect("group entry");

    // sgr_open(O_RDONLY) + sgr_locate, or synthesize the missing entry.
    let mut sg: Option<SgrpEntry> = None;
    if is_shadowgrp {
        let mut tmp_sg = mkdb(DbKind::Gshadow, sgr_fname.clone(), sgr_path.clone(), 0);
        if tmp_sg.load().is_err() {
            ctx.eprint(&format!("{}: cannot open {}\n", prog, sgr_fname));
            syslog_fmt(&prog, 4, &format!("cannot open {}", sgr_fname));
            let _ = ctx.flush();
            return ExitCode::from(E_NOPERM as u8);
        }
        if let Some(sidx) = tmp_sg.locate(&group) {
            sg = tmp_sg.entries[sidx].sg.clone();
        } else {
            // No gshadow entry: sg_passwd inherits the group password,
            // the group password becomes "x", members copy over, and
            // the admin list stays empty (FIRST_MEMBER_IS_ADMIN off).
            let s = SgrpEntry {
                name: group.clone(),
                passwd: gr.passwd.clone(),
                adm: Vec::new(),
                mem: gr.mem.clone(),
            };
            gr.passwd = SHADOW_PASSWD_STRING.to_string();
            sg = Some(s);
        }
    }

    // ---- check_perms ----
    let amroot = bywho == 0;
    let mut denied = !amroot && (aflg_upper || mflg);
    if !denied {
        if is_shadowgrp {
            let adm = sg.as_ref().map(|s| s.adm.clone()).unwrap_or_default();
            denied = !amroot && !is_on_list(&adm, &myname);
        } else {
            // !FIRST_MEMBER_IS_ADMIN: non-root can never change a
            // group without gshadow.
            denied = !amroot;
        }
    }
    if denied {
        let p = prog_name();
        eprintln!("{}: Permission denied.", p);
        // log_gpasswd_failure(": Permission denied")
        let flags = Flags {
            aflg,
            aflg_upper,
            dflg,
            mflg,
            rflg,
            rflg_upper,
            user: user.clone(),
            members: members.clone(),
            admins: admins.clone(),
        };
        for (sev, msg) in flags.failure_msgs(&p, &myname, &group, ": Permission denied") {
            syslog_fmt(&p, sev, &msg);
        }
        let _ = ctx.flush();
        return ExitCode::from(E_NOPERM as u8);
    }

    // ---- the operation (rflg → Rflg → aflg → dflg → Aflg → Mflg →
    // interactive password change) ----
    if rflg {
        if is_shadowgrp {
            gr.passwd = SHADOW_PASSWD_STRING.to_string();
            if let Some(s) = sg.as_mut() {
                s.passwd = String::new();
            }
        } else {
            gr.passwd = String::new();
        }
    } else if rflg_upper {
        if is_shadowgrp {
            gr.passwd = SHADOW_PASSWD_STRING.to_string();
            if let Some(s) = sg.as_mut() {
                s.passwd = "!".to_string();
            }
        } else {
            gr.passwd = "!".to_string();
        }
    } else if aflg {
        let u = user.clone().unwrap_or_default();
        out_print(&format!("Adding user {} to group {}\n", u, group));
        add_list(&mut gr.mem, &u);
        if is_shadowgrp {
            if let Some(s) = sg.as_mut() {
                add_list(&mut s.mem, &u);
            }
        }
    } else if dflg {
        let u = user.clone().unwrap_or_default();
        out_print(&format!("Removing user {} from group {}\n", u, group));
        let mut removed = false;
        if is_on_list(&gr.mem, &u) {
            removed = true;
            del_list(&mut gr.mem, &u);
        }
        if is_shadowgrp {
            if let Some(s) = sg.as_mut() {
                if is_on_list(&s.mem, &u) {
                    removed = true;
                    del_list(&mut s.mem, &u);
                }
            }
        }
        if !removed {
            let p = prog_name();
            eprintln!("{}: user '{}' is not a member of '{}'", p, u, group);
            let _ = ctx.flush();
            return ExitCode::from(E_BAD_ARG as u8);
        }
    } else {
        // -A may combine with -M; with neither, interactive password.
        if aflg_upper {
            if let Some(s) = sg.as_mut() {
                s.adm = comma_to_list(admins.as_deref().unwrap_or(""));
            }
        }
        if mflg {
            let mem = comma_to_list(members.as_deref().unwrap_or(""));
            if is_shadowgrp {
                if let Some(s) = sg.as_mut() {
                    s.mem = mem.clone();
                }
            }
            gr.mem = mem;
        }
        if !aflg_upper && !mflg {
            // No flags: interactive group password change.
            if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
                let p = prog_name();
                eprintln!("{}: Not a tty", p);
                let _ = ctx.flush();
                return ExitCode::from(E_NOPERM as u8);
            }
            change_passwd(
                &group,
                is_shadowgrp,
                &mut gr,
                sg.as_mut(),
                &login_defs,
                &prog,
            );
        }
    }

    // ---- output: ----
    if setuid0(&prog) != 0 {
        let _ = ctx.flush();
        return ExitCode::from(E_NOPERM as u8);
    }
    pwd_init();

    // open_files: lock group (+gshadow), then open O_CREAT|O_RDWR.
    let lock_dir = under_root(&root, "/etc");
    let flags = Flags {
        aflg,
        aflg_upper,
        dflg,
        mflg,
        rflg,
        rflg_upper,
        user,
        members,
        admins,
    };
    let mut app = App {
        ctx,
        prog: prog.clone(),
        myname: myname.clone(),
        group: group.clone(),
        gr,
        sg,
        gr_db: mkdb(DbKind::Group, gr_fname, gr_path, max_members),
        sg_db: is_shadowgrp.then(|| mkdb(DbKind::Gshadow, sgr_fname, sgr_path, 0)),
        flags,
        stack: Vec::new(),
    };

    macro_rules! bail {
        ($code:expr) => {{
            let c = app.bail($code);
            let _ = app.ctx.flush();
            return ExitCode::from(c as u8);
        }};
    }

    if !commonio_lock(&mut app.gr_db, &lock_dir, &app.prog, &mut app.ctx) {
        app.ctx.eprint(&format!(
            "{}: cannot lock {}; try again later.\n",
            app.prog, app.gr_db.filename
        ));
        bail!(E_NOPERM);
    }
    app.stack.push(Cl::UnlockGr);
    if is_shadowgrp {
        if let Some(s) = app.sg_db.as_mut() {
            if !commonio_lock(s, &lock_dir, &app.prog, &mut app.ctx) {
                let fname = s.filename.clone();
                app.ctx.eprint(&format!(
                    "{}: cannot lock {}; try again later.\n",
                    app.prog, fname
                ));
                bail!(E_NOPERM);
            }
        }
        app.stack.push(Cl::UnlockSgr);
    }
    app.stack.push(Cl::FailSys);

    if app.gr_db.load_create().is_err() {
        let fname = app.gr_db.filename.clone();
        app.ctx
            .eprint(&format!("{}: cannot open {}\n", app.prog, fname));
        syslog_fmt(&app.prog, 4, &format!("cannot open {}", fname));
        bail!(E_NOPERM);
    }
    if max_members > 0 {
        app.gr_db.merge_duplicate_groups();
    }
    if is_shadowgrp {
        if let Some(s) = app.sg_db.as_mut() {
            if s.load_create().is_err() {
                let fname = s.filename.clone();
                app.ctx
                    .eprint(&format!("{}: cannot open {}\n", app.prog, fname));
                syslog_fmt(&app.prog, 4, &format!("cannot open {}", fname));
                bail!(E_NOPERM);
            }
            app.stack.push(Cl::FailSgr);
        }
    }
    app.stack.push(Cl::FailGrp);
    app.del(Cl::FailSys);

    // update_group(): gr_update then sgr_update (exit(1) on failure).
    if !app.gr_db.update_gr(&app.gr) {
        app.ctx.eprint(&format!(
            "{}: failed to prepare the new {} entry '{}'\n",
            app.prog, app.gr_db.filename, app.gr.name
        ));
        bail!(1);
    }
    if is_shadowgrp {
        if let Some(s) = app.sg.as_ref() {
            if let Some(db) = app.sg_db.as_mut() {
                if !db.update_sg(s) {
                    let fname = db.filename.clone();
                    app.ctx.eprint(&format!(
                        "{}: failed to prepare the new {} entry '{}'\n",
                        app.prog, fname, s.name
                    ));
                    bail!(1);
                }
            }
        }
    }

    // close_files(): gr_close (commit) → success_group cleanup swap →
    // unlock group → sgr_close → unlock gshadow → success_system.
    if !app.gr_db.commit() {
        app.ctx.eprint(&format!(
            "{}: failure while writing changes to {}\n",
            app.prog, app.gr_db.filename
        ));
        bail!(E_NOPERM);
    }
    app.stack.push(Cl::SuccGrp);
    app.del(Cl::FailGrp);
    app.exec(Cl::UnlockGr);
    app.del(Cl::UnlockGr);
    if is_shadowgrp {
        if let Some(db) = app.sg_db.as_mut() {
            if !db.commit() {
                let fname = db.filename.clone();
                app.ctx.eprint(&format!(
                    "{}: failure while writing changes to {}\n",
                    app.prog, fname
                ));
                bail!(E_NOPERM);
            }
        }
        app.del(Cl::FailSgr);
        app.exec(Cl::UnlockSgr);
        app.del(Cl::UnlockSgr);
    }
    // log_gpasswd_success_system("") then del_cleanup(success_group).
    app.log_success("");
    app.del(Cl::SuccGrp);

    // nscd_flush_cache("group"); sssd_flush_cache(SSSD_DB_GROUP);
    nscd_flush_cache("group", &mut app.ctx);
    sssd_flush_cache(false, true, &mut app.ctx);

    let _ = app.ctx.flush();
    ExitCode::from(E_SUCCESS as u8)
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/// is_valid_user_list(): comma-separated getpwnam check; the manual
/// strchr loop checks every field including empty ones (a leading or
/// doubled comma yields an empty name that fails getpwnam), while a
/// trailing comma ends the loop before the empty tail.
fn is_valid_user_list(users: &str, root: &Option<String>, prog: &str, ctx: &mut Ctx) -> bool {
    let mut valid = true;
    let b = users.as_bytes();
    let mut pos = 0usize;
    while pos < b.len() {
        let comma = b[pos..].iter().position(|&c| c == b',').map(|i| pos + i);
        let (tok, next) = match comma {
            Some(c) => (&users[pos..c], c + 1),
            None => (&users[pos..], b.len()),
        };
        if prefix_getpwnam(tok, root).is_none() {
            ctx.eprint(&format!("{}: user '{}' does not exist\n", prog, tok));
            valid = false;
        }
        pos = next;
    }
    valid
}

thread_local! {
    /// stdin's persistent stdio buffer across getpass() calls (the C
    /// tool's `in = stdin` FILE keeps its buffer between calls).
    static STDIN_PENDING: std::cell::RefCell<(Vec<u8>, usize)> =
        const { std::cell::RefCell::new((Vec::new(), 0)) };
}

/// Buffered getline(): slurp up to 4096 bytes per underflow (like a
/// stdio FILE), then yield bytes through '\n' inclusive. `pending`/
/// `ppos` carry unconsumed bytes across calls; EOF or error ends the
/// line. Sets `saw_nl` when the line ended on '\n'.
fn stdio_getline(
    mut read_chunk: impl FnMut(&mut [u8]) -> Result<usize, rustix::io::Errno>,
    pending: &mut Vec<u8>,
    ppos: &mut usize,
    buf: &mut Vec<u8>,
    saw_nl: &mut bool,
) {
    loop {
        if *ppos >= pending.len() {
            let mut chunk = [0u8; 4096];
            match read_chunk(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    pending.clear();
                    pending.extend_from_slice(&chunk[..n]);
                    *ppos = 0;
                }
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => break,
            }
        }
        if *ppos >= pending.len() {
            break;
        }
        let b = pending[*ppos];
        *ppos += 1;
        if b == b'\n' {
            *saw_nl = true;
            break;
        }
        buf.push(b);
    }
}

/// glibc getpass(): fopen("/dev/tty","w+ce") else stdin/stderr, ECHO|ISIG
/// off via termios, prompt to `out`, getline, strip trailing '\n' and
/// re-emit it when the tty changed, restore termios, close the tty.
/// EOF yields an EMPTY string (getline -1 → buf[0]=0), never NULL.
fn getpass(prompt: &str) -> Vec<u8> {
    use rustix::io::{read, write};
    use rustix::termios::{tcgetattr, tcsetattr, LocalModes, OptionalActions};

    // fopen("/dev/tty", "w+ce") ≈ O_RDWR|O_CREAT|O_TRUNC (the 'ce'
    // flags are cloexec/noctty, which Rust opens without anyway).
    let mut tty_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open("/dev/tty")
        .ok();
    let use_tty = tty_file.is_some();

    // tcgetattr(fileno(in)) → save, clear ECHO|ISIG, tcsetattr(TCSAFLUSH).
    // TCSASOFT is a no-op on Linux.
    let saved = if use_tty {
        tcgetattr(tty_file.as_ref().unwrap()).ok()
    } else {
        tcgetattr(std::io::stdin()).ok()
    };
    let mut tty_changed = false;
    if let Some(t) = &saved {
        let mut t2 = t.clone();
        t2.local_modes.remove(LocalModes::ECHO | LocalModes::ISIG);
        tty_changed = if use_tty {
            tcsetattr(tty_file.as_ref().unwrap(), OptionalActions::Flush, &t2).is_ok()
        } else {
            tcsetattr(std::io::stdin(), OptionalActions::Flush, &t2).is_ok()
        };
    }

    // Write the prompt to `out` (the tty, or stderr on fallback).
    if use_tty {
        let _ = write(tty_file.as_ref().unwrap(), prompt.as_bytes());
    } else {
        let _ = write(std::io::stderr(), prompt.as_bytes());
    }

    // getline() on a stdio FILE: each underflow read() slurps up to the
    // stream buffer size, so lines already delivered survive the NEXT
    // getpass() call's TCSAFLUSH (which only drains the kernel queue).
    // Byte-at-a-time reads would leave them flushable — buffer like
    // stdio does. The stdin fallback shares stdin's persistent FILE
    // buffer across calls; the /dev/tty path fopen()s fresh each call,
    // so its buffer is per-call.
    let mut buf: Vec<u8> = Vec::new();
    let mut saw_nl = false;
    if use_tty {
        let mut pending: Vec<u8> = Vec::new();
        let mut ppos = 0usize;
        stdio_getline(
            |c| read(tty_file.as_mut().unwrap(), c),
            &mut pending,
            &mut ppos,
            &mut buf,
            &mut saw_nl,
        );
    } else {
        STDIN_PENDING.with(|cell| {
            let b = &mut *cell.borrow_mut();
            let (pending, ppos) = (&mut b.0, &mut b.1);
            stdio_getline(
                |c| read(std::io::stdin(), c),
                pending,
                ppos,
                &mut buf,
                &mut saw_nl,
            );
        });
    }

    // buf[nread-1]=='\n' → strip it and, when the tty changed, emit
    // the newline that echo suppressed.
    if saw_nl && tty_changed {
        if use_tty {
            let _ = write(tty_file.as_ref().unwrap(), b"\n");
        } else {
            let _ = write(std::io::stderr(), b"\n");
        }
    }

    // Restore the original termios, then close the tty (in != stdin).
    if tty_changed {
        if let Some(t) = &saved {
            if use_tty {
                let _ = tcsetattr(tty_file.as_ref().unwrap(), OptionalActions::Flush, t);
            } else {
                let _ = tcsetattr(std::io::stdin(), OptionalActions::Flush, t);
            }
        }
    }
    drop(tty_file);
    buf
}

/// change_passwd(): prompt twice (RETRIES=3), crypt_make_salt +
/// pw_encrypt, store the hash in the group (and gshadow) entry.
/// Exits(1) on getpass failure paths like the C tool.
fn change_passwd(
    group: &str,
    is_shadowgrp: bool,
    gr: &mut GrpEntry,
    sg: Option<&mut SgrpEntry>,
    login_defs: &std::path::Path,
    prog: &str,
) {
    out_print(&format!("Changing the password for group {}\n", group));

    let mut retries = 0usize;
    let pass: Vec<u8> = loop {
        // getpass never returns NULL in glibc — EOF yields "".
        let p1 = getpass("New Password: ");
        let p2 = getpass("Re-enter new password: ");
        if p1 == p2 {
            break p1;
        }
        if retries + 1 < RETRIES {
            out_print("They don't match; try again\n");
        }
        retries += 1;
        if retries == RETRIES {
            eprintln!("{}: Try again later", prog);
            std::process::exit(1);
        }
    };

    let salt = crypt::crypt_make_salt(None, None, login_defs);
    match crypt::pw_encrypt(&pass, &salt) {
        Some(hash) => {
            if is_shadowgrp {
                gr.passwd = SHADOW_PASSWD_STRING.to_string();
                if let Some(s) = sg {
                    s.passwd = String::from_utf8_lossy(&hash).into_owned();
                }
            } else {
                gr.passwd = String::from_utf8_lossy(&hash).into_owned();
            }
        }
        None => {
            eprintln!(
                "{}: failed to crypt password with salt '{}': Success",
                prog,
                String::from_utf8_lossy(&salt)
            );
            std::process::exit(1);
        }
    }
}

/// setuid(0) at the output label; failure prints the C diagnostic.
fn setuid0(prog: &str) -> i32 {
    match rustix::thread::set_thread_uid(rustix::thread::Uid::from_raw(0)) {
        Ok(()) => 0,
        Err(_) => {
            eprintln!("Cannot change ID to root.");
            syslog_fmt(prog, 3, "can't setuid(0)");
            E_NOPERM
        }
    }
}

/// pwd_init(): RLIMIT_CORE=0, others INFINITY; signal ignores omitted
/// (documented); umask(077).
fn pwd_init() {
    use rustix::process::{setrlimit, Resource, Rlimit};
    // current=Some(0), maximum=Some(0) for CORE; None = RLIM_INFINITY.
    let _ = setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    );
    let inf = Rlimit {
        current: None,
        maximum: None,
    };
    for r in [
        Resource::As,
        Resource::Cpu,
        Resource::Data,
        Resource::Fsize,
        Resource::Nofile,
        Resource::Rss,
        Resource::Stack,
    ] {
        let _ = setrlimit(r, inf);
    }
    let _ = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
}
