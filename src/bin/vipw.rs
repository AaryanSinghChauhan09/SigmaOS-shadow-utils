//! vipw/vigr — faithful port of shadow's vipw(8) (vipw.c; vigr is the
//! same binary reached via a `vigr` symlink, selected by argv[0]).
//!
//! Locks the selected account database, copies it to "<file>.edit",
//! runs $VISUAL/$EDITOR/vi on the copy via `system()`, and on change
//! atomically renames it back, leaving a "<file>-" hardlink backup.
//!
//! Divergence note: the C child performs setpgid/tcgetpgrp job-control
//! dances on a TTY; this port performs the parent-side setpgid/
//! tcsetpgrp but cannot run child-side pre-exec hooks under
//! forbid(unsafe_code), so interactive suspend/resume of the editor is
//! approximated. Non-TTY usage (scripts, EDITOR=true/cat) is identical.

use shadow_utils::{
    basename, commonio_lock, commonio_unlock, file_present, io_err_text, last_err,
    nscd_flush_cache, process_root_flag, sssd_flush_cache, syslog_send, under_root, CommonioDb,
    Ctx, DbKind, Getopt, OptSpec,
};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

// exitcodes.h values used by vipw.c.
const E_USAGE_LOCAL: i32 = 2; // E_USAGE
const E_LOCK_FAIL: i32 = 5; // vipwexit ret for "Couldn't lock file"

const SPECS: &[OptSpec] = &[
    OptSpec {
        short: 'g',
        long: "group",
        has_arg: 0,
    },
    OptSpec {
        short: 'h',
        long: "help",
        has_arg: 0,
    },
    OptSpec {
        short: 'p',
        long: "passwd",
        has_arg: 0,
    },
    OptSpec {
        short: 'q',
        long: "quiet",
        has_arg: 0,
    },
    OptSpec {
        short: 'R',
        long: "root",
        has_arg: 1,
    },
    OptSpec {
        short: 's',
        long: "shadow",
        has_arg: 0,
    },
];

fn usage(ctx: &mut Ctx, status: i32) -> ! {
    // Quirk: the "Usage:" header is hardcoded to stderr; only the option
    // lines follow `usageout` (stdout for -h, stderr otherwise).
    ctx.eprint(&format!("Usage: {} [options]\n\nOptions:\n", ctx.prog));
    let opts = [
        "  -g, --group                   edit group database\n",
        "  -h, --help                    display this help message and exit\n",
        "  -p, --passwd                  edit passwd database\n",
        "  -q, --quiet                   quiet mode\n",
        "  -R, --root CHROOT_DIR         directory to chroot into\n",
        "  -s, --shadow                  edit shadow or gshadow database\n",
        "\n",
    ];
    if status != 0 {
        for l in opts {
            ctx.eprint(l);
        }
    } else {
        for l in opts {
            ctx.print(l);
        }
    }
    let _ = ctx.flush();
    std::process::exit(status);
}

fn io_err(e: rustix::io::Errno) -> String {
    io_err_text(&std::io::Error::from_raw_os_error(e.raw_os_error()))
}

fn io_err2(e: &std::io::Error) -> String {
    io_err_text(e)
}

struct Vipw {
    ctx: Ctx,
    prog: String,
    /// OPENLOG ident: "vigr" only when argv[0] basename is vigr.
    ident: String,
    quiet: bool,
    root: Option<String>,
    db: CommonioDb,
    /// Logical dbname() ("/etc/passwd") shown in diagnostics.
    file_l: String,
    /// Resolved filesystem path (chroot-prefixed under -R).
    file_r: PathBuf,
    fileedit_l: String,
    fileedit_r: PathBuf,
    filebackup_r: PathBuf,
    createedit: bool,
    filelocked: bool,
}

impl Vipw {
    fn syslog_msg(&self, sev: u8, msg: &str) {
        // SYSLOG_FACILITY = LOG_AUTHPRIV (52), LOG_PID option.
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
            self.ident,
            std::process::id(),
            msg
        ));
    }

    /// vipwexit(): undo the edit temp file and lock, emit diagnostics,
    /// print the "unchanged" notice unless -q, exit with `ret`.
    fn vipwexit(&mut self, msg: Option<&str>, err: Option<String>, ret: i32) -> ! {
        if self.createedit && fs::remove_file(&self.fileedit_r).is_err() {
            self.ctx.eprint(&format!(
                "{}: failed to remove {}\n",
                self.prog, self.fileedit_l
            ));
            // continue
        }
        if self.filelocked && !commonio_unlock(&mut self.db, &mut self.ctx) {
            self.ctx.eprint(&format!(
                "{}: failed to unlock {}\n",
                self.prog, self.fileedit_l
            ));
            self.syslog_msg(3, &format!("failed to unlock {}", self.fileedit_l));
            // LOG_ERR
        }
        let has_diag = msg.is_some() || err.is_some();
        if let Some(m) = msg {
            self.ctx.eprint(&format!("{}: {}", self.prog, m));
        }
        if let Some(e) = err {
            self.ctx.eprint(&format!(": {}", e));
        }
        if has_diag {
            self.ctx.eprint("\n");
        }
        if !self.quiet {
            self.ctx
                .print(&format!("{}: {} is unchanged\n", self.prog, self.file_l));
        }
        let _ = self.ctx.flush();
        std::process::exit(ret);
    }

    /// vipwedit(): the whole edit session. Returns only on success.
    fn vipwedit(&mut self) {
        self.fileedit_l = format!("{}.edit", self.file_l);
        self.fileedit_r = under_root(&self.root, &self.fileedit_l);
        self.filebackup_r = under_root(&self.root, &format!("{}-", self.file_l));

        // access(file, F_OK)
        if let Err(e) = rustix::fs::access(&self.file_r, rustix::fs::Access::EXISTS) {
            {
                let f = self.file_l.clone();
                self.vipwexit(Some(&f), Some(io_err(e)), 1);
            }
        }

        let lock_dir = self
            .file_r
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("/"));
        if !commonio_lock(&mut self.db, &lock_dir, &self.prog, &mut self.ctx) {
            self.vipwexit(Some("Couldn't lock file"), Some(last_err()), E_LOCK_FAIL);
        }
        self.filelocked = true;

        // stat(file) → st1; fopen+copy → fileedit with st1's
        // times/mode/owner (create_backup_file).
        let md = match fs::metadata(&self.file_r) {
            Ok(m) => m,
            Err(e) => {
                let f = self.file_l.clone();
                self.vipwexit(Some(&f), Some(io_err2(&e)), 1)
            }
        };
        let data = match fs::read(&self.file_r) {
            Ok(d) => d,
            Err(e) => {
                let f = self.file_l.clone();
                self.vipwexit(Some(&f), Some(io_err2(&e)), 1)
            }
        };
        if let Err(e) = create_backup_file(&data, &self.fileedit_r, &md) {
            self.vipwexit(Some("Couldn't make backup"), Some(io_err2(&e)), 1);
        }
        self.createedit = true;

        let editor = std::env::var_os("VISUAL")
            .or_else(|| std::env::var_os("EDITOR"))
            .unwrap_or_else(|| "vi".into());
        let editor = editor.to_string_lossy().into_owned();

        let orig_pgrp = rustix::termios::tcgetpgrp(std::io::stdin()).ok();

        // fork()+system("editor fileedit") — system() is
        // execl("/bin/sh", "sh", "-c", cmd); spawn it directly with
        // argv[0] "sh" so shell diagnostics match.
        let cmd = format!("{} {}", editor, self.fileedit_r.display());
        use std::os::unix::process::CommandExt;
        let child = match std::process::Command::new("/bin/sh")
            .arg0("sh")
            .arg("-c")
            .arg(&cmd)
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                // fork()/system() failure inside the C child prints
                // "prog: editor: err" and exits 1.
                self.ctx
                    .eprint(&format!("{}: {}: {}\n", self.prog, editor, io_err2(&e)));
                self.vipwexit(None, None, 1);
            }
        };

        // Parent: own pgrp + foreground switch when stdin is a tty.
        if orig_pgrp.is_some() {
            let cpid = match rustix::process::Pid::from_raw(child.id() as i32) {
                Some(p) => p,
                None => self.vipwexit(Some(&editor.clone()), Some("Success".into()), 1),
            };
            let _ = rustix::process::setpgid(Some(cpid), Some(cpid));
            if let Err(e) = rustix::termios::tcsetpgrp(std::io::stdin(), cpid) {
                self.ctx
                    .eprint(&format!("{}: tcsetpgrp: {}\n", self.prog, io_err(e)));
            }
        }

        let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) else {
            self.vipwexit(Some(editor.as_str()), Some("Success".into()), 1);
        };
        let status = loop {
            match rustix::process::waitpid(Some(pid), rustix::process::WaitOptions::UNTRACED) {
                Ok(Some((_, st))) => {
                    if st.stopped() {
                        if let Some(op) = orig_pgrp {
                            // Child suspended: restore our pgrp as
                            // foreground, stop ourselves, then hand the
                            // terminal back and SIGCONT the editor.
                            let editor_pgrp = rustix::termios::tcgetpgrp(std::io::stdin()).ok();
                            if editor_pgrp.is_none() {
                                self.ctx.eprint(&format!(
                                    "{}: tcgetpgrp: {}\n",
                                    self.prog,
                                    last_err()
                                ));
                            }
                            if rustix::termios::tcsetpgrp(std::io::stdin(), op).is_err() {
                                self.ctx.eprint(&format!(
                                    "{}: tcsetpgrp: {}\n",
                                    self.prog,
                                    last_err()
                                ));
                            }
                            let me = rustix::process::getpid();
                            let _ =
                                rustix::process::kill_process(me, rustix::process::Signal::STOP);
                            if let Some(ep) = editor_pgrp {
                                if rustix::termios::tcsetpgrp(std::io::stdin(), ep).is_err() {
                                    self.ctx.eprint(&format!(
                                        "{}: tcsetpgrp: {}\n",
                                        self.prog,
                                        last_err()
                                    ));
                                }
                            }
                            let _ = rustix::process::kill_process_group(
                                pid,
                                rustix::process::Signal::CONT,
                            );
                        }
                        continue;
                    }
                    break st;
                }
                Ok(None) => continue,
                Err(e) => self.vipwexit(Some(&editor.clone()), Some(io_err(e)), 1),
            }
        };

        if status.exited() {
            let code = status.exit_status().unwrap_or(0);
            if code != 0 {
                // The C child printed this before exiting with `code`.
                self.ctx.eprint(&format!(
                    "{}: {} returned with status {}\n",
                    self.prog, editor, code
                ));
                self.vipwexit(None, None, code);
            }
        } else if status.signaled() {
            let sig = status.terminating_signal().unwrap_or(0);
            self.ctx.eprint(&format!(
                "{}: {} killed by signal {}\n",
                self.prog, editor, sig
            ));
            self.vipwexit(None, None, 1);
        }

        // Editor finished: unchanged iff mtimes (seconds) match.
        let st2 = match fs::metadata(&self.fileedit_r) {
            Ok(m) => m,
            Err(e) => self.vipwexit(Some(&self.fileedit_l.clone()), Some(io_err2(&e)), 1),
        };
        if md.mtime() == st2.mtime() {
            self.vipwexit(None, None, 0);
        }

        self.createedit = false;
        let _ = fs::remove_file(&self.filebackup_r);
        // link(file, filebackup) — result unchecked in C.
        let _ = fs::hard_link(&self.file_r, &self.filebackup_r);
        if let Err(e) = fs::rename(&self.fileedit_r, &self.file_r) {
            self.ctx.eprint(&format!(
                "{}: can't restore {}: {} (your changes are in {})\n",
                self.prog,
                self.file_l,
                io_err2(&e),
                self.fileedit_l
            ));
            self.vipwexit(None, None, 1);
        }

        if !commonio_unlock(&mut self.db, &mut self.ctx) {
            self.ctx.eprint(&format!(
                "{}: failed to unlock {}\n",
                self.prog, self.fileedit_l
            ));
            self.syslog_msg(3, &format!("failed to unlock {}", self.fileedit_l));
            // continue
        }
        self.syslog_msg(6, &format!("file {} edited", self.fileedit_l)); // LOG_INFO
    }
}

/// create_backup_file(): write `src` to `dst` created 0600 (umask 077),
/// fsync, then utime/chmod/chown to match the original file's stat.
fn create_backup_file(src: &[u8], dst: &Path, md: &fs::Metadata) -> std::io::Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(dst)?;
    f.write_all(src)?;
    f.sync_all()?;
    drop(f);

    {
        use rustix::fs::{utimensat, AtFlags, Timespec, Timestamps, CWD};
        let ts = Timestamps {
            last_access: Timespec {
                tv_sec: md.atime(),
                tv_nsec: 0,
            },
            last_modification: Timespec {
                tv_sec: md.mtime(),
                tv_nsec: 0,
            },
        };
        utimensat(CWD, dst, &ts, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
    }
    fs::set_permissions(dst, fs::Permissions::from_mode(md.mode() & 0o7777))?;
    {
        use rustix::fs::chown;
        use rustix::process::{Gid, Uid};
        chown(
            dst,
            Some(Uid::from_raw(md.uid())),
            Some(Gid::from_raw(md.gid())),
        )
        .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
    }
    Ok(())
}

fn mkdb(kind: DbKind, filename: &str, root: &Option<String>) -> CommonioDb {
    CommonioDb {
        kind,
        filename: filename.into(),
        path: under_root(root, filename),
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

fn main() -> std::process::ExitCode {
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let argv0 = argv.first().cloned().unwrap_or_else(|| "vipw".into());
    let mut ctx = Ctx::new(&argv0);
    let prog = basename(&argv0);

    let mut errbuf: Vec<u8> = Vec::new();
    let root = match process_root_flag(SPECS, &argv, &prog, &argv0, &mut errbuf) {
        Ok(r) => r,
        Err(code) => {
            use std::io::Write as _;
            std::io::stderr().write_all(&errbuf).ok();
            return std::process::ExitCode::from(code as u8);
        }
    };
    // change_root() performs a real chroot(2): chdir(newroot) then
    // chroot(newroot). Afterwards every path is chroot-relative, so the
    // root prefix is dropped and logical "/etc/..." paths are used
    // verbatim — exactly like the real tool (the editor subprocess,
    // syslog socket, and nscd/sssd lookups all resolve inside the
    // chroot too).
    let root = match root {
        Some(r) => {
            if let Err(e) = rustix::process::chdir(&r) {
                ctx.eprint(&format!(
                    "{}: cannot chdir to chroot directory {}: {}\n",
                    prog,
                    r,
                    io_err(e)
                ));
                let _ = ctx.flush();
                return std::process::ExitCode::from(shadow_utils::E_BAD_ARG as u8);
            }
            if let Err(e) = rustix::process::chroot(&r) {
                ctx.eprint(&format!(
                    "{}: unable to chroot to directory {}: {}\n",
                    prog,
                    r,
                    io_err(e)
                ));
                let _ = ctx.flush();
                return std::process::ExitCode::from(shadow_utils::E_BAD_ARG as u8);
            }
            None
        }
        None => None,
    };

    // do_vipw = (strcmp(Prog, "vigr") != 0) — default by argv[0].
    let mut do_vipw = prog != "vigr";
    let ident = if do_vipw { "vipw" } else { "vigr" }.to_string();

    let mut editshadow = false;
    let mut quiet = false;
    let mut g = Getopt::new(&argv[1..], SPECS, &argv0);
    for (c, _arg) in &mut g {
        match c {
            'g' => do_vipw = false,
            'h' => usage(&mut ctx, 0),
            'p' => do_vipw = true,
            'q' => quiet = true,
            's' => editshadow = true,
            'R' => {}
            _ => usage(&mut ctx, E_USAGE_LOCAL),
        }
    }
    if !g.operands.is_empty() {
        usage(&mut ctx, E_USAGE_LOCAL);
    }

    let (kind, file_l) = if do_vipw {
        if editshadow {
            (DbKind::Shadow, "/etc/shadow")
        } else {
            (DbKind::Passwd, "/etc/passwd")
        }
    } else if editshadow {
        (DbKind::Gshadow, "/etc/gshadow")
    } else {
        (DbKind::Group, "/etc/group")
    };

    let mut v = Vipw {
        ctx,
        prog,
        ident,
        quiet,
        root: root.clone(),
        db: mkdb(kind, file_l, &root),
        file_l: file_l.into(),
        file_r: under_root(&root, file_l),
        fileedit_l: String::new(),
        fileedit_r: PathBuf::new(),
        filebackup_r: PathBuf::new(),
        createedit: false,
        filelocked: false,
    };

    // Other-file consistency warnings (printf → stdout).
    fn warn_text(a: &str, b: &str, cmd: &str) -> String {
        format!(
            "You have modified {}.\nYou may need to modify {} for consistency.\nPlease use the command '{}' to do so.\n",
            a, b, cmd
        )
    }

    if do_vipw {
        if editshadow {
            v.vipwedit();
            let w = warn_text("/etc/shadow", "/etc/passwd", "vipw");
            v.ctx.print(&w);
        } else {
            v.vipwedit();
            let login_defs = under_root(&root, "/etc/login.defs");
            if file_present(&under_root(&root, "/etc/shadow"), &login_defs) {
                let w = warn_text("/etc/passwd", "/etc/shadow", "vipw -s");
                v.ctx.print(&w);
            }
        }
    } else {
        if editshadow {
            v.vipwedit();
            let w = warn_text("/etc/gshadow", "/etc/group", "vigr");
            v.ctx.print(&w);
        } else {
            v.vipwedit();
            let login_defs = under_root(&root, "/etc/login.defs");
            if file_present(&under_root(&root, "/etc/gshadow"), &login_defs) {
                let w = warn_text("/etc/group", "/etc/gshadow", "vigr -s");
                v.ctx.print(&w);
            }
        }
    }

    nscd_flush_cache("passwd", &mut v.ctx);
    nscd_flush_cache("group", &mut v.ctx);
    sssd_flush_cache(true, true, &mut v.ctx);

    let _ = v.ctx.flush();
    std::process::ExitCode::SUCCESS
}
