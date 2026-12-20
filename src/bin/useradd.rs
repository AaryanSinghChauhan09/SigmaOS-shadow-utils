//! useradd — faithful port of shadow-utils 4.13 (Debian 4ubuntu3.4)
//! src/useradd.c: defaults file (-D show/set), passwd/shadow/group/
//! gshadow updates via CommonioDb, subordinate uid/gid ranges, home-dir
//! creation with skel copy, mail spool, faillog/lastlog/tallylog reset,
//! shadow-maint hooks.
//!
//! Divergences (unobservable on supported configurations): WITH_AUDIT
//! audit_logger calls are no-ops; SELinux set_seuser/set_selinux_file_
//! context are no-ops (is_selinux_enabled() reports disabled unless
//! /sys/fs/selinux exists); sysconf(_SC_NGROUPS_MAX) is 65536 on Linux;
//! zsys_failed is dead state in C and only its side effects (chown +
//! zsysctl spawn) are ported.

use shadow_utils::getdate::strtoday;
use shadow_utils::*;
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::ExitCode;

// exit status values (useradd.c)
const E_SUCCESS: i32 = 0;
const E_PW_UPDATE: i32 = 1;
const E_USAGE: i32 = 2;
const E_BAD_ARG: i32 = 3;
const E_UID_IN_USE: i32 = 4;
const E_NOTFOUND: i32 = 6;
const E_NAME_IN_USE: i32 = 9;
const E_GRP_UPDATE: i32 = 10;
const E_HOMEDIR: i32 = 12;
const E_SUB_UID_UPDATE: i32 = 16;
const E_SUB_GID_UPDATE: i32 = 18;

const USER_DEFAULTS_FILE: &str = "/etc/default/useradd";
const NEW_USER_FILE: &str = "/etc/default/nuaddXXXXXX";
const LASTLOG_FILE: &str = "/var/log/lastlog";
const FAILLOG_FILE: &str = "/var/log/faillog";
const MAIL_SPOOL_DIR: &str = "/var/mail";
const SKEL_DIR: &str = "/etc/skel";
const SYS_NGROUPS_MAX: usize = 65536;
const SHADOW_PASSWD_STRING: &str = "x";

// getopt_long vals > 255 are encoded as chars (same scheme as userdel).
const OPT_BTRFS_SUBVOL: char = '\u{c8}'; // 200 --btrfs-subvolume-home
const OPT_BADNAME: char = '\u{c9}'; // 201 --badname
const OPT_EXTRAUSERS: char = '\u{186a0}'; // 100000 --extrausers

static SPECS: &[OptSpec] = &[
    OptSpec {
        short: 'b',
        long: "base-dir",
        has_arg: 1,
    },
    OptSpec {
        short: OPT_BTRFS_SUBVOL,
        long: "btrfs-subvolume-home",
        has_arg: 0,
    },
    OptSpec {
        short: OPT_BADNAME,
        long: "badname",
        has_arg: 0,
    },
    OptSpec {
        short: 'c',
        long: "comment",
        has_arg: 1,
    },
    OptSpec {
        short: 'd',
        long: "home-dir",
        has_arg: 1,
    },
    OptSpec {
        short: 'D',
        long: "defaults",
        has_arg: 0,
    },
    OptSpec {
        short: 'e',
        long: "expiredate",
        has_arg: 1,
    },
    OptSpec {
        short: 'f',
        long: "inactive",
        has_arg: 1,
    },
    OptSpec {
        short: 'F',
        long: "add-subids-for-system",
        has_arg: 0,
    },
    OptSpec {
        short: 'g',
        long: "gid",
        has_arg: 1,
    },
    OptSpec {
        short: 'G',
        long: "groups",
        has_arg: 1,
    },
    OptSpec {
        short: 'h',
        long: "help",
        has_arg: 0,
    },
    OptSpec {
        short: 'k',
        long: "skel",
        has_arg: 1,
    },
    OptSpec {
        short: 'K',
        long: "key",
        has_arg: 1,
    },
    OptSpec {
        short: 'l',
        long: "no-log-init",
        has_arg: 0,
    },
    OptSpec {
        short: 'm',
        long: "create-home",
        has_arg: 0,
    },
    OptSpec {
        short: 'M',
        long: "no-create-home",
        has_arg: 0,
    },
    OptSpec {
        short: 'N',
        long: "no-user-group",
        has_arg: 0,
    },
    OptSpec {
        short: 'o',
        long: "non-unique",
        has_arg: 0,
    },
    OptSpec {
        short: 'O',
        long: "",
        has_arg: 1,
    }, // Debian compat, short-only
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
        short: 's',
        long: "shell",
        has_arg: 1,
    },
    OptSpec {
        short: 'u',
        long: "uid",
        has_arg: 1,
    },
    OptSpec {
        short: 'U',
        long: "user-group",
        has_arg: 0,
    },
    OptSpec {
        short: 'Z',
        long: "selinux-user",
        has_arg: 1,
    },
    OptSpec {
        short: OPT_EXTRAUSERS,
        long: "extrausers",
        has_arg: 0,
    },
];

fn valid(s: &str) -> bool {
    // VALID(): rejects ':' and '\n' in option arguments.
    !s.contains(':') && !s.contains('\n')
}

struct Dbs {
    pw: CommonioDb,
    spw: CommonioDb,
    gr: CommonioDb,
    sgr: Option<CommonioDb>,
    sub_uid: Option<CommonioDb>,
    sub_gid: Option<CommonioDb>,
}

#[allow(non_snake_case)]
struct App {
    prog: String,
    ctx: Ctx,
    login_defs: std::path::PathBuf,
    root: Option<String>,
    // --prefix argument ("" when unset)
    prefix: String,
    // defaults (get_defaults)
    def_group: u32,
    def_gname: String,
    def_home: String,
    def_shell: String,
    def_template: String,
    def_create_mail_spool: String,
    def_log_init: String,
    def_inactive: i64,
    def_expire: String,
    // user fields
    user_name: String,
    user_pass: String,
    user_id: u32,
    user_gid: u32,
    user_comment: String,
    user_home: String,
    user_shell: String,
    user_expire: i64,
    user_selinux: String,
    sub_uid_start: u64,
    sub_gid_start: u64,
    user_groups: Vec<String>,
    do_grp_update: bool,
    home_added: bool,
    // flags (C names kept for fidelity)
    bflg: bool,
    cflg: bool,
    dflg: bool,
    Dflg: bool,
    eflg: bool,
    fflg: bool,
    Fflg: bool,
    gflg: bool,
    Gflg: bool,
    kflg: bool,
    lflg: bool,
    mflg: bool,
    Mflg: bool,
    Nflg: bool,
    oflg: bool,
    rflg: bool,
    sflg: bool,
    subvolflg: bool,
    uflg: bool,
    Uflg: bool,
    Zflg: bool,
    use_extrausers: bool,
    // state
    is_shadow_pwd: bool,
    is_shadow_grp: bool,
    is_sub_uid: bool,
    is_sub_gid: bool,
    prefix_user_home: String,
    pw_locked: bool,
    spw_locked: bool,
    gr_locked: bool,
    sgr_locked: bool,
    sub_uid_locked: bool,
    sub_gid_locked: bool,
    dbs: Dbs,
}

impl App {
    /// fail_exit(): undo as much as possible, then exit(code).
    fn fail_exit(&mut self, code: i32) -> ! {
        if self.home_added && std::fs::remove_dir(&self.prefix_user_home).is_err() {
            self.ctx.eprint(&format!(
                "{}: {} was created, but could not be removed\n",
                self.prog, self.prefix_user_home
            ));
            syslog_fmt(
                &self.prog,
                3,
                &format!("failed to remove {}", self.prefix_user_home),
            );
        }
        // unlock order: spw, pw, gr, sgr, sub_uid, sub_gid
        if self.spw_locked {
            {
                let d = &mut self.dbs;
                if !commonio_unlock(&mut d.spw, &mut self.ctx) {
                    let fname = d.spw.filename.clone();
                    self.ctx
                        .eprint(&format!("{}: failed to unlock {}\n", self.prog, fname));
                    syslog_fmt(&self.prog, 3, &format!("failed to unlock {}", fname));
                }
            }
        }
        if self.pw_locked {
            {
                let d = &mut self.dbs;
                if !commonio_unlock(&mut d.pw, &mut self.ctx) {
                    let fname = d.pw.filename.clone();
                    self.ctx
                        .eprint(&format!("{}: failed to unlock {}\n", self.prog, fname));
                    syslog_fmt(&self.prog, 3, &format!("failed to unlock {}", fname));
                }
            }
        }
        if self.gr_locked {
            {
                let d = &mut self.dbs;
                if !commonio_unlock(&mut d.gr, &mut self.ctx) {
                    let fname = d.gr.filename.clone();
                    self.ctx
                        .eprint(&format!("{}: failed to unlock {}\n", self.prog, fname));
                    syslog_fmt(&self.prog, 3, &format!("failed to unlock {}", fname));
                }
            }
        }
        if self.sgr_locked {
            if let Some(sgr) = self.dbs.sgr.as_mut() {
                if !commonio_unlock(sgr, &mut self.ctx) {
                    let fname = sgr.filename.clone();
                    self.ctx
                        .eprint(&format!("{}: failed to unlock {}\n", self.prog, fname));
                    syslog_fmt(&self.prog, 3, &format!("failed to unlock {}", fname));
                }
            }
        }
        if self.sub_uid_locked {
            if let Some(s) = self.dbs.sub_uid.as_mut() {
                if !commonio_unlock(s, &mut self.ctx) {
                    let fname = s.filename.clone();
                    self.ctx
                        .eprint(&format!("{}: failed to unlock {}\n", self.prog, fname));
                    syslog_fmt(&self.prog, 3, &format!("failed to unlock {}", fname));
                }
            }
        }
        if self.sub_gid_locked {
            if let Some(s) = self.dbs.sub_gid.as_mut() {
                if !commonio_unlock(s, &mut self.ctx) {
                    let fname = s.filename.clone();
                    self.ctx
                        .eprint(&format!("{}: failed to unlock {}\n", self.prog, fname));
                    syslog_fmt(&self.prog, 3, &format!("failed to unlock {}", fname));
                }
            }
        }
        syslog_fmt(
            &self.prog,
            6,
            &format!(
                "failed adding user '{}', exit code: {}",
                self.user_name, code
            ),
        );
        let _ = self.ctx.flush();
        std::process::exit(code);
    }

    // -- group-file open/close/unlock (shared by get_groups and main) --

    fn open_group_files(&mut self) {
        if !commonio_lock(
            &mut self.dbs.gr,
            Path::new("/etc"),
            &self.prog,
            &mut self.ctx,
        ) {
            let fname = self.dbs.gr.filename.clone();
            self.ctx.eprint(&format!(
                "{}: cannot lock {}; try again later.\n",
                self.prog, fname
            ));
            self.fail_exit(E_GRP_UPDATE);
        }
        self.gr_locked = true;
        if self.dbs.gr.load_create().is_err() {
            let fname = self.dbs.gr.filename.clone();
            self.ctx
                .eprint(&format!("{}: cannot open {}\n", self.prog, fname));
            self.fail_exit(E_GRP_UPDATE);
        }
        if self.is_shadow_grp {
            let sgr = self.dbs.sgr.as_mut().expect("sgr");
            if !commonio_lock(sgr, Path::new("/etc"), &self.prog, &mut self.ctx) {
                let fname = sgr.filename.clone();
                self.ctx.eprint(&format!(
                    "{}: cannot lock {}; try again later.\n",
                    self.prog, fname
                ));
                self.fail_exit(E_GRP_UPDATE);
            }
            self.sgr_locked = true;
            if sgr.load_create().is_err() {
                let fname = sgr.filename.clone();
                self.ctx
                    .eprint(&format!("{}: cannot open {}\n", self.prog, fname));
                self.fail_exit(E_GRP_UPDATE);
            }
        }
    }

    fn close_group_files(&mut self) {
        if self.do_grp_update {
            if !self.dbs.gr.commit() {
                let fname = self.dbs.gr.filename.clone();
                self.ctx.eprint(&format!(
                    "{}: failure while writing changes to {}\n",
                    self.prog, fname
                ));
                syslog_fmt(
                    &self.prog,
                    3,
                    &format!("failure while writing changes to {}", fname),
                );
                self.fail_exit(E_GRP_UPDATE);
            }
            if self.is_shadow_grp {
                let sgr = self.dbs.sgr.as_mut().expect("sgr");
                if !sgr.commit() {
                    let fname = sgr.filename.clone();
                    self.ctx.eprint(&format!(
                        "{}: failure while writing changes to {}\n",
                        self.prog, fname
                    ));
                    syslog_fmt(
                        &self.prog,
                        3,
                        &format!("failure while writing changes to {}", fname),
                    );
                    self.fail_exit(E_GRP_UPDATE);
                }
            }
        }
    }

    fn unlock_group_files(&mut self) {
        {
            let gr = &mut self.dbs.gr;
            if !commonio_unlock(gr, &mut self.ctx) {
                let fname = gr.filename.clone();
                self.ctx
                    .eprint(&format!("{}: failed to unlock {}\n", self.prog, fname));
                syslog_fmt(&self.prog, 3, &format!("failed to unlock {}", fname));
            }
        }
        self.gr_locked = false;
        if self.is_shadow_grp {
            let sgr = self.dbs.sgr.as_mut().expect("sgr");
            if !commonio_unlock(sgr, &mut self.ctx) {
                let fname = sgr.filename.clone();
                self.ctx
                    .eprint(&format!("{}: failed to unlock {}\n", self.prog, fname));
                syslog_fmt(&self.prog, 3, &format!("failed to unlock {}", fname));
            }
            self.sgr_locked = false;
        }
    }
}

// ---------------------------------------------------------------------------
// fgets(1024) simulation — get_defaults/set_defaults line loops
// ---------------------------------------------------------------------------

struct FgetsLine {
    /// Line content with a single trailing '\n' removed.
    text: Vec<u8>,
    had_nl: bool,
    /// feof() state after this read (only meaningful when !had_nl):
    /// true iff fewer than 1023 bytes remained.
    at_eof: bool,
}

fn fgets_sim(data: &[u8]) -> Vec<FgetsLine> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let rem = data.len() - pos;
        let take = rem.min(1023);
        let chunk = &data[pos..pos + take];
        if let Some(nl) = chunk.iter().position(|&b| b == b'\n') {
            out.push(FgetsLine {
                text: chunk[..nl].to_vec(),
                had_nl: true,
                at_eof: false,
            });
            pos += nl + 1;
        } else {
            out.push(FgetsLine {
                text: chunk.to_vec(),
                had_nl: false,
                at_eof: rem < 1023,
            });
            pos += take;
        }
    }
    out
}

fn line_str(l: &FgetsLine) -> String {
    String::from_utf8_lossy(&l.text).into_owned()
}

// ---------------------------------------------------------------------------
// get_defaults / show_defaults / set_defaults
// ---------------------------------------------------------------------------

fn defaults_file_path(prefix: &str) -> String {
    if prefix.is_empty() {
        USER_DEFAULTS_FILE.to_string()
    } else {
        format!("{}/{}", prefix, USER_DEFAULTS_FILE)
    }
}

fn new_defaults_file_path(prefix: &str) -> String {
    // snprintf("%s%s%s", prefix, prefix[0]?"/":"", NEW_USER_FILE)
    if prefix.is_empty() {
        NEW_USER_FILE.to_string()
    } else {
        format!("{}/{}", prefix, NEW_USER_FILE)
    }
}

impl App {
    /// get_defaults(): read USER_DEFAULTS_FILE (prefix-aware).
    fn get_defaults(&mut self) {
        let default_file = defaults_file_path(&self.prefix);
        let Ok(data) = std::fs::read(&default_file) else {
            return; // fopen NULL -> getdef_err -> return
        };
        for l in fgets_sim(&data) {
            let buf = line_str(&l);
            let Some(eq) = buf.find('=') else { continue };
            let cp = &buf[eq + 1..];
            // MATCH(x,y) = strncmp(buf, y, strlen(y)) == 0 — prefix match.
            if buf.starts_with("GROUP=") {
                match prefix_getgr_nam_gid(cp, &self.root) {
                    Some(grp) => {
                        self.def_group = grp.gid;
                        self.def_gname = grp.name.clone();
                    }
                    None => {
                        self.ctx
                            .eprint(&format!("{}: group '{}' does not exist\n", self.prog, cp));
                        self.ctx.eprint(&format!(
                            "{}: the GROUP= configuration in {} will be ignored\n",
                            self.prog, default_file
                        ));
                    }
                }
            } else if buf.starts_with("HOME=") {
                self.def_home = cp.to_string();
            } else if buf.starts_with("SHELL=") {
                self.def_shell = cp.to_string();
            } else if buf.starts_with("INACTIVE=") {
                match getlong(cp) {
                    Some(v) if v >= -1 => self.def_inactive = v,
                    _ => {
                        self.ctx.eprint(&format!(
                            "{}: invalid numeric argument '{}'\n",
                            self.prog, cp
                        ));
                        self.ctx.eprint(&format!(
                            "{}: the INACTIVE= configuration in {} will be ignored\n",
                            self.prog, default_file
                        ));
                        self.def_inactive = -1;
                    }
                }
            } else if buf.starts_with("EXPIRE=") {
                self.def_expire = cp.to_string();
            } else if buf.starts_with("SKEL=") {
                let mut v = cp;
                if v.is_empty() {
                    v = SKEL_DIR;
                }
                if !self.prefix.is_empty() {
                    self.def_template = format!("{}/{}", self.prefix, v);
                } else {
                    self.def_template = v.to_string();
                }
            } else if buf.starts_with("CREATE_MAIL_SPOOL=") {
                let mut v = cp;
                if v.is_empty() {
                    v = "no";
                }
                self.def_create_mail_spool = v.to_string();
            } else if buf.starts_with("LOG_INIT=") {
                self.def_log_init = if cp.is_empty() {
                    self.def_log_init.clone()
                } else {
                    cp.to_string()
                };
            }
        }
    }

    /// show_defaults(): -D with no settable options.
    fn show_defaults(&mut self) {
        self.ctx.print(&format!("GROUP={}\n", self.def_group));
        self.ctx.print(&format!("HOME={}\n", self.def_home));
        self.ctx.print(&format!("INACTIVE={}\n", self.def_inactive));
        self.ctx.print(&format!("EXPIRE={}\n", self.def_expire));
        self.ctx.print(&format!("SHELL={}\n", self.def_shell));
        self.ctx.print(&format!("SKEL={}\n", self.def_template));
        self.ctx.print(&format!(
            "CREATE_MAIL_SPOOL={}\n",
            self.def_create_mail_spool
        ));
        self.ctx.print(&format!("LOG_INIT={}\n", self.def_log_init));
    }

    /// set_defaults(): rewrite USER_DEFAULTS_FILE via mkstemp+link+rename.
    /// Returns the C ret value (0 or -1); caller maps to exit code.
    fn set_defaults(&mut self) -> i32 {
        let new_file = new_defaults_file_path(&self.prefix);
        let default_file = defaults_file_path(&self.prefix);

        // mkdir(dirname(new_file), 0755), ignoring EEXIST.
        if let Some(dir) = Path::new(&new_file).parent() {
            match std::fs::create_dir(dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => {
                    self.ctx.eprint(&format!(
                        "{}: cannot create directory for defaults file\n",
                        self.prog
                    ));
                    return -1;
                }
            }
        }

        // mkstemp(new_file): replace XXXXXX, mode 0600.
        let Some(of) = mkstemp(&new_file) else {
            self.ctx
                .eprint(&format!("{}: cannot create new defaults file\n", self.prog));
            return -1;
        };
        let mut ofp = of;

        let mut out_group = false;
        let mut out_home = false;
        let mut out_inactive = false;
        let mut out_expire = false;
        let mut out_shell = false;
        let mut out_skel = false;
        let mut out_cms = false;
        let mut out_log_init = false;

        let ifp_data = std::fs::read(&default_file).ok();
        if let Some(data) = ifp_data {
            for l in fgets_sim(&data) {
                let buf = line_str(&l);
                if !l.had_nl && !l.at_eof {
                    // line too long — C prints no trailing newline and
                    // leaves the temp file in place (goto setdef_err).
                    self.ctx.eprint(&format!(
                        "{}: line too long in {}: {}...",
                        self.prog, default_file, buf
                    ));
                    drop(ofp);
                    return -1;
                }
                if !out_group && buf.starts_with("GROUP=") {
                    let _ = writeln!(ofp, "GROUP={}", self.def_group);
                    out_group = true;
                } else if !out_home && buf.starts_with("HOME=") {
                    let _ = writeln!(ofp, "HOME={}", self.def_home);
                    out_home = true;
                } else if !out_inactive && buf.starts_with("INACTIVE=") {
                    let _ = writeln!(ofp, "INACTIVE={}", self.def_inactive);
                    out_inactive = true;
                } else if !out_expire && buf.starts_with("EXPIRE=") {
                    let _ = writeln!(ofp, "EXPIRE={}", self.def_expire);
                    out_expire = true;
                } else if !out_shell && buf.starts_with("SHELL=") {
                    let _ = writeln!(ofp, "SHELL={}", self.def_shell);
                    out_shell = true;
                } else if !out_skel && buf.starts_with("SKEL=") {
                    let _ = writeln!(ofp, "SKEL={}", self.def_template);
                    out_skel = true;
                } else if !out_cms && buf.starts_with("CREATE_MAIL_SPOOL=") {
                    let _ = writeln!(ofp, "CREATE_MAIL_SPOOL={}", self.def_create_mail_spool);
                    out_cms = true;
                } else if !out_log_init && buf.starts_with("LOG_INIT=") {
                    let _ = writeln!(ofp, "LOG_INIT={}", self.def_log_init);
                    out_log_init = true;
                } else {
                    let _ = writeln!(ofp, "{}", buf);
                }
            }
        } else {
            let _ = ofp.write_all(b"# useradd defaults file\n");
        }

        // Append any keys not seen in the input.
        if !out_group {
            let _ = writeln!(ofp, "GROUP={}", self.def_group);
        }
        if !out_home {
            let _ = writeln!(ofp, "HOME={}", self.def_home);
        }
        if !out_inactive {
            let _ = writeln!(ofp, "INACTIVE={}", self.def_inactive);
        }
        if !out_expire {
            let _ = writeln!(ofp, "EXPIRE={}", self.def_expire);
        }
        if !out_shell {
            let _ = writeln!(ofp, "SHELL={}", self.def_shell);
        }
        if !out_skel {
            let _ = writeln!(ofp, "SKEL={}", self.def_template);
        }
        if !out_cms {
            let _ = writeln!(ofp, "CREATE_MAIL_SPOOL={}", self.def_create_mail_spool);
        }
        if !out_log_init {
            let _ = writeln!(ofp, "LOG_INIT={}", self.def_log_init);
        }

        // fflush + ferror + fsync + fclose; unlink temp on failure.
        let _ = ofp.flush();
        let sync_ok = ofp.sync_all().is_ok();
        drop(ofp);
        if !sync_ok {
            let _ = std::fs::remove_file(&new_file);
            return -1;
        }

        // Backup: link(default_file, default_file-), ignoring ENOENT.
        let backup = format!("{}-", default_file);
        let _ = std::fs::remove_file(&backup);
        match std::fs::hard_link(&default_file, &backup) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                self.ctx.eprint(&format!(
                    "{}: Cannot create backup file ({}): {}\n",
                    self.prog,
                    backup,
                    io_err_text(&e)
                ));
                let _ = std::fs::remove_file(&new_file);
                return -1;
            }
        }

        if let Err(e) = std::fs::rename(&new_file, &default_file) {
            self.ctx.eprint(&format!(
                "{}: rename: {}: {}\n",
                self.prog,
                new_file,
                io_err_text(&e)
            ));
            // C does NOT unlink new_file here (goto setdef_err).
            return -1;
        }
        syslog_fmt(
            &self.prog,
            6,
            &format!(
                "useradd defaults: GROUP={}, HOME={}, SHELL={}, INACTIVE={}, EXPIRE={}, SKEL={}, CREATE_MAIL_SPOOL={}, LOG_INIT={}",
                self.def_group,
                self.def_home,
                self.def_shell,
                self.def_inactive,
                self.def_expire,
                self.def_template,
                self.def_create_mail_spool,
                self.def_log_init
            ),
        );
        0
    }
}

/// mkstemp(): replace XXXXXX with a random [A-Za-z0-9]{6} name, mode
/// 0600, retrying on collision. The random part is unobservable (the
/// file is renamed immediately; only a rename failure prints it).
fn mkstemp(template: &str) -> Option<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let x_pos = template.rfind("XXXXXX")?;
    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e3779b97f4a7c15);
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    for _ in 0..100 {
        // xorshift64*
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        let v = seed.wrapping_mul(0x2545f4914f6cdd1d);
        let suffix: String = (0..6)
            .map(|i| TABLE[((v >> (i * 6)) & 63) as usize] as char)
            .collect();
        let path = format!("{}{}{}", &template[..x_pos], suffix, &template[x_pos + 6..]);
        if let Ok(f) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            return Some(f);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// usage
// ---------------------------------------------------------------------------

fn usage(ctx: &mut Ctx, status: i32) -> ! {
    let out = if status == E_SUCCESS {
        &mut ctx.out
    } else {
        &mut ctx.err
    };
    let prog = ctx.prog.clone();
    let _ = writeln!(
        out,
        "Usage: {} [options] LOGIN\n       {} -D\n       {} -D [options]\n\nOptions:",
        prog, prog, prog
    );
    let lines = [
        "      --badname                 do not check for bad names",
        "  -b, --base-dir BASE_DIR       base directory for the home directory of the",
        "                                new account",
        "      --btrfs-subvolume-home    use BTRFS subvolume for home directory",
        "  -c, --comment COMMENT         GECOS field of the new account",
        "  -d, --home-dir HOME_DIR       home directory of the new account",
        "  -D, --defaults                print or change default useradd configuration",
        "  -e, --expiredate EXPIRE_DATE  expiration date of the new account",
        "  -f, --inactive INACTIVE       password inactivity period of the new account",
        "  -F, --add-subids-for-system   add entries to sub[ud]id even when adding a system user",
        "  -g, --gid GROUP               name or ID of the primary group of the new",
        "                                account",
        "  -G, --groups GROUPS           list of supplementary groups of the new",
        "                                account",
        "  -h, --help                    display this help message and exit",
        "  -k, --skel SKEL_DIR           use this alternative skeleton directory",
        "  -K, --key KEY=VALUE           override /etc/login.defs defaults",
        "  -l, --no-log-init             do not add the user to the lastlog and",
        "                                faillog databases",
        "  -m, --create-home             create the user's home directory",
        "  -M, --no-create-home          do not create the user's home directory",
        "  -N, --no-user-group           do not create a group with the same name as",
        "                                the user",
        "  -o, --non-unique              allow to create users with duplicate",
        "                                (non-unique) UID",
        "  -p, --password PASSWORD       encrypted password of the new account",
        "  -r, --system                  create a system account",
        "  -R, --root CHROOT_DIR         directory to chroot into",
        "  -P, --prefix PREFIX_DIR       prefix directory where are located the /etc/* files",
        "  -s, --shell SHELL             login shell of the new account",
        "  -u, --uid UID                 user ID of the new account",
        "  -U, --user-group              create a group with the same name as the user",
        "  -Z, --selinux-user SEUSER     use a specific SEUSER for the SELinux user mapping",
        "      --extrausers              Use the extra users database",
        "",
    ];
    for l in lines {
        let _ = writeln!(out, "{}", l);
    }
    let _ = ctx.flush();
    std::process::exit(status);
}

// ---------------------------------------------------------------------------
// get_groups / get_local_group
// ---------------------------------------------------------------------------

/// gr_locate()/gr_locate_gid() over the open group db entries.
fn gr_locate_name(db: &CommonioDb, name: &str) -> Option<GrpEntry> {
    db.entries
        .iter()
        .find_map(|e| e.gr.as_ref().filter(|g| g.name == name).cloned())
}

fn gr_locate_gid(db: &CommonioDb, gid: u32) -> Option<GrpEntry> {
    db.entries
        .iter()
        .find_map(|e| e.gr.as_ref().filter(|g| g.gid == gid).cloned())
}

impl App {
    /// get_local_group(): numeric-GID or name lookup in the open group db.
    fn get_local_group(&self, grp_name: &str) -> Option<GrpEntry> {
        // strtoll full-consume + gid_t range check (lib get_gid).
        if let Some(gid) = get_gid(grp_name) {
            gr_locate_gid(&self.dbs.gr, gid)
        } else {
            gr_locate_name(&self.dbs.gr, grp_name)
        }
    }

    /// get_groups(): comma list -> canonical group names in user_groups.
    /// Returns Err(()) after printing errors (caller exits E_NOTFOUND).
    fn get_groups(&mut self, list: &str) -> Result<(), ()> {
        if list.is_empty() {
            return Ok(());
        }
        if !self.use_extrausers {
            self.open_group_files();
        }
        let mut errors = 0usize;
        let mut ngroups = 0usize;
        let mut rest = list.to_string();
        loop {
            // Strip off a single name from the list.
            let (name, next) = match rest.find(',') {
                Some(i) => (rest[..i].to_string(), Some(rest[i + 1..].to_string())),
                None => (rest.clone(), None),
            };
            let grp = if self.use_extrausers {
                prefix_getgr_nam_gid(&name, &self.root)
            } else {
                self.get_local_group(&name)
            };
            match grp {
                None => {
                    self.ctx
                        .eprint(&format!("{}: group '{}' does not exist\n", self.prog, name));
                    errors += 1;
                }
                Some(g) => {
                    if ngroups == SYS_NGROUPS_MAX {
                        self.ctx.eprint(&format!(
                            "{}: too many groups specified (max {}).\n",
                            self.prog, ngroups
                        ));
                        break;
                    }
                    self.user_groups.push(g.name.clone());
                    ngroups += 1;
                }
            }
            match next {
                Some(n) => rest = n,
                None => break,
            }
        }
        if !self.use_extrausers {
            self.close_group_files();
            self.unlock_group_files();
        }
        if errors != 0 {
            return Err(());
        }
        Ok(())
    }

    /// process_flags(): getopt loop + post-validation.
    fn process_flags(&mut self, argv: &[String]) {
        let mut raw_groups: Option<String> = None;
        let mut anyflag = false;

        {
            let mut g = Getopt::new(&argv[1..], SPECS, &argv[0]);
            for (c, arg) in &mut g {
                match c {
                    OPT_EXTRAUSERS => self.use_extrausers = true,
                    'b' => {
                        let a = arg.unwrap_or_default();
                        if !valid(&a) || !a.starts_with('/') {
                            self.ctx.eprint(&format!(
                                "{}: invalid base directory '{}'\n",
                                self.prog, a
                            ));
                            let _ = self.ctx.flush();
                            std::process::exit(E_BAD_ARG);
                        }
                        self.def_home = a;
                        self.bflg = true;
                    }
                    OPT_BTRFS_SUBVOL => self.subvolflg = true,
                    OPT_BADNAME => set_allow_bad_names(true),
                    'c' => {
                        let a = arg.unwrap_or_default();
                        if !valid(&a) {
                            self.ctx
                                .eprint(&format!("{}: invalid comment '{}'\n", self.prog, a));
                            let _ = self.ctx.flush();
                            std::process::exit(E_BAD_ARG);
                        }
                        self.user_comment = a;
                        self.cflg = true;
                    }
                    'd' => {
                        let a = arg.unwrap_or_default();
                        if !valid(&a) || !a.starts_with('/') {
                            self.ctx.eprint(&format!(
                                "{}: invalid home directory '{}'\n",
                                self.prog, a
                            ));
                            let _ = self.ctx.flush();
                            std::process::exit(E_BAD_ARG);
                        }
                        self.user_home = a;
                        self.dflg = true;
                    }
                    'D' => {
                        if anyflag {
                            usage(&mut self.ctx, E_USAGE);
                        }
                        self.Dflg = true;
                    }
                    'e' => {
                        let a = arg.unwrap_or_default();
                        if !a.is_empty() {
                            self.user_expire = strtoday(&a, false);
                            if self.user_expire < -1 {
                                self.ctx
                                    .eprint(&format!("{}: invalid date '{}'\n", self.prog, a));
                                let _ = self.ctx.flush();
                                std::process::exit(E_BAD_ARG);
                            }
                        } else {
                            self.user_expire = -1;
                        }
                        if self.user_expire != -1 && !self.is_shadow_pwd {
                            self.ctx.eprint(&format!(
                                "{}: shadow passwords required for -e\n",
                                self.prog
                            ));
                            let _ = self.ctx.flush();
                            std::process::exit(E_USAGE);
                        }
                        if self.Dflg {
                            self.def_expire = a.clone();
                        }
                        self.eflg = true;
                    }
                    'f' => {
                        let a = arg.unwrap_or_default();
                        match getlong(&a) {
                            Some(v) if v >= -1 => self.def_inactive = v,
                            _ => {
                                self.ctx.eprint(&format!(
                                    "{}: invalid numeric argument '{}'\n",
                                    self.prog, a
                                ));
                                let _ = self.ctx.flush();
                                std::process::exit(E_BAD_ARG);
                            }
                        }
                        if self.def_inactive != -1 && !self.is_shadow_pwd {
                            self.ctx.eprint(&format!(
                                "{}: shadow passwords required for -f\n",
                                self.prog
                            ));
                            let _ = self.ctx.flush();
                            std::process::exit(E_USAGE);
                        }
                        self.fflg = true;
                    }
                    'F' => self.Fflg = true,
                    'g' => {
                        let a = arg.unwrap_or_default();
                        match prefix_getgr_nam_gid(&a, &self.root) {
                            Some(grp) => {
                                if self.Dflg {
                                    self.def_group = grp.gid;
                                    self.def_gname = a.clone();
                                } else {
                                    self.user_gid = grp.gid;
                                }
                            }
                            None => {
                                self.ctx.eprint(&format!(
                                    "{}: group '{}' does not exist\n",
                                    self.prog, a
                                ));
                                let _ = self.ctx.flush();
                                std::process::exit(E_NOTFOUND);
                            }
                        }
                        self.gflg = true;
                    }
                    'G' => raw_groups = arg,
                    'h' => usage(&mut self.ctx, E_SUCCESS),
                    'k' => {
                        self.def_template = arg.unwrap_or_default();
                        self.kflg = true;
                    }
                    'K' | 'O' => {
                        let a = arg.unwrap_or_default();
                        let Some(eq) = a.find('=') else {
                            self.ctx
                                .eprint(&format!("{}: -K requires KEY=VALUE\n", self.prog));
                            let _ = self.ctx.flush();
                            std::process::exit(E_BAD_ARG);
                        };
                        let (key, value) = a.split_at(eq);
                        if !putdef_str(key, &value[1..], &self.prog) {
                            let _ = self.ctx.flush();
                            std::process::exit(E_BAD_ARG);
                        }
                    }
                    'l' => self.lflg = true,
                    'm' => self.mflg = true,
                    'M' => self.Mflg = true,
                    'N' => self.Nflg = true,
                    'o' => self.oflg = true,
                    'p' => {
                        let a = arg.unwrap_or_default();
                        if !valid(&a) {
                            self.ctx
                                .eprint(&format!("{}: invalid field '{}'\n", self.prog, a));
                            let _ = self.ctx.flush();
                            std::process::exit(E_BAD_ARG);
                        }
                        self.user_pass = a;
                    }
                    'r' => self.rflg = true,
                    'R' | 'P' => {} // handled by process_root/prefix_flag
                    's' => {
                        let a = arg.unwrap_or_default();
                        if !valid(&a) || (!a.is_empty() && !a.starts_with('/') && a != "*") {
                            self.ctx
                                .eprint(&format!("{}: invalid shell '{}'\n", self.prog, a));
                            let _ = self.ctx.flush();
                            std::process::exit(E_BAD_ARG);
                        }
                        if !a.is_empty()
                            && a != "*"
                            && a != "/sbin/nologin"
                            && (std::fs::metadata(&a).map(|m| m.is_dir()).unwrap_or(true)
                                || rustix::fs::access(&a, rustix::fs::Access::EXEC_OK).is_err())
                        {
                            self.ctx.eprint(&format!(
                                "{}: Warning: missing or non-executable shell '{}'\n",
                                self.prog, a
                            ));
                        }
                        self.user_shell = a.clone();
                        self.def_shell = a;
                        self.sflg = true;
                    }
                    'u' => {
                        let a = arg.unwrap_or_default();
                        match get_uid(&a) {
                            Some(v) if v != u32::MAX => self.user_id = v,
                            _ => {
                                self.ctx
                                    .eprint(&format!("{}: invalid user ID '{}'\n", self.prog, a));
                                let _ = self.ctx.flush();
                                std::process::exit(E_BAD_ARG);
                            }
                        }
                        self.uflg = true;
                    }
                    'U' => self.Uflg = true,
                    'Z' => {
                        if !self.prefix.is_empty() {
                            self.ctx.eprint(&format!(
                                "{}: -Z cannot be used with --prefix\n",
                                self.prog
                            ));
                            let _ = self.ctx.flush();
                            std::process::exit(E_BAD_ARG);
                        }
                        // is_selinux_enabled(): selinuxfs mounted?
                        if Path::new("/sys/fs/selinux").exists() {
                            self.user_selinux = arg.unwrap_or_default();
                            self.Zflg = !self.user_selinux.is_empty();
                        } else {
                            self.ctx.eprint(&format!(
                                "{}: -Z requires SELinux enabled kernel\n",
                                self.prog
                            ));
                            let _ = self.ctx.flush();
                            std::process::exit(E_BAD_ARG);
                        }
                    }
                    _ => usage(&mut self.ctx, E_USAGE),
                }
                anyflag = true;
            }
            // Post-getopt validation uses the remaining operands.
            self.finish_process_flags(raw_groups, &g.operands);
        }
    }

    fn finish_process_flags(&mut self, raw_groups: Option<String>, operands: &[String]) {
        if let Some(list) = raw_groups {
            if self.get_groups(&list).is_err() {
                let _ = self.ctx.flush();
                std::process::exit(E_NOTFOUND);
            }
            if !self.user_groups.is_empty() {
                self.do_grp_update = true;
            }
            self.Gflg = true;
        }

        if !self.gflg && !self.Nflg && !self.Uflg {
            self.Uflg = getdef_bool("USERGROUPS_ENAB", &self.login_defs);
        }

        // Option-combination checks (order matters).
        if self.oflg && !self.uflg {
            self.ctx.eprint(&format!(
                "{}: {} flag is only allowed with the {} flag\n",
                self.prog, "-o", "-u"
            ));
            usage(&mut self.ctx, E_USAGE);
        }
        if self.kflg && !self.mflg {
            self.ctx.eprint(&format!(
                "{}: {} flag is only allowed with the {} flag\n",
                self.prog, "-k", "-m"
            ));
            usage(&mut self.ctx, E_USAGE);
        }
        if self.Uflg && self.gflg {
            self.ctx.eprint(&format!(
                "{}: options {} and {} conflict\n",
                self.prog, "-U", "-g"
            ));
            usage(&mut self.ctx, E_USAGE);
        }
        if self.Uflg && self.Nflg {
            self.ctx.eprint(&format!(
                "{}: options {} and {} conflict\n",
                self.prog, "-U", "-N"
            ));
            usage(&mut self.ctx, E_USAGE);
        }
        if self.mflg && self.Mflg {
            self.ctx.eprint(&format!(
                "{}: options {} and {} conflict\n",
                self.prog, "-m", "-M"
            ));
            usage(&mut self.ctx, E_USAGE);
        }

        if self.Dflg {
            if !operands.is_empty() {
                usage(&mut self.ctx, E_USAGE);
            }
            if self.uflg || self.Gflg || self.dflg || self.cflg || self.mflg {
                usage(&mut self.ctx, E_USAGE);
            }
        } else {
            if operands.len() != 1 {
                usage(&mut self.ctx, E_USAGE);
            }
            self.user_name = operands[0].clone();
            if !is_valid_user_name(&self.user_name) {
                self.ctx.eprint(&format!(
                    "{}: invalid user name '{}': use --badname to ignore\n",
                    self.prog, self.user_name
                ));
                let _ = self.ctx.flush();
                std::process::exit(E_BAD_ARG);
            }
            if !self.dflg {
                self.user_home = format!("{}/{}", self.def_home, self.user_name);
            }
            self.prefix_user_home = if !self.prefix.is_empty() {
                format!("{}/{}", self.prefix, self.user_home)
            } else {
                self.user_home.clone()
            };
        }

        if !self.eflg {
            self.user_expire = strtoday(&self.def_expire, false);
        }
        if !self.gflg {
            self.user_gid = self.def_group;
        }
        if !self.sflg {
            self.user_shell = self.def_shell.clone();
        }
        // create_mail_spool = def_create_mail_spool (copied once; the
        // create_mail_spool global is never written afterwards, so the
        // def field is used directly).
        if !self.lflg && self.def_log_init == "no" {
            self.lflg = true;
        }
        if !self.rflg && getdef_bool("CREATE_HOME", &self.login_defs) {
            self.mflg = true;
        }
        if self.Mflg {
            self.mflg = false;
        }
    }
}

// ---------------------------------------------------------------------------
// db construction
// ---------------------------------------------------------------------------

fn mkdb(
    kind: DbKind,
    filename: String,
    path: std::path::PathBuf,
    nss_group: std::path::PathBuf,
) -> CommonioDb {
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
        nss_group_file: nss_group,
    }
}

/// Build the six commonio dbs for the current db-name set. `extra`
/// selects EXTRAUSERS_*_FILE names; otherwise prefixed_db_path()
/// applies (--prefix/-R already resolved by the caller).
fn build_dbs(root: &Option<String>, extra: bool, is_shadow_grp: bool) -> Dbs {
    let nss_group = under_root(root, "/etc/group");
    let mk = |def: &str, xu: &str| -> (String, std::path::PathBuf) {
        if extra {
            (xu.to_string(), under_root(root, xu))
        } else {
            prefixed_db_path(root, def)
        }
    };
    let (pw_f, pw_p) = mk("/etc/passwd", "/var/lib/extrausers/passwd");
    let (spw_f, spw_p) = mk("/etc/shadow", "/var/lib/extrausers/shadow");
    let (gr_f, gr_p) = mk("/etc/group", "/var/lib/extrausers/group");
    let sgr = if is_shadow_grp {
        let (f, p) = mk("/etc/gshadow", "/var/lib/extrausers/gshadow");
        Some(mkdb(DbKind::Gshadow, f, p, nss_group.clone()))
    } else {
        None
    };
    // subuid/subgid dbs are only opened when is_sub_uid/is_sub_gid, but
    // constructing them unconditionally is harmless (never locked).
    let (su_f, su_p) = mk("/etc/subuid", "/var/lib/extrausers/subuid");
    let (sg_f, sg_p) = mk("/etc/subgid", "/var/lib/extrausers/subgid");
    Dbs {
        pw: mkdb(DbKind::Passwd, pw_f, pw_p, nss_group.clone()),
        spw: mkdb(DbKind::Shadow, spw_f, spw_p, nss_group.clone()),
        gr: mkdb(DbKind::Group, gr_f, gr_p, nss_group.clone()),
        sgr,
        sub_uid: Some(mkdb(DbKind::SubUid, su_f, su_p, nss_group.clone())),
        sub_gid: Some(mkdb(DbKind::SubGid, sg_f, sg_p, nss_group)),
    }
}

// ---------------------------------------------------------------------------
// open_files / open_shadow
// ---------------------------------------------------------------------------

impl App {
    fn open_files(&mut self) {
        if !commonio_lock(
            &mut self.dbs.pw,
            Path::new("/etc"),
            &self.prog,
            &mut self.ctx,
        ) {
            let fname = self.dbs.pw.filename.clone();
            self.ctx.eprint(&format!(
                "{}: cannot lock {}; try again later.\n",
                self.prog, fname
            ));
            let _ = self.ctx.flush();
            std::process::exit(E_PW_UPDATE);
        }
        self.pw_locked = true;
        if self.dbs.pw.load_create().is_err() {
            let fname = self.dbs.pw.filename.clone();
            self.ctx
                .eprint(&format!("{}: cannot open {}\n", self.prog, fname));
            self.fail_exit(E_PW_UPDATE);
        }
        self.open_group_files();
        if self.is_sub_uid {
            let s = self.dbs.sub_uid.as_mut().expect("sub_uid");
            if !commonio_lock(s, Path::new("/etc"), &self.prog, &mut self.ctx) {
                let fname = s.filename.clone();
                self.ctx.eprint(&format!(
                    "{}: cannot lock {}; try again later.\n",
                    self.prog, fname
                ));
                self.fail_exit(E_SUB_UID_UPDATE);
            }
            self.sub_uid_locked = true;
            if s.load_create().is_err() {
                let fname = s.filename.clone();
                self.ctx
                    .eprint(&format!("{}: cannot open {}\n", self.prog, fname));
                self.fail_exit(E_SUB_UID_UPDATE);
            }
        }
        if self.is_sub_gid {
            let s = self.dbs.sub_gid.as_mut().expect("sub_gid");
            if !commonio_lock(s, Path::new("/etc"), &self.prog, &mut self.ctx) {
                let fname = s.filename.clone();
                self.ctx.eprint(&format!(
                    "{}: cannot lock {}; try again later.\n",
                    self.prog, fname
                ));
                self.fail_exit(E_SUB_GID_UPDATE);
            }
            self.sub_gid_locked = true;
            if s.load_create().is_err() {
                let fname = s.filename.clone();
                self.ctx
                    .eprint(&format!("{}: cannot open {}\n", self.prog, fname));
                self.fail_exit(E_SUB_GID_UPDATE);
            }
        }
    }

    fn open_shadow(&mut self) {
        if !self.is_shadow_pwd {
            return;
        }
        if !commonio_lock(
            &mut self.dbs.spw,
            Path::new("/etc"),
            &self.prog,
            &mut self.ctx,
        ) {
            let fname = self.dbs.spw.filename.clone();
            self.ctx.eprint(&format!(
                "{}: cannot lock {}; try again later.\n",
                self.prog, fname
            ));
            self.fail_exit(E_PW_UPDATE);
        }
        self.spw_locked = true;
        if self.dbs.spw.load_create().is_err() {
            let fname = self.dbs.spw.filename.clone();
            self.ctx
                .eprint(&format!("{}: cannot open {}\n", self.prog, fname));
            self.fail_exit(E_PW_UPDATE);
        }
    }

    /// close_files(): commit all dbs, then unlock in C order.
    fn close_files(&mut self) {
        if !self.dbs.pw.commit() {
            let fname = self.dbs.pw.filename.clone();
            self.ctx.eprint(&format!(
                "{}: failure while writing changes to {}\n",
                self.prog, fname
            ));
            syslog_fmt(
                &self.prog,
                3,
                &format!("failure while writing changes to {}", fname),
            );
            self.fail_exit(E_PW_UPDATE);
        }
        if self.is_shadow_pwd {
            let spw = &mut self.dbs.spw;
            if !spw.commit() {
                let fname = spw.filename.clone();
                self.ctx.eprint(&format!(
                    "{}: failure while writing changes to {}\n",
                    self.prog, fname
                ));
                syslog_fmt(
                    &self.prog,
                    3,
                    &format!("failure while writing changes to {}", fname),
                );
                self.fail_exit(E_PW_UPDATE);
            }
        }
        self.close_group_files();
        if self.is_sub_uid {
            let s = self.dbs.sub_uid.as_mut().expect("sub_uid");
            if !s.commit() {
                let fname = s.filename.clone();
                self.ctx.eprint(&format!(
                    "{}: failure while writing changes to {}\n",
                    self.prog, fname
                ));
                syslog_fmt(
                    &self.prog,
                    3,
                    &format!("failure while writing changes to {}", fname),
                );
                self.fail_exit(E_SUB_UID_UPDATE);
            }
        }
        if self.is_sub_gid {
            let s = self.dbs.sub_gid.as_mut().expect("sub_gid");
            if !s.commit() {
                let fname = s.filename.clone();
                self.ctx.eprint(&format!(
                    "{}: failure while writing changes to {}\n",
                    self.prog, fname
                ));
                syslog_fmt(
                    &self.prog,
                    3,
                    &format!("failure while writing changes to {}", fname),
                );
                self.fail_exit(E_SUB_GID_UPDATE);
            }
        }
        // unlock order: spw, pw, group files, sub_uid, sub_gid
        if self.is_shadow_pwd {
            let spw = &mut self.dbs.spw;
            if !commonio_unlock(spw, &mut self.ctx) {
                let fname = spw.filename.clone();
                self.ctx
                    .eprint(&format!("{}: failed to unlock {}\n", self.prog, fname));
                syslog_fmt(&self.prog, 3, &format!("failed to unlock {}", fname));
            }
            self.spw_locked = false;
        }
        {
            let pw = &mut self.dbs.pw;
            if !commonio_unlock(pw, &mut self.ctx) {
                let fname = pw.filename.clone();
                self.ctx
                    .eprint(&format!("{}: failed to unlock {}\n", self.prog, fname));
                syslog_fmt(&self.prog, 3, &format!("failed to unlock {}", fname));
            }
            self.pw_locked = false;
        }
        self.unlock_group_files();
        if self.is_sub_uid {
            let s = self.dbs.sub_uid.as_mut().expect("sub_uid");
            if !commonio_unlock(s, &mut self.ctx) {
                let fname = s.filename.clone();
                self.ctx
                    .eprint(&format!("{}: failed to unlock {}\n", self.prog, fname));
                syslog_fmt(&self.prog, 3, &format!("failed to unlock {}", fname));
            }
            self.sub_uid_locked = false;
        }
        if self.is_sub_gid {
            let s = self.dbs.sub_gid.as_mut().expect("sub_gid");
            if !commonio_unlock(s, &mut self.ctx) {
                let fname = s.filename.clone();
                self.ctx
                    .eprint(&format!("{}: failed to unlock {}\n", self.prog, fname));
                syslog_fmt(&self.prog, 3, &format!("failed to unlock {}", fname));
            }
            self.sub_gid_locked = false;
        }
    }
}

// ---------------------------------------------------------------------------
// new_pwent / new_spent / scale_age
// ---------------------------------------------------------------------------

/// scale_age(): x * (DAY / SCALE); SCALE == DAY on Debian builds so the
/// factor is 1 — implemented literally anyway.
fn scale_age(x: i64) -> i64 {
    const DAY: i64 = 24 * 3600;
    const SCALE: i64 = DAY;
    if x <= 0 {
        return x;
    }
    x * (DAY / SCALE)
}

fn new_pwent(a: &App) -> PasswdEntry {
    PasswdEntry {
        name: a.user_name.clone(),
        passwd: if a.is_shadow_pwd {
            SHADOW_PASSWD_STRING.to_string()
        } else {
            a.user_pass.clone()
        },
        uid: a.user_id,
        gid: a.user_gid,
        gecos: a.user_comment.clone(),
        dir: a.user_home.clone(),
        shell: a.user_shell.clone(),
    }
}

fn new_spent(a: &App) -> SpwdEntry {
    const SCALE: i64 = 24 * 3600; // DAY (no ITI_AGING)
    let mut lstchg = gettime() / SCALE;
    if lstchg == 0 {
        lstchg = -1;
    }
    let (min, max, warn, inact, expire) = if !a.rflg {
        (
            scale_age(getdef_num("PASS_MIN_DAYS", &a.login_defs, -1)),
            scale_age(getdef_num("PASS_MAX_DAYS", &a.login_defs, -1)),
            scale_age(getdef_num("PASS_WARN_AGE", &a.login_defs, -1)),
            scale_age(a.def_inactive),
            scale_age(a.user_expire),
        )
    } else {
        (-1, -1, -1, -1, -1)
    };
    SpwdEntry {
        name: a.user_name.clone(),
        passwd: a.user_pass.clone(),
        lstchg,
        min,
        max,
        warn,
        inact,
        expire,
        flag: None, // SHADOW_SP_FLAG_UNSET
    }
}

// ---------------------------------------------------------------------------
// grp_add / grp_update
// ---------------------------------------------------------------------------

fn add_list(list: &[String], name: &str) -> Vec<String> {
    if list.iter().any(|m| m == name) {
        list.to_vec()
    } else {
        let mut v = list.to_vec();
        v.push(name.to_string());
        v
    }
}

fn is_on_list(list: &[String], name: &str) -> bool {
    list.iter().any(|m| m == name)
}

impl App {
    fn grp_add(&mut self) {
        let grent = GrpEntry {
            name: self.user_name.clone(),
            passwd: if self.is_shadow_grp {
                SHADOW_PASSWD_STRING.to_string()
            } else {
                "!".to_string()
            },
            gid: self.user_gid,
            mem: Vec::new(),
        };
        if !self.dbs.gr.update_gr(&grent) {
            let fname = self.dbs.gr.filename.clone();
            self.ctx.eprint(&format!(
                "{}: failed to prepare the new {} entry '{}'\n",
                self.prog, fname, grent.name
            ));
            self.fail_exit(E_GRP_UPDATE);
        }
        if self.is_shadow_grp {
            let sgent = SgrpEntry {
                name: self.user_name.clone(),
                passwd: "!".to_string(),
                adm: Vec::new(),
                mem: Vec::new(),
            };
            let sgr = self.dbs.sgr.as_mut().expect("sgr");
            if !sgr.update_sg(&sgent) {
                let fname = sgr.filename.clone();
                self.ctx.eprint(&format!(
                    "{}: failed to prepare the new {} entry '{}'\n",
                    self.prog, fname, sgent.name
                ));
                self.fail_exit(E_GRP_UPDATE);
            }
        }
        syslog_fmt(
            &self.prog,
            6,
            &format!("new group: name={}, GID={}", self.user_name, self.user_gid),
        );
        self.do_grp_update = true;
    }

    /// grp_update(): add user_name to every group in user_groups.
    fn grp_update(&mut self) {
        // Snapshot names to iterate while update_gr mutates entries.
        let names: Vec<String> = self
            .dbs
            .gr
            .entries
            .iter()
            .filter_map(|e| e.gr.as_ref().map(|g| g.name.clone()))
            .collect();
        for name in names {
            if !is_on_list(&self.user_groups, &name) {
                continue;
            }
            let Some(idx) = self.dbs.gr.locate(&name) else {
                continue;
            };
            let mut ngrp = self.dbs.gr.entries[idx].gr.clone().expect("grp entry");
            ngrp.mem = add_list(&ngrp.mem, &self.user_name);
            if !self.dbs.gr.update_gr(&ngrp) {
                let fname = self.dbs.gr.filename.clone();
                self.ctx.eprint(&format!(
                    "{}: failed to prepare the new {} entry '{}'\n",
                    self.prog, fname, ngrp.name
                ));
                syslog_fmt(
                    &self.prog,
                    3,
                    &format!(
                        "failed to prepare the new {} entry '{}'",
                        fname, self.user_name
                    ),
                );
                self.fail_exit(E_GRP_UPDATE);
            }
            syslog_fmt(
                &self.prog,
                6,
                &format!("add '{}' to group '{}'", self.user_name, ngrp.name),
            );
        }
        if !self.is_shadow_grp {
            return;
        }
        let snames: Vec<String> = self
            .dbs
            .sgr
            .as_ref()
            .expect("sgr")
            .entries
            .iter()
            .filter_map(|e| e.sg.as_ref().map(|s| s.name.clone()))
            .collect();
        for name in snames {
            // Skip shadow groups absent from the group db.
            if gr_locate_name(&self.dbs.gr, &name).is_none() {
                continue;
            }
            if !is_on_list(&self.user_groups, &name) {
                continue;
            }
            let sgr_db = self.dbs.sgr.as_ref().expect("sgr");
            let Some(idx) = sgr_db.locate(&name) else {
                continue;
            };
            let mut nsgrp = sgr_db.entries[idx].sg.clone().expect("sgrp entry");
            nsgrp.mem = add_list(&nsgrp.mem, &self.user_name);
            let fname = self.dbs.sgr.as_ref().unwrap().filename.clone();
            let sref = self.dbs.sgr.as_mut().expect("sgr");
            if !sref.update_sg(&nsgrp) {
                self.ctx.eprint(&format!(
                    "{}: failed to prepare the new {} entry '{}'\n",
                    self.prog, fname, nsgrp.name
                ));
                syslog_fmt(
                    &self.prog,
                    3,
                    &format!(
                        "failed to prepare the new {} entry '{}'",
                        fname, self.user_name
                    ),
                );
                self.fail_exit(E_GRP_UPDATE);
            }
            syslog_fmt(
                &self.prog,
                6,
                &format!("add '{}' to shadow group '{}'", self.user_name, nsgrp.name),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// faillog_reset / lastlog_reset / tallylog_reset
// ---------------------------------------------------------------------------

/// Shared tail of faillog_reset/lastlog_reset: zero one record at
/// uid*rec_size. C combines lseek+write+fsync into one diagnostic.
fn log_reset(path: &str, rec_size: u64, uid: u32, noun: &str, prog: &str, ctx: &mut Ctx) {
    let off = rec_size * uid as u64;
    let Ok(st) = std::fs::metadata(path) else {
        return; // stat() failed
    };
    if st.len() <= off {
        return;
    }
    use std::io::{Seek, SeekFrom, Write as _};
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
    {
        Ok(f) => f,
        Err(e) => {
            ctx.eprint(&format!(
                "{}: failed to open the {} file for UID {}: {}\n",
                prog,
                noun,
                uid,
                io_err_text(&e)
            ));
            syslog_fmt(
                prog,
                4,
                &format!("failed to open the {} file for UID {}", noun, uid),
            );
            return;
        }
    };
    let mut f = f;
    let zeros = vec![0u8; rec_size as usize];
    let res = f
        .seek(SeekFrom::Start(off))
        .and_then(|_| f.write_all(&zeros))
        .and_then(|_| f.sync_all());
    if let Err(e) = res {
        ctx.eprint(&format!(
            "{}: failed to reset the {} entry of UID {}: {}\n",
            prog,
            noun,
            uid,
            io_err_text(&e)
        ));
        syslog_fmt(
            prog,
            4,
            &format!("failed to reset the {} entry of UID {}", noun, uid),
        );
    }
}

fn faillog_reset(uid: u32, prog: &str, ctx: &mut Ctx) {
    // struct faillog is 32 bytes on Debian (faillog --help layout).
    log_reset(FAILLOG_FILE, 32, uid, "faillog", prog, ctx);
}

fn lastlog_reset(uid: u32, login_defs: &Path, prog: &str, ctx: &mut Ctx) {
    // Debian struct lastlog is 292 bytes (int32 + char[32] + char[256]).
    let off = 292u64 * uid as u64;
    let Ok(st) = std::fs::metadata(LASTLOG_FILE) else {
        return;
    };
    if st.len() <= off {
        return;
    }
    let max_uid = getdef_ulong("LASTLOG_UID_MAX", login_defs, 0xFFFF_FFFF) as u32;
    if uid > max_uid {
        return;
    }
    log_reset(LASTLOG_FILE, 292, uid, "lastlog", prog, ctx);
}

/// tallylog_reset(): fork/exec /sbin/pam_tally2 --user NAME --reset
/// --quiet; reports failure when the child exits nonzero or can't run.
fn tallylog_reset(user_name: &str, prog: &str, ctx: &mut Ctx) {
    use rustix::fs::{access, Access};
    if access("/sbin/pam_tally2", Access::EXEC_OK).is_err() {
        return;
    }
    use std::os::unix::process::CommandExt;
    let failed = match std::process::Command::new("/sbin/pam_tally2")
        .arg0("pam_tally2")
        .args(["--user", user_name, "--reset", "--quiet"])
        .status()
    {
        Ok(st) => st.code() != Some(0),
        Err(e) => {
            // C child: execl fails -> perror(pam_tally2) then exit(42).
            ctx.eprint(&format!("/sbin/pam_tally2: {}\n", io_err_text(&e)));
            true
        }
    };
    if failed {
        ctx.eprint(&format!(
            "{}: failed to reset the tallylog entry of user \"{}\"\n",
            prog, user_name
        ));
        syslog_fmt(
            prog,
            4,
            &format!(
                "failed to reset the tallylog entry of user \"{}\"",
                user_name
            ),
        );
    }
}

// ---------------------------------------------------------------------------
// usr_update
// ---------------------------------------------------------------------------

impl App {
    /// usr_update(): stage passwd/shadow/subuid/subgid/group entries.
    fn usr_update(&mut self, subuid_count: u64, subgid_count: u64) {
        let pwent = new_pwent(self);
        let spent = new_spent(self);

        // SYSLOG "new user: ..." — ttyname(STDIN) or "none".
        let tty = rustix::termios::ttyname(std::io::stdin(), Vec::new())
            .ok()
            .map(|c| c.to_string_lossy().into_owned())
            .unwrap_or_else(|| "none".to_string());
        syslog_fmt(
            &self.prog,
            6,
            &format!(
                "new user: name={}, UID={}, GID={}, home={}, shell={}, from={}",
                self.user_name, self.user_id, self.user_gid, self.user_home, self.user_shell, tty
            ),
        );

        if !self.lflg && prefix_getpwuid(self.user_id, &self.root).is_none() {
            faillog_reset(self.user_id, &self.prog, &mut self.ctx);
            lastlog_reset(self.user_id, &self.login_defs, &self.prog, &mut self.ctx);
        }

        if !self.dbs.pw.update(&pwent) {
            let fname = self.dbs.pw.filename.clone();
            self.ctx.eprint(&format!(
                "{}: failed to prepare the new {} entry '{}'\n",
                self.prog, fname, pwent.name
            ));
            self.fail_exit(E_PW_UPDATE);
        }
        if self.is_shadow_pwd {
            let spw = &mut self.dbs.spw;
            if !spw.update_sp(&spent) {
                let fname = spw.filename.clone();
                self.ctx.eprint(&format!(
                    "{}: failed to prepare the new {} entry '{}'\n",
                    self.prog, fname, spent.name
                ));
                self.fail_exit(E_PW_UPDATE);
            }
        }
        if self.is_sub_uid {
            // have_range resolves owner names via getpwnam (NSS).
            let getpwnam_uid = |n: &str| nss_getpwnam(n).map(|p| p.uid);
            let s = self.dbs.sub_uid.as_mut().expect("sub_uid");
            if !sub_add_range(
                s,
                &self.user_name,
                self.sub_uid_start,
                subuid_count,
                &getpwnam_uid,
            ) {
                let fname = s.filename.clone();
                self.ctx.eprint(&format!(
                    "{}: failed to prepare the new {} entry\n",
                    self.prog, fname
                ));
                self.fail_exit(E_SUB_UID_UPDATE);
            }
        }
        if self.is_sub_gid {
            let getpwnam_uid = |n: &str| nss_getpwnam(n).map(|p| p.uid);
            let s = self.dbs.sub_gid.as_mut().expect("sub_gid");
            if !sub_add_range(
                s,
                &self.user_name,
                self.sub_gid_start,
                subgid_count,
                &getpwnam_uid,
            ) {
                // C bug, faithfully reproduced: the sub_gid failure
                // message names sub_uid_dbname().
                let fname = self.dbs.sub_uid.as_ref().unwrap().filename.clone();
                self.ctx.eprint(&format!(
                    "{}: failed to prepare the new {} entry\n",
                    self.prog, fname
                ));
                self.fail_exit(E_SUB_GID_UPDATE);
            }
        }
        if self.do_grp_update {
            self.grp_update();
        }
    }
}

// ---------------------------------------------------------------------------
// create_home
// ---------------------------------------------------------------------------

impl App {
    fn create_home(&mut self) {
        use rustix::fs::{access, Access};
        use std::os::unix::fs::PermissionsExt;
        if access(&self.prefix_user_home, Access::EXISTS).is_ok() {
            return; // home exists — nothing to do
        }
        // strtok(prefix_user_home, "/") walk, rebuilding `path`.
        let tokens: Vec<&str> = self
            .prefix_user_home
            .split('/')
            .filter(|t| !t.is_empty())
            .collect();
        let mut path = String::new();
        for cp in tokens {
            // bhome[0] == '/' is always true for absolute homes.
            if self.prefix_user_home.starts_with('/') || !path.is_empty() {
                path.push('/');
            }
            path.push_str(cp);
            if access(&path, Access::EXISTS).is_err() {
                // BTRFS subvolume branch.
                let diff = self.prefix_user_home.len() as i64 - path.len() as i64;
                if self.subvolflg && diff <= 1 {
                    // btrfs_check = path minus the trailing "/cp".
                    let parent = if path.len() > cp.len() + 1 {
                        &path[..path.len() - cp.len() - 1]
                    } else {
                        ""
                    };
                    if btrfs_is_subvolume(parent) <= 0 {
                        self.ctx.eprint(&format!(
                            "{}: home directory \"{}\" must be mounted on BTRFS\n",
                            self.prog, path
                        ));
                        self.fail_exit(E_HOMEDIR);
                    }
                    if btrfs_create_subvolume(&path, &mut self.ctx) != 0 {
                        self.ctx.eprint(&format!(
                            "{}: failed to create BTRFS subvolume: {}\n",
                            self.prog, path
                        ));
                        self.fail_exit(E_HOMEDIR);
                    }
                } else {
                    use std::os::unix::fs::DirBuilderExt;
                    if std::fs::DirBuilder::new().mode(0o0).create(&path).is_err() {
                        self.ctx.eprint(&format!(
                            "{}: cannot create directory {}\n",
                            self.prog, path
                        ));
                        self.fail_exit(E_HOMEDIR);
                    }
                }
                // chown(path, 0, 0) + chmod(path, 0755), warn-only.
                if let Err(e) = rustix::fs::chown(
                    &path,
                    Some(rustix::process::Uid::from_raw(0)),
                    Some(rustix::process::Gid::from_raw(0)),
                ) {
                    self.ctx.eprint(&format!(
                        "{}: warning: chown on `{}' failed: {}\n",
                        self.prog,
                        path,
                        io_err_text(&std::io::Error::from_raw_os_error(e.raw_os_error()))
                    ));
                }
                if let Err(e) =
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                {
                    self.ctx.eprint(&format!(
                        "{}: warning: chmod on `{}' failed: {}\n",
                        self.prog,
                        path,
                        io_err_text(&e)
                    ));
                }
                // zsysctl userdata create (uid >= 1000 only).
                if self.user_id >= 1000 {
                    if let Err(e) = rustix::fs::chown(
                        &self.prefix_user_home,
                        Some(rustix::process::Uid::from_raw(self.user_id)),
                        Some(rustix::process::Gid::from_raw(self.user_gid)),
                    ) {
                        self.ctx.eprint(&format!(
                            "{}: warning: chown on `{}' failed: {}\n",
                            self.prog,
                            self.prefix_user_home,
                            io_err_text(&std::io::Error::from_raw_os_error(e.raw_os_error()))
                        ));
                    }
                    // C child: open("/dev/null", O_WRONLY); on failure
                    // perror("can't open /dev/null") reaches the real
                    // stderr (dup2 hasn't run yet) then exit(3).
                    // Otherwise stdout/stderr are dup2'd to /dev/null
                    // before execl, so execl failures are hidden.
                    match std::fs::OpenOptions::new().write(true).open("/dev/null") {
                        Err(e) => {
                            self.ctx
                                .eprint(&format!("can't open /dev/null: {}\n", io_err_text(&e)));
                        }
                        Ok(dn) => {
                            let dn2 = dn.try_clone().unwrap_or_else(|_| {
                                std::fs::OpenOptions::new()
                                    .write(true)
                                    .open("/dev/null")
                                    .expect("devnull")
                            });
                            let _ = std::process::Command::new("/sbin/zsysctl")
                                .arg0("zsysctl")
                                .args(["userdata", "create", &self.user_name, &path])
                                .stdout(std::process::Stdio::from(dn))
                                .stderr(std::process::Stdio::from(dn2))
                                .status();
                        }
                    }
                }
            }
        }
        // (void) chown(prefix_user_home, user_id, user_gid) — unchecked.
        let _ = rustix::fs::chown(
            &self.prefix_user_home,
            Some(rustix::process::Uid::from_raw(self.user_id)),
            Some(rustix::process::Gid::from_raw(self.user_gid)),
        );
        let umask_def = getdef_num("UMASK", &self.login_defs, 0o22);
        let mode = getdef_num("HOME_MODE", &self.login_defs, 0o777i64 & !umask_def) as u32;
        if let Err(e) = std::fs::set_permissions(
            &self.prefix_user_home,
            std::fs::Permissions::from_mode(mode & 0o7777),
        ) {
            // C prints `path` (the last strtok-built component path).
            self.ctx.eprint(&format!(
                "{}: warning: chown on '{}' failed: {}\n",
                self.prog,
                path,
                io_err_text(&e)
            ));
        }
        self.home_added = true;
    }

    // -----------------------------------------------------------------------
    // create_mail
    // -----------------------------------------------------------------------

    fn create_mail(&mut self) {
        use std::os::unix::fs::OpenOptionsExt;
        if !self.def_create_mail_spool.eq_ignore_ascii_case("yes") {
            return;
        }
        let mut spool = getdef_str("MAIL_DIR", &self.login_defs);
        if spool.is_none() && getdef_str("MAIL_FILE", &self.login_defs).is_none() {
            spool = Some(MAIL_SPOOL_DIR.to_string());
        }
        let Some(spool) = spool else {
            return;
        };
        let file = if !self.prefix.is_empty() {
            format!("{}/{}/{}", self.prefix, spool, self.user_name)
        } else {
            format!("{}/{}", spool, self.user_name)
        };
        // open(file, O_CREAT|O_WRONLY|O_TRUNC|O_EXCL, 0)
        let f = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o0)
            .open(&file)
        {
            Ok(f) => f,
            Err(e) => {
                self.ctx
                    .eprint(&format!("Creating mailbox file: {}\n", io_err_text(&e)));
                return;
            }
        };
        let (gid, mode) = match prefix_getgrnam("mail", &self.root) {
            None => {
                self.ctx.eprint(
                    "Group 'mail' not found. Creating the user mailbox file with 0600 mode.\n",
                );
                (self.user_gid, 0o600u32)
            }
            Some(gr) => (gr.gid, 0o660u32),
        };
        // fchown(fd,...) != 0 || fchmod(fd,mode) != 0 -> perror once.
        let perm_err = match rustix::fs::fchown(
            &f,
            Some(rustix::process::Uid::from_raw(self.user_id)),
            Some(rustix::process::Gid::from_raw(gid)),
        ) {
            Err(e) => Some(std::io::Error::from_raw_os_error(e.raw_os_error())),
            Ok(()) => match rustix::fs::fchmod(&f, rustix::fs::Mode::from_raw_mode(mode)) {
                Err(e) => Some(std::io::Error::from_raw_os_error(e.raw_os_error())),
                Ok(()) => None,
            },
        };
        if let Some(e) = perm_err {
            self.ctx.eprint(&format!(
                "Setting mailbox file permissions: {}\n",
                io_err_text(&e)
            ));
        }
        let _ = f.sync_all();
    }

    // -----------------------------------------------------------------------
    // check_uid_range
    // -----------------------------------------------------------------------

    fn check_uid_range(&mut self, rflg: bool, user_id: u32) {
        // C prints uid/uid_min/uid_max with %d (uid_t reinterpreted as
        // int) — wrap to i32 for values above INT_MAX.
        let (uid_min, uid_max) = if rflg {
            let max = getdef_ulong(
                "SYS_UID_MAX",
                &self.login_defs,
                getdef_ulong("UID_MIN", &self.login_defs, 1000).wrapping_sub(1),
            ) as u32;
            if user_id > max {
                self.ctx.eprint(&format!(
                    "{} warning: {}'s uid {} is greater than SYS_UID_MAX {}\n",
                    self.prog, self.user_name, user_id as i32, max as i32
                ));
            }
            return;
        } else {
            (
                getdef_ulong("UID_MIN", &self.login_defs, 1000) as u32,
                getdef_ulong("UID_MAX", &self.login_defs, 6000) as u32,
            )
        };
        if uid_min <= uid_max && (user_id < uid_min || user_id > uid_max) {
            self.ctx.eprint(&format!(
                "{} warning: {}'s uid {} outside of the UID_MIN {} and UID_MAX {} range.\n",
                self.prog, self.user_name, user_id as i32, uid_min as i32, uid_max as i32
            ));
        }
    }
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let argv0 = argv.first().cloned().unwrap_or_else(|| "useradd".into());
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
    // change_root(): real chroot(2); afterwards all paths are
    // chroot-relative (root = None).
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

    let login_defs = login_defs_path(&root);

    // is_shadow_pwd / is_shadow_grp / sub-file presence use the
    // DEFAULT (pre-extrausers, prefix-aware) db paths.
    let (_, spw_p) = prefixed_db_path(&root, "/etc/shadow");
    let is_shadow_pwd = file_present(&spw_p, &login_defs);
    let (_, sgr_p) = prefixed_db_path(&root, "/etc/gshadow");
    let is_shadow_grp = file_present(&sgr_p, &login_defs);
    let (_, su_p) = prefixed_db_path(&root, "/etc/subuid");
    let subuid_present = sub_file_present(&su_p);
    let (_, sg_p) = prefixed_db_path(&root, "/etc/subgid");
    let subgid_present = sub_file_present(&sg_p);

    let mut app = App {
        prog: prog.clone(),
        ctx,
        login_defs,
        root: root.clone(),
        prefix: prefix.clone(),
        def_group: 100,
        def_gname: "other".to_string(),
        def_home: "/home".to_string(),
        def_shell: "/bin/bash".to_string(),
        def_template: SKEL_DIR.to_string(),
        def_create_mail_spool: "no".to_string(),
        def_log_init: "yes".to_string(),
        def_inactive: -1,
        def_expire: String::new(),
        user_name: String::new(),
        user_pass: "!".to_string(),
        user_id: 0,
        user_gid: 0,
        user_comment: String::new(),
        user_home: String::new(),
        user_shell: String::new(),
        user_expire: -1,
        user_selinux: String::new(),
        sub_uid_start: 0,
        sub_gid_start: 0,
        user_groups: Vec::new(),
        do_grp_update: false,
        home_added: false,
        bflg: false,
        cflg: false,
        dflg: false,
        Dflg: false,
        eflg: false,
        fflg: false,
        Fflg: false,
        gflg: false,
        Gflg: false,
        kflg: false,
        lflg: false,
        mflg: false,
        Mflg: false,
        Nflg: false,
        oflg: false,
        rflg: false,
        sflg: false,
        subvolflg: false,
        uflg: false,
        Uflg: false,
        Zflg: false,
        use_extrausers: false,
        is_shadow_pwd,
        is_shadow_grp,
        is_sub_uid: false,
        is_sub_gid: false,
        prefix_user_home: String::new(),
        pw_locked: false,
        spw_locked: false,
        gr_locked: false,
        sgr_locked: false,
        sub_uid_locked: false,
        sub_gid_locked: false,
        dbs: build_dbs(&root, false, is_shadow_grp),
    };

    // Initial db set (default names; rebuilt if --extrausers).
    app.dbs = build_dbs(&root, false, is_shadow_grp);

    app.get_defaults();
    app.process_flags(&argv);

    // ENABLE_SUBIDS eligibility (default db paths, pre-extrausers).
    let uid_min = getdef_ulong("UID_MIN", &app.login_defs, 1000) as u32;
    let uid_max = getdef_ulong("UID_MAX", &app.login_defs, 60000) as u32;
    let subuid_count = getdef_ulong("SUB_UID_COUNT", &app.login_defs, 65536);
    let subgid_count = getdef_ulong("SUB_GID_COUNT", &app.login_defs, 65536);
    app.is_sub_uid = subuid_count > 0
        && subuid_present
        && (!app.rflg || app.Fflg)
        && (app.user_id == 0 || (app.user_id <= uid_max && app.user_id >= uid_min));
    app.is_sub_gid = subgid_count > 0
        && subgid_present
        && (!app.rflg || app.Fflg)
        && (app.user_id == 0 || (app.user_id <= uid_max && app.user_id >= uid_min));

    // /etc/shadow-maint/useradd-pre.d hooks.
    if run_parts(
        Path::new("/etc/shadow-maint/useradd-pre.d"),
        &app.user_name,
        "useradd",
        &mut app.ctx,
    ) {
        let _ = app.ctx.flush();
        return ExitCode::from(1);
    }

    // -D: defaults mode.
    if app.Dflg {
        if app.gflg || app.bflg || app.fflg || app.eflg || app.sflg {
            let rc = app.set_defaults();
            let _ = app.ctx.flush();
            return ExitCode::from(if rc != 0 { 1 } else { 0 });
        }
        app.show_defaults();
        let _ = app.ctx.flush();
        return ExitCode::from(E_SUCCESS as u8);
    }

    // Existence checks.
    if prefix_getpwnam(&app.user_name, &root).is_some() {
        app.ctx.eprint(&format!(
            "{}: user '{}' already exists\n",
            prog, app.user_name
        ));
        app.fail_exit(E_NAME_IN_USE);
    }
    if app.Uflg && prefix_getgrnam(&app.user_name, &root).is_some() {
        app.ctx.eprint(&format!(
            "{}: group {} exists - if you want to add this user to that group, use -g.\n",
            prog, app.user_name
        ));
        app.fail_exit(E_NAME_IN_USE);
    }

    // --extrausers: switch db names before open_files.
    if app.use_extrausers {
        app.dbs = build_dbs(&root, true, is_shadow_grp);
    }

    app.open_files();

    // UID allocation / uniqueness.
    if !app.oflg {
        if !app.uflg {
            let found = find_new_uid(
                app.rflg,
                None,
                &app.dbs.pw,
                &|u| prefix_getpwuid(u, &root).is_some(),
                &app.login_defs,
                &prog,
                &mut app.ctx,
            );
            match found {
                Some(u) => app.user_id = u,
                None => {
                    app.ctx.eprint(&format!("{}: can't create user\n", prog));
                    app.fail_exit(E_UID_IN_USE);
                }
            }
        } else if prefix_getpwuid(app.user_id, &root).is_some() {
            app.ctx
                .eprint(&format!("{}: UID {} is not unique\n", prog, app.user_id));
            app.fail_exit(E_UID_IN_USE);
        }
    }
    if app.uflg {
        app.check_uid_range(app.rflg, app.user_id);
    }
    app.open_shadow();

    if app.Uflg {
        let gid_found = find_new_gid(
            app.rflg,
            Some(app.user_id),
            &app.dbs.gr,
            &|g| prefix_getgrgid(g, &root).is_some(),
            &app.login_defs,
            &prog,
            &mut app.ctx,
        );
        match gid_found {
            Some(g) => app.user_gid = g,
            None => {
                app.ctx.eprint(&format!("{}: can't create group\n", prog));
                app.fail_exit(E_UID_IN_USE);
            }
        }
        app.grp_add();
    }

    if app.is_sub_uid && subuid_count != 0 {
        match find_new_sub_ids(
            app.dbs.sub_uid.as_mut().expect("sub_uid"),
            true,
            &app.login_defs,
            &prog,
            &mut app.ctx,
        ) {
            Some((start, count)) => {
                app.sub_uid_start = start;
                // C: *range_count = count (re-read from login.defs).
                let _ = count;
            }
            None => {
                app.ctx
                    .eprint(&format!("{}: can't create subordinate user IDs\n", prog));
                app.fail_exit(E_SUB_UID_UPDATE);
            }
        }
    }
    if app.is_sub_gid && subgid_count != 0 {
        match find_new_sub_ids(
            app.dbs.sub_gid.as_mut().expect("sub_gid"),
            false,
            &app.login_defs,
            &prog,
            &mut app.ctx,
        ) {
            Some((start, _)) => app.sub_gid_start = start,
            None => {
                app.ctx
                    .eprint(&format!("{}: can't create subordinate group IDs\n", prog));
                app.fail_exit(E_SUB_GID_UPDATE);
            }
        }
    }

    app.usr_update(subuid_count, subgid_count);
    app.close_files();

    nscd_flush_cache("passwd", &mut app.ctx);
    nscd_flush_cache("group", &mut app.ctx);
    sssd_flush_cache(true, true, &mut app.ctx);

    if !app.lflg && nss_getpwuid(app.user_id).is_some() {
        tallylog_reset(&app.user_name, &prog, &mut app.ctx);
    }

    if app.mflg {
        app.create_home();
        if app.home_added {
            copy_tree(
                &app.def_template,
                &app.prefix_user_home,
                false,
                COPY_OWNER_KEEP,
                app.user_id,
                COPY_OWNER_KEEP,
                app.user_gid,
            );
        } else {
            app.ctx.eprint(&format!(
                "{}: warning: the home directory {} already exists.\n{}: Not copying any file from skel directory into it.\n",
                prog, app.user_home, prog
            ));
        }
    }

    if !app.rflg {
        app.create_mail();
    }

    if run_parts(
        Path::new("/etc/shadow-maint/useradd-post.d"),
        &app.user_name,
        "useradd",
        &mut app.ctx,
    ) {
        let _ = app.ctx.flush();
        return ExitCode::from(1);
    }

    let _ = app.ctx.flush();
    ExitCode::from(E_SUCCESS as u8)
}
