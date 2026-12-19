//! nologin — faithful port of shadow's nologin(8) (nologin.c, BSD-2).
//!
//! Prints "This account is currently not available." to stdout, logs a
//! LOG_CRIT/LOG_AUTH syslog record, exits 1.

use shadow_utils::{basename, syslog_send, Ctx};
use std::io::IsTerminal;

fn main() -> std::process::ExitCode {
    let argv0 = std::env::args_os()
        .next()
        .map(|a| a.to_string_lossy().into_owned())
        .unwrap_or_else(|| "nologin".into());
    let _ = basename(&argv0);

    // ttyname(0): the path of the tty attached to stdin, or NULL.
    let tty = if std::io::stdin().is_terminal() {
        std::fs::read_link("/proc/self/fd/0")
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "UNKNOWN".into())
    } else {
        "UNKNOWN".into()
    };
    let tty = if tty.is_empty() {
        "UNKNOWN".into()
    } else {
        tty
    };

    // getlogin(): utmp USER_PROCESS scan; fallback "UNKNOWN".
    let user = shadow_utils::getlogin_name().unwrap_or_else(|| "UNKNOWN".into());
    let uid = shadow_utils::my_uid();
    let ssh_orig = std::env::var("SSH_ORIGINAL_COMMAND").ok();

    // openlog("nologin", LOG_CONS, LOG_AUTH); syslog(LOG_CRIT, fmt, ...)
    // LOG_AUTH=32, LOG_CRIT=2 → priority 258.
    let host = hostname();
    let now = shadow_utils::strftime_local(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0),
        "%b %e %H:%M:%S",
    );
    let msg = format!(
        "Attempted login by {} (UID: {}) on {}{}{}",
        user,
        uid,
        tty,
        if ssh_orig.is_some() {
            " SSH_ORIGINAL_COMMAND="
        } else {
            ""
        },
        ssh_orig.as_deref().unwrap_or("")
    );
    let payload = format!(
        "<258>{} {} nologin[{}]: {}",
        now,
        host,
        std::process::id(),
        msg
    );
    syslog_send(&payload);

    let mut ctx = Ctx::new(&argv0);
    ctx.print("This account is currently not available.\n");
    ctx.flush();
    std::process::ExitCode::from(1)
}

fn hostname() -> String {
    // gethostname(2) via /proc/sys/kernel/hostname (safe read).
    if let Ok(h) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let h = h.trim_end_matches(['\n', '\r']);
        if !h.is_empty() {
            return h.to_string();
        }
    }
    "localhost".into()
}
