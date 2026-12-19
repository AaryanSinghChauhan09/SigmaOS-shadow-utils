//! expiry — faithful port of shadow's expiry(1) (expiry.c).
//!
//! `-c/--check` prints the aging advisory and exits with the isexpired()
//! status; `-f/--force` runs expire() which execs $PASSWD_PROGRAM.

use shadow_utils::{
    agecheck, basename, expire, get_my_pwent, getspnam, isexpired, scan_opts, Ctx, OptSpec,
    E_SUCCESS, E_USAGE,
};
use std::path::Path;

const SPECS: &[OptSpec] = &[
    OptSpec {
        short: 'c',
        long: "check",
        has_arg: 0,
    },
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
];

fn usage(ctx: &mut Ctx, status: i32) {
    if status != E_SUCCESS {
        ctx.eprint(&format!(
            "Usage: {} [options]\n\nOptions:\n  -c, --check                   check the user's password expiration\n  -f, --force                   force password change if the user's password\n                                is expired\n  -h, --help                    display this help message and exit\n\n",
            ctx.prog
        ));
    } else {
        ctx.print(&format!(
            "Usage: {} [options]\n\nOptions:\n  -c, --check                   check the user's password expiration\n  -f, --force                   force password change if the user's password\n                                is expired\n  -h, --help                    display this help message and exit\n\n",
            ctx.prog
        ));
    }
    let _ = ctx.flush();
    std::process::exit(status);
}

fn main() -> std::process::ExitCode {
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let argv0 = argv.first().cloned().unwrap_or_else(|| "expiry".into());
    let mut ctx = Ctx::new(&argv0);
    let prog = basename(&argv0);
    shadow_utils::sanitize_env();

    let scan = scan_opts(&argv[1..], SPECS, &argv0);
    // getopt '?'/'!' already printed diagnostics; getopt_long returns -1
    // only at end — errors cause usage(E_USAGE) via default: case.
    let mut cflg = false;
    let mut fflg = false;
    let mut bad = false;
    for (c, _arg) in &scan.opts {
        match *c {
            'c' => cflg = true,
            'f' => fflg = true,
            'h' => usage(&mut ctx, E_SUCCESS),
            _ => bad = true,
        }
    }
    if bad {
        usage(&mut ctx, E_USAGE);
    }
    if !(cflg || fflg) {
        usage(&mut ctx, E_USAGE);
    }
    if cflg && fflg {
        ctx.eprint(&format!(
            "{}: options {} and {} conflict\n",
            prog, "-c", "-f"
        ));
        usage(&mut ctx, E_USAGE);
    }
    if !scan.operands.is_empty() {
        ctx.eprint(&format!(
            "{}: unexpected argument: {}\n",
            prog, scan.operands[0]
        ));
        usage(&mut ctx, E_USAGE);
    }

    let passwd_path = Path::new("/etc/passwd");
    let shadow_path = Path::new("/etc/shadow");
    let pwd = match get_my_pwent(passwd_path) {
        Some(p) => p,
        None => {
            ctx.eprint(&format!("{}: Cannot determine your user name.\n", prog));
            let _ = ctx.flush();
            std::process::exit(10);
        }
    };
    let sp = getspnam(shadow_path, &pwd.name);
    if cflg {
        agecheck(sp.as_ref());
        let _ = ctx.flush();
        std::process::exit(isexpired(&pwd.passwd, sp.as_ref()));
    }
    let rc = expire(&pwd, sp.as_ref());
    // expire()'s child output goes straight to the terminal in C; our
    // println!s already wrote. Flush collected (empty) streams.
    let _ = ctx.flush();
    std::process::ExitCode::from(rc as u8)
}
