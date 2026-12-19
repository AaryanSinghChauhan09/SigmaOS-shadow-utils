//! groups — faithful port of shadow's groups(1) (groups.c).
//!
//! With no arguments prints the names of the groups in the current
//! process's group set; with an argument prints the groups the named
//! user belongs to (member lists plus the primary group fallback).
//! Extra arguments are silently ignored, matching argv[1] usage in C.

use shadow_utils::{
    basename, my_egid, my_groups, nss_getgrent_all, nss_getgrgid, nss_getpwnam, Ctx,
};

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let mut ctx = Ctx::new(&args[0]);
    let prog = basename(&args[0]);

    if args.len() == 1 {
        let groups = match my_groups() {
            Ok(g) => g,
            Err(e) => {
                // perror("getgroups") — literal prefix, no prog name.
                ctx.eprint(&format!("getgroups: {}\n", e));
                let _ = ctx.flush();
                return std::process::ExitCode::from(1);
            }
        };

        // The groupset includes the primary group as well: if the
        // effective gid appears in the list it is not printed twice.
        let egid = my_egid();
        let mut pri_grp: i64 = egid as i64;
        if groups.iter().any(|&g| g as i64 == pri_grp) {
            pri_grp = -1;
        }

        if pri_grp != -1 {
            match nss_getgrgid(pri_grp as u32) {
                Some(gr) => ctx.print(&gr.name),
                None => ctx.print(&format!("{}", pri_grp)),
            }
        }

        for (i, &g) in groups.iter().enumerate() {
            if i != 0 || pri_grp != -1 {
                ctx.print(" ");
            }
            match nss_getgrgid(g) {
                Some(gr) => ctx.print(&gr.name),
                None => ctx.print(&format!("{}", g)),
            }
        }
        ctx.print("\n");
    } else {
        let member = &args[1];
        let pwd = match nss_getpwnam(member) {
            Some(p) => p,
            None => {
                ctx.eprint(&format!("{}: unknown user {}\n", prog, member));
                let _ = ctx.flush();
                return std::process::ExitCode::from(1);
            }
        };

        let mut count = 0usize;
        let mut flag = false;
        for grp in nss_getgrent_all() {
            if grp.mem.iter().any(|m| m == member) {
                if count != 0 {
                    ctx.print(" ");
                }
                count += 1;
                ctx.print(&grp.name);
                if grp.gid == pwd.gid {
                    flag = true;
                }
            }
        }

        // The user may not be in the member list of its primary group.
        if !flag {
            if let Some(grp) = nss_getgrgid(pwd.gid) {
                if count != 0 {
                    ctx.print(" ");
                }
                count += 1;
                ctx.print(&grp.name);
            }
        }

        if count != 0 {
            ctx.print("\n");
        }
    }

    let _ = ctx.flush();
    std::process::ExitCode::SUCCESS
}
