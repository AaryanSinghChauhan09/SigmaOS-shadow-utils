//! id — faithful port of shadow's id(1) (id.c).
//!
//! Prints the real/effective uid and gid (with names when the NSS files
//! backend resolves them) and, with -a, the concurrent group set. The
//! " groups=" header is emitted with puts(), so the group list begins on
//! the following line — a real quirk preserved here.

use shadow_utils::{my_egid, my_euid, my_gid, my_groups, my_uid, nss_getgrgid, nss_getpwuid, Ctx};

fn usage(ctx: &mut Ctx) -> ! {
    ctx.eprint("Usage: id [-a]\n");
    let _ = ctx.flush();
    std::process::exit(1);
}

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let mut ctx = Ctx::new(&args[0]);

    let mut aflg = false;
    if args.len() > 1 {
        if args.len() > 2 || args[1] != "-a" {
            usage(&mut ctx);
        }
        aflg = true;
    }

    let ruid = my_uid();
    let euid = my_euid();
    let rgid = my_gid();
    let egid = my_egid();

    match nss_getpwuid(ruid) {
        Some(pw) => ctx.print(&format!("UID={}({})", ruid, pw.name)),
        None => ctx.print(&format!("UID={}", ruid)),
    }
    match nss_getgrgid(rgid) {
        Some(gr) => ctx.print(&format!(" GID={}({})", rgid, gr.name)),
        None => ctx.print(&format!(" GID={}", rgid)),
    }

    if ruid != euid {
        match nss_getpwuid(euid) {
            Some(pw) => ctx.print(&format!(" EUID={}({})", euid, pw.name)),
            None => ctx.print(&format!(" EUID={}", euid)),
        }
    }
    if rgid != egid {
        match nss_getgrgid(egid) {
            Some(gr) => ctx.print(&format!(" EGID={}({})", egid, gr.name)),
            None => ctx.print(&format!(" EGID={}", egid)),
        }
    }

    if aflg {
        if let Ok(groups) = my_groups() {
            // puts(_(" groups=")) — newline BEFORE the list, then
            // putchar('\n') after it.
            ctx.print(" groups=\n");
            for (i, &g) in groups.iter().enumerate() {
                if i != 0 {
                    ctx.print(",");
                }
                match nss_getgrgid(g) {
                    Some(gr) => ctx.print(&format!("{}({})", g, gr.name)),
                    None => ctx.print(&format!("{}", g)),
                }
            }
        }
    }

    ctx.print("\n");
    let _ = ctx.flush();
    std::process::ExitCode::SUCCESS
}
