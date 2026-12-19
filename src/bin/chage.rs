//! chage — faithful port of shadow's chage(8), list (`-l`) mode.
//!
//! Only the read-only aging-report path is implemented: `-l/--list`
//! with `-i/--iso8601`, `-R/--root`, and the -d/-E/-I/-m/-M/-W argument
//! validation that getopt performs before the "do not include l with
//! other flags" conflict check. Write modes are out of scope.

use shadow_utils::{
    getlong, getpwnam, getspnam, process_root_flag, scan_opts, under_root, Ctx, OptSpec, E_NOPERM,
    E_SHADOW_NOTFOUND, E_USAGE,
};
use std::fs::File;
use std::io::Write;
use std::path::Path;

const PASSWD_FILE: &str = "/etc/passwd";
const SHADOW_FILE: &str = "/etc/shadow";
const SCALE: i64 = 24 * 3600; // DAY

const SPECS: &[OptSpec] = &[
    OptSpec {
        short: 'd',
        long: "lastday",
        has_arg: 1,
    },
    OptSpec {
        short: 'E',
        long: "expiredate",
        has_arg: 1,
    },
    OptSpec {
        short: 'h',
        long: "help",
        has_arg: 0,
    },
    OptSpec {
        short: 'i',
        long: "iso8601",
        has_arg: 0,
    },
    OptSpec {
        short: 'I',
        long: "inactive",
        has_arg: 1,
    },
    OptSpec {
        short: 'l',
        long: "list",
        has_arg: 0,
    },
    OptSpec {
        short: 'm',
        long: "mindays",
        has_arg: 1,
    },
    OptSpec {
        short: 'M',
        long: "maxdays",
        has_arg: 1,
    },
    OptSpec {
        short: 'R',
        long: "root",
        has_arg: 1,
    },
    OptSpec {
        short: 'W',
        long: "warndays",
        has_arg: 1,
    },
];

#[derive(Default)]
struct Fields {
    lstchgdate: i64,
    expdate: i64,
    mindays: i64,
    maxdays: i64,
    warndays: i64,
    inactdays: i64,
}

fn usage(ctx: &mut Ctx, status: i32) -> ! {
    let text = format!(
        "Usage: {} [options] LOGIN\n\nOptions:\n  -d, --lastday LAST_DAY        set date of last password change to LAST_DAY\n  -E, --expiredate EXPIRE_DATE  set account expiration date to EXPIRE_DATE\n  -h, --help                    display this help message and exit\n  -i, --iso8601                 use YYYY-MM-DD when printing dates\n  -I, --inactive INACTIVE       set password inactive after expiration\n                                to INACTIVE\n  -l, --list                    show account aging information\n  -m, --mindays MIN_DAYS        set minimum number of days before password\n                                change to MIN_DAYS\n  -M, --maxdays MAX_DAYS        set maximum number of days before password\n                                change to MAX_DAYS\n  -R, --root CHROOT_DIR         directory to chroot into\n  -W, --warndays WARN_DAYS      set expiration warning days to WARN_DAYS\n\n",
        ctx.prog
    );
    if status == 0 {
        ctx.print(&text);
    } else {
        ctx.eprint(&text);
    }
    let _ = ctx.flush();
    std::process::exit(status);
}

fn invalid_numeric(ctx: &mut Ctx, arg: &str) -> ! {
    ctx.eprint(&format!(
        "{}: invalid numeric argument '{}'\n",
        ctx.prog, arg
    ));
    usage(ctx, E_USAGE);
}

fn invalid_date(ctx: &mut Ctx, arg: &str) -> ! {
    ctx.eprint(&format!("{}: invalid date '{}'\n", ctx.prog, arg));
    usage(ctx, E_USAGE);
}

fn main() -> std::process::ExitCode {
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let argv0 = argv.first().cloned().unwrap_or_else(|| "chage".into());
    let mut ctx = Ctx::new(&argv0);
    let prog = ctx.prog.clone();
    let ruid = shadow_utils::my_uid();
    let amroot = ruid == 0;

    let mut errbuf: Vec<u8> = Vec::new();
    let root = match process_root_flag("-R", &argv, &prog, &mut errbuf) {
        Ok(r) => r,
        Err(code) => {
            std::io::stderr().write_all(&errbuf).ok();
            return std::process::ExitCode::from(code as u8);
        }
    };

    // process_flags: getopt loop; field flags validate their argument
    // immediately (getlong / strtoday) before later checks run.
    let mut f = Fields {
        lstchgdate: -1,
        expdate: -1,
        mindays: -1,
        maxdays: -1,
        warndays: -1,
        inactdays: -1,
    };
    let (mut dflg, mut eflg2, mut iflg, mut iflg2, mut lflg, mut mflg, mut mflg2, mut wflg2) =
        (false, false, false, false, false, false, false, false);
    let scan = scan_opts(&argv[1..], SPECS, &argv0);
    let mut bad = false;
    for (c, arg) in &scan.opts {
        let a = arg.clone().unwrap_or_default();
        match *c {
            'd' => {
                dflg = true;
                f.lstchgdate = strtoday_pub(&a);
                if f.lstchgdate < -1 {
                    invalid_date(&mut ctx, &a);
                }
            }
            'E' => {
                eflg2 = true;
                f.expdate = strtoday_pub(&a);
                if f.expdate < -1 {
                    invalid_date(&mut ctx, &a);
                }
            }
            'h' => usage(&mut ctx, 0),
            'i' => iflg = true,
            'I' => {
                iflg2 = true;
                match getlong(&a) {
                    Some(v) if v >= -1 => f.inactdays = v,
                    _ => invalid_numeric(&mut ctx, &a),
                }
            }
            'l' => lflg = true,
            'm' => {
                mflg = true;
                match getlong(&a) {
                    Some(v) if v >= -1 => f.mindays = v,
                    _ => invalid_numeric(&mut ctx, &a),
                }
            }
            'M' => {
                mflg2 = true;
                match getlong(&a) {
                    Some(v) if v >= -1 => f.maxdays = v,
                    _ => invalid_numeric(&mut ctx, &a),
                }
            }
            'R' => {}
            'W' => {
                wflg2 = true;
                match getlong(&a) {
                    Some(v) if v >= -1 => f.warndays = v,
                    _ => invalid_numeric(&mut ctx, &a),
                }
            }
            _ => bad = true,
        }
    }
    if bad {
        usage(&mut ctx, E_USAGE);
    }
    // check_flags: exactly one operand, then the -l conflict check.
    if scan.operands.len() != 1 {
        usage(&mut ctx, E_USAGE);
    }
    if lflg && (mflg || mflg2 || dflg || wflg2 || iflg2 || eflg2) {
        ctx.eprint(&format!(
            "{}: do not include \"l\" with other flags\n",
            prog
        ));
        usage(&mut ctx, E_USAGE);
    }

    // check_perms: non-root may list but not modify.
    if !amroot && !lflg {
        ctx.eprint(&format!("{}: Permission denied.\n", prog));
        let _ = ctx.flush();
        std::process::exit(E_NOPERM);
    }

    let passwd_path = under_root(&root, PASSWD_FILE);
    let shadow_path = under_root(&root, SHADOW_FILE);
    if !Path::new(&shadow_path).exists() {
        ctx.eprint(&format!(
            "{}: the shadow password file is not present\n",
            prog
        ));
        let _ = ctx.flush();
        std::process::exit(E_SHADOW_NOTFOUND);
    }
    // open_files(readonly): O_RDONLY on passwd then shadow.
    if File::open(&passwd_path).is_err() {
        ctx.eprint(&format!("{}: cannot open {}\n", prog, PASSWD_FILE));
        let _ = ctx.flush();
        std::process::exit(E_NOPERM);
    }
    if File::open(&shadow_path).is_err() {
        ctx.eprint(&format!("{}: cannot open {}\n", prog, SHADOW_FILE));
        let _ = ctx.flush();
        std::process::exit(E_NOPERM);
    }

    let user = &scan.operands[0];
    let Some(pw) = getpwnam(&passwd_path, user) else {
        ctx.eprint(&format!(
            "{}: user '{}' does not exist in {}\n",
            prog, user, PASSWD_FILE
        ));
        let _ = ctx.flush();
        std::process::exit(E_NOPERM);
    };
    let sp = getspnam(&shadow_path, &pw.name);

    // get_defaults(): unset fields inherit the shadow entry, or -1.
    // chage stores the aging fields in int-sized globals, so values
    // above INT32_MAX wrap to negative (verified vs the installed
    // binary: sp_min=2147483648 displays as -2147483648).
    let wrap = |v: i64| (v as i32) as i64;
    let mut f2 = f;
    if let Some(sp) = &sp {
        if !(dflg) {
            f2.lstchgdate = wrap(sp.lstchg);
        }
        if !(eflg2) {
            f2.expdate = wrap(sp.expire);
        }
        if !(mflg) {
            f2.mindays = wrap(sp.min);
        }
        if !(mflg2) {
            f2.maxdays = wrap(sp.max);
        }
        if !(wflg2) {
            f2.warndays = wrap(sp.warn);
        }
        if !(iflg2) {
            f2.inactdays = wrap(sp.inact);
        }
    }
    // (fields set on the command line keep their parsed values; unset
    // fields without a shadow entry stay -1 from the initializer.)

    if lflg {
        if !amroot && ruid != pw.uid {
            ctx.eprint(&format!("{}: Permission denied.\n", prog));
            let _ = ctx.flush();
            std::process::exit(E_NOPERM);
        }
        list_fields(&mut ctx, &f2, iflg);
        let _ = ctx.flush();
        std::process::exit(0);
    }

    // Write modes are not part of this port.
    ctx.eprint(&format!(
        "{}: aging changes are not supported by this build\n",
        prog
    ));
    let _ = ctx.flush();
    std::process::exit(E_NOPERM);
}

fn strtoday_pub(s: &str) -> i64 {
    strtoday(s)
}

/// strtoday(): days since epoch, or a negative sentinel on failure.
///
/// The parsed value is never observable through `chage -l` (any date
/// flag conflicts with -l), so this port only needs accept/reject
/// parity with get_date(): numeric input goes through getlong() exactly;
/// otherwise a token scan approximates gnulib getdate's vocabulary —
/// explicit dates, month/weekday names, and relative-time keywords.
/// Exotic getdate inputs the token scan does not recognise are the one
/// known divergence (real accepts, this reports "invalid date").
fn strtoday(s: &str) -> i64 {
    if s.is_empty() {
        return -1;
    }
    // numeric check: optional '-', spaces, then all digits (C scans to
    // NUL, so embedded/trailing spaces make it non-numeric)
    let t = s.strip_prefix('-').unwrap_or(s);
    let t = t.trim_start_matches(' ');
    let isnum = !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    if isnum {
        return getlong(s).unwrap_or(-2);
    }
    if getdate_like(s) {
        0
    } else {
        -2
    }
}

/// Accept/reject approximation of gnulib get_date().
fn getdate_like(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() {
        return false;
    }
    // explicit calendar dates (ISO, US, "24 Sep 72", "Sep 24, 1972")
    if parse_explicit_date(t).is_some() {
        return true;
    }
    // getdate accepts strings consisting solely of its separator
    // characters ('-', '+', whitespace) — they reduce to an empty
    // date. Mixed separator+digit forms diverge (documented).
    if t.bytes().all(|b| b == b'-' || b == b'+' || b == b' ') {
        return true;
    }
    // getdate tokenises on non-alphanumerics; a string is a date if it
    // contains at least one recognised token.
    let lower = t.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    if tokens.is_empty() {
        return false;
    }
    const MONTHS: [&str; 12] = [
        "january",
        "february",
        "march",
        "april",
        "may",
        "june",
        "july",
        "august",
        "september",
        "october",
        "november",
        "december",
    ];
    const WEEKDAYS: [&str; 7] = [
        "sunday",
        "monday",
        "tuesday",
        "wednesday",
        "thursday",
        "friday",
        "saturday",
    ];
    const KEYWORDS: [&str; 25] = [
        "today",
        "tomorrow",
        "yesterday",
        "now",
        "noon",
        "midnight",
        "next",
        "last",
        "am",
        "pm",
        "second",
        "seconds",
        "minute",
        "minutes",
        "hour",
        "hours",
        "day",
        "days",
        "week",
        "weeks",
        "month",
        "months",
        "year",
        "years",
        "fortnight",
    ];
    const ZONES: [&str; 20] = [
        "gmt", "utc", "est", "edt", "cst", "cdt", "mst", "mdt", "pst", "pdt", "ast", "adt", "nst",
        "ndt", "akst", "akdt", "hst", "hdt", "bst", "cet",
    ];
    tokens.iter().any(|w| {
        MONTHS.iter().any(|m| m.starts_with(w) && w.len() >= 3)
            || WEEKDAYS.iter().any(|d| d.starts_with(w) && w.len() >= 3)
            || KEYWORDS.contains(w)
            || ZONES.contains(w)
    })
}

fn year4(y: i64) -> i64 {
    if (0..=68).contains(&y) {
        2000 + y
    } else if (69..=99).contains(&y) {
        1900 + y
    } else {
        y
    }
}

/// Explicit-date subset of get_date(): ISO, US M/D/Y, "24 Sep 72",
/// "Sep 24, 1972" — returns Some(()) when the shape parses (value unused).
fn parse_explicit_date(s: &str) -> Option<()> {
    // strip an optional trailing HH:MM[:SS] time field
    let body = match s.rfind(char::is_whitespace) {
        Some(idx) => {
            let (head, tail) = s.split_at(idx);
            let tail = tail.trim_start();
            if tail.contains(':') && tail.bytes().all(|b| b.is_ascii_digit() || b == b':') {
                head.trim_end()
            } else {
                s
            }
        }
        None => s,
    };

    // Y-M-D (dash)
    let parts: Vec<&str> = body.split('-').collect();
    if parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return Some(());
    }
    // M/D/Y (slash)
    let parts: Vec<&str> = body.split('/').collect();
    if parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return Some(());
    }
    // D Mon Y / D-Mon-Y / DMonY
    if let Some((d, mon, y)) = parse_d_mon_y(body) {
        let _ = (d, mon, y);
        return Some(());
    }
    // Mon D, Y
    if let Some((mon, d, y)) = parse_mon_d_y(body) {
        let _ = (mon, d, y);
        return Some(());
    }
    None
}

fn parse_d_mon_y(s: &str) -> Option<(i64, i64, i64)> {
    let t = s.trim();
    let bytes = t.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return None;
    }
    let d: i64 = t[..i].parse().ok()?;
    let rest = t[i..].trim_start_matches(['-', ' ', ',']);
    let mut j = 0;
    while j < rest.len() && rest.as_bytes()[j].is_ascii_alphabetic() {
        j += 1;
    }
    if j == 0 {
        return None;
    }
    let mon = month_num(&rest[..j])?;
    let rest2 = rest[j..].trim_start_matches(['-', ' ', ',']);
    if rest2.is_empty() {
        return None;
    }
    let y: i64 = rest2.trim_end().parse().ok()?;
    Some((d, mon, year4(y)))
}

fn parse_mon_d_y(s: &str) -> Option<(i64, i64, i64)> {
    let t = s.trim();
    let mut j = 0;
    while j < t.len() && t.as_bytes()[j].is_ascii_alphabetic() {
        j += 1;
    }
    if j == 0 {
        return None;
    }
    let mon = month_num(&t[..j])?;
    let rest = t[j..].trim_start_matches([' ', ',', '-']);
    let mut k = 0;
    let rb = rest.as_bytes();
    while k < rb.len() && rb[k].is_ascii_digit() {
        k += 1;
    }
    if k == 0 {
        return None;
    }
    let d: i64 = rest[..k].parse().ok()?;
    let rest2 = rest[k..].trim_start_matches([' ', ',', '-']);
    if rest2.is_empty() {
        return None;
    }
    let y: i64 = rest2.trim_end().parse().ok()?;
    Some((mon, d, year4(y)))
}

fn month_num(name: &str) -> Option<i64> {
    const FULL: [&str; 12] = [
        "january",
        "february",
        "march",
        "april",
        "may",
        "june",
        "july",
        "august",
        "september",
        "october",
        "november",
        "december",
    ];
    let l = name.to_ascii_lowercase();
    for (i, full) in FULL.iter().enumerate() {
        let abbrev = &full[..3];
        if l == abbrev || (l == "sept" && i == 8) || (l.len() >= 3 && full.starts_with(&l)) {
            return Some(i as i64 + 1);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// list_fields() — chage.c aging report
// ---------------------------------------------------------------------------

fn print_date(ctx: &mut Ctx, date: i64, iso: bool) {
    // gmtime() + strftime("%Y-%m-%d" | "%b %d, %Y")
    use chrono::{TimeZone, Utc};
    match Utc.timestamp_opt(date, 0).single() {
        None => ctx.print(&format!("time_t: {}\n", date as u64)),
        Some(dt) => {
            let s = if iso {
                dt.format("%Y-%m-%d").to_string()
            } else {
                dt.format("%b %d, %Y").to_string()
            };
            ctx.print(&s);
            ctx.print("\n");
        }
    }
}

const LONG_MAX_OVER_SCALE: i64 = i64::MAX / SCALE;

fn list_fields(ctx: &mut Ctx, f: &Fields, iso: bool) {
    // `changed` is only assigned inside the first branch, exactly like the
    // C code — a huge positive lstchgdate (> LONG_MAX/SCALE) leaves it 0
    // for the expires/inactive computations.
    let mut changed: i64 = 0;

    // Last password change
    ctx.print("Last password change\t\t\t\t\t: ");
    if f.lstchgdate < 0 || f.lstchgdate > LONG_MAX_OVER_SCALE {
        ctx.print("never\n");
    } else if f.lstchgdate == 0 {
        ctx.print("password must be changed\n");
    } else {
        changed = f.lstchgdate * SCALE;
        print_date(ctx, changed, iso);
    }

    // Password expires
    ctx.print("Password expires\t\t\t\t\t: ");
    if f.lstchgdate == 0 {
        ctx.print("password must be changed\n");
    } else if f.lstchgdate < 0
        || f.maxdays >= 10000
        || f.maxdays < 0
        || (i64::MAX - changed) / SCALE < f.maxdays
    {
        ctx.print("never\n");
    } else {
        print_date(ctx, changed + f.maxdays * SCALE, iso);
    }

    // Password inactive
    ctx.print("Password inactive\t\t\t\t\t: ");
    if f.lstchgdate == 0 {
        ctx.print("password must be changed\n");
    } else if f.lstchgdate < 0
        || f.inactdays < 0
        || f.maxdays >= 10000
        || f.maxdays < 0
        || f.maxdays > i64::MAX - f.inactdays
        || (i64::MAX - changed) / SCALE < f.maxdays + f.inactdays
    {
        ctx.print("never\n");
    } else {
        print_date(ctx, changed + (f.maxdays + f.inactdays) * SCALE, iso);
    }

    // Account expires
    ctx.print("Account expires\t\t\t\t\t\t: ");
    if f.expdate < 0 || LONG_MAX_OVER_SCALE < f.expdate {
        ctx.print("never\n");
    } else {
        print_date(ctx, f.expdate * SCALE, iso);
    }

    ctx.print(&format!(
        "Minimum number of days between password change\t\t: {}\n",
        f.mindays
    ));
    ctx.print(&format!(
        "Maximum number of days between password change\t\t: {}\n",
        f.maxdays
    ));
    ctx.print(&format!(
        "Number of days of warning before password expires\t: {}\n",
        f.warndays
    ));
}
