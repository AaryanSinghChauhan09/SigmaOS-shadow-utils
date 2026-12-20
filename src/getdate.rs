//! Faithful port of gnulib getdate.y/getdate.c (the parser shadow's
//! strtoday() uses for non-numeric dates).  The LALR tables are
//! transcribed verbatim from the generated getdate.c so accept/reject
//! behavior and conflict resolution match the reference bit-for-bit.
//!
//! Time functions (localtime/mktime/gmtime) go through chrono; callers
//! pass `utc` when running inside a chroot (no /etc/localtime → glibc
//! falls back to UTC), matching strftime_chrooted().

use chrono::{Datelike, Local, TimeZone, Timelike, Utc};

const TM_YEAR_ORIGIN: i64 = 1900;
const DAY: i64 = 24 * 3600;

// Token kinds (yytokentype).
const YYEMPTY: i32 = -2;
const YYEOF: i32 = 0;
const YYERROR_TOK: i32 = 256;
const YYUNDEF: i32 = 257;
const T_AGO: i32 = 258;
const T_DAY: i32 = 259;
const T_DAY_UNIT: i32 = 260;
const T_DAYZONE: i32 = 261;
const T_DST: i32 = 262;
const T_HOUR_UNIT: i32 = 263;
const T_ID: i32 = 264;
const T_MERIDIAN: i32 = 265;
const T_MINUTE_UNIT: i32 = 266;
const T_MONTH: i32 = 267;
const T_MONTH_UNIT: i32 = 268;
const T_SEC_UNIT: i32 = 269;
const T_SNUMBER: i32 = 270;
const T_UNUMBER: i32 = 271;
const T_YEAR_UNIT: i32 = 272;
const T_ZONE: i32 = 273;

// Parser symbol numbers after YYTRANSLATE.
const SYM_ERROR: i32 = 1;
const SYM_EOF: i32 = 0;
const SYM_UNDEF: i32 = 2;
const NTOKENS: i32 = 22; // YYNTOKENS
const YYLAST: i32 = 50;
const YYFINAL: i32 = 2;
const YYPACT_NINF: i32 = -20;

const YYTRANSLATE: [i8; 274] = [
    0, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 20, 2, 2, 21, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 19, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
];

const YYPFACT: [i8; 61] = [
    -20, 0, -20, -19, -20, -20, -20, -20, -13, -20, -20, 30, 15, -20, 14, -20, //
    -20, -20, -20, -20, -20, 19, -20, -20, 4, -20, -20, -20, -20, -20, -20, -20, //
    -20, -20, -20, -20, -6, -20, -20, 16, -20, 17, 23, -20, -20, 24, -20, -20, //
    -20, 27, 28, -20, -20, -20, 29, -20, 32, -8, -20, -20, -20,
];

const YYDEFACT: [i8; 61] = [
    2, 0, 1, 18, 39, 16, 42, 45, 0, 36, 48, 0, 49, 33, 15, 3, //
    4, 5, 7, 6, 8, 30, 9, 19, 25, 38, 41, 44, 35, 47, 32, 20, //
    37, 40, 10, 43, 27, 34, 46, 0, 31, 0, 0, 17, 29, 0, 24, 28, //
    23, 50, 21, 26, 51, 12, 0, 11, 0, 50, 22, 14, 13,
];

const YYPGOTO: [i8; 11] = [-20, -20, -20, -20, -20, -20, -20, -20, -20, -20, -7];

const YYDEFGOTO: [i8; 11] = [0, 1, 15, 16, 17, 18, 19, 20, 21, 22, 55];

const YYTABLE: [i8; 51] = [
    2, 23, 52, 24, 3, 4, 5, 59, 6, 46, 47, 7, 8, 9, 10, 11, //
    12, 13, 14, 31, 32, 43, 44, 33, 45, 34, 35, 36, 37, 38, 39, 48, //
    40, 49, 41, 25, 42, 52, 26, 50, 51, 27, 53, 28, 29, 57, 54, 30, //
    58, 56, 60,
];

const YYCHECK: [i8; 51] = [
    0, 20, 10, 16, 4, 5, 6, 15, 8, 15, 16, 11, 12, 13, 14, 15, //
    16, 17, 18, 4, 5, 7, 3, 8, 20, 10, 11, 12, 13, 14, 15, 15, //
    17, 16, 19, 5, 21, 10, 8, 16, 16, 11, 15, 13, 14, 16, 19, 17, //
    16, 21, 57,
];

const YYR1: [i8; 52] = [
    0, 22, 23, 23, 24, 24, 24, 24, 24, 24, 25, 25, 25, 25, 25, 26, //
    26, 26, 27, 27, 27, 28, 28, 28, 28, 28, 28, 28, 28, 29, 29, 30, //
    30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, //
    30, 31, 32, 32,
];

const YYR2: [i8; 52] = [
    0, 2, 0, 2, 1, 1, 1, 1, 1, 1, 2, 4, 4, 6, 6, 1, //
    1, 2, 1, 2, 2, 3, 5, 3, 3, 2, 4, 2, 3, 2, 1, 2, //
    2, 1, 2, 2, 1, 2, 2, 1, 2, 2, 1, 2, 2, 1, 2, 2, //
    1, 1, 0, 1,
];

#[derive(Clone, Copy, PartialEq)]
enum Mer {
    Am = 0,
    Pm = 1,
    H24 = 2,
}

#[derive(Clone, Copy)]
enum Val {
    N(i32),
    M(Mer),
}

impl Val {
    fn num(self) -> i32 {
        match self {
            Val::N(n) => n,
            Val::M(_) => 0,
        }
    }
    fn mer(self) -> Mer {
        match self {
            Val::N(_) => Mer::H24,
            Val::M(m) => m,
        }
    }
}

struct TableEnt {
    name: &'static str,
    typ: i32,
    value: i32,
}

const MONTH_DAY_TABLE: &[TableEnt] = &[
    TableEnt {
        name: "january",
        typ: T_MONTH,
        value: 1,
    },
    TableEnt {
        name: "february",
        typ: T_MONTH,
        value: 2,
    },
    TableEnt {
        name: "march",
        typ: T_MONTH,
        value: 3,
    },
    TableEnt {
        name: "april",
        typ: T_MONTH,
        value: 4,
    },
    TableEnt {
        name: "may",
        typ: T_MONTH,
        value: 5,
    },
    TableEnt {
        name: "june",
        typ: T_MONTH,
        value: 6,
    },
    TableEnt {
        name: "july",
        typ: T_MONTH,
        value: 7,
    },
    TableEnt {
        name: "august",
        typ: T_MONTH,
        value: 8,
    },
    TableEnt {
        name: "september",
        typ: T_MONTH,
        value: 9,
    },
    TableEnt {
        name: "sept",
        typ: T_MONTH,
        value: 9,
    },
    TableEnt {
        name: "october",
        typ: T_MONTH,
        value: 10,
    },
    TableEnt {
        name: "november",
        typ: T_MONTH,
        value: 11,
    },
    TableEnt {
        name: "december",
        typ: T_MONTH,
        value: 12,
    },
    TableEnt {
        name: "sunday",
        typ: T_DAY,
        value: 0,
    },
    TableEnt {
        name: "monday",
        typ: T_DAY,
        value: 1,
    },
    TableEnt {
        name: "tuesday",
        typ: T_DAY,
        value: 2,
    },
    TableEnt {
        name: "tues",
        typ: T_DAY,
        value: 2,
    },
    TableEnt {
        name: "wednesday",
        typ: T_DAY,
        value: 3,
    },
    TableEnt {
        name: "wednes",
        typ: T_DAY,
        value: 3,
    },
    TableEnt {
        name: "thursday",
        typ: T_DAY,
        value: 4,
    },
    TableEnt {
        name: "thur",
        typ: T_DAY,
        value: 4,
    },
    TableEnt {
        name: "thurs",
        typ: T_DAY,
        value: 4,
    },
    TableEnt {
        name: "friday",
        typ: T_DAY,
        value: 5,
    },
    TableEnt {
        name: "saturday",
        typ: T_DAY,
        value: 6,
    },
];

const UNITS_TABLE: &[TableEnt] = &[
    TableEnt {
        name: "year",
        typ: T_YEAR_UNIT,
        value: 1,
    },
    TableEnt {
        name: "month",
        typ: T_MONTH_UNIT,
        value: 1,
    },
    TableEnt {
        name: "fortnight",
        typ: T_DAY_UNIT,
        value: 14,
    },
    TableEnt {
        name: "week",
        typ: T_DAY_UNIT,
        value: 7,
    },
    TableEnt {
        name: "day",
        typ: T_DAY_UNIT,
        value: 1,
    },
    TableEnt {
        name: "hour",
        typ: T_HOUR_UNIT,
        value: 1,
    },
    TableEnt {
        name: "minute",
        typ: T_MINUTE_UNIT,
        value: 1,
    },
    TableEnt {
        name: "min",
        typ: T_MINUTE_UNIT,
        value: 1,
    },
    TableEnt {
        name: "second",
        typ: T_SEC_UNIT,
        value: 1,
    },
    TableEnt {
        name: "sec",
        typ: T_SEC_UNIT,
        value: 1,
    },
];

const OTHER_TABLE: &[TableEnt] = &[
    TableEnt {
        name: "tomorrow",
        typ: T_MINUTE_UNIT,
        value: 24 * 60,
    },
    TableEnt {
        name: "yesterday",
        typ: T_MINUTE_UNIT,
        value: -(24 * 60),
    },
    TableEnt {
        name: "today",
        typ: T_MINUTE_UNIT,
        value: 0,
    },
    TableEnt {
        name: "now",
        typ: T_MINUTE_UNIT,
        value: 0,
    },
    TableEnt {
        name: "last",
        typ: T_UNUMBER,
        value: -1,
    },
    TableEnt {
        name: "this",
        typ: T_MINUTE_UNIT,
        value: 0,
    },
    TableEnt {
        name: "next",
        typ: T_UNUMBER,
        value: 2,
    },
    TableEnt {
        name: "first",
        typ: T_UNUMBER,
        value: 1,
    },
    TableEnt {
        name: "third",
        typ: T_UNUMBER,
        value: 3,
    },
    TableEnt {
        name: "fourth",
        typ: T_UNUMBER,
        value: 4,
    },
    TableEnt {
        name: "fifth",
        typ: T_UNUMBER,
        value: 5,
    },
    TableEnt {
        name: "sixth",
        typ: T_UNUMBER,
        value: 6,
    },
    TableEnt {
        name: "seventh",
        typ: T_UNUMBER,
        value: 7,
    },
    TableEnt {
        name: "eighth",
        typ: T_UNUMBER,
        value: 8,
    },
    TableEnt {
        name: "ninth",
        typ: T_UNUMBER,
        value: 9,
    },
    TableEnt {
        name: "tenth",
        typ: T_UNUMBER,
        value: 10,
    },
    TableEnt {
        name: "eleventh",
        typ: T_UNUMBER,
        value: 11,
    },
    TableEnt {
        name: "twelfth",
        typ: T_UNUMBER,
        value: 12,
    },
    TableEnt {
        name: "ago",
        typ: T_AGO,
        value: 1,
    },
];

const fn hour(x: i32) -> i32 {
    x * 60
}

const TIMEZONE_TABLE: &[TableEnt] = &[
    TableEnt {
        name: "gmt",
        typ: T_ZONE,
        value: hour(0),
    },
    TableEnt {
        name: "ut",
        typ: T_ZONE,
        value: hour(0),
    },
    TableEnt {
        name: "utc",
        typ: T_ZONE,
        value: hour(0),
    },
    TableEnt {
        name: "wet",
        typ: T_ZONE,
        value: hour(0),
    },
    TableEnt {
        name: "bst",
        typ: T_DAYZONE,
        value: hour(0),
    },
    TableEnt {
        name: "wat",
        typ: T_ZONE,
        value: hour(1),
    },
    TableEnt {
        name: "at",
        typ: T_ZONE,
        value: hour(2),
    },
    TableEnt {
        name: "ast",
        typ: T_ZONE,
        value: hour(4),
    },
    TableEnt {
        name: "adt",
        typ: T_DAYZONE,
        value: hour(4),
    },
    TableEnt {
        name: "est",
        typ: T_ZONE,
        value: hour(5),
    },
    TableEnt {
        name: "edt",
        typ: T_DAYZONE,
        value: hour(5),
    },
    TableEnt {
        name: "cst",
        typ: T_ZONE,
        value: hour(6),
    },
    TableEnt {
        name: "cdt",
        typ: T_DAYZONE,
        value: hour(6),
    },
    TableEnt {
        name: "mst",
        typ: T_ZONE,
        value: hour(7),
    },
    TableEnt {
        name: "mdt",
        typ: T_DAYZONE,
        value: hour(7),
    },
    TableEnt {
        name: "pst",
        typ: T_ZONE,
        value: hour(8),
    },
    TableEnt {
        name: "pdt",
        typ: T_DAYZONE,
        value: hour(8),
    },
    TableEnt {
        name: "yst",
        typ: T_ZONE,
        value: hour(9),
    },
    TableEnt {
        name: "ydt",
        typ: T_DAYZONE,
        value: hour(9),
    },
    TableEnt {
        name: "hst",
        typ: T_ZONE,
        value: hour(10),
    },
    TableEnt {
        name: "hdt",
        typ: T_DAYZONE,
        value: hour(10),
    },
    TableEnt {
        name: "cat",
        typ: T_ZONE,
        value: hour(10),
    },
    TableEnt {
        name: "ahst",
        typ: T_ZONE,
        value: hour(10),
    },
    TableEnt {
        name: "nt",
        typ: T_ZONE,
        value: hour(11),
    },
    TableEnt {
        name: "idlw",
        typ: T_ZONE,
        value: hour(12),
    },
    TableEnt {
        name: "cet",
        typ: T_ZONE,
        value: -hour(1),
    },
    TableEnt {
        name: "met",
        typ: T_ZONE,
        value: -hour(1),
    },
    TableEnt {
        name: "mewt",
        typ: T_ZONE,
        value: -hour(1),
    },
    TableEnt {
        name: "mest",
        typ: T_DAYZONE,
        value: -hour(1),
    },
    TableEnt {
        name: "mesz",
        typ: T_DAYZONE,
        value: -hour(1),
    },
    TableEnt {
        name: "swt",
        typ: T_ZONE,
        value: -hour(1),
    },
    TableEnt {
        name: "sst",
        typ: T_DAYZONE,
        value: -hour(1),
    },
    TableEnt {
        name: "fwt",
        typ: T_ZONE,
        value: -hour(1),
    },
    TableEnt {
        name: "fst",
        typ: T_DAYZONE,
        value: -hour(1),
    },
    TableEnt {
        name: "eet",
        typ: T_ZONE,
        value: -hour(2),
    },
    TableEnt {
        name: "bt",
        typ: T_ZONE,
        value: -hour(3),
    },
    TableEnt {
        name: "zp4",
        typ: T_ZONE,
        value: -hour(4),
    },
    TableEnt {
        name: "zp5",
        typ: T_ZONE,
        value: -hour(5),
    },
    TableEnt {
        name: "zp6",
        typ: T_ZONE,
        value: -hour(6),
    },
    TableEnt {
        name: "wast",
        typ: T_ZONE,
        value: -hour(7),
    },
    TableEnt {
        name: "wadt",
        typ: T_DAYZONE,
        value: -hour(7),
    },
    TableEnt {
        name: "cct",
        typ: T_ZONE,
        value: -hour(8),
    },
    TableEnt {
        name: "jst",
        typ: T_ZONE,
        value: -hour(9),
    },
    TableEnt {
        name: "east",
        typ: T_ZONE,
        value: -hour(10),
    },
    TableEnt {
        name: "eadt",
        typ: T_DAYZONE,
        value: -hour(10),
    },
    TableEnt {
        name: "gst",
        typ: T_ZONE,
        value: -hour(10),
    },
    TableEnt {
        name: "nzt",
        typ: T_ZONE,
        value: -hour(12),
    },
    TableEnt {
        name: "nzst",
        typ: T_ZONE,
        value: -hour(12),
    },
    TableEnt {
        name: "nzdt",
        typ: T_DAYZONE,
        value: -hour(12),
    },
    TableEnt {
        name: "idle",
        typ: T_ZONE,
        value: -hour(12),
    },
];

const MILITARY_TABLE: &[TableEnt] = &[
    TableEnt {
        name: "a",
        typ: T_ZONE,
        value: hour(1),
    },
    TableEnt {
        name: "b",
        typ: T_ZONE,
        value: hour(2),
    },
    TableEnt {
        name: "c",
        typ: T_ZONE,
        value: hour(3),
    },
    TableEnt {
        name: "d",
        typ: T_ZONE,
        value: hour(4),
    },
    TableEnt {
        name: "e",
        typ: T_ZONE,
        value: hour(5),
    },
    TableEnt {
        name: "f",
        typ: T_ZONE,
        value: hour(6),
    },
    TableEnt {
        name: "g",
        typ: T_ZONE,
        value: hour(7),
    },
    TableEnt {
        name: "h",
        typ: T_ZONE,
        value: hour(8),
    },
    TableEnt {
        name: "i",
        typ: T_ZONE,
        value: hour(9),
    },
    TableEnt {
        name: "k",
        typ: T_ZONE,
        value: hour(10),
    },
    TableEnt {
        name: "l",
        typ: T_ZONE,
        value: hour(11),
    },
    TableEnt {
        name: "m",
        typ: T_ZONE,
        value: hour(12),
    },
    TableEnt {
        name: "n",
        typ: T_ZONE,
        value: hour(-1),
    },
    TableEnt {
        name: "o",
        typ: T_ZONE,
        value: hour(-2),
    },
    TableEnt {
        name: "p",
        typ: T_ZONE,
        value: hour(-3),
    },
    TableEnt {
        name: "q",
        typ: T_ZONE,
        value: hour(-4),
    },
    TableEnt {
        name: "r",
        typ: T_ZONE,
        value: hour(-5),
    },
    TableEnt {
        name: "s",
        typ: T_ZONE,
        value: hour(-6),
    },
    TableEnt {
        name: "t",
        typ: T_ZONE,
        value: hour(-7),
    },
    TableEnt {
        name: "u",
        typ: T_ZONE,
        value: hour(-8),
    },
    TableEnt {
        name: "v",
        typ: T_ZONE,
        value: hour(-9),
    },
    TableEnt {
        name: "w",
        typ: T_ZONE,
        value: hour(-10),
    },
    TableEnt {
        name: "x",
        typ: T_ZONE,
        value: hour(-11),
    },
    TableEnt {
        name: "y",
        typ: T_ZONE,
        value: hour(-12),
    },
    TableEnt {
        name: "z",
        typ: T_ZONE,
        value: hour(0),
    },
];

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}
fn is_digit(c: u8) -> bool {
    c.is_ascii_digit()
}
fn is_alpha(c: u8) -> bool {
    c.is_ascii_alphabetic()
}

struct GdParser {
    input: Vec<u8>,
    pos: usize,
    // semantic globals (yy* variables)
    day_ordinal: i32,
    day_number: i32,
    have_date: i32,
    have_day: i32,
    have_rel: i32,
    have_time: i32,
    have_zone: i32,
    timezone: i32,
    day: i32,
    hour: i32,
    minutes: i32,
    month: i32,
    seconds: i32,
    year: i32,
    meridian: Mer,
    rel_day: i32,
    rel_hour: i32,
    rel_minutes: i32,
    rel_month: i32,
    rel_seconds: i32,
    rel_year: i32,
}

impl GdParser {
    fn translate(tok: i32) -> i32 {
        if (0..=273).contains(&tok) {
            YYTRANSLATE[tok as usize] as i32
        } else {
            SYM_UNDEF
        }
    }

    fn lookup_word(&self, buff_in: &[u8]) -> (i32, Val) {
        let mut buff: Vec<u8> = buff_in
            .iter()
            .map(|&c| if c.is_ascii_uppercase() { c + 32 } else { c })
            .collect();
        let bs = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let word = bs(&buff);
        if word == "am" || word == "a.m." {
            return (T_MERIDIAN, Val::M(Mer::Am));
        }
        if word == "pm" || word == "p.m." {
            return (T_MERIDIAN, Val::M(Mer::Pm));
        }

        let abbrev = if buff.len() == 3 {
            true
        } else if buff.len() == 4 && buff[3] == b'.' {
            buff.truncate(3);
            true
        } else {
            false
        };
        let word = bs(&buff);

        for tp in MONTH_DAY_TABLE {
            if abbrev {
                // strncmp(buff, tp->name, 3) == 0; buff is exactly 3 here
                if buff[..3] == tp.name.as_bytes()[..3] {
                    return (tp.typ, Val::N(tp.value));
                }
            } else if word == tp.name {
                return (tp.typ, Val::N(tp.value));
            }
        }

        for tp in TIMEZONE_TABLE {
            if word == tp.name {
                return (tp.typ, Val::N(tp.value));
            }
        }

        if word == "dst" {
            return (T_DST, Val::N(0));
        }

        for tp in UNITS_TABLE {
            if word == tp.name {
                return (tp.typ, Val::N(tp.value));
            }
        }

        // Strip off any plural and try the units table again.
        if let Some(&last) = buff.last() {
            if last == b's' {
                let mut b2 = buff.clone();
                b2.pop();
                let w2 = bs(&b2);
                for tp in UNITS_TABLE {
                    if w2 == tp.name {
                        return (tp.typ, Val::N(tp.value));
                    }
                }
            }
        }

        for tp in OTHER_TABLE {
            if word == tp.name {
                return (tp.typ, Val::N(tp.value));
            }
        }

        // Military timezones.
        if buff.len() == 1 && is_alpha(buff[0]) {
            for tp in MILITARY_TABLE {
                if word == tp.name {
                    return (tp.typ, Val::N(tp.value));
                }
            }
        }

        // Drop out any periods and try the timezone table again.
        let filtered: Vec<u8> = buff.iter().copied().filter(|&c| c != b'.').collect();
        if filtered.len() != buff.len() {
            let w3 = bs(&filtered);
            for tp in TIMEZONE_TABLE {
                if w3 == tp.name {
                    return (tp.typ, Val::N(tp.value));
                }
            }
        }

        (T_ID, Val::N(0))
    }

    fn yylex(&mut self) -> (i32, Val) {
        loop {
            while self.pos < self.input.len() && is_space(self.input[self.pos]) {
                self.pos += 1;
            }
            if self.pos >= self.input.len() {
                return (YYEOF, Val::N(0));
            }
            let c = self.input[self.pos];
            if is_digit(c) || c == b'-' || c == b'+' {
                let mut sign = 0i32;
                if c == b'-' || c == b'+' {
                    sign = if c == b'-' { -1 } else { 1 };
                    self.pos += 1;
                    if self.pos >= self.input.len() || !is_digit(self.input[self.pos]) {
                        continue; // skip the sign; reprocess current char
                    }
                }
                let mut num: i32 = 0;
                while self.pos < self.input.len() && is_digit(self.input[self.pos]) {
                    num = num
                        .wrapping_mul(10)
                        .wrapping_add((self.input[self.pos] - b'0') as i32);
                    self.pos += 1;
                }
                if sign < 0 {
                    num = num.wrapping_neg();
                }
                return (if sign != 0 { T_SNUMBER } else { T_UNUMBER }, Val::N(num));
            }
            if is_alpha(c) {
                let mut buff: Vec<u8> = Vec::new();
                while self.pos < self.input.len() {
                    let ch = self.input[self.pos];
                    self.pos += 1;
                    if is_alpha(ch) || ch == b'.' {
                        if buff.len() < 19 {
                            buff.push(ch);
                        }
                    } else {
                        self.pos -= 1;
                        break;
                    }
                }
                return self.lookup_word(&buff);
            }
            if c != b'(' {
                self.pos += 1;
                return (c as i32, Val::N(0));
            }
            // Skip a parenthesized comment.
            let mut count = 0i32;
            loop {
                if self.pos >= self.input.len() {
                    return (YYEOF, Val::N(0));
                }
                let ch = self.input[self.pos];
                self.pos += 1;
                if ch == 0 {
                    return (YYEOF, Val::N(0));
                }
                if ch == b'(' {
                    count += 1;
                } else if ch == b')' {
                    count -= 1;
                }
                if count <= 0 {
                    break;
                }
            }
        }
    }

    /// Run one reduction.  `vs` holds the RHS values on top (vs[len-yylen..]).
    /// Returns the semantic value pushed for the LHS (only o_merid's is
    /// ever consumed; other rules' values are unread, matching C where
    /// $$ defaults to $1 — returning N(0) is unobservable).
    fn reduce(&mut self, rule: usize, vs: &[Val]) -> Val {
        let yylen = YYR2[rule] as usize;
        let base = vs.len() - yylen;
        let at = |i: usize| -> Val {
            if yylen == 0 {
                Val::N(0)
            } else {
                vs[base + i]
            }
        };
        match rule {
            4 => self.have_time += 1,
            5 => self.have_zone += 1,
            6 => self.have_date += 1,
            7 => self.have_day += 1,
            8 => self.have_rel += 1,
            10 => {
                self.hour = at(0).num();
                self.minutes = 0;
                self.seconds = 0;
                self.meridian = at(1).mer();
            }
            11 => {
                self.hour = at(0).num();
                self.minutes = at(2).num();
                self.seconds = 0;
                self.meridian = at(3).mer();
            }
            12 => {
                self.hour = at(0).num();
                self.minutes = at(2).num();
                self.meridian = Mer::H24;
                self.have_zone += 1;
                let n = at(3).num();
                self.timezone = if n < 0 {
                    -n % 100 + (-n / 100) * 60
                } else {
                    -(n % 100 + (n / 100) * 60)
                };
            }
            13 => {
                self.hour = at(0).num();
                self.minutes = at(2).num();
                self.seconds = at(4).num();
                self.meridian = at(5).mer();
            }
            14 => {
                self.hour = at(0).num();
                self.minutes = at(2).num();
                self.seconds = at(4).num();
                self.meridian = Mer::H24;
                self.have_zone += 1;
                let n = at(5).num();
                self.timezone = if n < 0 {
                    -n % 100 + (-n / 100) * 60
                } else {
                    -(n % 100 + (n / 100) * 60)
                };
            }
            15 => self.timezone = at(0).num(),
            16 | 17 => self.timezone = at(0).num() - 60,
            18 | 19 => {
                self.day_ordinal = 1;
                self.day_number = at(0).num();
            }
            20 => {
                self.day_ordinal = at(0).num();
                self.day_number = at(1).num();
            }
            21 => {
                self.month = at(0).num();
                self.day = at(2).num();
            }
            22 => {
                if at(0).num() >= 1000 {
                    self.year = at(0).num();
                    self.month = at(2).num();
                    self.day = at(4).num();
                } else {
                    self.month = at(0).num();
                    self.day = at(2).num();
                    self.year = at(4).num();
                }
            }
            23 => {
                self.year = at(0).num();
                self.month = -at(1).num();
                self.day = -at(2).num();
            }
            24 => {
                self.day = at(0).num();
                self.month = at(1).num();
                self.year = -at(2).num();
            }
            25 => {
                self.month = at(0).num();
                self.day = at(1).num();
            }
            26 => {
                self.month = at(0).num();
                self.day = at(1).num();
                self.year = at(3).num();
            }
            27 => {
                self.month = at(1).num();
                self.day = at(0).num();
            }
            28 => {
                self.month = at(1).num();
                self.day = at(0).num();
                self.year = at(2).num();
            }
            29 => {
                self.rel_seconds = -self.rel_seconds;
                self.rel_minutes = -self.rel_minutes;
                self.rel_hour = -self.rel_hour;
                self.rel_day = -self.rel_day;
                self.rel_month = -self.rel_month;
                self.rel_year = -self.rel_year;
            }
            31 | 32 => {
                self.rel_year = self
                    .rel_year
                    .wrapping_add(at(0).num().wrapping_mul(at(1).num()))
            }
            33 => self.rel_year += 1,
            34 | 35 => {
                self.rel_month = self
                    .rel_month
                    .wrapping_add(at(0).num().wrapping_mul(at(1).num()))
            }
            36 => self.rel_month += 1,
            37 | 38 => {
                self.rel_day = self
                    .rel_day
                    .wrapping_add(at(0).num().wrapping_mul(at(1).num()))
            }
            39 => self.rel_day += 1,
            40 | 41 => {
                self.rel_hour = self
                    .rel_hour
                    .wrapping_add(at(0).num().wrapping_mul(at(1).num()))
            }
            42 => self.rel_hour += 1,
            43 | 44 => {
                self.rel_minutes = self
                    .rel_minutes
                    .wrapping_add(at(0).num().wrapping_mul(at(1).num()))
            }
            45 => self.rel_minutes += 1,
            46 | 47 => {
                self.rel_seconds = self
                    .rel_seconds
                    .wrapping_add(at(0).num().wrapping_mul(at(1).num()))
            }
            48 => self.rel_seconds += 1,
            49 => {
                let n = at(0).num();
                if self.have_time != 0 && self.have_date != 0 && self.have_rel == 0 {
                    self.year = n;
                } else if n > 10000 {
                    self.have_date += 1;
                    self.day = n % 100;
                    self.month = (n / 100) % 100;
                    self.year = n / 10000;
                } else {
                    self.have_time += 1;
                    if n < 100 {
                        self.hour = n;
                        self.minutes = 0;
                    } else {
                        self.hour = n / 100;
                        self.minutes = n % 100;
                    }
                    self.seconds = 0;
                    self.meridian = Mer::H24;
                }
            }
            50 => return Val::M(Mer::H24), // o_merid: empty
            51 => return at(0),            // o_merid: tMERIDIAN
            _ => {}
        }
        Val::N(0)
    }

    /// Port of yyparse().  Returns true on accept (yyresult == 0).
    #[allow(clippy::manual_range_contains)]
    fn yyparse(&mut self) -> bool {
        let mut ss: Vec<i32> = vec![0]; // state stack; ss.len() == vs.len()+1
        let mut vs: Vec<Val> = Vec::new();
        let mut yychar: i32 = YYEMPTY;
        let mut yylval = Val::N(0);
        let mut yyerrstatus = 0i32;
        let mut yystate: i32 = 0;

        macro_rules! enter_state {
            ($s:expr) => {{
                yystate = $s;
                ss.push(yystate);
                if yystate == YYFINAL {
                    return true; // YYACCEPT
                }
            }};
        }

        macro_rules! do_reduce {
            ($rule:expr) => {{
                let rule = $rule;
                let yylen = YYR2[rule] as usize;
                let newval = self.reduce(rule, &vs);
                for _ in 0..yylen {
                    vs.pop();
                    ss.pop();
                }
                vs.push(newval);
                let yylhs = (YYR1[rule] as i32 - NTOKENS) as usize;
                let top = *ss.last().unwrap();
                let yyi = YYPGOTO[yylhs] as i32 + top;
                let ns = if yyi >= 0 && yyi <= YYLAST && YYCHECK[yyi as usize] as i32 == top {
                    YYTABLE[yyi as usize] as i32
                } else {
                    YYDEFGOTO[yylhs] as i32
                };
                enter_state!(ns);
            }};
        }

        macro_rules! yyerrlab1 {
            () => {{
                yyerrstatus = 3;
                let mut yn: i32;
                loop {
                    yn = YYPFACT[yystate as usize] as i32;
                    if yn != YYPACT_NINF {
                        yn += SYM_ERROR;
                        if yn >= 0 && yn <= YYLAST && YYCHECK[yn as usize] as i32 == SYM_ERROR {
                            yn = YYTABLE[yn as usize] as i32;
                            if yn > 0 {
                                break;
                            }
                        }
                    }
                    if ss.len() == 1 {
                        return false; // YYABORT
                    }
                    vs.pop();
                    ss.pop();
                    yystate = *ss.last().unwrap();
                }
                vs.push(Val::N(0));
                enter_state!(yn);
            }};
        }

        loop {
            // yybackup: decide action
            let mut yyn = YYPFACT[yystate as usize] as i32;
            if yyn == YYPACT_NINF {
                // yydefault
                yyn = YYDEFACT[yystate as usize] as i32;
                if yyn == 0 {
                    // yyerrlab
                    if yyerrstatus == 3 {
                        if yychar <= YYEOF {
                            if yychar == YYEOF {
                                return false; // YYABORT
                            }
                        } else {
                            yychar = YYEMPTY;
                        }
                    }
                    yyerrlab1!();
                    continue;
                }
                do_reduce!(yyn as usize);
                continue;
            }

            // read lookahead
            if yychar == YYEMPTY {
                let (t, v) = self.yylex();
                yychar = t;
                yylval = v;
            }
            let token_sym;
            if yychar <= YYEOF {
                yychar = YYEOF;
                token_sym = SYM_EOF;
            } else if yychar == YYERROR_TOK {
                yychar = YYUNDEF;
                yyerrlab1!();
                continue;
            } else {
                token_sym = Self::translate(yychar);
            }

            yyn += token_sym;
            if yyn < 0 || yyn > YYLAST || YYCHECK[yyn as usize] as i32 != token_sym {
                // yydefault
                yyn = YYDEFACT[yystate as usize] as i32;
                if yyn == 0 {
                    if yyerrstatus == 3 {
                        if yychar <= YYEOF {
                            if yychar == YYEOF {
                                return false;
                            }
                        } else {
                            yychar = YYEMPTY;
                        }
                    }
                    yyerrlab1!();
                    continue;
                }
                do_reduce!(yyn as usize);
                continue;
            }
            yyn = YYTABLE[yyn as usize] as i32;
            if yyn <= 0 {
                if yyn == 0 {
                    return false; // unreachable: no zero entries in yytable
                }
                do_reduce!((-yyn) as usize);
                continue;
            }

            // shift
            if yyerrstatus != 0 {
                yyerrstatus -= 1;
            }
            yystate = yyn;
            vs.push(yylval);
            yychar = YYEMPTY;
            enter_state!(yystate);
        }
    }
}

// ---- broken-down time helpers (chrono-backed) ----

#[derive(Clone, Copy)]
struct Tm {
    year: i64, // full year
    mon: i64,  // 0-11 (may be out of range pre-mktime)
    mday: i64,
    hour: i64,
    min: i64,
    sec: i64,
    yday: i64, // 0-based
    wday: i64, // 0=Sunday
}

fn local_tm(ts: i64, utc: bool) -> Option<Tm> {
    if utc {
        let d = Utc.timestamp_opt(ts, 0).single()?;
        Some(Tm {
            year: d.year() as i64,
            mon: d.month() as i64 - 1,
            mday: d.day() as i64,
            hour: d.hour() as i64,
            min: d.minute() as i64,
            sec: d.second() as i64,
            yday: d.ordinal() as i64 - 1,
            wday: d.weekday().num_days_from_sunday() as i64,
        })
    } else {
        let d = Local.timestamp_opt(ts, 0).single()?;
        Some(Tm {
            year: d.year() as i64,
            mon: d.month() as i64 - 1,
            mday: d.day() as i64,
            hour: d.hour() as i64,
            min: d.minute() as i64,
            sec: d.second() as i64,
            yday: d.ordinal() as i64 - 1,
            wday: d.weekday().num_days_from_sunday() as i64,
        })
    }
}

fn gmtime_tm(ts: i64) -> Option<Tm> {
    local_tm(ts, true)
}

/// days_from_civil (Howard Hinnant), proleptic Gregorian.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// mktime(3): normalize possibly-out-of-range broken-down fields, then
/// interpret as local wall time.  Returns (time_t, normalized local tm);
/// (-1, tm) mirrors mktime's failure return.
fn mktime_tm(f: &Tm, utc: bool) -> (i64, Tm) {
    // f.mon is 0-based; normalize month overflow.
    let total = f.year * 12 + f.mon;
    let y = total.div_euclid(12);
    let m0 = total.rem_euclid(12); // 0-based
    let days = days_from_civil(y, m0 + 1, 1) + (f.mday - 1);
    let secs = days * 86400 + f.hour * 3600 + f.min * 60 + f.sec;
    let naive = match chrono::DateTime::from_timestamp(secs, 0) {
        Some(d) => d.naive_utc(),
        None => return (-1, *f),
    };
    let ts = if utc {
        secs
    } else {
        match Local.from_local_datetime(&naive) {
            chrono::LocalResult::Single(t) => t.timestamp(),
            chrono::LocalResult::Ambiguous(a, b) => a.timestamp().min(b.timestamp()),
            chrono::LocalResult::None => {
                // Spring-forward gap: approximate with the offset in
                // effect just after the gap.
                match Local.from_local_datetime(&(naive + chrono::Duration::hours(1))) {
                    chrono::LocalResult::Single(t) => t.timestamp() - 3600,
                    _ => secs,
                }
            }
        }
    };
    match local_tm(ts, utc) {
        Some(back) => (ts, back),
        None => (-1, *f),
    }
}

/// difftm(): seconds between two broken-down times.
fn difftm(a: &Tm, b: &Tm) -> i64 {
    let ay = a.year - 1; // tm_year + (TM_YEAR_ORIGIN - 1)
    let by = b.year - 1;
    let days = (a.yday - b.yday) + ((ay >> 2) - (by >> 2)) - (ay / 100 - by / 100)
        + (((ay / 100) >> 2) - ((by / 100) >> 2))
        + (ay - by) * 365;
    60 * (60 * (24 * days + (a.hour - b.hour)) + (a.min - b.min)) + (a.sec - b.sec)
}

fn to_hour(hours: i64, mer: Mer) -> i64 {
    match mer {
        Mer::H24 => {
            if !(0..=23).contains(&hours) {
                -1
            } else {
                hours
            }
        }
        Mer::Am => {
            if !(1..=12).contains(&hours) {
                -1
            } else if hours == 12 {
                0
            } else {
                hours
            }
        }
        Mer::Pm => {
            if !(1..=12).contains(&hours) {
                -1
            } else if hours == 12 {
                12
            } else {
                hours + 12
            }
        }
    }
}

fn to_year(year: i64) -> i64 {
    let mut y = if year < 0 { -year } else { year };
    if y < 69 {
        y += 2000;
    } else if y < 100 {
        y += 1900;
    }
    y
}

/// get_date(p, now): seconds since epoch, or None on failure.
/// `utc` selects the zone for localtime/mktime (true inside a chroot).
pub fn get_date(p: &str, now: Option<i64>, utc: bool) -> Option<i64> {
    let start = now.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    });
    let tmp = local_tm(start, utc)?;

    let mut gp = GdParser {
        input: p.as_bytes().to_vec(),
        pos: 0,
        day_ordinal: 0,
        day_number: 0,
        have_date: 0,
        have_day: 0,
        have_rel: 0,
        have_time: 0,
        have_zone: 0,
        timezone: 0,
        day: tmp.mday as i32,
        hour: tmp.hour as i32,
        minutes: tmp.min as i32,
        month: (tmp.mon + 1) as i32,
        seconds: tmp.sec as i32,
        year: tmp.year as i32,
        meridian: Mer::H24,
        rel_day: 0,
        rel_hour: 0,
        rel_minutes: 0,
        rel_month: 0,
        rel_seconds: 0,
        rel_year: 0,
    };

    if !gp.yyparse() || gp.have_time > 1 || gp.have_zone > 1 || gp.have_date > 1 || gp.have_day > 1
    {
        return None;
    }

    // tm.tm_year is years-since-1900 in C; Tm.year is the full year.
    let tm0 = Tm {
        year: to_year(gp.year as i64) + gp.rel_year as i64,
        mon: (gp.month - 1) as i64 + gp.rel_month as i64,
        mday: gp.day as i64 + gp.rel_day as i64,
        hour: 0,
        min: 0,
        sec: 0,
        yday: 0,
        wday: 0,
    };
    let mut tm = tm0;

    if gp.have_time != 0 || (gp.have_rel != 0 && gp.have_date == 0 && gp.have_day == 0) {
        let h = to_hour(gp.hour as i64, gp.meridian);
        if h < 0 {
            return None;
        }
        tm.hour = h;
        tm.min = gp.minutes as i64;
        tm.sec = gp.seconds as i64;
    }
    tm.hour += gp.rel_hour as i64;
    tm.min += gp.rel_minutes as i64;
    tm.sec += gp.rel_seconds as i64;

    let (mut start_ts, mut tm_norm) = mktime_tm(&tm, utc);
    if start_ts == -1 {
        if gp.have_zone != 0 {
            tm = tm0;
            if tm.year - TM_YEAR_ORIGIN <= 1970 - TM_YEAR_ORIGIN {
                // tm.tm_year <= EPOCH - TM_YEAR_ORIGIN  (tm_year is
                // years-since-1900; our Tm.year is full → compare full
                // years: tm_year <= 70 ⟺ full <= 1970)
                tm.mday += 1;
                gp.timezone -= 24 * 60;
            } else {
                tm.mday -= 1;
                gp.timezone += 24 * 60;
            }
            let r = mktime_tm(&tm, utc);
            start_ts = r.0;
            tm_norm = r.1;
        }
        if start_ts == -1 {
            return None; // get_date returns -1 → strtoday maps to -2
        }
    }

    if gp.have_day != 0 && gp.have_date == 0 {
        let wday = tm_norm.wday;
        let ord = gp.day_ordinal as i64;
        let delta = (gp.day_number as i64 - wday + 7) % 7 + 7 * (ord - i64::from(ord > 0));
        let mut tm2 = tm_norm;
        tm2.mday += delta;
        let r = mktime_tm(&tm2, utc);
        if r.0 == -1 {
            return None;
        }
        start_ts = r.0;
        tm_norm = r.1;
    }

    if gp.have_zone != 0 {
        let g = gmtime_tm(start_ts)?;
        let delta = gp.timezone as i64 * 60 + difftm(&tm_norm, &g);
        let sum = start_ts.wrapping_add(delta);
        if (sum < start_ts) != (delta < 0) {
            return None; // time_t overflow
        }
        start_ts = sum;
    }

    Some(start_ts)
}

/// strtoday() (libmisc/strtoday.c): days since 1970-01-01, or -2 on
/// parse failure, -1 for empty input.  Numeric input is already days.
pub fn strtoday(s: &str, utc: bool) -> i64 {
    if s.is_empty() {
        return -1;
    }
    // If a numerical value is provided, this is already a number of
    // days since EPOCH.  isnum starts true; every char after an
    // optional '-' and spaces must be a digit (an empty remainder
    // also counts as numeric).
    let bytes = s.as_bytes();
    let mut isnum = true;
    let mut j = 0;
    if j < bytes.len() && bytes[j] == b'-' {
        j += 1;
    }
    while j < bytes.len() && bytes[j] == b' ' {
        j += 1;
    }
    while j < bytes.len() {
        if !is_digit(bytes[j]) {
            isnum = false;
            break;
        }
        j += 1;
    }
    if isnum {
        return crate::getlong(s).unwrap_or(-2);
    }
    match get_date(s, None, utc) {
        Some(t) => (t + DAY / 2) / DAY,
        None => -2,
    }
}

/// date_to_str() (libmisc/date_to_str.c): "never" for negative dates,
/// else "%Y-%m-%d" of the UTC-broken-down time (gmtime).
pub fn date_to_str(date: i64) -> String {
    if date < 0 {
        return "never".to_string();
    }
    match Utc.timestamp_opt(date, 0).single() {
        Some(dt) => dt.format("%Y-%m-%d").to_string(),
        None => format!("time_t: {}", date as u64),
    }
}
