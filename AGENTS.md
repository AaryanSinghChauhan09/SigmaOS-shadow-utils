# AGENTS.md — SigmaOS-shadow-utils

SigmaOS component. Automated agents must:
- Maintain `#![forbid(unsafe_code)]`.
- Keep code/docs SigmaOS-native.
- Run `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` before committing.
- Keep `COMPONENT.toml`, `README.md`, `tools-sigmaos.sh` up to date.

## Rules
- Single `main` branch; GPL-3.0-or-later; no hardcoded secrets.
- No stubs — real working code only.

## Component notes

Faithful ports of shadow-utils 4.13 inspection tools. Shared `src/lib.rs`
replicates sgetspent/sgetpwent parsing, getlong/get_uid/getrange, login.defs
lookup (getdef_ulong), Debian 4ubuntu3.4 process_root_flag — a full
getopt_long pass over the tool's own specs that prints each diagnostic
once, then process_flags' second pass prints them again (lazy Getopt
iterator preserves early-exit truncation); `-R` file access resolves
under the root dir except vipw, userdel, useradd and chage, which perform
a real chroot(2) so subprocesses (editor, run_parts hooks, zsysctl,
btrfs, NSS) see chroot paths (times render UTC inside a chroot like the
real tools do without /etc/localtime), chkname numeric/hex/
octal name rejection, 0440 default modes for new [g]shadow files,
getopt_long emulation (argv[0]-verbatim getopt diagnostics, basename
elsewhere), and C-stdio stdout/stderr buffering order (stderr first on
merged captures).

- `nologin`: message + LOG_CRIT/LOG_AUTH syslog datagram, exit 1.
- `expiry`: -c agecheck+isexpired status, -f expire() → setup_uid_gid
  (setgid→initgroups→setuid via rustix thread calls) + exec /bin/passwd.
- `faillog`: /var/log/faillog 32-byte records; -a/-u/-t/-m/-l/-r; write ops
  need uid 0 (real chroot emulation preserves the EPERM checks).
- `lastlog`: /var/log/lastlog records are the Debian 292-byte layout
  (int32 ll_time + char[32] ll_line + char[256] ll_host) — verified against
  the installed binary's read() size, NOT the naive 296-byte utmp struct.
- `chage`: full port — read-only `-l/--list` aging report plus write
  modes `-d/-E/-I/-m/-M/-W` and interactive new_fields() when no field
  flag is given. Write mode locks both dbs via commonio_lock, drops to
  real uid/gid after open (setreuid/setregid), and update_age() creates
  a missing shadow entry (passwd hash moves to shadow, passwd becomes
  "x"); close_files commits shadow then passwd. Replicates the getopt/
  `-l` conflict ordering, non-root permission checks, `-R` chroot,
  `never` / `password must be changed` / `time_t:` branches, the
  `changed` variable quirk (huge lstchgdate leaves it 0), and int32
  wrap of displayed aging values.
- `pwconv`/`pwunconv`/`grpconv`/`grpunconv`: shadow<->normal converters.
  CommonioDb gained load_create() (O_CREAT+ENOENT -> empty db, file
  created at commit only when changed), file_stat snapshot for
  commonio_close perms (new files: kind default mode, uid 0, "shadow"
  group gid), remove_name() with duplicate diagnostics, file_present()
  (FORCE_SHADOW), gettime(). glibc putspent() always emits 9 fields;
  negative aging values serialize as empty (trailing ':' for UNSET
  flag) — this corrected serialize_shadow for pwck/grpck writes too.

Parser fidelity notes (verified empirically):

- sgetspent rejects any aging field that is a negative literal, fails
  getlong, or exceeds UINT32_MAX — the whole entry is dropped (shared by
  all tools; confirmed via expiry -c).
- chage wraps displayed aging values at int32 (sp_min=2147483648 shows
  -2147483648); other tools see the full long. Ported via a wrap() in
  chage's get_defaults only.
- Real chage infinite-loops (pure CPU, realloc growth) on shadow entries
  whose numeric fields hit strtol ERANGE (e.g. 20-digit values) — port
  skips the entry instead; documented divergence.
- getdate.rs is a faithful port of gnulib get_date (yacc tables
  transcribed verbatim, table-driven parser, localtime/mktime via
  chrono::Local); strtoday verified byte-identical vs the real
  implementation on 40+ inputs in both TZ modes.

Differential-verified vs Debian shadow 4.13+dfsg1-4ubuntu3.4: 87 +
140 chage + 82 pwck/grpck + 240 conv + 36 vipw/vigr + 45 NSS +
42 groupadd + 35 groupdel + 49 groupmod + 54 userdel +
55 useradd + 80 gpasswd cases byte-identical (stdout/stderr/rc plus resulting file bytes incl.
modes) covering -R chroot fixtures, u32-boundary shadow fields,
non-root permission paths, O_CREAT file creation, orphan/duplicate
entries, getopt double-diagnostics, and error paths.

- `useradd`: full port — defaults file (-D show/set incl. the
  temp-file-left-on-error quirk), -G canonical-name resolution,
  USERGROUPS_ENAB private group, subuid/subgid range allocation,
  create_home (zsysctl child with /dev/null stdio redirect),
  copy_tree skel copy, create_mail (mail group 0660 / fallback 0600),
  faillog/lastlog/tallylog resets, useradd-pre/post.d hooks.
  commonio_unlock() commits pending changes (commonio_close
  semantics) — get_groups() legitimately opens+closes the group db
  before open_files() reopens it; readonly is reset on reload.

- `gpasswd`: full port — -a/-d/-M/-A/-r/-R member/admin/password ops,
  interactive change_passwd (glibc getpass: /dev/tty w+ce else
  stdin/stderr, ECHO|ISIG off via TCSAFLUSH, stdio-buffered getline so
  piped lines survive the next call's flush — STDIN_PENDING persists
  across calls like stdin's FILE buffer), setuid(0)+pwd_init output
  stage, gr/sgr lock+open+update+close, nscd/sss flush. Debian drops
  upstream's -g no-op flag ("invalid option" x2 across both getopt
  passes). --extrausers is long-only and switches ONLY the group/gshadow
  db paths to /var/lib/extrausers/ (is_shadowgrp still checks
  /etc/gshadow; no debug prints, unlike groupadd). commonio_unlock_discard
  added for C's failure-path semantics (readonly=true discards staged
  changes; commonio_close is the only writer). Non-root check_perms
  paths are code-reviewed but not differentially exercised (no uid
  mapping available in the test userns). Interactive path verified via
  a deterministic pty driver: prompts/CRLF/"They don't match"/"Try again
  later" byte-identical, hashes verify against crypt(3).

- `src/crypt.rs`: pure-Rust libxcrypt 4.4.36 `crypt(3)` port (no FFI,
  `#![forbid(unsafe_code)]` safe) covering DES/bigcrypt/bsdicrypt,
  md5crypt, sha256crypt, sha512crypt — the set shadow's
  crypt_make_salt can emit on a default Debian login.defs. Faithful to
  lib/crypt.c do_crypt: global badsalt rejection (bytes <=0x20, >=0x7f,
  `! * : ; \` anywhere in the setting), 512-byte passphrase cap,
  "*0"/"*1" failure tokens, libxcrypt-strict rounds= parsing
  (1000..=999999999, no leading zero/sign), md5crypt's `*result='\0'`
  before the bit loop, sha512's 128-bit length padding at offset 112.
  bcrypt/yescrypt/scrypt/NT/sunmd5/sha1crypt prefixes are recognised
  but yield "*0" — documented divergence for valid hashes of those
  types (unreachable via crypt_make_salt defaults). Verified
  byte-identical vs the system libxcrypt over a 2072-case matrix
  (only the 6 bcrypt/yescrypt cases diverge). Also ports
  crypt_make_salt (ENCRYPT_METHOD/MD5_CRYPT_ENAB selection,
  SHA_CRYPT_MIN/MAX_ROUNDS + shadow_random bias, crypt_gensalt
  formats: $6$+16 chars, $1$+8, DES 2 chars) and pw_encrypt's
  "crypt method not supported" stderr+exit(1) path. getdef_long()
  added to lib.rs (no int32 clamp, unlike getdef_num).

Debian 4ubuntu3.4 delta notes (oracle upgraded mid-port):

- process_root_flag is getopt-based: one full pass printing every
  diagnostic, optind reset, second pass in process_flags — each bad
  option prints twice unless an early-exit option (-h) truncates pass 2.
- chkname rejects all-numeric, 0x-hex, and 0o-octal names; embedded '$'
  is now valid.
- valid_field() rejects iscntrl bytes (writes with control chars in
  gecos/member fields now fail serialization).
- lckpwdf path only for filenames under /etc/.
- New [g]shadow files default to mode 0440 (was 0400) with the "shadow"
  group's gid via getgrnam fallback.

## Repository Skill

- Read `.agents/skills/sigmaos-shadow-utils-maintenance/SKILL.md` before changing code, tests, manifests, or documentation.
- Also load `~/.agents/skills/sigmaos-universal-component-maintenance/SKILL.md` (universal rules for all SigmaOS repos).
- Also load `~/.agents/skills/sigmaos-engineering-principles-extended/SKILL.md` (domain-specific rules).
- Also load `.agents/skills/sigmaos-debian-mint-parity/SKILL.md`, `.agents/skills/sigmaos-testing-and-verification/SKILL.md`, and `.agents/skills/sigmaos-docs-wiki-and-security/SKILL.md`.
