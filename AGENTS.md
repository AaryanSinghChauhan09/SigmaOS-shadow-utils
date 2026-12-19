# AGENTS — SigmaOS component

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
lookup (getdef_ulong), process_root_flag (chroot emulated by path prefixing —
`-R` file access resolves under the root dir; times render UTC inside a
chroot like the real tools do without /etc/localtime), getopt_long
emulation (argv[0]-verbatim getopt diagnostics, basename elsewhere), and
C-stdio stdout/stderr buffering order (stderr first on merged captures).

- `nologin`: message + LOG_CRIT/LOG_AUTH syslog datagram, exit 1.
- `expiry`: -c agecheck+isexpired status, -f expire() → setup_uid_gid
  (setgid→initgroups→setuid via rustix thread calls) + exec /bin/passwd.
- `faillog`: /var/log/faillog 32-byte records; -a/-u/-t/-m/-l/-r; write ops
  need uid 0 (real chroot emulation preserves the EPERM checks).
- `lastlog`: /var/log/lastlog records are the Debian 292-byte layout
  (int32 ll_time + char[32] ll_line + char[256] ll_host) — verified against
  the installed binary's read() size, NOT the naive 296-byte utmp struct.
- `chage`: read-only `-l/--list` aging report only (write modes
  unimplemented). Replicates the getopt/`-l` conflict ordering,
  non-root self-list permission check, `-R` chroot, `never` /
  `password must be changed` / `time_t:` branches, and the `changed`
  variable quirk (huge lstchgdate leaves it 0).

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
- strtoday()'s get_date() is approximated by a token scan (explicit
  dates, month/weekday names, relative keywords, separator-only
  strings); exotic getdate inputs may diverge — the parsed value is
  never observable through `-l` anyway.

Differential-verified vs Debian shadow 4.13+dfsg1-4ubuntu3.2: 87 + 72
chage cases byte-identical (stdout/stderr/rc) including -R chroot
fixtures, u32-boundary shadow fields, non-root permission paths, and
error paths.
