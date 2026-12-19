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

Differential-verified vs Debian shadow 4.13+dfsg1-4ubuntu3.2: 87 cases
byte-identical including -R chroot fixtures, write ops (file md5), expiry
shadow states, and error paths.
