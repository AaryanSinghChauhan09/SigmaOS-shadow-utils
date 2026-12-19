# SigmaOS-shadow-utils

Faithful Rust ports of the shadow-utils account tools:

| binary | upstream | description |
|--------|----------|-------------|
| `nologin` | shadow nologin(8) | prints the unavailable-account notice, syslog LOG_CRIT |
| `expiry` | shadow expiry(8) | password-expiry check (`-c`) and forced change (`-f`) |
| `faillog` | shadow faillog(8) | failed-login counters in /var/log/faillog |
| `lastlog` | shadow lastlog(8) | last-login records in /var/log/lastlog |
| `chage` | shadow chage(8) | `-l` aging report (`-i` ISO dates, `-R` chroot) |
| `pwck` | shadow pwck(8) | /etc/passwd+/etc/shadow consistency checker |
| `grpck` | shadow grpck(8) | /etc/group+/etc/gshadow consistency checker |
| `pwconv` | shadow pwconv(8) | move passwords from /etc/passwd to /etc/shadow |
| `pwunconv` | shadow pwunconv(8) | move shadow passwords back to /etc/passwd |
| `grpconv` | shadow grpconv(8) | move group passwords to /etc/gshadow |
| `grpunconv` | shadow grpunconv(8) | move gshadow passwords back to /etc/group |
| `id` | shadow id(1) | real/effective uid+gid, `-a` group set |
| `groups` | shadow groups(1) | group membership for self or a named user |

The inspection/write tools replicate shadow 4.13 parsing (sgetspent/
sgetpwent/sgetgrent/sgetsgent), option handling (getopt_long incl.
unique-prefix long options), `-R/--root` chroot semantics, login.defs
lookups, the commonio lock/update/commit protocol, exit codes, and
diagnostic text. `id`/`groups` replicate the glibc NSS files backend
(field-positional parsing, strtoul uid/gid rules, module-order lookup
from nsswitch.conf) including nss-systemd's synthesized `root`/`nobody`
and `root`/`nogroup` overflow identities.

## Build & test

```sh
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```
