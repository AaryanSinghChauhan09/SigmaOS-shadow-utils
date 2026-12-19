# SigmaOS-shadow-utils

Faithful Rust ports of the shadow-utils account-inspection tools:

| binary | upstream | description |
|--------|----------|-------------|
| `nologin` | shadow nologin(8) | prints the unavailable-account notice, syslog LOG_CRIT |
| `expiry` | shadow expiry(8) | password-expiry check (`-c`) and forced change (`-f`) |
| `faillog` | shadow faillog(8) | failed-login counters in /var/log/faillog |
| `lastlog` | shadow lastlog(8) | last-login records in /var/log/lastlog |
| `chage` | shadow chage(8) | `-l` aging report (`-i` ISO dates, `-R` chroot) |

All four replicate shadow 4.13 parsing (sgetspent/sgetpwent), option
handling (getopt_long incl. unique-prefix long options), `-R/--root`
chroot semantics, login.defs lookups, exit codes, and diagnostic text.

## Build & test

```sh
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```
