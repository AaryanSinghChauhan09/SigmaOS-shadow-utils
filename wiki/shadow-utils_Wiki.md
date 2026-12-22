# SigmaOS-shadow-utils Component Wiki

shadow-utils tools: nologin, expiry, faillog, lastlog, chage, pwck, grpck, pwconv/pwunconv, grpconv/grpunconv, id, groups, vipw/vigr, groupadd, groupdel, groupmod, userdel, useradd — faithful ports of Debian shadow 4.13 (4ubuntu3.4) semantics

## Overview

SigmaOS-shadow-utils is a SigmaOS component. **Language:** rust · **Tier:** 3 · **Stability:** beta

**Provides:** `sigmaos-nologin`, `sigmaos-expiry`, `sigmaos-faillog`, `sigmaos-lastlog`, `nologin`, `expiry`, `faillog`, `lastlog`, `sigmaos-chage`, `chage`, `pwck`, `grpck`, `pwconv`, `pwunconv`, `grpconv`, `grpunconv`, `id`, `groups`, `groupadd`, `groupdel`, `groupmod`, `userdel`, `useradd`, `gpasswd`

**Depends on:** (none)

**License:** GPL-3.0-or-later · **Maturity:** Implemented

**Test evidence:** cargo test + 811 differential cases vs shadow 4.13 (byte-identical stdout/stderr/rc and resulting database file bytes; NSS tools verified under user+mount namespaces with fixture /etc/passwd|group|nsswitch.conf)

## Engineering principles

SigmaOS components follow fleet-wide rules: single responsibility,
fail-fast errors, secure defaults, SOLID/GRASP, DRY/KISS/YAGNI,
AAA + FIRST testing, SigmaOS identity only, GPL-3.0-or-later, and
`#![forbid(unsafe_code)]` outside kernel/driver modules.

## Development & verification

Run the build/test/lint gates before committing:

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

See `AGENTS.md` and `COMPONENT.toml` for the full contract and agent rules.

## Roadmap

**Next milestone:** usermod/passwd family (PAM/crypt-dependent)

## See Also

- [Home](Home.md)
- [SigmaOS connector](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet registry and hub

---

*This page summarizes registry metadata; implementation details are established from the component repository's source, CI, and release evidence.*
