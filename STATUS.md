# SigmaOS-shadow-utils — Status, Connections & AI Agent Rules

> **Last Inspected:** 2026-12-20 · **License:** `GPL-3.0-or-later` · **Maturity:** `Implemented`

## 1. Current Working Status

- **Description:** shadow-utils tools: nologin, expiry, faillog, lastlog, chage, pwck, grpck, pwconv/pwunconv, grpconv/grpunconv, id, groups, vipw/vigr, groupadd, groupdel, groupmod, userdel, useradd, gpasswd — faithful ports of Debian shadow 4.13 (4ubuntu3.4) semantics
- **Category / Domain:** `system` (CLI Utilities, Coreutils, Developer Tools & Libraries)
- **Primary Language:** `Rust` · **Source Files:** 15 (8295 non-empty LOC) · **Dedicated Test Files:** 0
- **Rust Safety Guard (`#![forbid(unsafe_code)]`):** Yes

## 2. Connections

- **Provides:** sigmaos-nologin, sigmaos-expiry, sigmaos-faillog, sigmaos-lastlog, nologin, expiry, faillog, lastlog, sigmaos-chage, chage, pwck, grpck, pwconv, pwunconv, grpconv, grpunconv, id, groups, groupadd, groupdel, groupmod, userdel, useradd, gpasswd
- **Depends On:** None declared

## 3. AI Agent Rules & Competitor Parity

- Read `.agents/skills/sigmaos-shadow-utils-maintenance/SKILL.md` before making changes.
- **Comparable Open-Source OS Benchmarks:** GNU/BSD coreutils, ripgrep/fd (zero-alloc streaming), git/Jujutsu, cargo-nextest, POSIX/SUSv4.
- Follow SigmaOS engineering standards: no stubs, SigmaOS identity only, single `main` branch, zero hardcoded secrets, AAA + FIRST tests.

## Debian-Edition Readiness

SigmaOS ships two base tracks (Arch pacman / Debian trixie apt). Debian-track obligations for this component:

- [ ] `.deb` packaging: lintian-clean build (component `build-deb.sh` or the
      `SigmaOS-pkgs-deb` `trixie-sigmaos` overlay) with a
      `dpkg-parsechangelog`-valid `debian/changelog`.
- [ ] Debian-track semantics: match the reference tool's Debian behavior
      (config paths, exit codes, systemd units). If consumed by the live
      image, add it via `SigmaOS-ISO/iso/debian-live` package lists or `includes.chroot`
      and verify through the `debian-installer-e2e` / `debian-live-build`
      gates rather than the Arch ISO path.

<!-- sigmaos-whats-next:begin -->

## What's next

- **Declared maturity:** `Implemented`
- **Next milestone:** usermod/passwd family (PAM/crypt-dependent)
- **Test evidence:** cargo test + 891 differential cases vs shadow 4.13 (byte-identical stdout/stderr/rc and resulting database file bytes; NSS tools verified under user+mount namespaces with fixture /etc/passwd|group|nsswitch.conf)
- Declared next milestone: usermod/passwd family (PAM/crypt-dependent)
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

<!-- sigmaos-whats-next:end -->
