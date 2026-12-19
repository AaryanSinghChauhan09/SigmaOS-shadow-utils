---
name: sigmaos-shadow-utils-maintenance
description: Maintain SigmaOS-shadow-utils (system): shadow-utils tools: nologin, expiry, faillog, lastlog, chage -l, pwck, grpck, pwconv/pwunconv, grpconv/grpunconv, id, groups, vipw/vigr — faithful ports of shadow 4.13 semantics
---

# SigmaOS-shadow-utils Maintenance & Parity Skill

Use this skill whenever modifying `SigmaOS-shadow-utils` code, manifests, tests, or documentation.

## 1. Current Component Status (Observed)

- **Component:** `SigmaOS-shadow-utils` · **Version:** `0.1.0` · **Category:** `system` · **Maturity:** `Implemented`
- **Primary Language:** `Rust` · **Source Files:** 15 (8295 non-empty LOC) · **Dedicated Test Files:** 0
- **Rust Safety Guard (`#![forbid(unsafe_code)]`):** Yes
- **Provides:** `sigmaos-nologin`, `sigmaos-expiry`, `sigmaos-faillog`, `sigmaos-lastlog`, `nologin`, `vipw`, `vigr`, `expiry`, `faillog`, `lastlog`, `sigmaos-chage`, `chage`, `pwck`, `grpck`, `pwconv`, `pwunconv`, `grpconv`, `grpunconv`, `id`, `groups`
- **Depends On:** None declared
- **Test Evidence:** cargo test + 562 differential cases vs Debian shadow 4.13+dfsg1-4ubuntu3.4 (byte-identical stdout/stderr/rc and resulting database file bytes; NSS tools verified under user+mount namespaces with fixture /etc/passwd|group|nsswitch.conf)
- **Next Milestone:** chage write modes (get_date port) or useradd/usermod family (PAM/crypt-dependent tools deferred)

## 2. Source of Truth

- `COMPONENT.toml`: component contract (`provides`, `depends_on`), version, and maturity.
- `STATUS.md` & `wiki/`: current working status, connections, and dated roadmap.
- `tools-sigmaos.sh`: fleet interconnect hook.
- Key source files: `src/bin/chage.rs`, `src/bin/expiry.rs`, `src/bin/faillog.rs`, `src/bin/groups.rs`, `src/bin/grpck.rs`, `src/bin/grpconv.rs`, `src/bin/grpunconv.rs`, `src/bin/id.rs`, `src/bin/lastlog.rs`, `src/bin/nologin.rs`, `src/bin/vipw.rs`, `src/bin/pwck.rs`, `src/bin/pwconv.rs`

## 3. Domain Rules & Open-Source OS Parity (CLI Utilities, Coreutils, Developer Tools & Libraries)

- **Competitor Parity Benchmarks (Internal Reference Only):** GNU/BSD coreutils, ripgrep/fd (zero-alloc streaming), git/Jujutsu, cargo-nextest, POSIX/SUSv4.
- **SigmaOS Core Mandates:**
  - **No Demo & No Stub:** ship real, tested code; never leave `todo!()` or dummy outputs.
  - **SigmaOS Identity Only:** never leak upstream/external project names into shipped code, comments, or UI. Maintain `GPL-3.0-or-later`.
  - **SOLID, GRASP & Systems Discipline:** Single Responsibility, Interface Segregation, Separation of Mechanism & Policy, Fail-Fast, Secure Defaults, DRY/KISS/YAGNI.
  - **Git & Security Hygiene:** single `main` branch (feature branches only for isolated tests, merged after passing), zero hardcoded secrets, no stale tags/releases.
- **Domain-Specific Rules:**
  - Provide fast startup, deterministic exit codes, clean stdin/stdout/stderr separation, and `--json` output where applicable.
  - Stream large inputs incrementally without unbounded memory allocation.
  - Keep library logic (`src/lib.rs`) decoupled from CLI argument parsing (`src/main.rs`).
  - Test valid flags, invalid arguments, stdin/stdout pipes, and non-zero failure paths using AAA + FIRST.

## 4. Known Gaps & Competitor Parity Checklist

- [ ] Ensure `tests/` CLI integration tests cover `--help`, invalid flags, and edge cases.
- [ ] Keep `README.md`, `STATUS.md`, and `wiki/` aligned with implemented flags only.
- [ ] Add `tests/` integration tests using Arrange-Act-Assert (AAA) and FIRST principles.

## 5. Mandatory Verification Gate

Run these checks before committing or marking any change done (never report a check as passing unless run on the final tree):

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo build
cargo test
```

When `[contract]` (`provides` or `depends_on`) changes, also run `make verify` in `SigmaOS`.
