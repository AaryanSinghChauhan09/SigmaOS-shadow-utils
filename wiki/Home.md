# SigmaOS-shadow-utils

shadow-utils tools: nologin, expiry, faillog, lastlog, chage, pwck, grpck, pwconv/pwunconv, grpconv/grpunconv, id, groups, vipw/vigr, groupadd, groupdel, groupmod, userdel, useradd — faithful ports of Debian shadow 4.13 semantics

## Overview

`SigmaOS-shadow-utils` — shadow-utils tools: nologin, expiry, faillog, lastlog, chage, pwck, grpck, pwconv/pwunconv, grpconv/grpunconv, id, groups, vipw/vigr, groupadd, groupdel, groupmod, userdel, useradd, gpasswd — faithful ports of Debian shadow 4.13 (4ubuntu3.4) semantics. It follows the fleet-wide
engineering principles: single responsibility, fail-fast errors, secure
defaults, AAA-tested code, and SigmaOS identity only.

## Component Contract

See `COMPONENT.toml` for the machine-readable contract (`provides`,
`depends_on`, maturity). See `AGENTS.md` for agent/contributor rules.

## See Also

- [shadow-utils Component Wiki](shadow-utils_Wiki.md)
- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector and registry
