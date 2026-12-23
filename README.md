# SigmaOS-shadow-utils

Faithful Rust ports of the shadow-utils account tools:

| binary | upstream | description |
|--------|----------|-------------|
| `nologin` | shadow nologin(8) | prints the unavailable-account notice, syslog LOG_CRIT |
| `expiry` | shadow expiry(8) | password-expiry check (`-c`) and forced change (`-f`) |
| `faillog` | shadow faillog(8) | failed-login counters in /var/log/faillog |
| `lastlog` | shadow lastlog(8) | last-login records in /var/log/lastlog |
| `chage` | shadow chage(8) | `-l` aging report, `-d/-E/-I/-m/-M/-W` writes, interactive edit, `-R` chroot |
| `pwck` | shadow pwck(8) | /etc/passwd+/etc/shadow consistency checker |
| `grpck` | shadow grpck(8) | /etc/group+/etc/gshadow consistency checker |
| `pwconv` | shadow pwconv(8) | move passwords from /etc/passwd to /etc/shadow |
| `pwunconv` | shadow pwunconv(8) | move shadow passwords back to /etc/passwd |
| `grpconv` | shadow grpconv(8) | move group passwords to /etc/gshadow |
| `grpunconv` | shadow grpunconv(8) | move gshadow passwords back to /etc/group |
| `id` | shadow id(1) | real/effective uid+gid, `-a` group set |
| `groups` | shadow groups(1) | group membership for self or a named user |
| `vipw` | shadow vipw(8) | lock+edit passwd/shadow/group/gshadow via $VISUAL/$EDITOR (`vigr` argv0 alias) |
| `groupadd` | shadow groupadd(8) | create groups: `-g` gid, `-r` system, `-o` non-unique, `-U` members, `-K` login.defs overrides, `-P` prefix, `--extrausers` |
| `groupdel` | shadow groupdel(8) | delete groups: primary-group busy check (`-f` overrides), gshadow entry removal, `--extrausers`, `-P` prefix |
| `groupmod` | shadow groupmod(8) | modify groups: `-n` rename, `-g` gid (+passwd primary-group rewrite), `-p` password, `-U`/`-a` members, `-P` prefix |
| `userdel` | shadow userdel(8) | delete users: `-f`/`-r`/`-Z`, group+gshadow membership sweep, USERGROUPS_ENAB usergroup removal, subuid/subgid range removal, home+mailbox removal (btrfs-subvolume aware), zsysctl dissociate, USERDEL_CMD, userdel-pre/post.d hooks, `--extrausers`, `-P` prefix; `-R` performs a real chroot(2) |
| `useradd` | shadow useradd(8) | create users: `-b/-e/-f/-g/-G/-k/-K/-m/-M/-N/-o/-r/-s/-u/-U/-D/-F/-P`, defaults file (`-D` show/set), home+skel copy, mail spool, subuid/subgid allocation, useradd-pre/post.d hooks, zsysctl, btrfs subvolumes, `--extrausers`; `-R` performs a real chroot(2) |
| `gpasswd` | shadow gpasswd(8) | group admin: `-a`/`-d` members, `-M` member list, `-A` administrators, `-r`/`-R` password remove/restrict, interactive password change (getpass + crypt(3)); `-Q` chroot, `--extrausers` |

The inspection/write tools replicate Debian shadow 4.13+dfsg1
(4ubuntu3.4) parsing (sgetspent/sgetpwent/sgetgrent/sgetsgent),
option handling — including Debian's getopt-based process_root_flag
that produces each getopt diagnostic twice (once per parse pass) —
`-R/--root` chroot semantics (vipw, userdel, useradd and chage perform a
real chroot(2) so subprocesses and lock files see chroot paths),
login.defs lookups, the commonio
lock/update/commit protocol, chkname numeric/hex/octal name rejection,
0440 default modes for new [g]shadow files, exit codes, and diagnostic
text. `id`/`groups` replicate the glibc NSS files backend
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

## What's next

- Declared next milestone: usermod/passwd family (PAM/crypt-dependent)
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector & registry
- [SigmaOS-meta](https://github.com/AaryanSinghChauhan09/SigmaOS-meta) — fleet status & agent guide
- [SigmaOS-ISO](https://github.com/AaryanSinghChauhan09/SigmaOS-ISO) — bootable images + installers
