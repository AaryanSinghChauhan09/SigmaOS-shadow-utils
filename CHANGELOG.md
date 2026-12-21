# Changelog

## Unreleased

### Added

- Add gpasswd port (Debian shadow 4ubuntu3.4 semantics) (2026-12-20, `1741b15`)
- Add chage write modes (-d/-E/-I/-m/-M/-W, interactive) (2026-12-20, `b232801`)
- Add useradd port + gnulib get_date; fix commonio_unlock commit semantics (2026-12-20, `9bd3fff`)
- Add userdel port (Debian shadow 4ubuntu3.4 semantics) (2026-12-20, `f010e18`)
- Add groupmod port; fix groupdel is_shadow_grp under -P (2026-12-20, `2c138d6`)
- Add groupdel port (Debian shadow 4ubuntu3.4 semantics) (2026-12-20, `205b7da`)
- Add groupadd port (Debian shadow 4ubuntu3.4 semantics) (2026-12-20, `663320c`)
- Add vipw/vigr; adopt Debian 4ubuntu3.4 getopt-based arg parsing (2026-12-20, `33b3bda`)
- Add id and groups NSS tools; glibc files-backend + nss-systemd synthesis (2026-12-19, `2486ac6`)
- Add pwconv/pwunconv/grpconv/grpunconv shadow converters (2026-12-19, `ae5d86a`)
- Add pwck and grpck consistency checkers (2026-12-19, `3f7cab2`)
- Add chage -l aging report; tighten sgetspent field validation (2026-12-19, `8d49905`)

### Changed

- pure-Rust libxcrypt crypt(3) + salt generation (2026-12-20, `6129076`)
- Initial SigmaOS-shadow-utils: faithful ports of shadow inspection tools (2026-12-19, `9b595a5`)
