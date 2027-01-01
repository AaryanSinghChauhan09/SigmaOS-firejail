# Changelog

## Unreleased

### Changed

- build-deb.sh: SIGMAOS_DEB_ARCH cross-arch support (arm64/armhf/riscv64) (2027-01-01, `d59337c`)
- sync skills/ mirror with .agents canonical (2027-01-01, `6ca4aeb`)
- Depends sigmaos-bubblewrap — default backend is sigmaos-bwrap (2026-12-30, `8ace946`)
- normalize payload permissions for lintian (dirs 755, files 644, bin dirs 755) (2026-12-30, `8771ebc`)
- DEP-5 copyright via License-Reference (lintian copyright-not-using-common-license-for-gpl) (2026-12-30, `48f3fbb`)
- regen supplementary skills — overlay .deb packaging contract (2026-12-30, `209ab01`)
- add overlay .deb packaging (scripts/build-deb.sh) (2026-12-30, `c273407`)
