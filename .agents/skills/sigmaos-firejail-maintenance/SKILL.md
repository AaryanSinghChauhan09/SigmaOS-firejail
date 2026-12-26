---
name: sigmaos-firejail-maintenance
description: Maintain SigmaOS-firejail (system): Firejail-compatible application sandbox — seccomp-bpf profiles, mount/PID/namespace isolation, protocol whitelists, profile DB
---

# SigmaOS-firejail Maintenance & Parity Skill

Use this skill whenever modifying `SigmaOS-firejail` code, manifests, tests, or documentation.

## 1. Current Component Status (Observed)

- **Component:** `SigmaOS-firejail` · **Version:** `0.1.0` · **Category:** `system` · **Maturity:** `Beta`
- **Primary Language:** `Rust` · **Source Files:** 4 (1295 non-empty LOC) · **Dedicated Test Files:** 1
- **Rust Safety Guard (`#![forbid(unsafe_code)]`):** Yes
- **Provides:** `firejail`, `sandbox`, `seccomp-profiles`
- **Depends On:** `SigmaOS-bubblewrap`
- **Test Evidence:** 12 AAA lib tests + 5 CLI integration tests; fmt/clippy clean; `seccomp` (`--seccomp-default`), `nonewprivs` (`--new-session`), `landlock_ro`/`landlock_rw` plan policy, e2e-verified through `sigmaos-bwrap`
- **Next Milestone:** Kernel seccomp-bpf fd compilation and Landlock ruleset syscalls in `SigmaOS-bubblewrap` exec backend

## 2. Source of Truth

- `COMPONENT.toml`: component contract (`provides`, `depends_on`), version, and maturity.
- `STATUS.md` & `wiki/`: current working status, connections, and dated roadmap.
- `tools-sigmaos.sh`: fleet interconnect hook.
- Key source files: `src/lib.rs`, `src/main.rs`, `src/plan.rs`, `src/profile.rs`

## 3. Domain Rules & Open-Source OS Parity (Security, Sandboxing & Identity)

- **Competitor Parity Benchmarks (Internal Reference Only):** Tails/Parrot ephemeral live hardening, Kali isolated tooling, Linux Landlock/seccomp, AppArmor/SELinux, OpenBSD pledge/unveil, FreeBSD Capsicum, KeePassXC/PAM.
- **SigmaOS Core Mandates:**
  - **No Demo & No Stub:** ship real, tested code; never leave `todo!()` or dummy outputs.
  - **SigmaOS Identity Only:** never leak upstream/external project names into shipped code, comments, or UI. Maintain `GPL-3.0-or-later`.
  - **SOLID, GRASP & Systems Discipline:** Single Responsibility, Open/Closed, Liskov Substitution, Interface Segregation, Dependency Inversion, Separation of Mechanism & Policy, Law of Demeter, CQS/CQRS, Composition over Inheritance, Gall's Law, Power of Ten, Deutsch Limit, Rule of Three, Boy Scout Rule, FIRST + AAA, Fail-Fast, Secure Defaults, DRY/KISS/YAGNI.
  - **Git & Security Hygiene:** single `main` branch (feature branches only for isolated tests, merged after passing), zero hardcoded secrets, no stale tags/releases.
- **Domain-Specific Rules:**
  - Zero hardcoded secrets, tokens, or default passwords; hold ephemeral live credentials in volatile `/run` and never copy live credentials to installed targets.
  - Enforce `0700` config directories and `0600` secret/state files on Unix; reject symlinks on sensitive reads/writes.
  - Fail closed on authentication, permission, TLS/crypto, or policy parsing errors; default to `nftables`/`ufw` inbound deny.
  - Sanitize all untrusted inputs and redact secrets from logs and error messages.
  - Ship debug/verbose modes opt-in only — production defaults have debugging disabled and no debug endpoints exposed.
  - Scope credentials for personal databases and cloud storage to the minimum required resource; never embed account-wide or wildcard keys.
  - Validate and fail closed on credential-bearing inputs; never log or echo secrets, tokens, or connection strings.

## 4. Known Gaps & Competitor Parity Checklist

- [ ] Add deterministic negative tests for unauthorized access, malformed tokens, and symlink rejection.
- [ ] Audit dependencies and GitHub Actions for supply-chain pinning.
- [ ] Document threat model and security defaults in `wiki/`.

## 5. Mandatory Verification Gate

Run these checks before committing or marking any change done (never report a check as passing unless run on the final tree):

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo build
cargo test
```

When `[contract]` (`provides` or `depends_on`) changes, also run `make verify` in `SigmaOS`.
