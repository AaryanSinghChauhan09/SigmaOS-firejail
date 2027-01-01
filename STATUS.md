# SigmaOS-firejail — Status, Connections & AI Agent Rules

> **Last Inspected:** 2026-12-25 · **License:** `GPL-3.0-or-later` · **Maturity:** `Beta`

## 1. Current Working Status

- **Description:** Firejail-compatible application sandbox — seccomp-bpf profiles, mount/PID/namespace isolation, protocol whitelists, profile DB
- **Category / Domain:** `system` (Security, Sandboxing & Identity)
- **Primary Language:** `Rust` · **Source Files:** 4 (1295 non-empty LOC) · **Dedicated Test Files:** 1
- **Rust Safety Guard (`#![forbid(unsafe_code)]`):** Yes
- **Implemented:** `src/profile.rs` (firejail-style profile parser — `net`, `protocol`, `private`/`private-tmp`, `whitelist`/`blacklist`/`read-only`/`read-write`/`noexec`/`nosuid`/`tmpfs` mount rules, `seccomp`, `caps.drop`, `nonewprivs`, `env`, `quiet`, `disabled`, `join`, nested `include` with depth cap; `ProfileDb` over `/etc/sigmaos/firejail`, `/usr/share/sigmaos/firejail`, `SIGMAOS_FIREJAIL_PROFILE_DIR`) + `src/plan.rs` (`SandboxPlan` intermediate representation, mount-kind → `sigmaos-bwrap` argv lowering, honest policy notes for seccomp/protocols/caps/joins, text + JSON renderers) + `src/lib.rs` (`Firejail` orchestrator, `Runner`/`ProcOutput`/`CommandRunner` + fake-runner tests) + `src/main.rs` CLI (`sigmaos-firejail [opts] <cmd>`, `list`, `check`, `explain`; `-p/--profile`, `--profile-dir`, `--bwrap-bin`, `--dry-run`, `--json`).
- **Exec backend:** delegates to `sigmaos-bwrap` (SigmaOS-bubblewrap) — verified live: `net none` + `private-tmp` profile ran `echo` inside user+pid+net namespaces.
- **Honest limits:** seccomp fd filters, per-mount noexec/nosuid, protocol-family enforcement, supplementary groups, and `nonewprivs` are parsed and reported as plan notes rather than silently dropped.

## 2. Connections

- **Provides:** `firejail`, `sandbox`, `seccomp-profiles`
- **Depends On:** `SigmaOS-bubblewrap`

## 3. AI Agent Rules & Competitor Parity

- Read `.agents/skills/sigmaos-firejail-maintenance/SKILL.md` before making changes.
- **Comparable Open-Source OS Benchmarks:** Tails/Parrot ephemeral live hardening, Kali isolated tooling, Linux Landlock/seccomp, AppArmor/SELinux, OpenBSD pledge/unveil, FreeBSD Capsicum, KeePassXC/PAM.
- Follow SigmaOS engineering standards: no stubs, SigmaOS identity only, single `main` branch, zero hardcoded secrets, AAA + FIRST tests.

## What's next

- seccomp fd filter compilation, Landlock protocol enforcement, per-mount noexec/nosuid flags, `caps.keep` semantics, profile `include` globbing.

<!-- sigmaos-whats-next:begin -->

## What's next

- **Declared maturity:** `Beta`
- **Next milestone:** seccomp fd filter compilation (libseccomp-style BPF), Landlock protocol enforcement, per-mount noexec/nosuid flags
- **Test evidence:** 11 AAA lib tests + 5 CLI integration tests; fmt/clippy clean; e2e-verified through sigmaos-bwrap (dry-run argv, live unshare exec)
- Declared next milestone: seccomp fd filter compilation (libseccomp-style BPF), Landlock protocol enforcement, per-mount noexec/nosuid flags
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

<!-- sigmaos-whats-next:end -->
