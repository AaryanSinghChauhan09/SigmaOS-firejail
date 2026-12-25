# SigmaOS-firejail

Firejail-compatible application sandbox — seccomp-bpf profiles, mount/PID/namespace isolation, protocol whitelists, profile DB

## Overview

`SigmaOS-firejail` is a SigmaOS component repository (tier 2, Beta maturity).
It follows the fleet-wide engineering principles: single responsibility,
fail-fast errors, secure defaults, AAA-tested code, and SigmaOS identity
only.

## Component Contract

See `COMPONENT.toml` for the machine-readable contract (`provides`,
`depends_on`, maturity). See `AGENTS.md` for agent/contributor rules.
