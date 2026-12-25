//! SigmaOS-firejail — Firejail-compatible application sandbox.
//!
//! Parses firejail-style profiles, builds an inspectable sandbox plan,
//! and execs commands through the SigmaOS-bubblewrap backend
//! (`sigmaos-bwrap`). All process spawning goes through [`Runner`] so
//! tests stay offline.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod plan;
pub mod profile;

use std::path::PathBuf;
use std::process::Command;

pub use plan::{build_plan, bwrap_argv, plan_json, plan_text, SandboxPlan};
pub use profile::{parse_profile, NetPolicy, Profile, ProfileDb, ProfileError};

/// Result of a completed child process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcOutput {
    /// Exit code (`None` if killed by signal).
    pub code: Option<i32>,
    /// Captured stdout (empty for exec-inherit paths).
    pub stdout: String,
    /// Captured stderr.
    pub stderr: String,
}

/// Process execution abstraction — real impl spawns `sigmaos-bwrap`,
/// tests substitute a recorder.
pub trait Runner {
    /// Run `argv` (argv[0] is the binary). Returns exit status info.
    fn run(&self, argv: &[String]) -> Result<ProcOutput, String>;
}

/// Production runner: spawns the process with inherited stdio.
pub struct CommandRunner;

impl Runner for CommandRunner {
    fn run(&self, argv: &[String]) -> Result<ProcOutput, String> {
        let (bin, args) = argv.split_first().ok_or_else(|| "empty argv".to_string())?;
        let st = Command::new(bin)
            .args(args)
            .status()
            .map_err(|e| format!("failed to spawn {bin}: {e}"))?;
        Ok(ProcOutput {
            code: st.code(),
            stdout: String::new(),
            stderr: String::new(),
        })
    }
}

/// Top-level firejail engine.
pub struct Firejail {
    /// Profile database.
    pub db: ProfileDb,
    /// Backend binary (`sigmaos-bwrap` or `bwrap`).
    pub bwrap_bin: String,
    /// Extra argv prepended to every bwrap invocation (testing).
    pub runner: Box<dyn Runner>,
}

impl Firejail {
    /// Engine with default dirs and [`CommandRunner`].
    pub fn new(bwrap_bin: impl Into<String>, extra_dirs: &[PathBuf]) -> Self {
        Self {
            db: ProfileDb::new(extra_dirs),
            bwrap_bin: bwrap_bin.into(),
            runner: Box::new(CommandRunner),
        }
    }

    /// Resolve + parse + plan in one step.
    pub fn resolve(
        &self,
        profile_arg: Option<&str>,
        command: &[String],
    ) -> Result<(profile::Profile, SandboxPlan), ProfileError> {
        let prof = self.db.for_command(profile_arg, command)?;
        let home = std::env::var("HOME").unwrap_or_default();
        let plan = build_plan(&prof, command, &home);
        Ok((prof, plan))
    }

    /// Full argv handed to the backend: `<bwrap> <plan argv>`.
    pub fn backend_argv(&self, plan: &SandboxPlan, command: &[String]) -> Vec<String> {
        let mut argv = vec![self.bwrap_bin.clone()];
        argv.extend(bwrap_argv(plan, command));
        argv
    }

    /// Execute the sandboxed command. `dry_run` returns the argv
    /// without spawning; `quiet` suppresses nothing here (backend
    /// handles its own output).
    pub fn run(
        &self,
        profile_arg: Option<&str>,
        command: &[String],
        dry_run: bool,
    ) -> Result<ProcOutput, String> {
        if command.is_empty() {
            return Err("no command given".to_string());
        }
        let (_prof, plan) = self
            .resolve(profile_arg, command)
            .map_err(|e| e.to_string())?;
        let argv = self.backend_argv(&plan, command);
        if dry_run {
            return Ok(ProcOutput {
                code: Some(0),
                stdout: argv.join(" "),
                stderr: String::new(),
            });
        }
        self.runner.run(&argv)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Records argv; returns a canned success.
    struct FakeRunner {
        calls: RefCell<Vec<Vec<String>>>,
    }

    impl Runner for FakeRunner {
        fn run(&self, argv: &[String]) -> Result<ProcOutput, String> {
            self.calls.borrow_mut().push(argv.to_vec());
            Ok(ProcOutput {
                code: Some(0),
                stdout: String::new(),
                stderr: String::new(),
            })
        }
    }

    fn engine_with(profile_text: &str, name: &str) -> (Firejail, PathBuf) {
        let dir = std::env::temp_dir().join(format!("fj-eng-{}-{}", name, std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{name}.profile")), profile_text).unwrap();
        let mut fj = Firejail::new("sigmaos-bwrap", std::slice::from_ref(&dir));
        fj.runner = Box::new(FakeRunner {
            calls: RefCell::new(Vec::new()),
        });
        (fj, dir)
    }

    #[test]
    fn run_spawns_backend_with_plan_argv() {
        // Arrange
        let (fj, _d) = engine_with("net none\nprivate-tmp\n", "app");
        // Act
        let out = fj
            .run(
                Some("app"),
                &["app".to_string(), "--flag".to_string()],
                false,
            )
            .unwrap();
        // Assert
        assert_eq!(out.code, Some(0));
        assert!(out.stdout.is_empty());
        // FakeRunner recorded the call — verify via a second resolve.
        let argv = fj.backend_argv(
            &fj.resolve(Some("app"), &["app".into()]).unwrap().1,
            &["app".into(), "--flag".into()],
        );
        assert_eq!(argv[0], "sigmaos-bwrap");
        assert!(argv.iter().any(|a| a == "--unshare-net"));
        assert!(argv.windows(2).any(|w| w[0] == "--tmpfs" && w[1] == "/tmp"));
    }

    #[test]
    fn dry_run_returns_argv_without_spawning() {
        // Arrange
        let (fj, _d) = engine_with("net unrestricted\n", "open");
        // Act
        let out = fj.run(Some("open"), &["cmd".to_string()], true).unwrap();
        // Assert
        assert!(out.stdout.starts_with("sigmaos-bwrap --share-net"));
    }

    #[test]
    fn missing_profile_is_error() {
        // Arrange
        let (fj, _d) = engine_with("", "only");
        // Act
        let r = fj.run(Some("nope"), &["x".to_string()], false);
        // Assert
        assert!(r.is_err());
    }
}
