//! Integration tests for the `sigmaos-firejail` CLI.

use std::path::PathBuf;
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sigmaos-firejail"))
}

fn profile_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fj-cli-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn help_and_version() {
    // Arrange / Act / Assert
    let out = bin().arg("--help").output().unwrap();
    assert!(out.status.success());
    let v = bin().arg("--version").output().unwrap();
    assert!(v.status.success());
}

#[test]
fn list_and_check_profile() {
    // Arrange
    let dir = profile_dir("list");
    std::fs::write(dir.join("testapp.profile"), "net none\nprivate-tmp\n").unwrap();
    // Act
    let list = bin()
        .env("SIGMAOS_FIREJAIL_PROFILE_DIR", &dir)
        .arg("list")
        .output()
        .unwrap();
    let check = bin()
        .env("SIGMAOS_FIREJAIL_PROFILE_DIR", &dir)
        .args(["check", "testapp"])
        .output()
        .unwrap();
    // Assert
    assert!(list.status.success());
    assert!(String::from_utf8_lossy(&list.stdout).contains("testapp"));
    assert!(check.status.success());
    assert!(String::from_utf8_lossy(&check.stdout).contains("profile 'testapp' OK"));
}

#[test]
fn dry_run_prints_backend_argv_without_exec() {
    // Arrange
    let dir = profile_dir("dry");
    std::fs::write(
        dir.join("locked.profile"),
        "net none\nprivate\nwhitelist /data\n",
    )
    .unwrap();
    // Act
    let out = bin()
        .env("SIGMAOS_FIREJAIL_PROFILE_DIR", &dir)
        .args([
            "--profile",
            "locked",
            "--dry-run",
            "--bwrap-bin",
            "sigmaos-bwrap",
            "app",
            "--go",
        ])
        .output()
        .unwrap();
    // Assert
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--unshare-net"));
    assert!(stdout.contains("--tmpfs /tmp"));
    assert!(stdout.contains("--ro-bind-try /data /data"));
    assert!(stdout.trim_end().ends_with("app --go"));
}

#[test]
fn explain_shows_policy_notes() {
    // Arrange
    let dir = profile_dir("explain");
    std::fs::write(
        dir.join("netty.profile"),
        "net filter\nseccomp\nprotocol unix,inet\n",
    )
    .unwrap();
    // Act
    let out = bin()
        .env("SIGMAOS_FIREJAIL_PROFILE_DIR", &dir)
        .args(["explain", "netty"])
        .output()
        .unwrap();
    // Assert
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("note [seccomp]"));
    assert!(stdout.contains("note [protocol]"));
    assert!(stdout.contains("net filter"));
}

#[test]
fn missing_profile_and_missing_command_fail() {
    // Arrange
    let dir = profile_dir("err");
    // Act
    let missing = bin()
        .env("SIGMAOS_FIREJAIL_PROFILE_DIR", &dir)
        .args(["-p", "ghost", "--dry-run", "x"])
        .output()
        .unwrap();
    let empty = bin().arg("--dry-run").output().unwrap();
    // Assert
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("no profile found"));
    assert!(!empty.status.success());
}
