//! Firejail-style profile parsing and profile-database resolution.
//!
//! Profiles are line-oriented config files. Comments start with `#`.
//! This module implements the subset of the profile language that the
//! sandbox planner can honour, and records unsupported directives as
//! warnings so `check`/`explain` can surface them honestly.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Maximum `include` recursion depth.
const MAX_INCLUDE_DEPTH: u8 = 4;

/// Network access policy from `net` directives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetPolicy {
    /// `net none` — no network at all (`--unshare-net`).
    None,
    /// `net unrestricted` — share the host network namespace.
    Unrestricted,
    /// `net filter` (default) — isolated net namespace; egress filtering
    /// is a policy note, not enforced by the namespace layer.
    Filter,
}

/// A single mount/access rule for a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountRule {
    /// Rule kind.
    pub kind: MountKind,
    /// Absolute path the rule applies to.
    pub path: String,
}

/// Mount rule kinds understood by the planner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountKind {
    /// `whitelist` — expose path read-only.
    Whitelist,
    /// `blacklist` — hide path contents.
    Blacklist,
    /// `read-only` — bind path read-only.
    ReadOnly,
    /// `read-write` — bind path read-write.
    ReadWrite,
    /// `noexec` — mount noexec (policy note only).
    NoExec,
    /// `nosuid` — mount nosuid (policy note only).
    NoSuid,
    /// `tmpfs` — cover path with a fresh tmpfs.
    Tmpfs,
}

/// A parsed sandbox profile.
#[derive(Debug, Clone, Default)]
pub struct Profile {
    /// Profile name (file stem or explicit label).
    pub name: String,
    /// Source file the profile was read from, if any.
    pub source: Option<PathBuf>,
    /// `net` policy.
    pub net: Option<NetPolicy>,
    /// `protocol` families (`unix`, `inet`, `inet6`).
    pub protocols: BTreeSet<String>,
    /// `private` — private `/tmp` and `$HOME`.
    pub private: bool,
    /// `private-tmp` — private `/tmp` only.
    pub private_tmp: bool,
    /// Mount/access rules in declaration order.
    pub mounts: Vec<MountRule>,
    /// `seccomp` requested.
    pub seccomp: bool,
    /// `caps.drop` list (`all` or capability names).
    pub caps_drop: Vec<String>,
    /// `nonewprivs` requested.
    pub nonewprivs: bool,
    /// `env NAME value` / `env NAME` pass-through entries.
    pub env: Vec<(String, Option<String>)>,
    /// `quiet` — suppress non-error output.
    pub quiet: bool,
    /// `disabled` — profile explicitly disables sandboxing.
    pub disabled: bool,
    /// `join` supplementary groups (policy note only).
    pub joins: Vec<String>,
    /// Non-fatal parse warnings (unknown/unsupported directives).
    pub warnings: Vec<String>,
}

/// Errors from profile parsing/loading.
#[derive(Debug, thiserror::Error)]
pub enum ProfileError {
    /// I/O failure reading a profile file.
    #[error("cannot read profile {path}: {source}")]
    Io {
        /// Path that failed.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },
    /// `include` recursion exceeded the depth limit.
    #[error("include depth exceeded in {path}")]
    IncludeDepth {
        /// Offending path.
        path: PathBuf,
    },
    /// No profile found for the requested name or command.
    #[error("no profile found for '{0}'")]
    NotFound(String),
}

/// Default profile search directories (first match wins per name).
pub const DEFAULT_PROFILE_DIRS: &[&str] = &[
    "/etc/sigmaos/firejail",
    "/usr/share/sigmaos/firejail",
    "/usr/local/share/sigmaos/firejail",
];

fn is_comment_or_empty(line: &str) -> bool {
    let t = line.trim_start();
    t.is_empty() || t.starts_with('#')
}

fn parse_mount_rule(line: &str, kind: MountKind, path: &str) -> Result<MountRule, String> {
    if path.is_empty() {
        return Err(format!("'{line}' requires a path argument"));
    }
    if !path.starts_with('/') && !path.starts_with('$') {
        return Err(format!("'{line}': path '{path}' is not absolute"));
    }
    Ok(MountRule {
        kind,
        path: path.to_string(),
    })
}

/// Parse profile text into a [`Profile`]. `name` labels the result;
/// `source` records provenance for diagnostics.
pub fn parse_profile(text: &str, name: &str, source: Option<&Path>) -> Result<Profile, String> {
    let mut cfg = Profile {
        name: name.to_string(),
        source: source.map(Path::to_path_buf),
        ..Profile::default()
    };
    parse_into(text, source, 0, &mut cfg)?;
    Ok(cfg)
}

fn parse_into(
    text: &str,
    source: Option<&Path>,
    depth: u8,
    cfg: &mut Profile,
) -> Result<(), String> {
    if depth > MAX_INCLUDE_DEPTH {
        return Err(format!(
            "include depth exceeded{}",
            source
                .map(|p| format!(" at {}", p.display()))
                .unwrap_or_default()
        ));
    }
    for raw in text.lines() {
        let line = raw.trim();
        if is_comment_or_empty(line) {
            continue;
        }
        let mut parts = line.split_whitespace();
        let directive = parts.next().unwrap_or("");
        match directive {
            "net" => {
                let arg = parts.next().unwrap_or("filter");
                cfg.net = Some(match arg {
                    "none" => NetPolicy::None,
                    "unrestricted" => NetPolicy::Unrestricted,
                    "filter" => NetPolicy::Filter,
                    other => {
                        cfg.warnings
                            .push(format!("unknown net policy '{other}' (using filter)"));
                        NetPolicy::Filter
                    }
                });
                // `net blacklist <addr>` / `net whitelist <file>` are
                // egress-filter details; record as warnings, not mounts.
                if let Some(rest) = parts.next() {
                    cfg.warnings.push(format!(
                        "net sub-directive '{rest}' recorded but not enforced by the namespace layer"
                    ));
                }
            }
            "protocol" => {
                let arg = parts.next().unwrap_or("default");
                if arg == "default" {
                    cfg.protocols = ["unix".to_string(), "inet".to_string()]
                        .into_iter()
                        .collect();
                } else {
                    for p in arg.split(',') {
                        let p = p.trim().to_lowercase();
                        if matches!(p.as_str(), "unix" | "inet" | "inet6" | "all") {
                            cfg.protocols
                                .insert(if p == "all" { "inet".to_string() } else { p });
                        } else {
                            cfg.warnings.push(format!("unknown protocol '{p}' ignored"));
                        }
                    }
                }
            }
            "private" => cfg.private = true,
            "private-tmp" => cfg.private_tmp = true,
            "whitelist" | "blacklist" | "read-only" | "read-write" | "noexec" | "nosuid"
            | "tmpfs" => {
                let arg = parts.next().unwrap_or("");
                let kind = match directive {
                    "whitelist" => MountKind::Whitelist,
                    "blacklist" => MountKind::Blacklist,
                    "read-only" => MountKind::ReadOnly,
                    "read-write" => MountKind::ReadWrite,
                    "noexec" => MountKind::NoExec,
                    "nosuid" => MountKind::NoSuid,
                    _ => MountKind::Tmpfs,
                };
                match parse_mount_rule(line, kind, arg) {
                    Ok(rule) => cfg.mounts.push(rule),
                    Err(e) => cfg.warnings.push(e),
                }
            }
            "seccomp" => cfg.seccomp = true,
            "nonewprivs" => cfg.nonewprivs = true,
            "caps.drop" | "caps.keep" => {
                let arg = parts.next().unwrap_or("");
                if directive == "caps.drop" {
                    for c in arg.split(',') {
                        let c = c.trim();
                        if !c.is_empty() {
                            cfg.caps_drop.push(c.to_string());
                        }
                    }
                } else {
                    cfg.warnings
                        .push("caps.keep is advisory only; not enforced".to_string());
                }
            }
            "env" => {
                let name = parts.next().unwrap_or("");
                if name.is_empty() {
                    cfg.warnings
                        .push("env directive missing variable name".to_string());
                } else {
                    let value = parts.collect::<Vec<_>>().join(" ");
                    cfg.env.push((
                        name.to_string(),
                        if value.is_empty() { None } else { Some(value) },
                    ));
                }
            }
            "quiet" => cfg.quiet = true,
            "disabled" => cfg.disabled = true,
            "join" => {
                for g in parts.next().unwrap_or("").split(',') {
                    let g = g.trim();
                    if !g.is_empty() {
                        cfg.joins.push(g.to_string());
                    }
                }
            }
            "include" => {
                let inc = parts.next().unwrap_or("");
                if inc.is_empty() {
                    cfg.warnings
                        .push("include directive missing file".to_string());
                    continue;
                }
                match resolve_include(inc, source, cfg) {
                    Ok((text, path)) => parse_into(&text, Some(&path), depth + 1, cfg)?,
                    Err(e) => cfg.warnings.push(e),
                }
            }
            other => {
                cfg.warnings
                    .push(format!("unsupported directive '{other}' ignored"));
            }
        }
    }
    Ok(())
}

/// Resolve an `include` target: relative to the including file first,
/// then each profile search directory, then as a literal path.
fn resolve_include(
    name: &str,
    source: Option<&Path>,
    cfg: &Profile,
) -> Result<(String, PathBuf), String> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(dir) = source.and_then(|p| p.parent()) {
        candidates.push(dir.join(name));
    }
    for d in profile_dirs(cfg) {
        candidates.push(PathBuf::from(d).join(name));
    }
    candidates.push(PathBuf::from(name));
    for c in candidates {
        if c.is_file() {
            let text = fs::read_to_string(&c)
                .map_err(|e| format!("cannot read include {}: {e}", c.display()))?;
            return Ok((text, c));
        }
    }
    Err(format!("include '{name}' not found"))
}

/// Profile search directories: env override, then defaults.
fn profile_dirs(_cfg: &Profile) -> Vec<String> {
    if let Ok(extra) = std::env::var("SIGMAOS_FIREJAIL_PROFILE_DIR") {
        return extra
            .split(':')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
    }
    DEFAULT_PROFILE_DIRS.iter().map(|s| s.to_string()).collect()
}

/// A profile database over one or more directories.
#[derive(Debug, Clone, Default)]
pub struct ProfileDb {
    /// Ordered search directories.
    pub dirs: Vec<PathBuf>,
}

impl ProfileDb {
    /// Database over the default search directories, the
    /// `SIGMAOS_FIREJAIL_PROFILE_DIR` env override, plus `extra_dirs`.
    pub fn new(extra_dirs: &[PathBuf]) -> Self {
        let mut dirs: Vec<PathBuf> = if let Ok(env) = std::env::var("SIGMAOS_FIREJAIL_PROFILE_DIR")
        {
            env.split(':')
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .collect()
        } else {
            DEFAULT_PROFILE_DIRS.iter().map(PathBuf::from).collect()
        };
        dirs.extend(extra_dirs.iter().cloned());
        Self { dirs }
    }

    /// List profile names (file stems) across all directories.
    pub fn list(&self) -> Vec<String> {
        let mut names = BTreeSet::new();
        for d in &self.dirs {
            if let Ok(rd) = fs::read_dir(d) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.extension().and_then(|s| s.to_str()) == Some("profile") {
                        if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                            names.insert(stem.to_string());
                        }
                    }
                }
            }
        }
        names.into_iter().collect()
    }

    /// Load `<name>.profile` from the first directory containing it.
    pub fn load(&self, name: &str) -> Result<Profile, ProfileError> {
        if name.contains('/') || name.ends_with(".profile") {
            let path = PathBuf::from(name);
            return load_file(&path).map_err(|e| match e {
                LoadErr::Io { path, source } => ProfileError::Io { path, source },
                LoadErr::Parse(m) => ProfileError::NotFound(format!("{name}: {m}")),
            });
        }
        for d in &self.dirs {
            let p = d.join(format!("{name}.profile"));
            if p.is_file() {
                return load_file(&p).map_err(|e| match e {
                    LoadErr::Io { path, source } => ProfileError::Io { path, source },
                    LoadErr::Parse(m) => ProfileError::NotFound(format!("{name}: {m}")),
                });
            }
        }
        Err(ProfileError::NotFound(name.to_string()))
    }

    /// Resolve the profile for a command: explicit name, else derive
    /// `<app>.profile` from the command basename, else `default.profile`.
    pub fn for_command(
        &self,
        explicit: Option<&str>,
        command: &[String],
    ) -> Result<Profile, ProfileError> {
        if let Some(name) = explicit {
            return self.load(name);
        }
        if let Some(cmd) = command.first() {
            let app = Path::new(cmd)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(cmd);
            for cand in [app.to_string(), "default".to_string()] {
                if let Ok(p) = self.load(&cand) {
                    return Ok(p);
                }
            }
            return Err(ProfileError::NotFound(format!("{app} (or default)")));
        }
        self.load("default")
    }
}

#[derive(Debug)]
enum LoadErr {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Parse(String),
}

fn load_file(path: &Path) -> Result<Profile, LoadErr> {
    let text = fs::read_to_string(path).map_err(|source| LoadErr::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("profile")
        .to_string();
    parse_profile(&text, &name, Some(path)).map_err(LoadErr::Parse)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_basic_directives() {
        // Arrange
        let text =
            "# comment\nnet none\nprivate\nseccomp\nprotocol unix,inet\nenv FOO bar baz\nquiet\n";
        // Act
        let p = parse_profile(text, "test", None).unwrap();
        // Assert
        assert_eq!(p.net, Some(NetPolicy::None));
        assert!(p.private && p.seccomp && p.quiet);
        assert!(p.protocols.contains("unix") && p.protocols.contains("inet"));
        assert_eq!(
            p.env,
            vec![("FOO".to_string(), Some("bar baz".to_string()))]
        );
    }

    #[test]
    fn parse_mount_rules_and_warnings() {
        // Arrange
        let text = "whitelist /home/user/docs\nblacklist /etc/shadow\nread-write relative/path\nnoexec /tmp/x\nbogus directive\n";
        // Act
        let p = parse_profile(text, "t", None).unwrap();
        // Assert
        assert_eq!(p.mounts.len(), 3);
        assert_eq!(p.mounts[0].kind, MountKind::Whitelist);
        assert_eq!(p.mounts[2].kind, MountKind::NoExec);
        assert!(p.warnings.iter().any(|w| w.contains("not absolute")));
        assert!(p
            .warnings
            .iter()
            .any(|w| w.contains("unsupported directive 'bogus'")));
    }

    #[test]
    fn include_resolves_relative_and_nested() {
        // Arrange
        let dir = std::env::temp_dir().join(format!("fj-inc-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("base.profile"), "private-tmp\n").unwrap();
        let main = dir.join("main.profile");
        fs::write(&main, "include base.profile\nnet none\n").unwrap();
        // Act
        let p = load_file(&main).unwrap();
        // Assert
        assert!(p.private_tmp);
        assert_eq!(p.net, Some(NetPolicy::None));
    }

    #[test]
    fn db_list_and_for_command_fallback() {
        // Arrange
        let dir = std::env::temp_dir().join(format!("fj-db-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("firefox.profile"), "net filter\n").unwrap();
        fs::write(dir.join("default.profile"), "private\n").unwrap();
        let db = ProfileDb { dirs: vec![dir] };
        // Act + Assert
        assert_eq!(
            db.list(),
            vec!["default".to_string(), "firefox".to_string()]
        );
        assert_eq!(
            db.for_command(None, &["/usr/bin/firefox".to_string()])
                .unwrap()
                .name,
            "firefox"
        );
        assert_eq!(
            db.for_command(None, &["/usr/bin/unknown-app".to_string()])
                .unwrap()
                .name,
            "default"
        );
        assert!(db.for_command(Some("missing"), &[]).is_err());
    }
}
