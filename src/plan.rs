//! Translate a parsed [`Profile`] into a concrete sandbox plan and a
//! `sigmaos-bwrap`-compatible argv.
//!
//! The plan is the inspectable intermediate representation (`--dry-run`,
//! `--json`, `explain`); the argv is what actually gets exec'd through
//! the SigmaOS-bubblewrap component.

use crate::profile::{MountKind, NetPolicy, Profile};

/// A mount operation in the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanMount {
    /// bwrap-style operation (`ro-bind`, `bind`, `tmpfs`, `bind-try`…).
    pub op: &'static str,
    /// Source path (`""` for tmpfs).
    pub src: String,
    /// Destination path inside the sandbox.
    pub dst: String,
}

/// Policy notes that cannot be expressed in the argv but must be
/// surfaced honestly (seccomp fd, protocol families, caps, joins…).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanNote {
    /// Directive that produced the note.
    pub directive: String,
    /// Human-readable explanation.
    pub detail: String,
}

/// The effective sandbox plan for one command.
#[derive(Debug, Clone, Default)]
pub struct SandboxPlan {
    /// Whether sandboxing is active (false when profile is `disabled`).
    pub sandboxed: bool,
    /// Namespaces to unshare (sorted, stable order).
    pub namespaces: Vec<&'static str>,
    /// Whether the host network namespace is shared.
    pub share_net: bool,
    /// Mount operations, in application order.
    pub mounts: Vec<PlanMount>,
    /// Environment assignments (`None` = pass through host value).
    pub env: Vec<(String, Option<String>)>,
    /// Capability drops.
    pub cap_drop: Vec<String>,
    /// Whether seccomp-bpf syscall filtering is enabled.
    pub seccomp: bool,
    /// Whether PR_SET_NO_NEW_PRIVS / new session is enforced.
    pub nonewprivs: bool,
    /// Landlock read-only paths derived from mount policy.
    pub landlock_ro: Vec<String>,
    /// Landlock read-write paths derived from mount policy.
    pub landlock_rw: Vec<String>,
    /// Policy notes / unsupported-at-exec items.
    pub notes: Vec<PlanNote>,
    /// Profile warnings carried through from parsing.
    pub warnings: Vec<String>,
}

fn note(notes: &mut Vec<PlanNote>, directive: &str, detail: impl Into<String>) {
    notes.push(PlanNote {
        directive: directive.to_string(),
        detail: detail.into(),
    });
}

/// Build the [`SandboxPlan`] for `profile` running `command`.
/// `home` is the caller's `$HOME` used to expand `private`.
pub fn build_plan(profile: &Profile, _command: &[String], home: &str) -> SandboxPlan {
    let mut plan = SandboxPlan {
        sandboxed: !profile.disabled,
        warnings: profile.warnings.clone(),
        ..SandboxPlan::default()
    };
    if profile.disabled {
        note(
            &mut plan.notes,
            "disabled",
            "profile disables sandboxing; command runs unsandboxed",
        );
        return plan;
    }

    // Namespaces: the backend always isolates the mount namespace when
    // mounts are applied; user/pid/ipc/uts/cgroup are explicit. Net
    // follows the `net` policy.
    plan.namespaces = vec!["user", "pid", "ipc", "uts", "cgroup"];
    match profile.net.clone().unwrap_or(NetPolicy::Filter) {
        NetPolicy::None => {
            plan.namespaces.push("net");
        }
        NetPolicy::Unrestricted => {
            plan.share_net = true;
        }
        NetPolicy::Filter => {
            plan.namespaces.push("net");
            note(
                &mut plan.notes,
                "net filter",
                "net namespace isolated; host egress rules are not installed by this layer",
            );
        }
    }
    plan.namespaces.sort_unstable();

    // Protocol families cannot be enforced by unshare; record honestly.
    if !profile.protocols.is_empty() {
        note(
            &mut plan.notes,
            "protocol",
            format!(
                "socket families limited to [{}] — enforcement requires seccomp/Landlock, recorded only",
                profile.protocols.iter().cloned().collect::<Vec<_>>().join(", ")
            ),
        );
    }

    // private / private-tmp
    if profile.private_tmp || profile.private {
        plan.mounts.push(PlanMount {
            op: "tmpfs",
            src: String::new(),
            dst: "/tmp".to_string(),
        });
    }
    if profile.private {
        let home = if home.is_empty() { "$HOME" } else { home };
        plan.mounts.push(PlanMount {
            op: "tmpfs",
            src: String::new(),
            dst: home.to_string(),
        });
    }

    // Mount rules
    for m in &profile.mounts {
        match m.kind {
            MountKind::Whitelist | MountKind::ReadOnly => plan.mounts.push(PlanMount {
                op: "ro-bind-try",
                src: m.path.clone(),
                dst: m.path.clone(),
            }),
            MountKind::ReadWrite => plan.mounts.push(PlanMount {
                op: "bind-try",
                src: m.path.clone(),
                dst: m.path.clone(),
            }),
            MountKind::Blacklist => plan.mounts.push(PlanMount {
                op: "tmpfs",
                src: String::new(),
                dst: m.path.clone(),
            }),
            MountKind::Tmpfs => plan.mounts.push(PlanMount {
                op: "tmpfs",
                src: String::new(),
                dst: m.path.clone(),
            }),
            MountKind::NoExec | MountKind::NoSuid => {
                let flag = match m.kind {
                    MountKind::NoExec => "noexec",
                    _ => "nosuid",
                };
                note(
                    &mut plan.notes,
                    flag,
                    format!(
                        "{flag} {} — mount flag not expressible via sigmaos-bwrap argv",
                        m.path
                    ),
                );
            }
        }
    }

    // seccomp / caps / nonewprivs / landlock
    plan.seccomp = profile.seccomp;
    if profile.seccomp {
        note(
            &mut plan.notes,
            "seccomp",
            "seccomp-bpf default filter enabled (--seccomp-default)",
        );
    }
    plan.cap_drop = profile.caps_drop.clone();
    if !plan.cap_drop.is_empty() {
        note(
            &mut plan.notes,
            "caps.drop",
            format!("capabilities dropped: {}", plan.cap_drop.join(", ")),
        );
    }
    plan.nonewprivs = profile.nonewprivs;
    if profile.nonewprivs {
        note(
            &mut plan.notes,
            "nonewprivs",
            "no_new_privs enforced via --new-session",
        );
    }
    for m in &plan.mounts {
        match m.op {
            "ro-bind-try" => plan.landlock_ro.push(m.dst.clone()),
            "bind-try" => plan.landlock_rw.push(m.dst.clone()),
            _ => {}
        }
    }
    if !profile.joins.is_empty() {
        note(
            &mut plan.notes,
            "join",
            format!(
                "supplementary groups [{}] not applied",
                profile.joins.join(", ")
            ),
        );
    }

    plan.env = profile.env.clone();
    plan
}

/// Render the plan as `sigmaos-bwrap` argv (without the binary name).
/// `env_passthrough` resolves `env NAME` entries against the current
/// process environment; missing vars are skipped.
pub fn bwrap_argv(plan: &SandboxPlan, command: &[String]) -> Vec<String> {
    let mut argv: Vec<String> = Vec::new();
    if plan.share_net {
        argv.push("--share-net".to_string());
    }
    for ns in &plan.namespaces {
        match *ns {
            "net" if !plan.share_net => argv.push("--unshare-net".to_string()),
            "net" => {}
            other => argv.push(format!("--unshare-{other}")),
        }
    }
    for m in &plan.mounts {
        match m.op {
            "tmpfs" => {
                argv.push("--tmpfs".to_string());
                argv.push(m.dst.clone());
            }
            "ro-bind-try" => {
                argv.push("--ro-bind-try".to_string());
                argv.push(m.src.clone());
                argv.push(m.dst.clone());
            }
            "bind-try" => {
                argv.push("--bind-try".to_string());
                argv.push(m.src.clone());
                argv.push(m.dst.clone());
            }
            _ => {}
        }
    }
    for (k, v) in &plan.env {
        match v {
            Some(val) => {
                argv.push("--setenv".to_string());
                argv.push(k.clone());
                argv.push(val.clone());
            }
            None => {
                if let Ok(val) = std::env::var(k) {
                    argv.push("--setenv".to_string());
                    argv.push(k.clone());
                    argv.push(val);
                }
            }
        }
    }
    for c in &plan.cap_drop {
        argv.push("--cap-drop".to_string());
        argv.push(c.clone());
    }
    if plan.seccomp {
        argv.push("--seccomp-default".to_string());
    }
    if plan.nonewprivs {
        argv.push("--new-session".to_string());
    }
    argv.push("--".to_string());
    argv.extend(command.iter().cloned());
    argv
}

/// Plain-text rendering for `explain`/`--dry-run`.
pub fn plan_text(plan: &SandboxPlan, command: &[String]) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "sandboxed: {}\ncommand: {}\n",
        plan.sandboxed,
        command.join(" ")
    ));
    if plan.share_net {
        out.push_str("network: shared (host net namespace)\n");
    } else {
        out.push_str("network: isolated (unshare-net)\n");
    }
    out.push_str(&format!("namespaces: {}\n", plan.namespaces.join(", ")));
    for m in &plan.mounts {
        out.push_str(&format!("mount: {} {} -> {}\n", m.op, m.src, m.dst));
    }
    for (k, v) in &plan.env {
        out.push_str(&format!(
            "env: {}={}\n",
            k,
            v.clone().unwrap_or_else(|| "<host>".to_string())
        ));
    }
    if !plan.cap_drop.is_empty() {
        out.push_str(&format!("cap-drop: {}\n", plan.cap_drop.join(", ")));
    }
    out.push_str(&format!("seccomp: {}\n", plan.seccomp));
    out.push_str(&format!("nonewprivs: {}\n", plan.nonewprivs));
    if !plan.landlock_ro.is_empty() || !plan.landlock_rw.is_empty() {
        out.push_str(&format!(
            "landlock: ro=[{}] rw=[{}]\n",
            plan.landlock_ro.join(", "),
            plan.landlock_rw.join(", ")
        ));
    }
    for n in &plan.notes {
        out.push_str(&format!("note [{}]: {}\n", n.directive, n.detail));
    }
    for w in &plan.warnings {
        out.push_str(&format!("warning: {w}\n"));
    }
    out
}

/// Minimal JSON rendering (no serde dependency — hand-rolled like the
/// rest of the fleet).
pub fn plan_json(plan: &SandboxPlan, command: &[String], bwrap_bin: &str) -> String {
    fn esc(s: &str) -> String {
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
    }
    let mut out = String::from("{\n");
    out.push_str(&format!("  \"sandboxed\": {},\n", plan.sandboxed));
    out.push_str(&format!(
        "  \"command\": [{}],\n",
        command
            .iter()
            .map(|c| format!("\"{}\"", esc(c)))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str(&format!("  \"bwrap_bin\": \"{}\",\n", esc(bwrap_bin)));
    out.push_str(&format!(
        "  \"namespaces\": [{}],\n",
        plan.namespaces
            .iter()
            .map(|n| format!("\"{n}\""))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str(&format!("  \"share_net\": {},\n", plan.share_net));
    let mounts = plan
        .mounts
        .iter()
        .map(|m| {
            format!(
                "{{\"op\":\"{}\",\"src\":\"{}\",\"dst\":\"{}\"}}",
                m.op,
                esc(&m.src),
                esc(&m.dst)
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    out.push_str(&format!("  \"mounts\": [{mounts}],\n"));
    let env = plan
        .env
        .iter()
        .map(|(k, v)| {
            format!(
                "{{\"name\":\"{}\",\"value\":{}}}",
                esc(k),
                v.as_ref()
                    .map(|s| format!("\"{}\"", esc(s)))
                    .unwrap_or_else(|| "null".to_string())
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    out.push_str(&format!("  \"env\": [{env}],\n"));
    out.push_str(&format!(
        "  \"cap_drop\": [{}],\n",
        plan.cap_drop
            .iter()
            .map(|c| format!("\"{}\"", esc(c)))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    let notes = plan
        .notes
        .iter()
        .map(|n| {
            format!(
                "{{\"directive\":\"{}\",\"detail\":\"{}\"}}",
                esc(&n.directive),
                esc(&n.detail)
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    out.push_str(&format!("  \"notes\": [{notes}],\n"));
    let warns = plan
        .warnings
        .iter()
        .map(|w| format!("\"{}\"", esc(w)))
        .collect::<Vec<_>>()
        .join(", ");
    out.push_str(&format!("  \"warnings\": [{warns}]\n"));
    out.push_str("}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::parse_profile;

    #[test]
    fn net_none_isolates_and_net_unrestricted_shares() {
        // Arrange
        let none = parse_profile("net none\n", "a", None).unwrap();
        let open = parse_profile("net unrestricted\n", "b", None).unwrap();
        // Act
        let pn = build_plan(&none, &["x".into()], "/home/u");
        let po = build_plan(&open, &["x".into()], "/home/u");
        // Assert
        assert!(pn.namespaces.contains(&"net") && !pn.share_net);
        assert!(po.share_net && !po.namespaces.contains(&"net"));
    }

    #[test]
    fn mount_kinds_map_to_bwrap_ops() {
        // Arrange
        let p = parse_profile(
            "whitelist /a\nblacklist /b\nread-write /c\ntmpfs /d\n",
            "m",
            None,
        )
        .unwrap();
        // Act
        let plan = build_plan(&p, &["x".into()], "/home/u");
        // Assert
        let ops: Vec<&str> = plan.mounts.iter().map(|m| m.op).collect();
        assert_eq!(ops, vec!["ro-bind-try", "tmpfs", "bind-try", "tmpfs"]);
    }

    #[test]
    fn disabled_profile_produces_unsandboxed_plan() {
        // Arrange
        let p = parse_profile("disabled\nnet none\n", "d", None).unwrap();
        // Act
        let plan = build_plan(&p, &["x".into()], "/home/u");
        // Assert
        assert!(!plan.sandboxed);
        assert!(plan.namespaces.is_empty());
        assert!(plan.notes.iter().any(|n| n.directive == "disabled"));
    }

    #[test]
    fn argv_ends_with_dashdash_and_command() {
        // Arrange
        let p = parse_profile("net none\nenv EDITOR vim\n", "e", None).unwrap();
        let plan = build_plan(&p, &["nano".into(), "f.txt".into()], "/home/u");
        // Act
        let argv = bwrap_argv(&plan, &["nano".into(), "f.txt".into()]);
        // Assert
        let dd = argv.iter().position(|a| a == "--").unwrap();
        assert_eq!(&argv[dd + 1..], &["nano", "f.txt"]);
        assert!(argv.iter().any(|a| a == "--unshare-net"));
        assert!(argv
            .windows(2)
            .any(|w| w[0] == "--setenv" && w[1] == "EDITOR"));
    }

    #[test]
    fn seccomp_nonewprivs_and_landlock_are_planned_and_emitted() {
        // Arrange
        let p = parse_profile(
            "seccomp\nnonewprivs\nwhitelist /usr\nread-write /tmp/work\n",
            "sec",
            None,
        )
        .unwrap();
        // Act
        let plan = build_plan(&p, &["id".into()], "/home/u");
        let argv = bwrap_argv(&plan, &["id".into()]);
        // Assert
        assert!(plan.seccomp);
        assert!(plan.nonewprivs);
        assert_eq!(plan.landlock_ro, vec!["/usr"]);
        assert_eq!(plan.landlock_rw, vec!["/tmp/work"]);
        assert!(argv.iter().any(|a| a == "--seccomp-default"));
        assert!(argv.iter().any(|a| a == "--new-session"));
    }
}
