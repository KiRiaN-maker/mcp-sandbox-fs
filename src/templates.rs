//! Starter policies for `mcp-pulse init`.
//!
//! The templates are the files in the repository's `examples/` directory,
//! embedded at compile time, so the documented examples and the generated
//! files can never drift apart.

/// A starter policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Template {
    /// Profile name, as passed to `mcp-pulse init --profile`.
    pub name: &'static str,
    /// One-line description.
    pub description: &'static str,
    /// TOML source.
    pub source: &'static str,
}

/// All bundled profiles; the first one is the default.
pub const TEMPLATES: &[Template] = &[
    Template {
        name: "balanced",
        description: "block destructive tools and credential files, mask secrets, generous rate limit",
        source: include_str!("../examples/balanced.toml"),
    },
    Template {
        name: "strict-readonly",
        description: "read-only tools only, path-traversal and credential rules, tight size and rate limits",
        source: include_str!("../examples/strict-readonly.toml"),
    },
    Template {
        name: "claude-code-dev",
        description: "for coding agents: block destructive shell/git commands, cap result sizes, log arguments",
        source: include_str!("../examples/claude-code-dev.toml"),
    },
    Template {
        name: "audit-only",
        description: "block nothing, record what the rules would block, mask secrets",
        source: include_str!("../examples/audit-only.toml"),
    },
];

/// Looks up a profile by name.
pub fn find(name: &str) -> Option<&'static Template> {
    TEMPLATES.iter().find(|t| t.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::{check_source, Severity};
    use crate::config::PolicyFile;
    use crate::policy::{Policy, ToolCall, Violation};
    use serde_json::json;
    use std::time::Instant;

    #[test]
    fn every_template_is_clean() {
        for template in TEMPLATES {
            let report = check_source(template.source);
            let problems: Vec<_> = report
                .findings
                .iter()
                .filter(|f| f.severity != Severity::Note)
                .collect();
            assert!(problems.is_empty(), "{}: {problems:#?}", template.name);
            assert!(report.summary.is_some(), "{}", template.name);
        }
    }

    #[test]
    fn lookup() {
        assert_eq!(find("balanced").unwrap().name, "balanced");
        assert!(find("nope").is_none());
    }

    fn verdict(policy: &Policy, tool: &str, arguments: serde_json::Value) -> Option<String> {
        let call = ToolCall {
            name: tool,
            arguments: Some(&arguments),
        };
        policy
            .evaluate_tool_call(&call, 64, Instant::now())
            .map(|v| match v {
                Violation::ArgumentRule { rule, .. } => rule,
                other => other.reason().to_owned(),
            })
    }

    #[test]
    fn bundled_rules_block_what_they_promise() {
        let policy = Policy::from_config(
            &PolicyFile::from_toml(find("claude-code-dev").unwrap().source).unwrap(),
        )
        .unwrap();
        let blocked = [
            (
                "read_file",
                json!({"path": "/srv/app/.env"}),
                "dotenv-files",
            ),
            ("read_file", json!({"path": ".env.local"}), "dotenv-files"),
            (
                "run_shell",
                json!({"command": "cat .env | head"}),
                "dotenv-files",
            ),
            ("read_file", json!({"path": "~/.ssh/config"}), "ssh-keys"),
            (
                "read_file",
                json!({"path": "/home/dev/.ssh/id_ed25519"}),
                "ssh-keys",
            ),
            (
                "read_file",
                json!({"path": "C:\\Users\\dev\\.aws\\credentials"}),
                "cloud-credentials",
            ),
            (
                "read_file",
                json!({"path": "/home/dev/.kube/config"}),
                "cloud-credentials",
            ),
            (
                "run_shell",
                json!({"command": "rm -rf /"}),
                "destructive-shell",
            ),
            (
                "bash",
                json!({"cmd": "sudo rm -fr --no-preserve-root /"}),
                "destructive-shell",
            ),
            (
                "exec",
                json!({"argv": ["mkfs.ext4", "/dev/sda1"]}),
                "destructive-shell",
            ),
            (
                "run_shell",
                json!({"command": "git push origin main --force"}),
                "git-history-rewrite",
            ),
            (
                "git_command",
                json!({"args": "reset --hard HEAD~3", "cmd": "git reset --hard HEAD~3"}),
                "git-history-rewrite",
            ),
            ("delete_repo", json!({}), "tool_denied"),
        ];
        for (tool, args, expected) in blocked {
            assert_eq!(
                verdict(&policy, tool, args.clone()).as_deref(),
                Some(expected),
                "{tool} {args}"
            );
        }
        let allowed = [
            ("read_file", json!({"path": "src/environment.rs"})),
            ("read_file", json!({"path": "docs/.envelope"})),
            ("read_file", json!({"path": "id_rsa.pub.md"})),
            (
                "write_file",
                json!({"path": "notes.md", "content": "never run rm -rf on a shared box"}),
            ),
            ("run_shell", json!({"command": "rm -r build/"})),
            (
                "run_shell",
                json!({"command": "git push --force-with-lease"}),
            ),
            ("run_shell", json!({"command": "cargo test --all-targets"})),
        ];
        for (tool, args) in allowed {
            assert_eq!(verdict(&policy, tool, args.clone()), None, "{tool} {args}");
        }
    }

    #[test]
    fn strict_profile_blocks_traversal_and_system_files() {
        let policy = Policy::from_config(
            &PolicyFile::from_toml(find("strict-readonly").unwrap().source).unwrap(),
        )
        .unwrap();
        assert_eq!(
            verdict(&policy, "read_file", json!({"path": "../../secrets"})).as_deref(),
            Some("path-traversal")
        );
        assert_eq!(
            verdict(&policy, "read_file", json!({"path": "/proc/self/environ"})).as_deref(),
            Some("system-files")
        );
        assert_eq!(
            verdict(&policy, "read_file", json!({"path": "src/lib.rs"})),
            None
        );
        assert_eq!(
            verdict(&policy, "write_file", json!({})).as_deref(),
            Some("read_only")
        );
        assert_eq!(
            verdict(&policy, "shell_exec", json!({})).as_deref(),
            Some("tool_denied")
        );
    }
}
