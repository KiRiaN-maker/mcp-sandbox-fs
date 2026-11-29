//! The `policy.toml` file format.
//!
//! The structures in this module mirror the TOML document one to one. They
//! are validated and compiled into a [`crate::policy::Policy`] and a
//! [`crate::redact::Redactor`] before the proxy starts. Unknown keys are
//! rejected so that a typo such as `deny_tool` fails loudly instead of
//! silently disabling a rule.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Errors raised while loading or compiling a policy.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The policy file could not be read.
    #[error("failed to read policy file {}: {source}", path.display())]
    Io {
        /// Path that was read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The file is not valid TOML or does not match the schema.
    #[error("invalid policy file: {0}")]
    Toml(#[from] toml::de::Error),
    /// A regular expression failed to compile.
    #[error("{field}: invalid regular expression: {message}")]
    Regex {
        /// Location of the pattern in the policy, e.g. `rules[2].pattern`.
        field: String,
        /// Compiler diagnostic.
        message: String,
    },
    /// A value is syntactically valid but not acceptable.
    #[error("{field}: {message}")]
    Invalid {
        /// Location of the value in the policy.
        field: String,
        /// What is wrong with it.
        message: String,
    },
}

/// Whether violations are blocked or only recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Block requests that violate the policy.
    #[default]
    Enforce,
    /// Forward everything; record what would have been blocked.
    Audit,
}

impl Mode {
    /// The lowercase name used in configuration and logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Enforce => "enforce",
            Mode::Audit => "audit",
        }
    }
}

/// How a blocked `tools/call` is answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockResponse {
    /// A JSON-RPC error response.
    #[default]
    Error,
    /// A successful response carrying a `CallToolResult` with `isError: true`.
    ///
    /// MCP clients show tool results to the model, so the model learns why
    /// the call was refused and can adapt.
    ToolResult,
}

/// Root of `policy.toml`.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyFile {
    /// `enforce` (default) or `audit`.
    pub mode: Mode,
    /// Shape of the response sent for blocked tool calls.
    pub block_response: BlockResponse,
    /// Tool allow/deny lists and read-only mode.
    pub tools: ToolsSection,
    /// Size and rate limits.
    pub limits: LimitsSection,
    /// Argument rules: regular expressions that must not match any argument.
    pub rules: Vec<RuleSpec>,
    /// Secret redaction settings.
    pub redaction: RedactionSection,
    /// Audit log settings.
    pub audit: AuditSection,
}

/// `[tools]`: which tools may be called.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ToolsSection {
    /// Glob patterns of tools that may be called. Empty means "all tools".
    pub allow: Vec<String>,
    /// Glob patterns of tools that may never be called. Deny wins over allow.
    pub deny: Vec<String>,
    /// Only allow tools known to be read-only.
    pub read_only: bool,
    /// Glob patterns of tools to treat as read-only in addition to the ones
    /// the server annotates with `readOnlyHint: true`.
    pub read_only_tools: Vec<String>,
    /// Honor the `readOnlyHint` annotation from the server's `tools/list`.
    pub trust_annotations: bool,
    /// Remove tools the policy would block from `tools/list` responses.
    pub hide_denied: bool,
}

impl Default for ToolsSection {
    fn default() -> Self {
        Self {
            allow: Vec::new(),
            deny: Vec::new(),
            read_only: false,
            read_only_tools: Vec::new(),
            trust_annotations: true,
            hide_denied: true,
        }
    }
}

/// `[limits]`: payload sizes and call budgets. `0` disables a limit.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsSection {
    /// Largest accepted `tools/call` or `resources/read` request, in bytes.
    pub max_payload_bytes: u64,
    /// Largest server response forwarded to the client, in bytes.
    pub max_response_bytes: u64,
    /// Budget of `tools/call` requests per rolling minute, across all tools.
    pub calls_per_minute: u32,
    /// Budgets per rolling minute for tools matching a glob pattern. Each
    /// pattern has its own budget shared by every tool it matches.
    pub per_tool: BTreeMap<String, u32>,
}

/// `[[rules]]`: an argument rule.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    /// Unique rule name, reported when the rule blocks a call.
    pub name: String,
    /// Regular expression matched against every string in the arguments.
    pub pattern: String,
    /// Glob patterns of tools the rule applies to. Empty means all tools and
    /// `resources/read` URIs.
    #[serde(default)]
    pub tools: Vec<String>,
    /// Human-readable explanation, included in block messages.
    #[serde(default)]
    pub description: Option<String>,
}

/// `[redaction]`: secret masking in server output.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RedactionSection {
    /// Master switch.
    pub enabled: bool,
    /// Also redact the server's stderr stream.
    pub stderr: bool,
    /// Names of built-in detectors to turn off.
    pub disable: Vec<String>,
    /// Additional detectors.
    pub custom: Vec<CustomDetectorSpec>,
}

impl Default for RedactionSection {
    fn default() -> Self {
        Self {
            enabled: true,
            stderr: true,
            disable: Vec::new(),
            custom: Vec::new(),
        }
    }
}

/// `[[redaction.custom]]`: a user-defined secret pattern.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CustomDetectorSpec {
    /// Detector name, used in `[REDACTED:<name>]` markers. Lowercase letters,
    /// digits and underscores.
    pub name: String,
    /// Regular expression. If it has a capture group named `secret`, only
    /// that group is masked; otherwise the whole match is.
    pub pattern: String,
}

/// `[audit]`: the JSONL audit log.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuditSection {
    /// File that receives one JSON record per line. Relative paths are
    /// resolved against the directory containing the policy file.
    pub path: Option<PathBuf>,
    /// Include (redacted, size-capped) tool arguments in call records.
    pub include_arguments: bool,
}

impl PolicyFile {
    /// Parses a policy from TOML source.
    pub fn from_toml(source: &str) -> Result<Self, ConfigError> {
        Ok(toml::from_str(source)?)
    }

    /// Reads and parses a policy file. A relative `[audit].path` is resolved
    /// against the file's directory.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let source = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_owned(),
            source,
        })?;
        let mut policy = Self::from_toml(&source)?;
        if let Some(audit_path) = &policy.audit.path {
            if audit_path.is_relative() {
                let base = path.parent().unwrap_or_else(|| Path::new(""));
                policy.audit.path = Some(base.join(audit_path));
            }
        }
        Ok(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_file_uses_defaults() {
        let policy = PolicyFile::from_toml("").unwrap();
        assert_eq!(policy, PolicyFile::default());
        assert_eq!(policy.mode, Mode::Enforce);
        assert!(policy.tools.trust_annotations);
        assert!(policy.tools.hide_denied);
        assert!(policy.redaction.enabled);
        assert!(policy.redaction.stderr);
    }

    #[test]
    fn parses_full_document() {
        let policy = PolicyFile::from_toml(
            r#"
            mode = "audit"
            block_response = "tool_result"

            [tools]
            allow = ["read_*"]
            deny = ["*delete*"]
            read_only = true
            read_only_tools = ["search"]
            trust_annotations = false
            hide_denied = false

            [limits]
            max_payload_bytes = 1024
            max_response_bytes = 2048
            calls_per_minute = 60

            [limits.per_tool]
            "web_*" = 5

            [[rules]]
            name = "env"
            pattern = '\.env'
            tools = ["read_*"]
            description = "dotenv files"

            [redaction]
            enabled = true
            stderr = false
            disable = ["jwt"]

            [[redaction.custom]]
            name = "acme"
            pattern = 'acme_[a-z]{8}'

            [audit]
            path = "audit.jsonl"
            include_arguments = true
            "#,
        )
        .unwrap();
        assert_eq!(policy.mode, Mode::Audit);
        assert_eq!(policy.block_response, BlockResponse::ToolResult);
        assert_eq!(policy.tools.allow, ["read_*"]);
        assert!(!policy.tools.trust_annotations);
        assert_eq!(policy.limits.per_tool.get("web_*"), Some(&5));
        assert_eq!(policy.rules[0].tools, ["read_*"]);
        assert_eq!(policy.redaction.custom[0].name, "acme");
        assert!(policy.audit.include_arguments);
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let err = PolicyFile::from_toml("[tools]\ndeny_tool = [\"x\"]\n").unwrap_err();
        assert!(err.to_string().contains("deny_tool"), "{err}");
        assert!(PolicyFile::from_toml("mdoe = \"audit\"").is_err());
        assert!(PolicyFile::from_toml("mode = \"block\"").is_err());
    }

    #[test]
    fn relative_audit_path_is_resolved_against_policy_dir() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.toml");
        fs::write(&path, "[audit]\npath = \"logs/audit.jsonl\"\n").unwrap();
        let policy = PolicyFile::load(&path).unwrap();
        assert_eq!(
            policy.audit.path.unwrap(),
            dir.path().join("logs/audit.jsonl")
        );
    }

    #[test]
    fn missing_file_reports_path() {
        let err = PolicyFile::load(Path::new("/definitely/not/here.toml")).unwrap_err();
        assert!(err.to_string().contains("/definitely/not/here.toml"));
    }
}
