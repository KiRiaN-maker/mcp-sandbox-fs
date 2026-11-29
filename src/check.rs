//! Policy validation (`mcp-pulse check`).
//!
//! Unlike [`Policy::from_config`], which stops at the first problem, the
//! checker reports every error it can find, and adds warnings for
//! configurations that are valid but almost certainly not what was meant:
//! shadowed allow entries, rules that match ordinary input, budgets that can
//! never trigger, and so on.

use std::collections::HashSet;
use std::fmt;
use std::path::Path;

use regex::Regex;

use crate::config::{ConfigError, Mode, PolicyFile};
use crate::glob::Glob;
use crate::policy::{compile_rule_regex, Policy};
use crate::redact::{builtin_detectors, Redactor};

/// Severity of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// The policy cannot be used.
    Error,
    /// The policy works but probably not as intended.
    Warning,
    /// Informational.
    Note,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Note => "note",
        })
    }
}

/// One problem found in a policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What is wrong, prefixed with the location in the file.
    pub message: String,
}

/// Result of checking a policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Problems found, errors first.
    pub findings: Vec<Finding>,
    /// One-line description of the policy, when it compiled.
    pub summary: Option<String>,
}

impl Report {
    /// Number of errors.
    pub fn errors(&self) -> usize {
        self.count(Severity::Error)
    }

    /// Number of warnings.
    pub fn warnings(&self) -> usize {
        self.count(Severity::Warning)
    }

    fn count(&self, severity: Severity) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == severity)
            .count()
    }

    /// `true` if the policy is usable (and, with `strict`, warning-free).
    pub fn passed(&self, strict: bool) -> bool {
        self.errors() == 0 && (!strict || self.warnings() == 0)
    }

    fn push(&mut self, severity: Severity, message: impl Into<String>) {
        self.findings.push(Finding {
            severity,
            message: message.into(),
        });
    }
}

/// Strings that no sensible argument rule or custom detector should match.
const ORDINARY_INPUT: &[&str] = &[
    "README.md",
    "src/main.rs",
    "/tmp/project/notes.txt",
    "hello world",
    "SELECT id, name FROM users LIMIT 10",
    "2026-01-01",
    "https://example.com/index.html",
    "{\"page\": 2}",
];

/// Checks a policy file on disk.
pub fn check_file(path: &Path) -> Report {
    match std::fs::read_to_string(path) {
        Ok(source) => check_source(&source),
        Err(err) => {
            let mut report = Report::default();
            report.push(
                Severity::Error,
                format!("cannot read {}: {err}", path.display()),
            );
            report
        }
    }
}

/// Checks policy source text.
pub fn check_source(source: &str) -> Report {
    let mut report = Report::default();
    let file = match PolicyFile::from_toml(source) {
        Ok(file) => file,
        Err(err) => {
            let message = match err {
                ConfigError::Toml(e) => e.to_string().trim_end().to_owned(),
                other => other.to_string(),
            };
            report.push(Severity::Error, message);
            return report;
        }
    };

    let allow = check_globs(&mut report, "tools.allow", &file.tools.allow);
    let deny = check_globs(&mut report, "tools.deny", &file.tools.deny);
    check_globs(
        &mut report,
        "tools.read_only_tools",
        &file.tools.read_only_tools,
    );
    check_tool_lists(&mut report, &file, &allow, &deny);
    check_limits(&mut report, &file, &deny);
    check_rules(&mut report, &file, &deny);
    check_redaction(&mut report, &file);

    if report.errors() == 0 {
        // Everything was validated piecemeal; compiling the whole policy is
        // the final confirmation.
        match Policy::from_config(&file).and_then(|_| Redactor::from_config(&file.redaction)) {
            Ok(redactor) => report.summary = Some(describe(&file, &redactor)),
            Err(err) => report.push(Severity::Error, err.to_string()),
        }
    }
    if file.mode == Mode::Audit {
        report.push(
            Severity::Note,
            "mode = \"audit\": violations are recorded but nothing is blocked",
        );
    }
    report.findings.sort_by_key(|f| f.severity);
    report
}

fn check_globs(report: &mut Report, field: &str, patterns: &[String]) -> Vec<Option<Glob>> {
    let mut seen = HashSet::new();
    patterns
        .iter()
        .enumerate()
        .map(|(i, pattern)| {
            if !seen.insert(pattern.as_str()) {
                report.push(
                    Severity::Warning,
                    format!("{field}[{i}]: duplicate pattern `{pattern}`"),
                );
            }
            match Glob::new(pattern) {
                Ok(glob) => Some(glob),
                Err(err) => {
                    report.push(Severity::Error, format!("{field}[{i}]: {err}"));
                    None
                }
            }
        })
        .collect()
}

fn check_tool_lists(
    report: &mut Report,
    file: &PolicyFile,
    allow: &[Option<Glob>],
    deny: &[Option<Glob>],
) {
    let deny: Vec<&Glob> = deny.iter().flatten().collect();
    if let Some(everything) = deny.iter().find(|g| g.matches_everything()) {
        report.push(
            Severity::Warning,
            format!("tools.deny contains `{everything}`, so every tool call will be blocked"),
        );
    }
    for (i, glob) in allow.iter().enumerate() {
        let Some(glob) = glob else { continue };
        if deny.iter().any(|d| d.as_str() == glob.as_str()) {
            report.push(
                Severity::Warning,
                format!("tools.allow[{i}]: `{glob}` is also in tools.deny (deny wins)"),
            );
        } else if glob.is_literal() {
            if let Some(d) = deny.iter().find(|d| d.is_match(glob.as_str())) {
                report.push(
                    Severity::Warning,
                    format!(
                        "tools.allow[{i}]: `{glob}` is always blocked by tools.deny pattern `{d}`"
                    ),
                );
            }
        }
    }
    let tools = &file.tools;
    if tools.read_only && !tools.trust_annotations && tools.read_only_tools.is_empty() {
        report.push(
            Severity::Warning,
            "tools.read_only is on, but annotations are not trusted and tools.read_only_tools is empty, so every tool call will be blocked",
        );
    }
    if !tools.read_only && (!tools.read_only_tools.is_empty() || !tools.trust_annotations) {
        report.push(
            Severity::Note,
            "tools.read_only_tools and tools.trust_annotations only matter when tools.read_only = true",
        );
    }
}

fn check_limits(report: &mut Report, file: &PolicyFile, deny: &[Option<Glob>]) {
    let limits = &file.limits;
    if (1..256).contains(&limits.max_payload_bytes) {
        report.push(
            Severity::Warning,
            format!(
                "limits.max_payload_bytes = {} is smaller than a typical tools/call request; most calls will be blocked",
                limits.max_payload_bytes
            ),
        );
    }
    if (1..1024).contains(&limits.max_response_bytes) {
        report.push(
            Severity::Warning,
            format!(
                "limits.max_response_bytes = {} is smaller than a typical response; most responses will be replaced by errors",
                limits.max_response_bytes
            ),
        );
    }
    for (pattern, &per_minute) in &limits.per_tool {
        let field = format!("limits.per_tool.\"{pattern}\"");
        if per_minute == 0 {
            report.push(
                Severity::Error,
                format!(
                    "{field}: a budget of 0 would block every call; use tools.deny to block a tool"
                ),
            );
        }
        match Glob::new(pattern) {
            Err(err) => report.push(Severity::Error, format!("{field}: {err}")),
            Ok(glob) => {
                if glob.is_literal() {
                    if let Some(d) = deny.iter().flatten().find(|d| d.is_match(pattern)) {
                        report.push(Severity::Warning, format!("{field}: the tool is always blocked by tools.deny pattern `{d}`, so this budget never applies"));
                    }
                }
            }
        }
        if limits.calls_per_minute > 0 && per_minute >= limits.calls_per_minute {
            report.push(
                Severity::Warning,
                format!(
                    "{field}: budget of {per_minute} is not below the global limits.calls_per_minute = {}, so it can never trigger",
                    limits.calls_per_minute
                ),
            );
        }
    }
}

fn ordinary_match(regex: &Regex) -> Option<&'static str> {
    ORDINARY_INPUT.iter().copied().find(|s| regex.is_match(s))
}

fn check_rules(report: &mut Report, file: &PolicyFile, deny: &[Option<Glob>]) {
    let mut names = HashSet::new();
    for (i, rule) in file.rules.iter().enumerate() {
        let field = format!("rules[{i}]");
        if rule.name.trim().is_empty() {
            report.push(
                Severity::Error,
                format!("{field}.name: rule name must not be empty"),
            );
        } else if !names.insert(rule.name.as_str()) {
            report.push(
                Severity::Error,
                format!("{field}.name: duplicate rule name `{}`", rule.name),
            );
        }
        match compile_rule_regex(&format!("{field}.pattern"), &rule.pattern) {
            Ok(regex) => {
                if let Some(sample) = ordinary_match(&regex) {
                    report.push(
                        Severity::Warning,
                        format!("{field} (`{}`): pattern also matches ordinary input such as `{sample}`", rule.name),
                    );
                }
            }
            Err(err) => report.push(Severity::Error, err.to_string()),
        }
        let globs = check_globs(report, &format!("{field}.tools"), &rule.tools);
        let all_denied = !globs.is_empty()
            && globs.iter().all(|g| {
                g.as_ref().is_some_and(|g| {
                    g.is_literal() && deny.iter().flatten().any(|d| d.is_match(g.as_str()))
                })
            });
        if all_denied {
            report.push(
                Severity::Warning,
                format!(
                    "{field} (`{}`): every tool it applies to is denied, so the rule never runs",
                    rule.name
                ),
            );
        }
    }
}

fn check_redaction(report: &mut Report, file: &PolicyFile) {
    let redaction = &file.redaction;
    let builtins: Vec<&str> = builtin_detectors().iter().map(|d| d.name).collect();
    for (i, name) in redaction.disable.iter().enumerate() {
        if !builtins.contains(&name.as_str()) {
            report.push(
                Severity::Error,
                format!("redaction.disable[{i}]: unknown detector `{name}` (run `mcp-pulse detectors` to list them)"),
            );
        }
    }
    let mut names = HashSet::new();
    for (i, custom) in redaction.custom.iter().enumerate() {
        let field = format!("redaction.custom[{i}]");
        let valid_name = !custom.name.is_empty()
            && custom
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if !valid_name {
            report.push(Severity::Error, format!("{field}.name: `{}` is not a valid detector name (use lowercase letters, digits and `_`)", custom.name));
        } else if builtins.contains(&custom.name.as_str()) || !names.insert(custom.name.as_str()) {
            report.push(
                Severity::Error,
                format!(
                    "{field}.name: detector name `{}` is already in use",
                    custom.name
                ),
            );
        }
        match compile_rule_regex(&format!("{field}.pattern"), &custom.pattern) {
            Ok(regex) => {
                if let Some(sample) = ordinary_match(&regex) {
                    report.push(
                        Severity::Warning,
                        format!("{field} (`{}`): pattern also matches ordinary text such as `{sample}`, which would be masked", custom.name),
                    );
                }
            }
            Err(err) => report.push(Severity::Error, err.to_string()),
        }
    }
    if !redaction.enabled {
        report.push(
            Severity::Warning,
            "redaction.enabled = false: secrets in server output reach the client unmasked",
        );
    } else if !redaction.stderr {
        report.push(
            Severity::Note,
            "redaction.stderr = false: the server's stderr (often written to client log files) is not redacted",
        );
    }
}

fn describe(file: &PolicyFile, redactor: &Redactor) -> String {
    let mut parts = vec![format!("mode={}", file.mode.as_str())];
    let tools = &file.tools;
    parts.push(format!(
        "tools: {} allow / {} deny pattern(s){}",
        tools.allow.len(),
        tools.deny.len(),
        if tools.read_only { ", read-only" } else { "" }
    ));
    parts.push(format!("{} argument rule(s)", file.rules.len()));
    let limits = &file.limits;
    let mut limit_parts = Vec::new();
    if limits.max_payload_bytes > 0 {
        limit_parts.push(format!("payload ≤ {} B", limits.max_payload_bytes));
    }
    if limits.max_response_bytes > 0 {
        limit_parts.push(format!("response ≤ {} B", limits.max_response_bytes));
    }
    if limits.calls_per_minute > 0 {
        limit_parts.push(format!("{} calls/min", limits.calls_per_minute));
    }
    if !limits.per_tool.is_empty() {
        limit_parts.push(format!("{} per-tool budget(s)", limits.per_tool.len()));
    }
    parts.push(if limit_parts.is_empty() {
        "no limits".to_owned()
    } else {
        format!("limits: {}", limit_parts.join(", "))
    });
    if file.redaction.enabled {
        parts.push(format!(
            "redaction: {} detector(s){}",
            redactor.detector_names().len(),
            if file.redaction.stderr {
                " incl. stderr"
            } else {
                ""
            }
        ));
    } else {
        parts.push("redaction off".to_owned());
    }
    parts.join(" · ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn messages(report: &Report, severity: Severity) -> Vec<String> {
        report
            .findings
            .iter()
            .filter(|f| f.severity == severity)
            .map(|f| f.message.clone())
            .collect()
    }

    #[test]
    fn valid_policy_passes_with_summary() {
        let report =
            check_source("[tools]\ndeny = [\"*delete*\"]\n[limits]\ncalls_per_minute = 60\n");
        assert!(report.passed(true), "{report:?}");
        let summary = report.summary.unwrap();
        assert!(summary.contains("mode=enforce"), "{summary}");
        assert!(summary.contains("60 calls/min"), "{summary}");
    }

    #[test]
    fn reports_every_error_at_once() {
        let report = check_source(
            r#"
            [tools]
            deny = [""]

            [[rules]]
            name = "a"
            pattern = "("

            [[rules]]
            name = "a"
            pattern = "x"

            [redaction]
            disable = ["nope"]

            [[redaction.custom]]
            name = "jwt"
            pattern = "y*"
            "#,
        );
        let errors = messages(&report, Severity::Error);
        assert_eq!(errors.len(), 6, "{errors:#?}");
        assert!(errors.iter().any(|e| e.starts_with("tools.deny[0]")));
        assert!(errors.iter().any(|e| e.contains("rules[0].pattern")));
        assert!(errors.iter().any(|e| e.contains("duplicate rule name")));
        assert!(errors.iter().any(|e| e.contains("unknown detector `nope`")));
        assert!(errors.iter().any(|e| e.contains("already in use")));
        assert!(errors.iter().any(|e| e.contains("empty string")));
        assert!(report.summary.is_none());
        assert!(!report.passed(false));
    }

    #[test]
    fn syntax_errors_are_reported() {
        let report = check_source("[tools\nallow = 1");
        assert_eq!(report.errors(), 1);
        let report = check_source("[tools]\nalow = []\n");
        assert!(report.findings[0].message.contains("alow"), "{report:?}");
    }

    #[test]
    fn warns_about_conflicts() {
        let report = check_source(
            r#"
            [tools]
            allow = ["fs_read", "fs_write", "fs_write"]
            deny = ["fs_write", "fs_*"]
            read_only = true
            trust_annotations = false

            [limits]
            max_payload_bytes = 10
            calls_per_minute = 10

            [limits.per_tool]
            "fs_read" = 20

            [[rules]]
            name = "anything-with-e"
            pattern = "e"
            tools = ["fs_read"]

            [redaction]
            enabled = false
            "#,
        );
        assert_eq!(report.errors(), 0, "{report:?}");
        assert!(report.passed(false));
        assert!(!report.passed(true));
        let warnings = messages(&report, Severity::Warning).join("\n");
        for expected in [
            "duplicate pattern `fs_write`",
            "`fs_write` is also in tools.deny",
            "`fs_read` is always blocked by tools.deny pattern `fs_*`",
            "every tool call will be blocked",
            "max_payload_bytes = 10",
            "can never trigger",
            "this budget never applies",
            "matches ordinary input",
            "the rule never runs",
            "reach the client unmasked",
        ] {
            assert!(
                warnings.contains(expected),
                "missing `{expected}` in:\n{warnings}"
            );
        }
    }

    #[test]
    fn audit_mode_is_noted() {
        let report = check_source("mode = \"audit\"\n");
        assert!(report.passed(true));
        assert_eq!(messages(&report, Severity::Note).len(), 1);
    }

    #[test]
    fn missing_file() {
        let report = check_file(Path::new("/nonexistent/policy.toml"));
        assert_eq!(report.errors(), 1);
    }
}
