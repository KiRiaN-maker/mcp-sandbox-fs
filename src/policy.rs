//! The policy engine: decides whether a client request may reach the server.
//!
//! A [`Policy`] is compiled from a [`PolicyFile`] once at startup. For every
//! `tools/call` it checks, in order:
//!
//! 1. the request size (`limits.max_payload_bytes`),
//! 2. the tool name against `tools.deny`, `tools.allow` and read-only mode,
//! 3. every string in the arguments against the `[[rules]]` patterns,
//! 4. the rolling-minute call budgets (`limits.calls_per_minute`,
//!    `limits.per_tool`).
//!
//! `resources/read` requests are checked for size and their `uri` against the
//! rules that are not scoped to specific tools.
//!
//! Argument rules are matched against each raw string *and* against
//! canonical variants of it (percent-decoded, with `\` turned into `/` and
//! `.`/`..` path segments resolved), so `/etc/./shadow`, `C:\keys\..\keys`
//! or `file:///etc/%73hadow` cannot sneak past a rule written for the plain
//! path.

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::config::{BlockResponse, ConfigError, Mode, PolicyFile};
use crate::glob::{self, Glob};
use crate::jsonrpc::{self, codes, methods};
use crate::lock;

/// Length of the rolling window used by call budgets.
pub const RATE_WINDOW: Duration = Duration::from_secs(60);

/// Why a request was (or, in audit mode, would have been) blocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Violation {
    /// The tool matches a `tools.deny` pattern.
    ToolDenied {
        /// The matching deny pattern.
        pattern: String,
    },
    /// `tools.allow` is not empty and the tool matches none of its patterns.
    ToolNotAllowed,
    /// Read-only mode is on and the tool is not known to be read-only.
    ReadOnly,
    /// A string in the arguments matches an argument rule.
    ArgumentRule {
        /// Rule name.
        rule: String,
        /// Rule description, if any.
        description: Option<String>,
    },
    /// The request is larger than `limits.max_payload_bytes`.
    PayloadTooLarge {
        /// Request size in bytes.
        size: usize,
        /// Configured limit in bytes.
        limit: usize,
    },
    /// A call budget is exhausted.
    RateLimited {
        /// `"global"` or the per-tool pattern whose budget ran out.
        scope: String,
        /// Calls allowed per rolling minute.
        limit: u32,
    },
    /// The request is malformed in a way that prevents evaluation.
    InvalidParams(&'static str),
}

impl Violation {
    /// Stable machine-readable reason, used in audit logs and error data.
    pub fn reason(&self) -> &'static str {
        match self {
            Violation::ToolDenied { .. } => "tool_denied",
            Violation::ToolNotAllowed => "tool_not_allowed",
            Violation::ReadOnly => "read_only",
            Violation::ArgumentRule { .. } => "argument_rule",
            Violation::PayloadTooLarge { .. } => "payload_too_large",
            Violation::RateLimited { .. } => "rate_limited",
            Violation::InvalidParams(_) => "invalid_params",
        }
    }

    /// JSON-RPC error code used when the request is blocked.
    pub fn code(&self) -> i64 {
        match self {
            Violation::RateLimited { .. } => codes::RATE_LIMITED,
            Violation::PayloadTooLarge { .. } => codes::PAYLOAD_TOO_LARGE,
            Violation::InvalidParams(_) => codes::INVALID_PARAMS,
            _ => codes::POLICY_VIOLATION,
        }
    }

    /// The rule or pattern responsible, if any.
    pub fn rule(&self) -> Option<&str> {
        match self {
            Violation::ToolDenied { pattern } => Some(pattern),
            Violation::ArgumentRule { rule, .. } => Some(rule),
            Violation::RateLimited { scope, .. } => Some(scope),
            _ => None,
        }
    }

    /// Human-readable explanation sent back to the client.
    pub fn message(&self, tool: Option<&str>) -> String {
        let subject = tool.map_or_else(|| "the request".to_owned(), |t| format!("tool `{t}`"));
        match self {
            Violation::ToolDenied { pattern } => {
                format!("Blocked by mcp-pulse: {subject} is denied by policy (pattern `{pattern}`).")
            }
            Violation::ToolNotAllowed => {
                format!("Blocked by mcp-pulse: {subject} is not on the policy's allow list.")
            }
            Violation::ReadOnly => format!(
                "Blocked by mcp-pulse: {subject} is not known to be read-only, and the policy only allows read-only tools."
            ),
            Violation::ArgumentRule { rule, description } => {
                let what = tool.map_or_else(
                    || "the request".to_owned(),
                    |t| format!("the arguments of `{t}`"),
                );
                match description {
                    Some(d) => format!("Blocked by mcp-pulse: {what} match rule `{rule}` ({d})."),
                    None => format!("Blocked by mcp-pulse: {what} match rule `{rule}`."),
                }
            }
            Violation::PayloadTooLarge { size, limit } => format!(
                "Blocked by mcp-pulse: the request is {size} bytes, which exceeds the {limit}-byte limit."
            ),
            Violation::RateLimited { scope, limit } => format!(
                "Blocked by mcp-pulse: rate limit exceeded for `{scope}` ({limit} calls per minute). Try again later."
            ),
            Violation::InvalidParams(detail) => {
                format!("mcp-pulse could not evaluate the request: {detail}.")
            }
        }
    }
}

/// The parts of a `tools/call` request the policy looks at.
#[derive(Debug, Clone, Copy)]
pub struct ToolCall<'a> {
    /// Tool name.
    pub name: &'a str,
    /// The `arguments` member, if present.
    pub arguments: Option<&'a Value>,
}

impl<'a> ToolCall<'a> {
    /// Extracts the tool call from request parameters.
    ///
    /// A `tools/call` without a string `name` is rejected rather than
    /// forwarded: it cannot be evaluated, and the server would reject it
    /// anyway.
    pub fn from_params(params: Option<&'a Value>) -> Result<Self, Violation> {
        let name = params
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .ok_or(Violation::InvalidParams(
                "`tools/call` params must include a string `name`",
            ))?;
        Ok(Self {
            name,
            arguments: params.and_then(|p| p.get("arguments")),
        })
    }
}

#[derive(Debug)]
struct ArgumentRule {
    name: String,
    regex: Regex,
    tools: Vec<Glob>,
    description: Option<String>,
}

impl ArgumentRule {
    fn applies_to(&self, tool: Option<&str>) -> bool {
        match tool {
            Some(tool) => self.tools.is_empty() || self.tools.iter().any(|g| g.is_match(tool)),
            None => self.tools.is_empty(),
        }
    }
}

#[derive(Debug)]
struct Budget {
    scope: String,
    glob: Option<Glob>,
    limit: u32,
    hits: VecDeque<Instant>,
}

impl Budget {
    fn applies_to(&self, tool: &str) -> bool {
        self.glob.as_ref().is_none_or(|g| g.is_match(tool))
    }

    fn is_exhausted(&mut self, now: Instant) -> bool {
        while let Some(&oldest) = self.hits.front() {
            if now.saturating_duration_since(oldest) >= RATE_WINDOW {
                self.hits.pop_front();
            } else {
                break;
            }
        }
        self.hits.len() >= self.limit as usize
    }
}

/// A compiled policy.
#[derive(Debug)]
pub struct Policy {
    mode: Mode,
    block_response: BlockResponse,
    allow: Vec<Glob>,
    deny: Vec<Glob>,
    read_only: bool,
    read_only_tools: Vec<Glob>,
    trust_annotations: bool,
    hide_denied: bool,
    max_payload_bytes: Option<usize>,
    max_response_bytes: Option<usize>,
    rules: Vec<ArgumentRule>,
    budgets: Mutex<Vec<Budget>>,
    /// Tool name → `readOnlyHint` from the server's latest `tools/list`.
    read_only_hints: Mutex<HashMap<String, bool>>,
}

impl Default for Policy {
    fn default() -> Self {
        Self::from_config(&PolicyFile::default()).expect("the default policy is valid")
    }
}

fn limit(value: u64) -> Option<usize> {
    (value > 0).then(|| usize::try_from(value).unwrap_or(usize::MAX))
}

fn compile_globs(field: &str, patterns: &[String]) -> Result<Vec<Glob>, ConfigError> {
    patterns
        .iter()
        .enumerate()
        .map(|(i, p)| {
            Glob::new(p).map_err(|e| ConfigError::Invalid {
                field: format!("{field}[{i}]"),
                message: e.to_string(),
            })
        })
        .collect()
}

/// Compiles a regular expression used in the policy, rejecting patterns that
/// match the empty string (they would match every input).
pub fn compile_rule_regex(field: &str, pattern: &str) -> Result<Regex, ConfigError> {
    let regex = Regex::new(pattern).map_err(|e| ConfigError::Regex {
        field: field.to_owned(),
        message: e.to_string(),
    })?;
    if regex.is_match("") {
        return Err(ConfigError::Invalid {
            field: field.to_owned(),
            message: format!(
                "pattern `{pattern}` matches the empty string, so it would match every input"
            ),
        });
    }
    Ok(regex)
}

impl Policy {
    /// Compiles a policy file.
    pub fn from_config(file: &PolicyFile) -> Result<Self, ConfigError> {
        let tools = &file.tools;
        let allow = compile_globs("tools.allow", &tools.allow)?;
        let deny = compile_globs("tools.deny", &tools.deny)?;
        let read_only_tools = compile_globs("tools.read_only_tools", &tools.read_only_tools)?;

        let mut rules: Vec<ArgumentRule> = Vec::with_capacity(file.rules.len());
        for (i, spec) in file.rules.iter().enumerate() {
            let field = format!("rules[{i}]");
            if spec.name.trim().is_empty() {
                return Err(ConfigError::Invalid {
                    field: format!("{field}.name"),
                    message: "rule name must not be empty".to_owned(),
                });
            }
            if rules.iter().any(|r| r.name == spec.name) {
                return Err(ConfigError::Invalid {
                    field: format!("{field}.name"),
                    message: format!("duplicate rule name `{}`", spec.name),
                });
            }
            rules.push(ArgumentRule {
                name: spec.name.clone(),
                regex: compile_rule_regex(&format!("{field}.pattern"), &spec.pattern)?,
                tools: compile_globs(&format!("{field}.tools"), &spec.tools)?,
                description: spec.description.clone().filter(|d| !d.trim().is_empty()),
            });
        }

        let mut budgets = Vec::new();
        if file.limits.calls_per_minute > 0 {
            budgets.push(Budget {
                scope: "global".to_owned(),
                glob: None,
                limit: file.limits.calls_per_minute,
                hits: VecDeque::new(),
            });
        }
        for (pattern, &per_minute) in &file.limits.per_tool {
            let field = format!("limits.per_tool.\"{pattern}\"");
            if per_minute == 0 {
                return Err(ConfigError::Invalid {
                    field,
                    message: "a budget of 0 would block every call; use tools.deny to block a tool"
                        .to_owned(),
                });
            }
            let glob = Glob::new(pattern).map_err(|e| ConfigError::Invalid {
                field,
                message: e.to_string(),
            })?;
            budgets.push(Budget {
                scope: pattern.clone(),
                glob: Some(glob),
                limit: per_minute,
                hits: VecDeque::new(),
            });
        }

        Ok(Self {
            mode: file.mode,
            block_response: file.block_response,
            allow,
            deny,
            read_only: tools.read_only,
            read_only_tools,
            trust_annotations: tools.trust_annotations,
            hide_denied: tools.hide_denied,
            max_payload_bytes: limit(file.limits.max_payload_bytes),
            max_response_bytes: limit(file.limits.max_response_bytes),
            rules,
            budgets: Mutex::new(budgets),
            read_only_hints: Mutex::new(HashMap::new()),
        })
    }

    /// The policy mode.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// `true` when violations are blocked rather than only recorded.
    pub fn enforcing(&self) -> bool {
        self.mode == Mode::Enforce
    }

    /// Largest server response forwarded, if limited.
    pub fn max_response_bytes(&self) -> Option<usize> {
        self.max_response_bytes
    }

    /// Checks the tool name alone: deny list, allow list and read-only mode.
    pub fn check_tool_name(&self, name: &str) -> Result<(), Violation> {
        if let Some(pattern) = glob::first_match(&self.deny, name) {
            return Err(Violation::ToolDenied {
                pattern: pattern.as_str().to_owned(),
            });
        }
        if !self.allow.is_empty() && glob::first_match(&self.allow, name).is_none() {
            return Err(Violation::ToolNotAllowed);
        }
        if self.read_only && !self.is_read_only(name) {
            return Err(Violation::ReadOnly);
        }
        Ok(())
    }

    fn is_read_only(&self, name: &str) -> bool {
        glob::first_match(&self.read_only_tools, name).is_some()
            || (self.trust_annotations
                && lock(&self.read_only_hints).get(name).copied() == Some(true))
    }

    /// Evaluates a `tools/call` request of `payload_len` bytes received at
    /// `now`. Returns the first violation found, if any.
    ///
    /// Call budgets are only consumed by calls that pass every other check
    /// and fit in the budget, so blocked calls never eat into it.
    pub fn evaluate_tool_call(
        &self,
        call: &ToolCall<'_>,
        payload_len: usize,
        now: Instant,
    ) -> Option<Violation> {
        if let Some(violation) = self.check_payload(payload_len) {
            return Some(violation);
        }
        if let Err(violation) = self.check_tool_name(call.name) {
            return Some(violation);
        }
        if let Some(arguments) = call.arguments {
            if let Some(violation) = self.check_arguments(Some(call.name), arguments) {
                return Some(violation);
            }
        }
        self.take_budget(call.name, now).err()
    }

    /// Evaluates a `resources/read` request.
    pub fn evaluate_resource_read(
        &self,
        params: Option<&Value>,
        payload_len: usize,
    ) -> Option<Violation> {
        if let Some(violation) = self.check_payload(payload_len) {
            return Some(violation);
        }
        let uri = params.and_then(|p| p.get("uri"))?;
        self.check_arguments(None, uri)
    }

    fn check_payload(&self, payload_len: usize) -> Option<Violation> {
        match self.max_payload_bytes {
            Some(limit) if payload_len > limit => Some(Violation::PayloadTooLarge {
                size: payload_len,
                limit,
            }),
            _ => None,
        }
    }

    fn check_arguments(&self, tool: Option<&str>, value: &Value) -> Option<Violation> {
        let rules: Vec<&ArgumentRule> = self.rules.iter().filter(|r| r.applies_to(tool)).collect();
        if rules.is_empty() {
            return None;
        }
        let mut hit: Option<&ArgumentRule> = None;
        visit_strings(value, &mut |s| {
            for candidate in canonical_variants(s) {
                if let Some(rule) = rules.iter().copied().find(|r| r.regex.is_match(&candidate)) {
                    hit = Some(rule);
                    return false;
                }
            }
            true
        });
        hit.map(|rule| Violation::ArgumentRule {
            rule: rule.name.clone(),
            description: rule.description.clone(),
        })
    }

    fn take_budget(&self, tool: &str, now: Instant) -> Result<(), Violation> {
        let mut budgets = lock(&self.budgets);
        for budget in budgets.iter_mut().filter(|b| b.applies_to(tool)) {
            if budget.is_exhausted(now) {
                return Err(Violation::RateLimited {
                    scope: budget.scope.clone(),
                    limit: budget.limit,
                });
            }
        }
        for budget in budgets.iter_mut().filter(|b| b.applies_to(tool)) {
            budget.hits.push_back(now);
        }
        Ok(())
    }

    /// Processes the `result` of a `tools/list` response: remembers each
    /// tool's `readOnlyHint` and, in enforce mode with `tools.hide_denied`,
    /// removes tools the policy would block. Returns the names removed.
    pub fn process_tools_list(&self, result: &mut Value) -> Vec<String> {
        let Some(tools) = result.get_mut("tools").and_then(Value::as_array_mut) else {
            return Vec::new();
        };
        {
            let mut hints = lock(&self.read_only_hints);
            for tool in tools.iter() {
                if let Some(name) = tool.get("name").and_then(Value::as_str) {
                    let read_only =
                        tool.pointer("/annotations/readOnlyHint") == Some(&Value::Bool(true));
                    hints.insert(name.to_owned(), read_only);
                }
            }
        }
        if !self.enforcing() || !self.hide_denied {
            return Vec::new();
        }
        let mut hidden = Vec::new();
        tools.retain(|tool| match tool.get("name").and_then(Value::as_str) {
            Some(name) if self.check_tool_name(name).is_err() => {
                hidden.push(name.to_owned());
                false
            }
            _ => true,
        });
        hidden
    }

    /// Builds the response sent to the client for a blocked request.
    pub fn block_response(
        &self,
        id: &Value,
        method: &str,
        tool: Option<&str>,
        violation: &Violation,
    ) -> Value {
        let message = violation.message(tool);
        let as_tool_result = self.block_response == BlockResponse::ToolResult
            && method == methods::TOOLS_CALL
            && !matches!(violation, Violation::InvalidParams(_));
        if as_tool_result {
            return jsonrpc::result_response(
                id,
                json!({ "content": [{ "type": "text", "text": message }], "isError": true }),
            );
        }
        let mut data = Map::new();
        data.insert("source".to_owned(), Value::from("mcp-pulse"));
        data.insert("reason".to_owned(), Value::from(violation.reason()));
        if let Some(rule) = violation.rule() {
            data.insert("rule".to_owned(), Value::from(rule));
        }
        if let Some(tool) = tool {
            data.insert("tool".to_owned(), Value::from(tool));
        }
        jsonrpc::error_response(id, violation.code(), &message, Some(Value::Object(data)))
    }
}

/// Calls `visit` for every string value and object key in `value`, depth
/// first, until it returns `false`. Returns `false` if visiting stopped early.
fn visit_strings(value: &Value, visit: &mut impl FnMut(&str) -> bool) -> bool {
    match value {
        Value::String(s) => visit(s),
        Value::Array(items) => items.iter().all(|item| visit_strings(item, visit)),
        Value::Object(map) => map
            .iter()
            .all(|(key, item)| visit(key) && visit_strings(item, visit)),
        _ => true,
    }
}

/// Returns `s` followed by its distinct canonical variants: percent-decoded,
/// path-normalized, and both.
pub fn canonical_variants(s: &str) -> Vec<Cow<'_, str>> {
    let mut variants: Vec<Cow<'_, str>> = vec![Cow::Borrowed(s)];
    if let Some(normalized) = normalize_path(s) {
        push_unique(&mut variants, normalized);
    }
    if let Some(decoded) = percent_decode(s) {
        if let Some(normalized) = normalize_path(&decoded) {
            push_unique(&mut variants, normalized);
        }
        push_unique(&mut variants, decoded);
    }
    variants
}

fn push_unique(variants: &mut Vec<Cow<'_, str>>, candidate: String) {
    if !variants.iter().any(|v| v.as_ref() == candidate.as_str()) {
        variants.push(Cow::Owned(candidate));
    }
}

/// Decodes `%XX` escapes, repeating up to three times to undo double
/// encoding. Returns `None` if `s` contains no valid escape.
fn percent_decode(s: &str) -> Option<String> {
    if !s.contains('%') {
        return None;
    }
    let mut current = s.to_owned();
    let mut changed = false;
    for _ in 0..3 {
        match decode_once(&current) {
            Some(next) => {
                current = next;
                changed = true;
            }
            None => break,
        }
    }
    changed.then_some(current)
}

fn decode_once(s: &str) -> Option<String> {
    fn hex(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut changed = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                changed = true;
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    changed.then(|| String::from_utf8_lossy(&out).into_owned())
}

/// Lexically normalizes a path or URI path: `\` becomes `/`, empty and `.`
/// segments are dropped and `..` segments are resolved. A URI scheme prefix
/// such as `file://` is preserved. Returns `None` if `s` has no separators
/// or is already normal.
fn normalize_path(s: &str) -> Option<String> {
    if !s.contains(['/', '\\']) {
        return None;
    }
    let unified = s.replace('\\', "/");
    let (prefix, rest) = split_scheme(&unified);
    let absolute = rest.starts_with('/');
    let mut segments: Vec<&str> = Vec::new();
    for segment in rest.split('/') {
        match segment {
            "" | "." => {}
            ".." => match segments.last() {
                Some(last) if *last != ".." => {
                    segments.pop();
                }
                _ if absolute => {}
                _ => segments.push(".."),
            },
            other => segments.push(other),
        }
    }
    let mut normalized = String::with_capacity(unified.len());
    normalized.push_str(prefix);
    if absolute {
        normalized.push('/');
    }
    normalized.push_str(&segments.join("/"));
    (normalized != s).then_some(normalized)
}

fn split_scheme(s: &str) -> (&str, &str) {
    if let Some(pos) = s.find("://") {
        let scheme = &s[..pos];
        let valid = scheme
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        if valid {
            return s.split_at(pos + 3);
        }
    }
    ("", s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(source: &str) -> Policy {
        Policy::from_config(&PolicyFile::from_toml(source).unwrap()).unwrap()
    }

    fn call<'a>(name: &'a str, arguments: &'a Value) -> ToolCall<'a> {
        ToolCall {
            name,
            arguments: Some(arguments),
        }
    }

    fn evaluate(policy: &Policy, name: &str, arguments: Value) -> Option<Violation> {
        policy.evaluate_tool_call(&call(name, &arguments), 100, Instant::now())
    }

    fn tools_list(names_and_hints: &[(&str, Option<bool>)]) -> Value {
        let tools: Vec<Value> = names_and_hints
            .iter()
            .map(|(name, hint)| match hint {
                Some(h) => json!({"name": name, "annotations": {"readOnlyHint": h}}),
                None => json!({"name": name}),
            })
            .collect();
        json!({ "tools": tools })
    }

    #[test]
    fn default_policy_allows_everything() {
        let p = Policy::default();
        assert_eq!(
            evaluate(&p, "anything", json!({"path": "/etc/shadow"})),
            None
        );
        assert!(p.enforcing());
    }

    #[test]
    fn deny_wins_over_allow() {
        let p = policy("[tools]\nallow = [\"fs_*\"]\ndeny = [\"fs_delete*\"]\n");
        assert_eq!(evaluate(&p, "fs_read", json!({})), None);
        assert_eq!(
            evaluate(&p, "fs_delete_file", json!({})),
            Some(Violation::ToolDenied {
                pattern: "fs_delete*".into()
            })
        );
        assert_eq!(
            evaluate(&p, "shell", json!({})),
            Some(Violation::ToolNotAllowed)
        );
    }

    #[test]
    fn read_only_mode_uses_server_annotations() {
        let p = policy("[tools]\nread_only = true\nread_only_tools = [\"search_*\"]\n");
        assert_eq!(
            evaluate(&p, "read_file", json!({})),
            Some(Violation::ReadOnly)
        );

        let mut list = tools_list(&[
            ("read_file", Some(true)),
            ("write_file", Some(false)),
            ("delete_file", None),
            ("search_code", None),
        ]);
        let hidden = p.process_tools_list(&mut list);
        assert_eq!(hidden, ["write_file", "delete_file"]);
        let remaining: Vec<&str> = list["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(remaining, ["read_file", "search_code"]);

        assert_eq!(evaluate(&p, "read_file", json!({})), None);
        assert_eq!(evaluate(&p, "search_code", json!({})), None);
        assert_eq!(
            evaluate(&p, "write_file", json!({})),
            Some(Violation::ReadOnly)
        );
    }

    #[test]
    fn annotations_can_be_distrusted() {
        let p = policy("[tools]\nread_only = true\ntrust_annotations = false\n");
        let mut list = tools_list(&[("read_file", Some(true))]);
        assert_eq!(p.process_tools_list(&mut list), ["read_file"]);
        assert_eq!(
            evaluate(&p, "read_file", json!({})),
            Some(Violation::ReadOnly)
        );
    }

    #[test]
    fn tools_list_is_not_filtered_in_audit_mode_or_when_disabled() {
        let p = policy("mode = \"audit\"\n[tools]\ndeny = [\"*\"]\n");
        let mut list = tools_list(&[("a", None)]);
        assert!(p.process_tools_list(&mut list).is_empty());
        assert_eq!(list["tools"].as_array().unwrap().len(), 1);

        let p = policy("[tools]\ndeny = [\"*\"]\nhide_denied = false\n");
        assert!(p.process_tools_list(&mut list).is_empty());
    }

    #[test]
    fn argument_rules_scan_nested_values_and_keys() {
        let p = policy(
            r#"
            [[rules]]
            name = "shadow"
            pattern = '^/etc/shadow$'
            description = "system password hashes"
            "#,
        );
        let blocked = Some(Violation::ArgumentRule {
            rule: "shadow".into(),
            description: Some("system password hashes".into()),
        });
        assert_eq!(
            evaluate(&p, "read", json!({"path": "/etc/shadow"})),
            blocked
        );
        assert_eq!(
            evaluate(
                &p,
                "read",
                json!({"files": [{"p": "/tmp/x"}, {"p": "/etc/shadow"}]})
            ),
            blocked
        );
        assert_eq!(evaluate(&p, "read", json!({"/etc/shadow": true})), blocked);
        assert_eq!(evaluate(&p, "read", json!({"path": "/etc/passwd"})), None);
        assert_eq!(evaluate(&p, "read", json!({"n": 5, "flag": true})), None);
    }

    #[test]
    fn argument_rules_see_through_path_tricks() {
        let p = policy("[[rules]]\nname = \"shadow\"\npattern = '^(file://)?/etc/shadow$'\n");
        for evasive in [
            "/etc/./shadow",
            "/etc//shadow",
            "/var/../etc/shadow",
            "/../../etc/shadow",
            "\\etc\\shadow",
            "/etc/%73hadow",
            "/etc/%2573hadow",
            "file:///etc/../etc/shadow",
            "file:///etc/%73hadow",
        ] {
            assert!(
                evaluate(&p, "read", json!({ "path": evasive })).is_some(),
                "{evasive} should be blocked"
            );
        }
        assert!(evaluate(&p, "read", json!({"path": "/etc/shadow.bak"})).is_none());
    }

    #[test]
    fn rules_can_be_scoped_to_tools() {
        let p = policy("[[rules]]\nname = \"rm\"\npattern = 'rm -rf'\ntools = [\"shell*\"]\n");
        assert!(evaluate(&p, "shell_exec", json!({"cmd": "rm -rf /"})).is_some());
        assert!(evaluate(&p, "write_note", json!({"text": "never run rm -rf"})).is_none());
    }

    #[test]
    fn resource_reads_are_checked_against_unscoped_rules() {
        let p = policy(
            r#"
            [[rules]]
            name = "dotenv"
            pattern = '\.env$'

            [[rules]]
            name = "scoped"
            pattern = 'secret'
            tools = ["x"]
            "#,
        );
        let params = json!({"uri": "file:///app/.env"});
        assert!(matches!(
            p.evaluate_resource_read(Some(&params), 10),
            Some(Violation::ArgumentRule { .. })
        ));
        let params = json!({"uri": "file:///app/secret.txt"});
        assert_eq!(p.evaluate_resource_read(Some(&params), 10), None);
        assert_eq!(p.evaluate_resource_read(None, 10), None);
    }

    #[test]
    fn payload_limit() {
        let p = policy("[limits]\nmax_payload_bytes = 100\n");
        let args = json!({});
        let c = call("t", &args);
        assert_eq!(p.evaluate_tool_call(&c, 100, Instant::now()), None);
        assert_eq!(
            p.evaluate_tool_call(&c, 101, Instant::now()),
            Some(Violation::PayloadTooLarge {
                size: 101,
                limit: 100
            })
        );
        assert!(p
            .evaluate_resource_read(Some(&json!({"uri": "x"})), 101)
            .is_some());
    }

    #[test]
    fn global_budget_slides_with_the_window() {
        let p = policy("[limits]\ncalls_per_minute = 2\n");
        let args = json!({});
        let c = call("t", &args);
        let t0 = Instant::now();
        assert_eq!(p.evaluate_tool_call(&c, 1, t0), None);
        assert_eq!(
            p.evaluate_tool_call(&c, 1, t0 + Duration::from_secs(10)),
            None
        );
        assert_eq!(
            p.evaluate_tool_call(&c, 1, t0 + Duration::from_secs(20)),
            Some(Violation::RateLimited {
                scope: "global".into(),
                limit: 2
            })
        );
        // The first call leaves the window after 60 seconds.
        assert_eq!(
            p.evaluate_tool_call(&c, 1, t0 + Duration::from_secs(60)),
            None
        );
        assert!(p
            .evaluate_tool_call(&c, 1, t0 + Duration::from_secs(61))
            .is_some());
    }

    #[test]
    fn per_tool_budgets_are_shared_by_pattern() {
        let p = policy("[limits.per_tool]\n\"web_*\" = 1\n");
        let args = json!({});
        let now = Instant::now();
        assert_eq!(
            p.evaluate_tool_call(&call("web_fetch", &args), 1, now),
            None
        );
        assert_eq!(
            p.evaluate_tool_call(&call("web_search", &args), 1, now),
            Some(Violation::RateLimited {
                scope: "web_*".into(),
                limit: 1
            })
        );
        assert_eq!(
            p.evaluate_tool_call(&call("read_file", &args), 1, now),
            None
        );
    }

    #[test]
    fn blocked_calls_do_not_consume_budget() {
        let p = policy("[tools]\ndeny = [\"bad\"]\n[limits]\ncalls_per_minute = 1\n");
        let args = json!({});
        let now = Instant::now();
        assert!(p.evaluate_tool_call(&call("bad", &args), 1, now).is_some());
        assert!(p.evaluate_tool_call(&call("bad", &args), 1, now).is_some());
        assert_eq!(p.evaluate_tool_call(&call("good", &args), 1, now), None);
    }

    #[test]
    fn audit_mode_still_reports_violations() {
        let p = policy("mode = \"audit\"\n[tools]\ndeny = [\"x\"]\n");
        assert!(!p.enforcing());
        assert!(evaluate(&p, "x", json!({})).is_some());
    }

    #[test]
    fn missing_tool_name_is_invalid() {
        assert!(matches!(
            ToolCall::from_params(Some(&json!({"arguments": {}}))),
            Err(Violation::InvalidParams(_))
        ));
        assert!(ToolCall::from_params(None).is_err());
        assert!(ToolCall::from_params(Some(&json!({"name": 3}))).is_err());
    }

    #[test]
    fn block_responses() {
        let p = policy("[tools]\ndeny = [\"rm*\"]\n");
        let v = Violation::ToolDenied {
            pattern: "rm*".into(),
        };
        let r = p.block_response(&json!(9), methods::TOOLS_CALL, Some("rm_file"), &v);
        assert_eq!(r["id"], json!(9));
        assert_eq!(r["error"]["code"], json!(codes::POLICY_VIOLATION));
        assert_eq!(r["error"]["data"]["reason"], json!("tool_denied"));
        assert_eq!(r["error"]["data"]["rule"], json!("rm*"));
        assert_eq!(r["error"]["data"]["tool"], json!("rm_file"));
        assert!(r["error"]["message"].as_str().unwrap().contains("rm_file"));

        let p = policy("block_response = \"tool_result\"\n");
        let r = p.block_response(&json!(9), methods::TOOLS_CALL, Some("rm_file"), &v);
        assert_eq!(r["result"]["isError"], json!(true));
        assert!(r["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("denied"));

        let invalid = Violation::InvalidParams("x");
        let r = p.block_response(&json!(1), methods::TOOLS_CALL, None, &invalid);
        assert_eq!(r["error"]["code"], json!(codes::INVALID_PARAMS));
    }

    #[test]
    fn rejects_invalid_configuration() {
        let compile = |s: &str| Policy::from_config(&PolicyFile::from_toml(s).unwrap());
        let err = compile("[[rules]]\nname = \"a\"\npattern = '('\n").unwrap_err();
        assert!(err.to_string().contains("rules[0].pattern"), "{err}");
        let err = compile("[[rules]]\nname = \"a\"\npattern = '.*'\n").unwrap_err();
        assert!(err.to_string().contains("empty string"), "{err}");
        let err = compile(
            "[[rules]]\nname = \"a\"\npattern = 'x'\n[[rules]]\nname = \"a\"\npattern = 'y'\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("duplicate"), "{err}");
        let err = compile("[tools]\ndeny = [\"\"]\n").unwrap_err();
        assert!(err.to_string().contains("tools.deny[0]"), "{err}");
        let err = compile("[limits.per_tool]\n\"x\" = 0\n").unwrap_err();
        assert!(err.to_string().contains("tools.deny"), "{err}");
    }

    #[test]
    fn canonical_variants_cover_decoding_and_normalization() {
        let v = canonical_variants("/a/./b/../c%2Fd");
        let strings: Vec<&str> = v.iter().map(AsRef::as_ref).collect();
        assert_eq!(strings[0], "/a/./b/../c%2Fd");
        assert!(strings.contains(&"/a/c%2Fd"));
        assert!(strings.contains(&"/a/./b/../c/d"));
        assert!(strings.contains(&"/a/c/d"));
        assert_eq!(canonical_variants("plain").len(), 1);
    }

    #[test]
    fn path_normalization() {
        assert_eq!(normalize_path("a/b/../c").as_deref(), Some("a/c"));
        assert_eq!(normalize_path("../../x").as_deref(), None);
        assert_eq!(normalize_path("./x").as_deref(), Some("x"));
        assert_eq!(normalize_path("/../x").as_deref(), Some("/x"));
        assert_eq!(normalize_path("C:\\a\\..\\b").as_deref(), Some("C:/b"));
        assert_eq!(
            normalize_path("file:///a/./b").as_deref(),
            Some("file:///a/b")
        );
        assert_eq!(
            normalize_path("https://h/x/../y").as_deref(),
            Some("https://h/y")
        );
        assert_eq!(normalize_path("no-separators"), None);
    }

    #[test]
    fn percent_decoding() {
        assert_eq!(percent_decode("%2e%2E").as_deref(), Some(".."));
        assert_eq!(percent_decode("%252e").as_deref(), Some("."));
        assert_eq!(percent_decode("100%").as_deref(), None);
        assert_eq!(percent_decode("%zz").as_deref(), None);
        assert_eq!(percent_decode("a%20b").as_deref(), Some("a b"));
    }
}
