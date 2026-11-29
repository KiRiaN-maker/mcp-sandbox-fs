//! Secret detection and redaction.
//!
//! Every message a server sends towards the client is scanned before it can
//! reach a model's context window. Matches are replaced with markers such as
//! `[REDACTED:github_token]`, so the model (and the user) can still see that
//! something was there and what kind of secret it was.
//!
//! Detection combines three techniques:
//!
//! * **Token patterns** for credentials with a recognizable shape (AWS key
//!   ids, GitHub/GitLab/Slack/Stripe/OpenAI/Anthropic keys, JWTs, PEM
//!   private keys, ...).
//! * **Contextual patterns** that only fire next to a telling key or header
//!   (`aws_secret_access_key = ...`, `Authorization: Bearer ...`,
//!   `DB_PASSWORD=...`, credentials embedded in URLs).
//! * **Structured fields**: string values of JSON members whose key names a
//!   secret (`"password"`, `"api_key"`, `"clientSecret"`, ...).
//!
//! Heuristics keep ordinary content intact: contextual matches must look
//! like a real value (no code, placeholders or environment references), and
//! binary payloads (`blob` and image/audio `data`) are never scanned, so
//! base64 content is not corrupted.

use std::borrow::Cow;
use std::collections::BTreeMap;

use regex::{Captures, Regex, RegexSet};
use serde_json::Value;

use crate::config::{ConfigError, RedactionSection};

/// Name of the structured detector that masks values of sensitive JSON keys.
pub const SENSITIVE_FIELD: &str = "sensitive_field";

/// Strings shorter than this are never scanned: no detector matches them.
const MIN_SCAN_LEN: usize = 8;

type Validator = fn(&Captures<'_>) -> bool;

/// How a detector finds candidate matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scan {
    /// Run the regular expression over the text. Patterns with a literal
    /// prefix (`ghp_`, `AKIA`, ...) are fast because the regex engine skips
    /// to occurrences of the literal.
    Pattern,
    /// `key = value` assignments have no literal prefix, so scanning the
    /// whole text with their regex is slow. Every match needs an assignment
    /// operator, though: candidates are found with a SIMD search for `=` and
    /// `:`, and the regex only runs on a short window around each one.
    Assignment,
}

struct Builtin {
    name: &'static str,
    description: &'static str,
    pattern: &'static str,
    validate: Option<Validator>,
    scan: Scan,
}

/// Built-in detectors, from most to least specific. When matches overlap,
/// the earlier detector names the marker.
const BUILTINS: &[Builtin] = &[
    Builtin {
        name: "private_key",
        description: "PEM private keys (RSA, EC, DSA, OpenSSH, PKCS#8, PGP), including truncated ones",
        pattern: r"-----BEGIN[A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----(?:[\s\S]*?-----END[A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----|[A-Za-z0-9+/=\s:,.\\\-]*)",
        validate: None,
        scan: Scan::Pattern,
    },
    Builtin {
        name: "aws_access_key_id",
        description: "AWS access key ids (AKIA..., ASIA..., ...)",
        pattern: r"(?-u:\b)(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}(?-u:\b)",
        validate: None,
        scan: Scan::Pattern,
    },
    Builtin {
        name: "aws_secret_access_key",
        description: "AWS secret access keys next to an aws_secret_access_key key",
        pattern: r#"(?i)aws_?secret_?(?:access_?)?key["']?\s*(?:=>|[:=])\s*["']?(?P<secret>[A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+]|$)"#,
        validate: None,
        scan: Scan::Pattern,
    },
    Builtin {
        name: "anthropic_api_key",
        description: "Anthropic API, admin and OAuth keys (sk-ant-...)",
        pattern: r"(?-u:\b)sk-ant-[a-z]{2,10}[0-9]{2}-[A-Za-z0-9_\-]{20,}",
        validate: None,
        scan: Scan::Pattern,
    },
    Builtin {
        name: "openai_api_key",
        description: "OpenAI API keys (sk-proj-..., sk-svcacct-..., legacy sk-...)",
        pattern: r"(?-u:\b)sk-(?:proj|svcacct|admin|None)-[A-Za-z0-9_\-]{20,}|(?-u:\b)sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}(?-u:\b)|(?-u:\b)sk-[A-Za-z0-9]{48}(?-u:\b)",
        validate: None,
        scan: Scan::Pattern,
    },
    Builtin {
        name: "github_token",
        description: "GitHub personal, OAuth, app and fine-grained tokens",
        pattern: r"(?-u:\b)(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}(?-u:\b)|(?-u:\b)github_pat_[A-Za-z0-9_]{22,255}(?-u:\b)",
        validate: None,
        scan: Scan::Pattern,
    },
    Builtin {
        name: "gitlab_token",
        description: "GitLab personal access tokens (glpat-...)",
        pattern: r"(?-u:\b)glpat-[A-Za-z0-9_\-]{20,}",
        validate: None,
        scan: Scan::Pattern,
    },
    Builtin {
        name: "slack_token",
        description: "Slack bot, user, app and refresh tokens (xox?-...)",
        pattern: r"(?-u:\b)xox[abposr]-[A-Za-z0-9\-]{10,}",
        validate: None,
        scan: Scan::Pattern,
    },
    Builtin {
        name: "slack_webhook",
        description: "Slack incoming webhook URLs",
        pattern: r"https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9_/\-]{20,}",
        validate: None,
        scan: Scan::Pattern,
    },
    Builtin {
        name: "stripe_key",
        description: "Stripe secret and restricted keys",
        pattern: r"(?-u:\b)(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}(?-u:\b)",
        validate: None,
        scan: Scan::Pattern,
    },
    Builtin {
        name: "google_api_key",
        description: "Google API keys (AIza...)",
        pattern: r"(?-u:\b)AIza[0-9A-Za-z_\-]{35}",
        validate: None,
        scan: Scan::Pattern,
    },
    Builtin {
        name: "npm_token",
        description: "npm access tokens (npm_...)",
        pattern: r"(?-u:\b)npm_[A-Za-z0-9]{36}(?-u:\b)",
        validate: None,
        scan: Scan::Pattern,
    },
    Builtin {
        name: "huggingface_token",
        description: "Hugging Face access tokens (hf_...)",
        pattern: r"(?-u:\b)hf_[A-Za-z]{34}(?-u:\b)",
        validate: None,
        scan: Scan::Pattern,
    },
    Builtin {
        name: "jwt",
        description: "JSON Web Tokens (eyJ....eyJ....)",
        pattern: r"(?-u:\b)eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*",
        validate: None,
        scan: Scan::Pattern,
    },
    Builtin {
        name: "url_credentials",
        description: "Passwords embedded in URLs (scheme://user:password@host)",
        pattern: r"(?-u:\b)[A-Za-z][A-Za-z0-9+.\-]{1,20}://[^\s:@/]+:(?P<secret>[^\s@/]+)@",
        validate: None,
        scan: Scan::Pattern,
    },
    Builtin {
        name: "bearer_token",
        description: "Bearer tokens (Authorization: Bearer ...)",
        pattern: r"(?i)(?-u:\b)bearer\s+(?P<secret>[A-Za-z0-9\-._~+/]{20,}=*)",
        validate: Some(token_like),
        scan: Scan::Pattern,
    },
    Builtin {
        name: "basic_auth",
        description: "HTTP Basic credentials in Authorization headers",
        pattern: r#"(?i)authorization["']?\s*[:=]\s*["']?basic\s+(?P<secret>[A-Za-z0-9+/]{8,}={0,2})"#,
        validate: None,
        scan: Scan::Pattern,
    },
    Builtin {
        name: "secret_assignment",
        description: "Values assigned to password/secret/token/api_key-like names (KEY=value, key: value, \"key\": \"value\")",
        pattern: r#"(?i)(?P<key>[a-z0-9_.\-]{0,40}(?:password|passwd|passphrase|secret|token|api[_\-]?key|access[_\-]?key|private[_\-]?key|auth[_\-]?key)[a-z0-9_.\-]{0,40})["']?\s*(?:=>|[:=])\s*["']?(?P<secret>[^\s"',;]{8,})"#,
        validate: Some(assignment_looks_real),
        scan: Scan::Assignment,
    },
];

/// A detector's name and what it finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectorInfo {
    /// Name used in `[REDACTED:<name>]` markers and in `redaction.disable`.
    pub name: &'static str,
    /// Short description.
    pub description: &'static str,
}

/// Lists the built-in detectors, including the structured-field detector.
pub fn builtin_detectors() -> Vec<DetectorInfo> {
    BUILTINS
        .iter()
        .map(|b| DetectorInfo {
            name: b.name,
            description: b.description,
        })
        .chain(std::iter::once(DetectorInfo {
            name: SENSITIVE_FIELD,
            description: "String values of JSON members named like secrets (password, api_key, clientSecret, ...)",
        }))
        .collect()
}

/// Number of redactions per detector.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    counts: BTreeMap<String, u64>,
}

impl Report {
    /// `true` if nothing was redacted.
    pub fn is_empty(&self) -> bool {
        self.counts.is_empty()
    }

    /// Total number of redactions.
    pub fn total(&self) -> u64 {
        self.counts.values().sum()
    }

    /// Redactions per detector name.
    pub fn counts(&self) -> &BTreeMap<String, u64> {
        &self.counts
    }

    /// Consumes the report, returning the per-detector counts.
    pub fn into_counts(self) -> BTreeMap<String, u64> {
        self.counts
    }

    /// Adds another report's counts to this one.
    pub fn merge(&mut self, other: Report) {
        for (name, count) in other.counts {
            *self.counts.entry(name).or_default() += count;
        }
    }

    fn add(&mut self, name: &str) {
        match self.counts.get_mut(name) {
            Some(count) => *count += 1,
            None => {
                self.counts.insert(name.to_owned(), 1);
            }
        }
    }
}

#[derive(Debug)]
struct Detector {
    name: String,
    regex: Regex,
    /// For [`Scan::Assignment`]: the same pattern anchored with `\A`, so a
    /// candidate window is matched only at its start.
    anchored: Option<Regex>,
    secret_group: Option<usize>,
    validate: Option<Validator>,
    scan: Scan,
}

/// Longest key the assignment scan looks back for (the regex allows 40
/// characters on either side of the keyword).
const MAX_ASSIGNMENT_KEY: usize = 96;
/// How far past the operator the assignment regex may look: room for the
/// longest accepted value (512 characters of up to 4 bytes) plus quotes and
/// whitespace.
const ASSIGNMENT_WINDOW: usize = 2304;

const ASSIGNMENT_KEYWORDS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "accesskey",
    "access_key",
    "access-key",
    "privatekey",
    "private_key",
    "private-key",
    "authkey",
    "auth_key",
    "auth-key",
];

/// Characters the assignment regex allows before and after the keyword.
const KEY_AFFIX: usize = 40;

fn is_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
}

/// Positions of the first and the last assignment keyword in a lowercase
/// key.
fn keyword_positions(key: &[u8]) -> Option<(usize, usize)> {
    let mut found: Option<(usize, usize)> = None;
    for keyword in ASSIGNMENT_KEYWORDS {
        let mut windows = key.windows(keyword.len());
        let Some(first) = windows.position(|w| w == keyword.as_bytes()) else {
            continue;
        };
        let last = key
            .windows(keyword.len())
            .rposition(|w| w == keyword.as_bytes())
            .unwrap_or(first);
        found = Some(match found {
            Some((f, l)) => (f.min(first), l.max(last)),
            None => (first, last),
        });
    }
    found
}

impl Detector {
    fn collect(&self, text: &str, index: usize, spans: &mut Vec<(usize, usize, usize)>) {
        match self.scan {
            Scan::Pattern => self.collect_in(text, 0, index, spans),
            Scan::Assignment => self.collect_assignments(text, index, spans),
        }
    }

    /// Adds the spans found in `text`, offset by `base`.
    fn collect_in(
        &self,
        text: &str,
        base: usize,
        index: usize,
        spans: &mut Vec<(usize, usize, usize)>,
    ) {
        if self.secret_group.is_none() && self.validate.is_none() {
            spans.extend(
                self.regex
                    .find_iter(text)
                    .map(|m| (base + m.start(), base + m.end(), index)),
            );
            return;
        }
        for caps in self.regex.captures_iter(text) {
            self.push_captures(&caps, base, index, spans);
        }
    }

    fn push_captures(
        &self,
        caps: &Captures<'_>,
        base: usize,
        index: usize,
        spans: &mut Vec<(usize, usize, usize)>,
    ) {
        if let Some(validate) = self.validate {
            if !validate(caps) {
                return;
            }
        }
        let target = match self.secret_group {
            Some(group) => caps.get(group),
            None => caps.get(0),
        };
        if let Some(m) = target.filter(|m| !m.is_empty()) {
            spans.push((base + m.start(), base + m.end(), index));
        }
    }

    fn collect_assignments(
        &self,
        text: &str,
        index: usize,
        spans: &mut Vec<(usize, usize, usize)>,
    ) {
        let Some(anchored) = &self.anchored else {
            return;
        };
        let bytes = text.as_bytes();
        let mut lowercase = [0u8; MAX_ASSIGNMENT_KEY];
        let mut resume_at = 0;
        for operator in memchr::memchr2_iter(b'=', b':', bytes) {
            if operator < resume_at {
                continue;
            }
            // Walk back over whitespace and an optional closing quote to the
            // end of the key, then over the key itself.
            let mut key_end = operator;
            while key_end > 0 && bytes[key_end - 1].is_ascii_whitespace() {
                key_end -= 1;
            }
            if key_end > 0 && matches!(bytes[key_end - 1], b'"' | b'\'') {
                key_end -= 1;
            }
            let mut key_start = key_end;
            while key_start > 0
                && key_end - key_start < MAX_ASSIGNMENT_KEY
                && is_key_byte(bytes[key_start - 1])
            {
                key_start -= 1;
            }
            let key_len = key_end - key_start;
            // The validator requires the key to end like a secret name, and
            // the key always ends at the operator: check that first, it
            // rules out almost every candidate without touching the regex.
            if key_len == 0 || !is_sensitive_key(&text[key_start..key_end]) {
                continue;
            }
            for (lower, byte) in lowercase.iter_mut().zip(&bytes[key_start..key_end]) {
                *lower = byte.to_ascii_lowercase();
            }
            let Some((first, last)) = keyword_positions(&lowercase[..key_len]) else {
                continue;
            };
            let mut window_end = (operator + ASSIGNMENT_WINDOW).min(text.len());
            while !text.is_char_boundary(window_end) {
                window_end -= 1;
            }
            // The regex accepts at most KEY_AFFIX key characters on either
            // side of a keyword, so its leftmost match starts KEY_AFFIX
            // characters before the first keyword or, for long keys, before
            // the last one.
            let starts = [
                key_start + first.saturating_sub(KEY_AFFIX),
                key_start + last.saturating_sub(KEY_AFFIX),
            ];
            // `find` runs on the DFA and rejects most candidates cheaply;
            // only real matches pay for capture extraction.
            let Some((start, caps)) = starts.iter().find_map(|&start| {
                let window = &text[start..window_end];
                let end = anchored.find(window)?.end();
                anchored.captures(&window[..end]).map(|c| (start, c))
            }) else {
                continue;
            };
            let whole = caps.get(0).map_or(0, |m| m.end());
            resume_at = start + whole;
            // A value that runs into the end of a truncated window continues
            // past it, so it is longer than the validator allows: skip it
            // rather than mask only its beginning.
            if window_end < text.len() && start + whole >= window_end {
                continue;
            }
            self.push_captures(&caps, start, index, spans);
        }
    }
}

/// A compiled set of secret detectors.
#[derive(Debug)]
pub struct Redactor {
    detectors: Vec<Detector>,
    /// All pattern detectors in one automaton; cheaper than running each
    /// detector separately on short strings.
    prefilter: RegexSet,
    /// Detector index of each member of `prefilter`.
    prefilter_members: Vec<usize>,
    structured: bool,
}

/// Strings up to this length are screened with the combined `RegexSet`;
/// longer ones run each detector on its own so that per-pattern literal
/// prefilters apply.
const SMALL_TEXT: usize = 256;

impl Default for Redactor {
    fn default() -> Self {
        Self::from_config(&RedactionSection::default()).expect("built-in detectors compile")
    }
}

fn valid_detector_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

impl Redactor {
    /// Builds a redactor from the `[redaction]` section. The `enabled` and
    /// `stderr` switches are not interpreted here.
    pub fn from_config(section: &RedactionSection) -> Result<Self, ConfigError> {
        for (i, name) in section.disable.iter().enumerate() {
            if name != SENSITIVE_FIELD && !BUILTINS.iter().any(|b| b.name == name) {
                return Err(ConfigError::Invalid {
                    field: format!("redaction.disable[{i}]"),
                    message: format!(
                        "unknown detector `{name}` (run `mcp-pulse detectors` to list them)"
                    ),
                });
            }
        }

        let mut detectors = Vec::new();
        for (i, spec) in section.custom.iter().enumerate() {
            let field = format!("redaction.custom[{i}]");
            if !valid_detector_name(&spec.name) {
                return Err(ConfigError::Invalid {
                    field: format!("{field}.name"),
                    message: format!(
                        "`{}` is not a valid detector name (use lowercase letters, digits and `_`)",
                        spec.name
                    ),
                });
            }
            let taken = spec.name == SENSITIVE_FIELD
                || BUILTINS.iter().any(|b| b.name == spec.name)
                || detectors.iter().any(|d: &Detector| d.name == spec.name);
            if taken {
                return Err(ConfigError::Invalid {
                    field: format!("{field}.name"),
                    message: format!("detector name `{}` is already in use", spec.name),
                });
            }
            let regex =
                crate::policy::compile_rule_regex(&format!("{field}.pattern"), &spec.pattern)?;
            let secret_group = regex
                .capture_names()
                .position(|name| name == Some("secret"));
            detectors.push(Detector {
                name: spec.name.clone(),
                regex,
                anchored: None,
                secret_group,
                validate: None,
                scan: Scan::Pattern,
            });
        }

        for builtin in BUILTINS {
            if section.disable.iter().any(|d| d == builtin.name) {
                continue;
            }
            let compile = |pattern: &str| {
                Regex::new(pattern).map_err(|e| ConfigError::Regex {
                    field: format!("built-in detector {}", builtin.name),
                    message: e.to_string(),
                })
            };
            let regex = compile(builtin.pattern)?;
            let anchored = match builtin.scan {
                Scan::Assignment => Some(compile(&format!(r"\A(?:{})", builtin.pattern))?),
                Scan::Pattern => None,
            };
            let secret_group = regex
                .capture_names()
                .position(|name| name == Some("secret"));
            detectors.push(Detector {
                name: builtin.name.to_owned(),
                regex,
                anchored,
                secret_group,
                validate: builtin.validate,
                scan: builtin.scan,
            });
        }

        let prefilter_members: Vec<usize> = detectors
            .iter()
            .enumerate()
            .filter(|(_, d)| d.scan == Scan::Pattern)
            .map(|(i, _)| i)
            .collect();
        let prefilter = RegexSet::new(
            prefilter_members
                .iter()
                .map(|&i| detectors[i].regex.as_str()),
        )
        .map_err(|e| ConfigError::Regex {
            field: "redaction".to_owned(),
            message: e.to_string(),
        })?;

        Ok(Self {
            detectors,
            prefilter,
            prefilter_members,
            structured: !section.disable.iter().any(|d| d == SENSITIVE_FIELD),
        })
    }

    /// Names of the active detectors, in precedence order.
    pub fn detector_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.detectors.iter().map(|d| d.name.as_str()).collect();
        if self.structured {
            names.push(SENSITIVE_FIELD);
        }
        names
    }

    fn has_detector(&self, name: &str) -> bool {
        self.detectors.iter().any(|d| d.name == name)
    }

    /// Redacts secrets in free text, recording what was found in `report`.
    pub fn redact_text<'a>(&self, text: &'a str, report: &mut Report) -> Cow<'a, str> {
        if text.len() < MIN_SCAN_LEN {
            return Cow::Borrowed(text);
        }
        let mut spans = Vec::new();
        if text.len() <= SMALL_TEXT {
            for member in self.prefilter.matches(text).iter() {
                let index = self.prefilter_members[member];
                self.detectors[index].collect(text, index, &mut spans);
            }
            for (index, detector) in self.detectors.iter().enumerate() {
                if detector.scan == Scan::Assignment {
                    detector.collect(text, index, &mut spans);
                }
            }
        } else {
            for (index, detector) in self.detectors.iter().enumerate() {
                detector.collect(text, index, &mut spans);
            }
        }
        if spans.is_empty() {
            return Cow::Borrowed(text);
        }
        // Earliest start first; for equal starts the longest span, then the
        // most specific detector.
        spans.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));

        let mut out = String::with_capacity(text.len());
        let mut copied_up_to = 0;
        let mut i = 0;
        while i < spans.len() {
            let (start, mut end, detector) = spans[i];
            i += 1;
            while i < spans.len() && spans[i].0 < end {
                end = end.max(spans[i].1);
                i += 1;
            }
            let name = &self.detectors[detector].name;
            out.push_str(&text[copied_up_to..start]);
            out.push_str("[REDACTED:");
            out.push_str(name);
            out.push(']');
            report.add(name);
            copied_up_to = end;
        }
        out.push_str(&text[copied_up_to..]);
        Cow::Owned(out)
    }

    /// Redacts every string inside a JSON value, in place.
    pub fn redact_value(&self, value: &mut Value, report: &mut Report) {
        match value {
            Value::String(s) => {
                if let Cow::Owned(redacted) = self.redact_text(s, report) {
                    *s = redacted;
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.redact_value(item, report);
                }
            }
            Value::Object(map) => {
                let binary_data = matches!(
                    map.get("type").and_then(Value::as_str),
                    Some("image" | "audio")
                );
                for (key, item) in map.iter_mut() {
                    if key == "blob" || (binary_data && key == "data") {
                        continue;
                    }
                    if self.structured && is_sensitive_key(key) {
                        if let Value::String(s) = item {
                            if plausible_field_value(s) {
                                *s = format!("[REDACTED:{SENSITIVE_FIELD}]");
                                report.add(SENSITIVE_FIELD);
                                continue;
                            }
                        }
                    }
                    self.redact_value(item, report);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }

    /// Redacts a JSON-RPC message (or batch) travelling towards the client.
    ///
    /// Only `result`, `error` and `params` are scanned; `id`, `method` and
    /// `jsonrpc` are left alone so the protocol keeps working. Values that
    /// are not JSON-RPC objects are scanned entirely.
    pub fn redact_message(&self, message: &mut Value) -> Report {
        let mut report = Report::default();
        match message {
            Value::Array(items) => {
                for item in items {
                    self.redact_single(item, &mut report);
                }
            }
            other => self.redact_single(other, &mut report),
        }
        report
    }

    fn redact_single(&self, message: &mut Value, report: &mut Report) {
        match message {
            Value::Object(map) => {
                for key in ["result", "error", "params"] {
                    if let Some(value) = map.get_mut(key) {
                        self.redact_value(value, report);
                    }
                }
            }
            other => self.redact_value(other, report),
        }
    }
}

/// Redacts a text stream line by line.
///
/// A PEM private key spans many lines; once a `BEGIN ... PRIVATE KEY` line is
/// seen without its `END` line, the following lines are dropped until the
/// key ends, so the base64 body cannot leak one line at a time.
#[derive(Debug)]
pub struct LineRedactor<'r> {
    redactor: &'r Redactor,
    in_private_key: bool,
    track_private_keys: bool,
}

impl<'r> LineRedactor<'r> {
    /// Creates a line redactor backed by `redactor`.
    pub fn new(redactor: &'r Redactor) -> Self {
        Self {
            redactor,
            in_private_key: false,
            track_private_keys: redactor.has_detector("private_key"),
        }
    }

    /// Redacts one line (without its newline). Returns `None` when the whole
    /// line belongs to a private key whose start was already redacted.
    pub fn redact_line<'a>(&mut self, line: &'a str, report: &mut Report) -> Option<Cow<'a, str>> {
        if self.in_private_key {
            if line.contains("-----END") && line.contains("PRIVATE KEY") {
                self.in_private_key = false;
            }
            return None;
        }
        let redacted = self.redactor.redact_text(line, report);
        if self.track_private_keys
            && line.contains("-----BEGIN")
            && line.contains("PRIVATE KEY")
            && !line.contains("-----END")
        {
            self.in_private_key = true;
        }
        Some(redacted)
    }
}

const SENSITIVE_KEY_SUFFIXES: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "accesskey",
    "secretkey",
    "privatekey",
    "authkey",
    "signingkey",
    "encryptionkey",
    "masterkey",
    "credential",
    "credentials",
    "cookie",
];

/// Keys that end like a secret but hold protocol values (pagination cursors,
/// MCP progress tokens, ...) that must keep working.
const IGNORED_KEY_SUFFIXES: &[&str] = &[
    "pagetoken",
    "nexttoken",
    "continuationtoken",
    "synctoken",
    "resumetoken",
    "progresstoken",
    "cancellationtoken",
    "idempotencytoken",
    "maxtoken",
];

/// Longest suffix in the key lists above.
const KEY_TAIL: usize = 24;

/// `true` if a key (in any case or separator style) names a secret.
///
/// Only the last letters and digits of the key matter, so they are
/// lowercased into a small stack buffer: this runs for every object key in
/// every message and must not allocate.
pub fn is_sensitive_key(key: &str) -> bool {
    let mut buffer = [0u8; KEY_TAIL];
    let mut len = 0;
    for byte in key.bytes().rev().filter(u8::is_ascii_alphanumeric) {
        if len == KEY_TAIL {
            break;
        }
        buffer[KEY_TAIL - 1 - len] = byte.to_ascii_lowercase();
        len += 1;
    }
    let tail = &buffer[KEY_TAIL - len..];
    !IGNORED_KEY_SUFFIXES
        .iter()
        .any(|s| tail.ends_with(s.as_bytes()))
        && SENSITIVE_KEY_SUFFIXES
            .iter()
            .any(|s| tail.ends_with(s.as_bytes()))
}

const PLACEHOLDER_VALUES: &[&str] = &[
    "changeme",
    "change_me",
    "password",
    "redacted",
    "undefined",
    "notset",
    "not_set",
    "required",
    "optional",
    "secret",
    "example",
    "placeholder",
    "none",
    "null",
    "true",
    "false",
];

fn looks_like_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    let mut chars = value.chars();
    let first = chars.next();
    value.starts_with("[REDACTED")
        || chars.all(|c| Some(c) == first)
        || PLACEHOLDER_VALUES.contains(&lower.as_str())
        || lower.starts_with("your")
        || lower.starts_with('<')
        || (value.len() < 16 && value.bytes().all(|b| b.is_ascii_digit()))
        || (value.len() < 16
            && value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'-' || b == b'_'))
}

/// Accepts structured values: short words, sentences, references and
/// placeholders are not treated as secrets.
fn plausible_field_value(value: &str) -> bool {
    value.chars().count() >= 6
        && !value.chars().any(char::is_whitespace)
        && !value.starts_with('$')
        && !value.contains("${")
        && !value.starts_with("{{")
        && !looks_like_placeholder(value)
}

/// Accepts `key = value` matches whose key names a secret and whose value
/// looks like data rather than code.
fn assignment_looks_real(caps: &Captures<'_>) -> bool {
    let key = caps.name("key").map_or("", |m| m.as_str());
    let value = caps.name("secret").map_or("", |m| m.as_str());
    let length = value.chars().count();
    is_sensitive_key(key)
        && (8..=512).contains(&length)
        && !value.contains(['(', ')', '[', ']', '{', '}', '<', '>'])
        && !value.starts_with(['$', '%', '@'])
        && !looks_like_placeholder(value)
}

/// Accepts bearer tokens that look random rather than like prose such as
/// "Bearer authentication-schemes".
fn token_like(caps: &Captures<'_>) -> bool {
    let token = caps.name("secret").map_or("", |m| m.as_str());
    let digit = token.bytes().any(|b| b.is_ascii_digit());
    let upper = token.bytes().any(|b| b.is_ascii_uppercase());
    let lower = token.bytes().any(|b| b.is_ascii_lowercase());
    let symbol = token
        .bytes()
        .any(|b| matches!(b, b'+' | b'/' | b'=' | b'_' | b'.' | b'~'));
    digit || (upper && lower) || symbol
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CustomDetectorSpec;
    use serde_json::json;

    // Test credentials are assembled at runtime so that this file never
    // contains a contiguous string that secret scanners would flag.
    fn fake(parts: &[&str]) -> String {
        parts.concat()
    }

    fn redact(text: &str) -> (String, Report) {
        let mut report = Report::default();
        let out = Redactor::default()
            .redact_text(text, &mut report)
            .into_owned();
        (out, report)
    }

    fn assert_detects(detector: &str, secret: &str, context: &str) {
        let text = context.replace("{}", secret);
        let (out, report) = redact(&text);
        assert!(
            !out.contains(secret),
            "{detector}: secret survived in {out:?}"
        );
        assert!(
            out.contains(&format!("[REDACTED:{detector}]")),
            "{detector}: expected marker in {out:?}, report {report:?}"
        );
        assert_eq!(report.counts().get(detector), Some(&1), "{report:?}");
    }

    #[test]
    fn detects_every_builtin_token_shape() {
        let b64 = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0";
        let cases = [
            (
                "aws_access_key_id",
                fake(&["AKIA", "IOSFODNN7EXAMPLE"]),
                "key id {} in config",
            ),
            (
                "anthropic_api_key",
                fake(&["sk-ant-", "api03-", &b64[..30], "_-x"]),
                "export KEY={}",
            ),
            (
                "anthropic_api_key",
                fake(&["sk-ant-", "oat01-", &b64[..32]]),
                "{}",
            ),
            (
                "openai_api_key",
                fake(&["sk-", "proj-", b64, "_Zz"]),
                "token: {}\n",
            ),
            (
                "openai_api_key",
                fake(&["sk-", &b64[..20], "T3Blbk", "FJ", &b64[20..40]]),
                "({})",
            ),
            (
                "github_token",
                fake(&["gh", "p_", &"x".repeat(36)]),
                "push with {} now",
            ),
            (
                "github_token",
                fake(&["github_", "pat_", &"A".repeat(22), "_", &"b".repeat(59)]),
                "{}",
            ),
            ("gitlab_token", fake(&["glp", "at-", &b64[..20]]), "{}"),
            (
                "slack_token",
                fake(&["xo", "xb-", "1234567890-abcdefghij"]),
                "slack {}",
            ),
            (
                "slack_webhook",
                fake(&[
                    "https://hooks.",
                    "slack.com/services/",
                    "T0000/B0000/XXXXXXXXXXXXXXXX",
                ]),
                "POST {}",
            ),
            (
                "stripe_key",
                fake(&["sk_", "live_", &b64[..24]]),
                "stripe={} ok",
            ),
            (
                "google_api_key",
                fake(&["AI", "za", &b64[..35]]),
                "key={}&q=1",
            ),
            (
                "npm_token",
                fake(&["np", "m_", &b64[..36]]),
                "//registry:_authToken {}",
            ),
            (
                "huggingface_token",
                fake(&["hf", "_", &"abcdefghijklmnopq".repeat(2)]),
                "{}",
            ),
            (
                "jwt",
                fake(&[
                    "eyJ",
                    "hbGciOiJIUzI1NiJ9",
                    ".eyJ",
                    "zdWIiOiIxMjM0NTY3ODkwIn0",
                    ".",
                    "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
                ]),
                "cookie {} end",
            ),
        ];
        for (detector, secret, context) in cases {
            assert_detects(detector, &secret, context);
        }
    }

    #[test]
    fn detects_private_keys() {
        let key = fake(&[
            "-----BEGIN RSA PRIVATE ",
            "KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MaFpUTgB\n",
            "x4V3hN2yKyY1kQ==\n-----END RSA PRIVATE KEY-----",
        ]);
        let (out, report) = redact(&format!("key:\n{key}\nafter"));
        assert_eq!(out, "key:\n[REDACTED:private_key]\nafter");
        assert_eq!(report.total(), 1);

        let truncated = fake(&[
            "-----BEGIN OPENSSH PRIVATE ",
            "KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAA",
        ]);
        let (out, _) = redact(&truncated);
        assert_eq!(out, "[REDACTED:private_key]");
    }

    #[test]
    fn contextual_detectors_keep_the_context() {
        let aws = fake(&["wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYEXAMPLEKEY"]);
        let (out, _) = redact(&format!("aws_secret_access_key = {aws}\n"));
        assert_eq!(
            out,
            "aws_secret_access_key = [REDACTED:aws_secret_access_key]\n"
        );

        let (out, _) = redact(&format!(r#"{{"AWS_SECRET_ACCESS_KEY": "{aws}"}}"#));
        assert!(out.contains("[REDACTED:aws_secret_access_key]"), "{out}");

        let (out, _) = redact("Authorization: Bearer abcDEF123456ghiJKL789mno");
        assert_eq!(out, "Authorization: Bearer [REDACTED:bearer_token]");

        let (out, _) = redact("authorization: Basic dXNlcjpodW50ZXIy");
        assert_eq!(out, "authorization: Basic [REDACTED:basic_auth]");

        let (out, _) = redact("postgres://app:s3cr3t-pw@db.internal:5432/app");
        assert_eq!(
            out,
            "postgres://app:[REDACTED:url_credentials]@db.internal:5432/app"
        );
    }

    #[test]
    fn secret_assignments() {
        for (input, expected) in [
            (
                "DB_PASSWORD=hunter2hunter2",
                "DB_PASSWORD=[REDACTED:secret_assignment]",
            ),
            (
                "export API_KEY='Zx81kf02LmQp'",
                "export API_KEY='[REDACTED:secret_assignment]'",
            ),
            (
                "client_secret: 9f8e7d6c5b4a",
                "client_secret: [REDACTED:secret_assignment]",
            ),
            (
                r#"{"password": "c0rrect-h0rse"}"#,
                r#"{"password": "[REDACTED:secret_assignment]"}"#,
            ),
            (
                "token => 'AbCdEf123456'",
                "token => '[REDACTED:secret_assignment]'",
            ),
        ] {
            assert_eq!(redact(input).0, expected, "{input}");
        }
    }

    #[test]
    fn ordinary_text_is_left_alone() {
        let benign = [
            "The password must be at least 8 characters long.",
            "let password = read_password()?;",
            "api_key = os.environ[\"API_KEY\"]",
            "const token = localStorage.getItem('token');",
            "password: ${DB_PASSWORD}",
            "token: Option<String>,",
            "password: required",
            "\"tokenizer\": \"cl100k_base\"",
            "max_tokens = 4096",
            "next_page_token: CgsIABIHMTIzNDU2Nw",
            "Bearer authentication-schemes are described in RFC 6750.",
            "commit 3f2a9c1d4b5e6f708192a3b4c5d6e7f8091a2b3c",
            "uuid 550e8400-e29b-41d4-a716-446655440000",
            "https://example.com/docs/getting-started?page=2#install",
            "user@example.com wrote: see https://github.com/rust-lang/rust",
            "AKIA is the prefix of AWS access key ids",
            "sk-learn and scikit-learn are the same project",
            "eyJ is how base64-encoded JSON objects start",
            "SELECT * FROM users WHERE token_count > 10;",
            "Пароль должен содержать не менее восьми символов.",
            "-----BEGIN CERTIFICATE-----",
            "PWD=/opt/project",
        ];
        let redactor = Redactor::default();
        for text in benign {
            let mut report = Report::default();
            let out = redactor.redact_text(text, &mut report);
            assert_eq!(out, text, "false positive: {report:?}");
            assert!(report.is_empty());
        }
    }

    #[test]
    fn overlapping_matches_produce_one_marker() {
        let jwt = fake(&[
            "eyJ",
            "hbGciOiJIUzI1NiJ9.eyJ",
            "zdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlMTIz",
        ]);
        let (out, report) = redact(&format!("Authorization: Bearer {jwt}"));
        assert_eq!(out, "Authorization: Bearer [REDACTED:jwt]");
        assert_eq!(report.total(), 1);
    }

    #[test]
    fn json_walk_masks_sensitive_fields_and_skips_binary_data() {
        let ghp = fake(&["gh", "p_", &"y".repeat(36)]);
        let image_bytes = fake(&["AKIA", "IOSFODNN7EXAMPLE"]).repeat(2);
        let mut value = json!({
            "content": [
                {"type": "text", "text": format!("token is {ghp}")},
                {"type": "image", "data": image_bytes.clone(), "mimeType": "image/png"},
            ],
            "config": {"clientSecret": "Zr8xQ2pL9wK4", "apiKey": "short", "max_tokens": 9000},
            "progressToken": "abc-123-def",
            "blob": format!("{ghp}"),
        });
        let mut report = Report::default();
        Redactor::default().redact_value(&mut value, &mut report);
        assert_eq!(
            value["content"][0]["text"],
            json!("token is [REDACTED:github_token]")
        );
        assert_eq!(value["content"][1]["data"], json!(image_bytes));
        assert_eq!(
            value["config"]["clientSecret"],
            json!("[REDACTED:sensitive_field]")
        );
        assert_eq!(value["config"]["apiKey"], json!("short"));
        assert_eq!(value["config"]["max_tokens"], json!(9000));
        assert_eq!(value["progressToken"], json!("abc-123-def"));
        assert_eq!(value["blob"], json!(ghp));
        assert_eq!(report.total(), 2);
    }

    #[test]
    fn messages_keep_protocol_members() {
        let token = fake(&["gh", "o_", &"z".repeat(36)]);
        let mut message = json!({
            "jsonrpc": "2.0",
            "id": token.clone(),
            "result": {"content": [{"type": "text", "text": token.clone()}]}
        });
        let report = Redactor::default().redact_message(&mut message);
        assert_eq!(message["id"], json!(token));
        assert_eq!(
            message["result"]["content"][0]["text"],
            json!("[REDACTED:github_token]")
        );
        assert_eq!(report.total(), 1);

        let mut batch = json!([
            {"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": token.clone()}},
            {"jsonrpc": "2.0", "id": 1, "error": {"code": 1, "message": token.clone()}}
        ]);
        let report = Redactor::default().redact_message(&mut batch);
        assert_eq!(report.total(), 2);
    }

    #[test]
    fn custom_detectors_and_disable_list() {
        let section = RedactionSection {
            disable: vec!["jwt".into(), SENSITIVE_FIELD.into()],
            custom: vec![
                CustomDetectorSpec {
                    name: "acme".into(),
                    pattern: r"acme_[a-z0-9]{12}".into(),
                },
                CustomDetectorSpec {
                    name: "pin".into(),
                    pattern: r"PIN (?P<secret>[0-9]{6})".into(),
                },
            ],
            ..RedactionSection::default()
        };
        let redactor = Redactor::from_config(&section).unwrap();
        assert!(!redactor.detector_names().contains(&"jwt"));
        assert!(!redactor.detector_names().contains(&SENSITIVE_FIELD));
        let mut report = Report::default();
        let out = redactor.redact_text("id acme_0123456789ab and PIN 123456", &mut report);
        assert_eq!(out, "id [REDACTED:acme] and PIN [REDACTED:pin]");
        let mut value = json!({"password": "Zr8xQ2pL9wK4"});
        redactor.redact_value(&mut value, &mut report);
        assert_eq!(value["password"], json!("Zr8xQ2pL9wK4"));
    }

    #[test]
    fn invalid_redaction_config_is_rejected() {
        let with_custom = |name: &str, pattern: &str| RedactionSection {
            custom: vec![CustomDetectorSpec {
                name: name.into(),
                pattern: pattern.into(),
            }],
            ..RedactionSection::default()
        };
        assert!(Redactor::from_config(&with_custom("Bad-Name", "x+")).is_err());
        assert!(Redactor::from_config(&with_custom("jwt", "x+")).is_err());
        assert!(Redactor::from_config(&with_custom("ok", "(")).is_err());
        assert!(Redactor::from_config(&with_custom("ok", "x*")).is_err());
        let section = RedactionSection {
            disable: vec!["nope".into()],
            ..RedactionSection::default()
        };
        let err = Redactor::from_config(&section).unwrap_err();
        assert!(err.to_string().contains("unknown detector"));
    }

    #[test]
    fn line_redactor_drops_multi_line_private_keys() {
        let redactor = Redactor::default();
        let mut lines = LineRedactor::new(&redactor);
        let mut report = Report::default();
        let input = [
            "starting server",
            &fake(&["-----BEGIN PRIVATE ", "KEY-----"]),
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7",
            "-----END PRIVATE KEY-----",
            "listening",
        ];
        let out: Vec<String> = input
            .iter()
            .filter_map(|line| lines.redact_line(line, &mut report).map(Cow::into_owned))
            .collect();
        assert_eq!(
            out,
            ["starting server", "[REDACTED:private_key]", "listening"]
        );
        assert_eq!(report.total(), 1);
    }

    #[test]
    fn sensitive_key_names() {
        for key in [
            "password",
            "DB_PASSWORD",
            "apiKey",
            "api-key",
            "clientSecret",
            "x-auth-token",
            "Set-Cookie",
            "credentials",
        ] {
            assert!(is_sensitive_key(key), "{key}");
        }
        for key in [
            "tokenizer",
            "max_tokens",
            "nextPageToken",
            "progressToken",
            "secretName",
            "password_hint",
            "keyboard",
            "author",
        ] {
            assert!(!is_sensitive_key(key), "{key}");
        }
    }

    #[test]
    fn report_merging() {
        let mut a = Report::default();
        a.add("x");
        let mut b = Report::default();
        b.add("x");
        b.add("y");
        a.merge(b);
        assert_eq!(a.total(), 3);
        assert_eq!(a.counts().get("x"), Some(&2));
    }

    #[test]
    fn long_and_short_texts_are_redacted_identically() {
        let samples = [
            fake(&["AKIA", "IOSFODNN7EXAMPLE"]),
            fake(&["gh", "p_", &"k".repeat(36)]),
            "DB_PASSWORD=hunter2hunter2".to_owned(),
            "postgres://app:s3cr3t-pw@db:5432/app".to_owned(),
            "Authorization: Bearer abcDEF123456ghiJKL789mno".to_owned(),
            r#"{"password": "c0rrect-h0rse"}"#.to_owned(),
            "let password = read_password()?;".to_owned(),
            "the token: see below".to_owned(),
            "Пароль: DB_PASSWORD=Пароль-1234567".to_owned(),
        ];
        let filler = "Lorem ipsum dolor sit amet, consectetur adipiscing elit. ".repeat(6);
        for sample in samples {
            let (short, short_report) = redact(&sample);
            let (long, long_report) = redact(&format!("{filler}{sample}\n{filler}"));
            assert_eq!(long, format!("{filler}{short}\n{filler}"), "{sample}");
            assert_eq!(short_report, long_report, "{sample}");
        }
    }

    #[test]
    fn assignment_scan_respects_value_limits_and_char_boundaries() {
        // Values longer than 512 characters are not treated as secrets, even
        // when the scan window truncates them.
        let long_value = "a1".repeat(400);
        let text = format!("token={long_value} end");
        assert_eq!(redact(&text).0, text);
        let text = format!("{}token={long_value} end", "x ".repeat(200));
        assert_eq!(redact(&text).0, text);

        // Multi-byte values up to the limit are masked in full, and window
        // ends never split a character.
        let cyrillic = "йц".repeat(250);
        let (out, report) = redact(&format!(
            "filler {} DB_TOKEN={cyrillic} done",
            "z".repeat(300)
        ));
        assert!(
            out.ends_with("DB_TOKEN=[REDACTED:secret_assignment] done"),
            "{out}"
        );
        assert_eq!(report.total(), 1);
        let (out, _) = redact(&format!("token={}", "й1".repeat(600)));
        assert!(out.starts_with("token="));
    }

    #[test]
    fn long_keys_with_distant_keywords() {
        let key = format!("TOKEN_{}_SECRET", "A".repeat(60));
        let (out, report) = redact(&format!("{key}=Zx81kf02LmQp"));
        assert_eq!(out, format!("{key}=[REDACTED:secret_assignment]"));
        assert_eq!(report.total(), 1);
    }

    #[test]
    fn many_assignments_in_one_text() {
        let text = (0..50)
            .map(|i| format!("SERVICE_{i}_TOKEN=Zx81kf02LmQp{i:03}"))
            .collect::<Vec<_>>()
            .join("\n");
        let (out, report) = redact(&text);
        assert_eq!(report.counts().get("secret_assignment"), Some(&50));
        assert!(!out.contains("Zx81kf02LmQp"));
    }

    #[test]
    fn every_builtin_is_listed() {
        let listed = builtin_detectors();
        assert_eq!(listed.len(), BUILTINS.len() + 1);
        assert_eq!(Redactor::default().detector_names().len(), listed.len());
    }
}
