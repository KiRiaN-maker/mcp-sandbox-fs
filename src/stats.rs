//! Offline analysis of audit logs (`mcp-pulse stats`).
//!
//! Reads JSONL audit records, aggregates them per tool and renders the
//! result as a table, JSON or Prometheus text. Percentiles are exact
//! (nearest-rank over every recorded latency).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::io::{self, BufRead};

use serde::Serialize;

use crate::audit::{Decision, Event, Record, Status};
use crate::metrics::sample;
use crate::timefmt;

/// Outcome counters for a group of calls.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Totals {
    /// All calls.
    pub calls: u64,
    /// Forwarded and answered without error or redaction.
    pub allowed: u64,
    /// Forwarded and answered; the response had secrets masked.
    pub redacted: u64,
    /// Answered with an error (JSON-RPC error or tool `isError`).
    pub errors: u64,
    /// Blocked by the policy.
    pub blocked: u64,
    /// Let through in audit mode although enforce mode would block them.
    pub flagged: u64,
    /// Cancelled by the client.
    pub cancelled: u64,
    /// Never answered.
    pub unanswered: u64,
}

impl Totals {
    fn add(&mut self, record: &Record) {
        self.calls += 1;
        match record.status {
            Some(Status::Allowed) => self.allowed += 1,
            Some(Status::Redacted) => self.redacted += 1,
            Some(Status::Error) => self.errors += 1,
            Some(Status::Blocked) => self.blocked += 1,
            Some(Status::Cancelled) => self.cancelled += 1,
            Some(Status::Unanswered) => self.unanswered += 1,
            Some(Status::Unknown) | None => {}
        }
        if record.decision == Some(Decision::Flag) {
            self.flagged += 1;
        }
    }
}

/// Latency distribution of answered calls, in microseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Latency {
    /// Number of samples.
    pub count: u64,
    /// Median.
    pub p50_us: u64,
    /// 95th percentile.
    pub p95_us: u64,
    /// 99th percentile.
    pub p99_us: u64,
    /// Maximum.
    pub max_us: u64,
    /// Arithmetic mean, rounded.
    pub mean_us: u64,
    /// Sum of all samples.
    pub sum_us: u64,
}

impl Latency {
    /// Computes the distribution of `samples` (sorted in place).
    pub fn from_samples(samples: &mut [u64]) -> Option<Self> {
        if samples.is_empty() {
            return None;
        }
        samples.sort_unstable();
        let sum: u64 = samples.iter().fold(0u64, |acc, &s| acc.saturating_add(s));
        let count = samples.len() as u64;
        Some(Self {
            count,
            p50_us: nearest_rank(samples, 50),
            p95_us: nearest_rank(samples, 95),
            p99_us: nearest_rank(samples, 99),
            max_us: samples[samples.len() - 1],
            mean_us: (sum + count / 2) / count,
            sum_us: sum,
        })
    }
}

/// Nearest-rank percentile of sorted, non-empty samples.
fn nearest_rank(sorted: &[u64], percentile: usize) -> u64 {
    let rank = (percentile * sorted.len()).div_ceil(100).max(1);
    sorted[rank.min(sorted.len()) - 1]
}

/// Per-tool (or per-method) statistics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Group {
    /// Tool or method name.
    pub name: String,
    /// Outcome counters.
    #[serde(flatten)]
    pub totals: Totals,
    /// Latency of answered calls.
    pub latency: Option<Latency>,
    /// Request bytes.
    pub request_bytes: u64,
    /// Response bytes.
    pub response_bytes: u64,
    /// Secrets masked in responses.
    pub secrets_redacted: u64,
}

#[derive(Default)]
struct GroupAcc {
    totals: Totals,
    latencies: Vec<u64>,
    request_bytes: u64,
    response_bytes: u64,
    secrets_redacted: u64,
}

impl GroupAcc {
    fn add(&mut self, record: &Record) {
        self.totals.add(record);
        if let Some(latency) = record.latency_us {
            self.latencies.push(latency);
        }
        self.request_bytes += record.request_bytes.unwrap_or(0);
        self.response_bytes += record.response_bytes.unwrap_or(0);
        self.secrets_redacted += record.redactions.values().sum::<u64>();
    }

    fn finish(mut self, name: String) -> Group {
        Group {
            name,
            latency: Latency::from_samples(&mut self.latencies),
            totals: self.totals,
            request_bytes: self.request_bytes,
            response_bytes: self.response_bytes,
            secrets_redacted: self.secrets_redacted,
        }
    }
}

/// Everything `mcp-pulse stats` reports.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Summary {
    /// Records read.
    pub records: u64,
    /// Lines that were not valid audit records.
    pub invalid_lines: u64,
    /// Earliest timestamp seen.
    pub first_ts: Option<String>,
    /// Latest timestamp seen.
    pub last_ts: Option<String>,
    /// Number of proxy sessions.
    pub sessions: u64,
    /// Servers seen (from `initialize` responses or session starts).
    pub servers: BTreeSet<String>,
    /// Totals over all tool calls.
    pub tool_calls: Totals,
    /// Latency over all answered tool calls.
    pub tool_latency: Option<Latency>,
    /// Per-tool statistics, busiest first.
    pub tools: Vec<Group>,
    /// Per-method statistics for requests other than `tools/call`.
    pub methods: Vec<Group>,
    /// Blocked requests by reason.
    pub blocked_by_reason: BTreeMap<String, u64>,
    /// Blocked requests by rule or pattern.
    pub blocked_by_rule: BTreeMap<String, u64>,
    /// Audit-mode flags by reason.
    pub flagged_by_reason: BTreeMap<String, u64>,
    /// Secrets masked, by detector (responses, notifications and stderr).
    pub redactions_by_detector: BTreeMap<String, u64>,
    /// Secrets masked, by where they were found.
    pub redactions_by_source: BTreeMap<String, u64>,
    /// Malformed or oversized messages, by direction.
    pub malformed: BTreeMap<String, u64>,
}

/// Aggregates audit records read from `reader`.
pub fn summarize<R: BufRead>(reader: R) -> io::Result<Summary> {
    let mut summary = Summary::default();
    let mut tools: HashMap<String, GroupAcc> = HashMap::new();
    let mut methods: HashMap<String, GroupAcc> = HashMap::new();
    let mut all_latencies = Vec::new();
    let mut first: Option<(i64, String)> = None;
    let mut last: Option<(i64, String)> = None;

    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let Ok(record) = serde_json::from_str::<Record>(&line) else {
            summary.invalid_lines += 1;
            continue;
        };
        summary.records += 1;
        if let Some(ts) = timefmt::parse_rfc3339(&record.ts) {
            if first.as_ref().is_none_or(|(t, _)| ts < *t) {
                first = Some((ts, record.ts.clone()));
            }
            if last.as_ref().is_none_or(|(t, _)| ts > *t) {
                last = Some((ts, record.ts.clone()));
            }
        }
        match record.event {
            Event::SessionStart => summary.sessions += 1,
            Event::Call => {
                if let Some(server) = &record.server {
                    summary.servers.insert(server.clone());
                }
                match &record.tool {
                    Some(tool) => {
                        summary.tool_calls.add(&record);
                        if let Some(latency) = record.latency_us {
                            all_latencies.push(latency);
                        }
                        tools.entry(tool.clone()).or_default().add(&record);
                    }
                    None => {
                        let method = record.method.clone().unwrap_or_else(|| "(unknown)".into());
                        methods.entry(method).or_default().add(&record);
                    }
                }
                if let Some(reason) = &record.reason {
                    match record.decision {
                        Some(Decision::Block) => {
                            *summary.blocked_by_reason.entry(reason.clone()).or_default() += 1;
                            if let Some(rule) = &record.rule {
                                *summary.blocked_by_rule.entry(rule.clone()).or_default() += 1;
                            }
                        }
                        Some(Decision::Flag) => {
                            *summary.flagged_by_reason.entry(reason.clone()).or_default() += 1;
                        }
                        _ => {}
                    }
                }
                add_redactions(&mut summary, &record, "response");
            }
            Event::Redaction => {
                let source = record.source.clone().unwrap_or_else(|| "unknown".into());
                add_redactions(&mut summary, &record, &source);
            }
            Event::Malformed => {
                let direction = record.direction.map_or("unknown", |d| d.as_str());
                *summary.malformed.entry(direction.to_owned()).or_default() += 1;
            }
            Event::SessionEnd | Event::Unknown => {}
        }
    }

    summary.first_ts = first.map(|(_, s)| s);
    summary.last_ts = last.map(|(_, s)| s);
    summary.tool_latency = Latency::from_samples(&mut all_latencies);
    summary.tools = finish_groups(tools);
    summary.methods = finish_groups(methods);
    Ok(summary)
}

fn add_redactions(summary: &mut Summary, record: &Record, source: &str) {
    for (detector, count) in &record.redactions {
        *summary
            .redactions_by_detector
            .entry(detector.clone())
            .or_default() += count;
        *summary
            .redactions_by_source
            .entry(source.to_owned())
            .or_default() += count;
    }
}

fn finish_groups(groups: HashMap<String, GroupAcc>) -> Vec<Group> {
    let mut finished: Vec<Group> = groups
        .into_iter()
        .map(|(name, acc)| acc.finish(name))
        .collect();
    finished.sort_by(|a, b| {
        b.totals
            .calls
            .cmp(&a.totals.calls)
            .then_with(|| a.name.cmp(&b.name))
    });
    finished
}

/// Formats a duration given in microseconds: `850µs`, `12.3ms`, `1.25s`.
pub fn format_micros(micros: u64) -> String {
    if micros < 1_000 {
        format!("{micros}µs")
    } else if micros < 1_000_000 {
        let ms = micros as f64 / 1_000.0;
        if ms < 10.0 {
            format!("{ms:.2}ms")
        } else if ms < 100.0 {
            format!("{ms:.1}ms")
        } else {
            format!("{ms:.0}ms")
        }
    } else {
        format!("{:.2}s", micros as f64 / 1_000_000.0)
    }
}

/// Formats a byte count: `512 B`, `6.2 KiB`, `1.5 MiB`.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

fn format_duration_between(first: &str, last: &str) -> Option<String> {
    let start = timefmt::parse_rfc3339(first)?;
    let end = timefmt::parse_rfc3339(last)?;
    let micros = u64::try_from(end - start).ok()?;
    let seconds = micros / 1_000_000;
    Some(match seconds {
        s if s < 60 => format!("{:.1}s", micros as f64 / 1e6),
        s if s < 3_600 => format!("{}m {:02}s", s / 60, s % 60),
        s => format!("{}h {:02}m", s / 3_600, s % 3_600 / 60),
    })
}

struct Table {
    headers: Vec<&'static str>,
    right_aligned: Vec<bool>,
    rows: Vec<Vec<String>>,
}

impl Table {
    fn render(&self, out: &mut String) {
        let widths: Vec<usize> = (0..self.headers.len())
            .map(|i| {
                self.rows
                    .iter()
                    .map(|row| row[i].chars().count())
                    .chain(std::iter::once(self.headers[i].len()))
                    .max()
                    .unwrap_or(0)
            })
            .collect();
        let mut line = |cells: &[String]| {
            let mut text = String::new();
            for (i, cell) in cells.iter().enumerate() {
                if i > 0 {
                    text.push_str("  ");
                }
                let pad = widths[i].saturating_sub(cell.chars().count());
                if self.right_aligned[i] {
                    text.push_str(&" ".repeat(pad));
                    text.push_str(cell);
                } else {
                    text.push_str(cell);
                    text.push_str(&" ".repeat(pad));
                }
            }
            out.push_str("  ");
            out.push_str(text.trim_end());
            out.push('\n');
        };
        let headers: Vec<String> = self.headers.iter().map(|h| (*h).to_owned()).collect();
        line(&headers);
        for row in &self.rows {
            line(row);
        }
    }
}

fn latency_cells(latency: Option<&Latency>) -> [String; 4] {
    match latency {
        Some(l) => [
            format_micros(l.p50_us),
            format_micros(l.p95_us),
            format_micros(l.p99_us),
            format_micros(l.max_us),
        ],
        None => ["-".into(), "-".into(), "-".into(), "-".into()],
    }
}

fn breakdown(out: &mut String, title: &str, counts: &BTreeMap<String, u64>) {
    if counts.is_empty() {
        return;
    }
    let _ = writeln!(out, "\n{title}");
    let width = counts.keys().map(|k| k.chars().count()).max().unwrap_or(0);
    let mut sorted: Vec<(&String, &u64)> = counts.iter().collect();
    sorted.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    for (name, count) in sorted {
        let _ = writeln!(out, "  {name:<width$}  {count}");
    }
}

/// Renders a human-readable report, showing at most `top` tools.
pub fn render_table(summary: &Summary, top: usize) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "mcp-pulse audit summary");
    if let (Some(first), Some(last)) = (&summary.first_ts, &summary.last_ts) {
        let span = format_duration_between(first, last).unwrap_or_default();
        let _ = writeln!(out, "  window    {first} → {last} ({span})");
    }
    let _ = writeln!(
        out,
        "  records   {} in {} session(s){}",
        summary.records,
        summary.sessions,
        if summary.invalid_lines > 0 {
            format!(", {} unreadable line(s) skipped", summary.invalid_lines)
        } else {
            String::new()
        }
    );
    if !summary.servers.is_empty() {
        let servers: Vec<&str> = summary.servers.iter().map(String::as_str).collect();
        let _ = writeln!(out, "  servers   {}", servers.join(", "));
    }
    let t = &summary.tool_calls;
    let _ = writeln!(
        out,
        "  tools     {} calls: {} allowed, {} redacted, {} errors, {} blocked, {} flagged{}",
        t.calls,
        t.allowed,
        t.redacted,
        t.errors,
        t.blocked,
        t.flagged,
        match (t.cancelled, t.unanswered) {
            (0, 0) => String::new(),
            (c, u) => format!(", {c} cancelled, {u} unanswered"),
        }
    );
    if let Some(l) = &summary.tool_latency {
        let _ = writeln!(
            out,
            "  latency   p50 {} · p95 {} · p99 {} · max {} (answered calls)",
            format_micros(l.p50_us),
            format_micros(l.p95_us),
            format_micros(l.p99_us),
            format_micros(l.max_us)
        );
    }

    if !summary.tools.is_empty() {
        let _ = writeln!(out, "\nTools");
        let mut table = Table {
            headers: vec![
                "TOOL", "CALLS", "ERR", "BLOCK", "REDACT", "P50", "P95", "P99", "MAX", "AVG OUT",
            ],
            right_aligned: vec![false, true, true, true, true, true, true, true, true, true],
            rows: Vec::new(),
        };
        for group in summary.tools.iter().take(top) {
            let [p50, p95, p99, max] = latency_cells(group.latency.as_ref());
            let answered = group.latency.map_or(0, |l| l.count);
            let avg_out = group
                .response_bytes
                .checked_div(answered)
                .map_or_else(|| "-".to_owned(), format_bytes);
            table.rows.push(vec![
                group.name.clone(),
                group.totals.calls.to_string(),
                group.totals.errors.to_string(),
                group.totals.blocked.to_string(),
                group.totals.redacted.to_string(),
                p50,
                p95,
                p99,
                max,
                avg_out,
            ]);
        }
        table.render(&mut out);
        if summary.tools.len() > top {
            let _ = writeln!(
                out,
                "  … {} more tool(s); use --top to show more",
                summary.tools.len() - top
            );
        }
    }

    if !summary.methods.is_empty() {
        let _ = writeln!(out, "\nOther requests");
        let mut table = Table {
            headers: vec!["METHOD", "CALLS", "ERR", "P50", "P95", "MAX"],
            right_aligned: vec![false, true, true, true, true, true],
            rows: Vec::new(),
        };
        for group in &summary.methods {
            let [p50, p95, _, max] = latency_cells(group.latency.as_ref());
            table.rows.push(vec![
                group.name.clone(),
                group.totals.calls.to_string(),
                (group.totals.errors + group.totals.blocked).to_string(),
                p50,
                p95,
                max,
            ]);
        }
        table.render(&mut out);
    }

    breakdown(&mut out, "Blocked by reason", &summary.blocked_by_reason);
    breakdown(&mut out, "Blocked by rule", &summary.blocked_by_rule);
    breakdown(
        &mut out,
        "Flagged in audit mode",
        &summary.flagged_by_reason,
    );
    breakdown(
        &mut out,
        "Secrets redacted by detector",
        &summary.redactions_by_detector,
    );
    breakdown(
        &mut out,
        "Secrets redacted by source",
        &summary.redactions_by_source,
    );
    breakdown(&mut out, "Malformed messages", &summary.malformed);
    out
}

/// Renders the summary as pretty-printed JSON.
pub fn render_json(summary: &Summary) -> serde_json::Result<String> {
    serde_json::to_string_pretty(summary)
}

/// Renders the summary in the Prometheus text exposition format, with
/// latency as a summary metric carrying exact quantiles.
pub fn render_prometheus(summary: &Summary) -> String {
    let mut out = String::new();
    let header = |out: &mut String, name: &str, kind: &str, help: &str| {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} {kind}");
    };
    header(
        &mut out,
        "mcp_pulse_tool_calls_total",
        "counter",
        "tools/call requests by tool and final status.",
    );
    for group in &summary.tools {
        let t = &group.totals;
        for (status, count) in [
            ("allowed", t.allowed),
            ("redacted", t.redacted),
            ("error", t.errors),
            ("blocked", t.blocked),
            ("cancelled", t.cancelled),
            ("unanswered", t.unanswered),
        ] {
            if count > 0 {
                sample(
                    &mut out,
                    "mcp_pulse_tool_calls_total",
                    &[("tool", &group.name), ("status", status)],
                    count as f64,
                );
            }
        }
    }
    header(
        &mut out,
        "mcp_pulse_tool_call_duration_seconds",
        "summary",
        "Round-trip latency of answered tools/call requests.",
    );
    for group in &summary.tools {
        if let Some(l) = &group.latency {
            for (q, v) in [("0.5", l.p50_us), ("0.95", l.p95_us), ("0.99", l.p99_us)] {
                sample(
                    &mut out,
                    "mcp_pulse_tool_call_duration_seconds",
                    &[("tool", &group.name), ("quantile", q)],
                    v as f64 / 1e6,
                );
            }
            sample(
                &mut out,
                "mcp_pulse_tool_call_duration_seconds_sum",
                &[("tool", &group.name)],
                l.sum_us as f64 / 1e6,
            );
            sample(
                &mut out,
                "mcp_pulse_tool_call_duration_seconds_count",
                &[("tool", &group.name)],
                l.count as f64,
            );
        }
    }
    header(
        &mut out,
        "mcp_pulse_policy_blocks_total",
        "counter",
        "Requests blocked by the policy, by reason.",
    );
    for (reason, count) in &summary.blocked_by_reason {
        sample(
            &mut out,
            "mcp_pulse_policy_blocks_total",
            &[("reason", reason)],
            *count as f64,
        );
    }
    header(
        &mut out,
        "mcp_pulse_policy_flags_total",
        "counter",
        "Requests that audit mode let through but enforce mode would block, by reason.",
    );
    for (reason, count) in &summary.flagged_by_reason {
        sample(
            &mut out,
            "mcp_pulse_policy_flags_total",
            &[("reason", reason)],
            *count as f64,
        );
    }
    header(
        &mut out,
        "mcp_pulse_redactions_total",
        "counter",
        "Secrets masked, by detector.",
    );
    for (detector, count) in &summary.redactions_by_detector {
        sample(
            &mut out,
            "mcp_pulse_redactions_total",
            &[("detector", detector)],
            *count as f64,
        );
    }
    header(
        &mut out,
        "mcp_pulse_malformed_messages_total",
        "counter",
        "Malformed or oversized messages, by direction.",
    );
    for (direction, count) in &summary.malformed {
        sample(
            &mut out,
            "mcp_pulse_malformed_messages_total",
            &[("direction", direction)],
            *count as f64,
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::Direction;
    use std::io::Cursor;

    fn call(tool: &str, status: Status, latency: Option<u64>, ts: &str) -> String {
        let mut record = Record::new(Event::Call);
        record.ts = ts.into();
        record.method = Some("tools/call".into());
        record.tool = Some(tool.into());
        record.status = Some(status);
        record.decision = Some(Decision::Allow);
        record.latency_us = latency;
        record.request_bytes = Some(100);
        record.response_bytes = latency.map(|_| 2048);
        serde_json::to_string(&record).unwrap()
    }

    fn sample_log() -> String {
        let mut lines = vec![
            r#"{"ts":"2026-11-29T10:00:00.000000Z","event":"session_start","server":"demo"}"#
                .to_owned(),
        ];
        for i in 1..=100u64 {
            lines.push(call(
                "read_file",
                Status::Allowed,
                Some(i * 100),
                "2026-11-29T10:00:05.000000Z",
            ));
        }
        lines.push(call(
            "read_file",
            Status::Error,
            Some(50_000),
            "2026-11-29T10:00:06.000000Z",
        ));

        let mut redacted: Record = serde_json::from_str(&call(
            "search",
            Status::Redacted,
            Some(2_000),
            "2026-11-29T10:01:00.000000Z",
        ))
        .unwrap();
        redacted.redactions.insert("aws_access_key_id".into(), 2);
        lines.push(serde_json::to_string(&redacted).unwrap());

        let mut blocked: Record = serde_json::from_str(&call(
            "delete_file",
            Status::Blocked,
            None,
            "2026-11-29T10:02:00.000000Z",
        ))
        .unwrap();
        blocked.decision = Some(Decision::Block);
        blocked.reason = Some("tool_denied".into());
        blocked.rule = Some("*delete*".into());
        lines.push(serde_json::to_string(&blocked).unwrap());

        let mut initialize = Record::new(Event::Call);
        initialize.ts = "2026-11-29T10:00:01.000000Z".into();
        initialize.method = Some("initialize".into());
        initialize.status = Some(Status::Allowed);
        initialize.latency_us = Some(900);
        initialize.server = Some("demo-server 1.0.0".into());
        lines.push(serde_json::to_string(&initialize).unwrap());

        let mut stderr = Record::new(Event::Redaction);
        stderr.ts = "2026-11-29T10:03:00.000000Z".into();
        stderr.source = Some("stderr".into());
        stderr.redactions.insert("github_token".into(), 1);
        lines.push(serde_json::to_string(&stderr).unwrap());

        let mut malformed = Record::new(Event::Malformed);
        malformed.ts = "2026-11-29T10:03:30.000000Z".into();
        malformed.direction = Some(Direction::ServerToClient);
        lines.push(serde_json::to_string(&malformed).unwrap());

        lines.push("this is not json".into());
        lines.join("\n")
    }

    #[test]
    fn percentiles_use_nearest_rank() {
        let mut samples: Vec<u64> = (1..=100).collect();
        let l = Latency::from_samples(&mut samples).unwrap();
        assert_eq!((l.p50_us, l.p95_us, l.p99_us, l.max_us), (50, 95, 99, 100));
        assert_eq!(l.mean_us, 51);
        let mut one = vec![7];
        let l = Latency::from_samples(&mut one).unwrap();
        assert_eq!((l.p50_us, l.p99_us), (7, 7));
        assert!(Latency::from_samples(&mut []).is_none());
    }

    #[test]
    fn summarizes_a_log() {
        let summary = summarize(Cursor::new(sample_log())).unwrap();
        assert_eq!(summary.records, 107);
        assert_eq!(summary.invalid_lines, 1);
        assert_eq!(summary.sessions, 1);
        assert_eq!(summary.tool_calls.calls, 103);
        assert_eq!(summary.tool_calls.allowed, 100);
        assert_eq!(summary.tool_calls.errors, 1);
        assert_eq!(summary.tool_calls.blocked, 1);
        assert_eq!(summary.tool_calls.redacted, 1);
        assert_eq!(summary.tools[0].name, "read_file");
        assert_eq!(summary.tools[0].totals.calls, 101);
        let latency = summary.tools[0].latency.unwrap();
        assert_eq!(latency.p50_us, 5_100);
        assert_eq!(latency.max_us, 50_000);
        assert_eq!(summary.blocked_by_reason.get("tool_denied"), Some(&1));
        assert_eq!(summary.blocked_by_rule.get("*delete*"), Some(&1));
        assert_eq!(
            summary.redactions_by_detector.get("aws_access_key_id"),
            Some(&2)
        );
        assert_eq!(summary.redactions_by_source.get("stderr"), Some(&1));
        assert_eq!(summary.malformed.get("server_to_client"), Some(&1));
        assert!(summary.servers.contains("demo-server 1.0.0"));
        assert_eq!(summary.methods[0].name, "initialize");
        assert_eq!(
            summary.first_ts.as_deref(),
            Some("2026-11-29T10:00:00.000000Z")
        );
        assert_eq!(
            summary.last_ts.as_deref(),
            Some("2026-11-29T10:03:30.000000Z")
        );
    }

    #[test]
    fn table_rendering() {
        let summary = summarize(Cursor::new(sample_log())).unwrap();
        let table = render_table(&summary, 2);
        assert!(
            table.contains(
                "window    2026-11-29T10:00:00.000000Z → 2026-11-29T10:03:30.000000Z (3m 30s)"
            ),
            "{table}"
        );
        assert!(
            table.contains("103 calls: 100 allowed, 1 redacted, 1 errors, 1 blocked, 0 flagged"),
            "{table}"
        );
        assert!(table.contains("TOOL"), "{table}");
        assert!(table.contains("read_file"), "{table}");
        assert!(table.contains("… 1 more tool(s)"), "{table}");
        assert!(table.contains("Blocked by reason"), "{table}");
        assert!(table.contains("aws_access_key_id"), "{table}");
        assert!(table.contains("initialize"), "{table}");
    }

    #[test]
    fn json_and_prometheus_rendering() {
        let summary = summarize(Cursor::new(sample_log())).unwrap();
        let json: serde_json::Value =
            serde_json::from_str(&render_json(&summary).unwrap()).unwrap();
        assert_eq!(json["tool_calls"]["calls"], serde_json::json!(103));
        assert_eq!(json["tools"][0]["name"], serde_json::json!("read_file"));
        let prom = render_prometheus(&summary);
        assert!(
            prom.contains(r#"mcp_pulse_tool_calls_total{tool="read_file",status="allowed"} 100"#),
            "{prom}"
        );
        assert!(
            prom.contains(
                r#"mcp_pulse_tool_call_duration_seconds{tool="read_file",quantile="0.5"} 0.0051"#
            ),
            "{prom}"
        );
        assert!(
            prom.contains(r#"mcp_pulse_policy_blocks_total{reason="tool_denied"} 1"#),
            "{prom}"
        );
    }

    #[test]
    fn formatting_helpers() {
        assert_eq!(format_micros(850), "850µs");
        assert_eq!(format_micros(1_234), "1.23ms");
        assert_eq!(format_micros(12_345), "12.3ms");
        assert_eq!(format_micros(123_456), "123ms");
        assert_eq!(format_micros(1_250_000), "1.25s");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(6_349), "6.2 KiB");
        assert_eq!(format_bytes(1_572_864), "1.5 MiB");
    }

    #[test]
    fn empty_log() {
        let summary = summarize(Cursor::new("")).unwrap();
        assert_eq!(summary.records, 0);
        let table = render_table(&summary, 10);
        assert!(table.contains("0 calls"));
    }
}
