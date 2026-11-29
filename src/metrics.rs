//! Live metrics and the telemetry hub.
//!
//! [`Telemetry`] is the single sink for everything the proxy observes: each
//! [`Record`] updates the in-memory [`Metrics`] and is appended to the audit
//! log, if one is configured. Metrics can be exported in the Prometheus text
//! exposition format, e.g. to a file picked up by node_exporter's textfile
//! collector.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::audit::{AuditLog, Decision, Direction, Event, Record, Status};
use crate::lock;

/// Upper bounds (seconds) of the latency histogram buckets.
pub const LATENCY_BUCKETS: [f64; 16] = [
    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
    60.0,
];

/// A cumulative latency histogram.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Histogram {
    buckets: [u64; LATENCY_BUCKETS.len()],
    count: u64,
    sum_us: u64,
}

impl Histogram {
    /// Records one observation.
    pub fn observe(&mut self, micros: u64) {
        let seconds = micros as f64 / 1e6;
        for (bucket, bound) in self.buckets.iter_mut().zip(LATENCY_BUCKETS) {
            if seconds <= bound {
                *bucket += 1;
            }
        }
        self.count += 1;
        self.sum_us = self.sum_us.saturating_add(micros);
    }

    /// Number of observations.
    pub fn count(&self) -> u64 {
        self.count
    }
}

/// Aggregated counters for one proxy session.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Metrics {
    started_unix: f64,
    tool_calls: BTreeMap<(String, Status), u64>,
    tool_latency: BTreeMap<String, Histogram>,
    requests: BTreeMap<(String, Status), u64>,
    blocked: BTreeMap<String, u64>,
    flagged: BTreeMap<String, u64>,
    redactions: BTreeMap<(String, String), u64>,
    bytes: BTreeMap<Direction, u64>,
    malformed: BTreeMap<Direction, u64>,
}

impl Metrics {
    /// Empty metrics stamped with the current time.
    pub fn new() -> Self {
        Self {
            started_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0.0, |d| d.as_secs_f64()),
            ..Self::default()
        }
    }

    /// Updates the counters from a record.
    pub fn observe(&mut self, record: &Record) {
        match record.event {
            Event::Call => self.observe_call(record),
            Event::Malformed => {
                if let Some(direction) = record.direction {
                    *self.malformed.entry(direction).or_default() += 1;
                }
            }
            Event::Redaction => {
                self.observe_redactions(record, record.source.as_deref().unwrap_or("unknown"))
            }
            Event::SessionStart | Event::SessionEnd | Event::Unknown => {}
        }
    }

    fn observe_call(&mut self, record: &Record) {
        let status = record.status.unwrap_or(Status::Unknown);
        let method = record.method.clone().unwrap_or_default();
        *self.requests.entry((method, status)).or_default() += 1;
        if let Some(tool) = &record.tool {
            *self.tool_calls.entry((tool.clone(), status)).or_default() += 1;
            if let Some(latency) = record.latency_us {
                self.tool_latency
                    .entry(tool.clone())
                    .or_default()
                    .observe(latency);
            }
        }
        if let Some(reason) = &record.reason {
            match record.decision {
                Some(Decision::Block) => *self.blocked.entry(reason.clone()).or_default() += 1,
                Some(Decision::Flag) => *self.flagged.entry(reason.clone()).or_default() += 1,
                _ => {}
            }
        }
        self.observe_redactions(record, "response");
    }

    fn observe_redactions(&mut self, record: &Record, source: &str) {
        for (detector, count) in &record.redactions {
            *self
                .redactions
                .entry((detector.clone(), source.to_owned()))
                .or_default() += count;
        }
    }

    /// Counts traffic.
    pub fn add_bytes(&mut self, direction: Direction, bytes: u64) {
        *self.bytes.entry(direction).or_default() += bytes;
    }

    /// Renders the Prometheus text exposition format.
    pub fn render_prometheus(&self) -> String {
        let mut out = String::new();
        family(
            &mut out,
            "mcp_pulse_tool_calls_total",
            "counter",
            "tools/call requests by tool and final status.",
        );
        for ((tool, status), count) in &self.tool_calls {
            sample(
                &mut out,
                "mcp_pulse_tool_calls_total",
                &[("tool", tool), ("status", status.as_str())],
                *count as f64,
            );
        }

        family(
            &mut out,
            "mcp_pulse_tool_call_duration_seconds",
            "histogram",
            "Round-trip latency of forwarded tools/call requests.",
        );
        for (tool, histogram) in &self.tool_latency {
            for (bound, count) in LATENCY_BUCKETS.iter().zip(histogram.buckets) {
                let le = bound.to_string();
                sample(
                    &mut out,
                    "mcp_pulse_tool_call_duration_seconds_bucket",
                    &[("tool", tool), ("le", &le)],
                    count as f64,
                );
            }
            sample(
                &mut out,
                "mcp_pulse_tool_call_duration_seconds_bucket",
                &[("tool", tool), ("le", "+Inf")],
                histogram.count as f64,
            );
            sample(
                &mut out,
                "mcp_pulse_tool_call_duration_seconds_sum",
                &[("tool", tool)],
                histogram.sum_us as f64 / 1e6,
            );
            sample(
                &mut out,
                "mcp_pulse_tool_call_duration_seconds_count",
                &[("tool", tool)],
                histogram.count as f64,
            );
        }

        family(
            &mut out,
            "mcp_pulse_requests_total",
            "counter",
            "JSON-RPC requests from the client by method and final status.",
        );
        for ((method, status), count) in &self.requests {
            sample(
                &mut out,
                "mcp_pulse_requests_total",
                &[("method", method), ("status", status.as_str())],
                *count as f64,
            );
        }

        family(
            &mut out,
            "mcp_pulse_policy_blocks_total",
            "counter",
            "Requests blocked by the policy, by reason.",
        );
        for (reason, count) in &self.blocked {
            sample(
                &mut out,
                "mcp_pulse_policy_blocks_total",
                &[("reason", reason)],
                *count as f64,
            );
        }

        family(
            &mut out,
            "mcp_pulse_policy_flags_total",
            "counter",
            "Requests that audit mode let through but enforce mode would block, by reason.",
        );
        for (reason, count) in &self.flagged {
            sample(
                &mut out,
                "mcp_pulse_policy_flags_total",
                &[("reason", reason)],
                *count as f64,
            );
        }

        family(
            &mut out,
            "mcp_pulse_redactions_total",
            "counter",
            "Secrets masked, by detector and where they were found.",
        );
        for ((detector, source), count) in &self.redactions {
            sample(
                &mut out,
                "mcp_pulse_redactions_total",
                &[("detector", detector), ("source", source)],
                *count as f64,
            );
        }

        family(
            &mut out,
            "mcp_pulse_bytes_total",
            "counter",
            "JSON-RPC traffic in bytes, by direction.",
        );
        for (direction, bytes) in &self.bytes {
            sample(
                &mut out,
                "mcp_pulse_bytes_total",
                &[("direction", direction.as_str())],
                *bytes as f64,
            );
        }

        family(
            &mut out,
            "mcp_pulse_malformed_messages_total",
            "counter",
            "Lines that were not valid JSON-RPC or exceeded the size cap, by direction.",
        );
        for (direction, count) in &self.malformed {
            sample(
                &mut out,
                "mcp_pulse_malformed_messages_total",
                &[("direction", direction.as_str())],
                *count as f64,
            );
        }

        family(
            &mut out,
            "mcp_pulse_start_time_seconds",
            "gauge",
            "Unix time at which the proxy started.",
        );
        sample(
            &mut out,
            "mcp_pulse_start_time_seconds",
            &[],
            self.started_unix,
        );
        out
    }
}

fn family(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
}

/// Writes one sample line with escaped label values.
pub(crate) fn sample(out: &mut String, name: &str, labels: &[(&str, &str)], value: f64) {
    out.push_str(name);
    if !labels.is_empty() {
        out.push('{');
        for (i, (key, val)) in labels.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(key);
            out.push_str("=\"");
            out.push_str(&escape_label(val));
            out.push('"');
        }
        out.push('}');
    }
    let _ = writeln!(out, " {value}");
}

/// Escapes a Prometheus label value.
pub(crate) fn escape_label(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// Fan-out point for records: live metrics plus the optional audit log.
#[derive(Debug)]
pub struct Telemetry {
    audit: Option<AuditLog>,
    metrics: Mutex<Metrics>,
}

impl Telemetry {
    /// Creates a hub that writes records to `audit`, if given.
    pub fn new(audit: Option<AuditLog>) -> Self {
        Self {
            audit,
            metrics: Mutex::new(Metrics::new()),
        }
    }

    /// Records an event.
    pub fn emit(&self, record: Record) {
        lock(&self.metrics).observe(&record);
        if let Some(audit) = &self.audit {
            audit.write(&record);
        }
    }

    /// Counts traffic.
    pub fn add_bytes(&self, direction: Direction, bytes: usize) {
        lock(&self.metrics).add_bytes(direction, bytes as u64);
    }

    /// A copy of the current metrics.
    pub fn snapshot(&self) -> Metrics {
        lock(&self.metrics).clone()
    }

    /// Writes the metrics to `path` atomically (temporary file + rename).
    pub fn write_metrics_file(&self, path: &Path) -> io::Result<()> {
        let rendered = lock(&self.metrics).render_prometheus();
        let file_name = path
            .file_name()
            .map_or_else(|| "metrics".into(), |n| n.to_string_lossy().into_owned());
        let temporary = path.with_file_name(format!(".{file_name}.tmp"));
        fs::write(&temporary, rendered)?;
        fs::rename(&temporary, path)
    }

    /// Flushes and closes the audit log.
    pub fn close(&self) -> io::Result<()> {
        match &self.audit {
            Some(audit) => audit.close(),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(tool: &str, status: Status, latency_us: Option<u64>) -> Record {
        let mut record = Record::new(Event::Call);
        record.method = Some("tools/call".into());
        record.tool = Some(tool.into());
        record.status = Some(status);
        record.decision = Some(Decision::Allow);
        record.latency_us = latency_us;
        record
    }

    #[test]
    fn histogram_buckets_are_cumulative() {
        let mut h = Histogram::default();
        h.observe(400);
        h.observe(2_000);
        h.observe(120_000_000);
        assert_eq!(h.buckets[0], 1, "<= 0.5ms");
        assert_eq!(h.buckets[3], 2, "<= 5ms");
        assert_eq!(h.buckets[15], 2, "<= 60s");
        assert_eq!(h.count(), 3);
    }

    #[test]
    fn renders_prometheus_exposition() {
        let mut metrics = Metrics::new();
        metrics.observe(&call("read_file", Status::Allowed, Some(1_200)));
        metrics.observe(&call("read_file", Status::Redacted, Some(800)));
        let mut blocked = call("delete \"all\"", Status::Blocked, None);
        blocked.decision = Some(Decision::Block);
        blocked.reason = Some("tool_denied".into());
        metrics.observe(&blocked);
        let mut redaction = Record::new(Event::Redaction);
        redaction.source = Some("stderr".into());
        redaction.redactions.insert("github_token".into(), 2);
        metrics.observe(&redaction);
        metrics.add_bytes(Direction::ClientToServer, 512);

        let text = metrics.render_prometheus();
        assert!(text.contains("# TYPE mcp_pulse_tool_calls_total counter"));
        assert!(text.contains(r#"mcp_pulse_tool_calls_total{tool="read_file",status="allowed"} 1"#));
        assert!(text
            .contains(r#"mcp_pulse_tool_calls_total{tool="delete \"all\"",status="blocked"} 1"#));
        assert!(text.contains(
            r#"mcp_pulse_tool_call_duration_seconds_bucket{tool="read_file",le="0.001"} 1"#
        ));
        assert!(text.contains(
            r#"mcp_pulse_tool_call_duration_seconds_bucket{tool="read_file",le="+Inf"} 2"#
        ));
        assert!(text.contains(r#"mcp_pulse_tool_call_duration_seconds_count{tool="read_file"} 2"#));
        assert!(text.contains(r#"mcp_pulse_policy_blocks_total{reason="tool_denied"} 1"#));
        assert!(text
            .contains(r#"mcp_pulse_redactions_total{detector="github_token",source="stderr"} 2"#));
        assert!(text.contains(r#"mcp_pulse_bytes_total{direction="client_to_server"} 512"#));
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            let value = line.rsplit(' ').next().unwrap();
            assert!(value.parse::<f64>().is_ok(), "bad sample line: {line}");
        }
    }

    #[test]
    fn label_escaping() {
        assert_eq!(escape_label("a\\b\"c\nd"), "a\\\\b\\\"c\\nd");
    }

    #[test]
    fn telemetry_writes_metrics_file_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mcp.prom");
        let telemetry = Telemetry::new(None);
        telemetry.emit(call("echo", Status::Allowed, Some(10)));
        telemetry.write_metrics_file(&path).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains(r#"tool="echo""#));
        assert!(!dir.path().join(".mcp.prom.tmp").exists());
    }
}
