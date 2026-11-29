//! End-to-end tests: a real `mcp-pulse wrap` process relays a real stdio MCP
//! server (this test binary, re-executed in mock-server mode).

#[macro_use]
mod support;

use std::fs;

use libtest_mimic::{Arguments, Trial};
use serde_json::{json, Value};

use support::{mock_server, run_cli, Session, TestResult};

fn text_of(response: &Value) -> &str {
    response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
}

fn allowed_tool_call_is_forwarded_and_audited() -> TestResult {
    let mut session = Session::start("");
    let init = session.initialize()?;
    ensure!(
        init["result"]["serverInfo"]["name"] == "mock-server",
        "bad initialize: {init}"
    );
    let (id, response) = session.call("echo", json!({"text": "hello through the proxy"}))?;
    ensure!(
        text_of(&response) == "hello through the proxy",
        "unexpected response {response}"
    );

    let finished = session.finish()?;
    ensure!(
        finished.status.success(),
        "exit status {:?}",
        finished.status
    );
    let record = finished.call(id).ok_or("no audit record for the call")?;
    ensure!(
        record["tool"] == "echo" && record["status"] == "allowed",
        "{record}"
    );
    ensure!(record["decision"] == "allow", "{record}");
    ensure!(
        record["latency_us"].as_u64().is_some(),
        "no latency: {record}"
    );
    ensure!(
        record["request_bytes"].as_u64().unwrap_or(0) > 0,
        "{record}"
    );
    ensure!(
        record["response_bytes"].as_u64().unwrap_or(0) > 0,
        "{record}"
    );
    ensure!(
        finished.events("session_start").len() == 1,
        "missing session_start"
    );
    let end = finished.events("session_end");
    ensure!(
        end.len() == 1 && end[0]["exit_code"] == 0,
        "bad session_end: {end:?}"
    );
    let init_record = finished.call(1).ok_or("no initialize record")?;
    ensure!(
        init_record["server"] == "mock-server 1.0.0",
        "{init_record}"
    );
    Ok(())
}

fn denied_tool_call_gets_an_error_and_never_reaches_the_server() -> TestResult {
    let mut session = Session::start("[tools]\ndeny = [\"delete_*\"]\n");
    session.initialize()?;
    let (id, response) = session.call("delete_file", json!({"path": "important.txt"}))?;
    let error = &response["error"];
    ensure!(
        error["code"] == -32050,
        "expected a policy error, got {response}"
    );
    ensure!(error["data"]["reason"] == "tool_denied", "{response}");
    ensure!(error["data"]["rule"] == "delete_*", "{response}");
    ensure!(
        response["jsonrpc"] == "2.0" && response["id"] == json!(id),
        "{response}"
    );

    // The session keeps working and the server never saw the call.
    let (_, ok) = session.call("echo", json!({"text": "still alive"}))?;
    ensure!(text_of(&ok) == "still alive", "{ok}");
    let received = session.received_tools()?;
    ensure!(received == ["echo"], "server received {received:?}");

    let finished = session.finish()?;
    let record = finished.call(id).ok_or("no audit record")?;
    ensure!(
        record["status"] == "blocked" && record["reason"] == "tool_denied",
        "{record}"
    );
    Ok(())
}

fn argument_rules_block_sensitive_paths() -> TestResult {
    let mut session = Session::start(
        "[[rules]]\nname = \"dotenv\"\npattern = '(^|/)\\.env$'\ndescription = \"dotenv files\"\n",
    );
    session.initialize()?;
    for evasive in [
        "/app/.env",
        "/app/./.env",
        "/app/sub/../.env",
        "/app/%2Eenv",
    ] {
        let (_, response) = session.call("read_file", json!({"path": evasive}))?;
        ensure!(
            response["error"]["data"]["reason"] == "argument_rule",
            "{evasive} was not blocked: {response}"
        );
        ensure!(response["error"]["data"]["rule"] == "dotenv", "{response}");
    }
    let (_, response) = session.call("read_file", json!({"path": "README.md"}))?;
    ensure!(text_of(&response) == "contents of README.md", "{response}");
    let (_, response) =
        session.request("resources/read", json!({"uri": "file:///srv/app/.env"}))?;
    ensure!(
        response["error"]["code"] == -32050,
        "resource read not blocked: {response}"
    );
    Ok(())
}

fn secrets_in_responses_are_redacted() -> TestResult {
    let mut session = Session::start("");
    session.initialize()?;
    let (env_id, response) = session.call("read_file", json!({"path": "/srv/config.env"}))?;
    let body = text_of(&response);
    ensure!(
        !body.contains(&mock_server::fake_aws_key()),
        "AWS key leaked: {body}"
    );
    ensure!(!body.contains("Sup3r-s3cret-pw"), "password leaked: {body}");
    ensure!(
        body.contains("AWS_ACCESS_KEY_ID=[REDACTED:aws_access_key_id]"),
        "{body}"
    );
    ensure!(
        body.contains("DATABASE_PASSWORD=[REDACTED:secret_assignment]"),
        "{body}"
    );
    ensure!(
        body.contains("LOG_LEVEL=info"),
        "ordinary content was damaged: {body}"
    );

    let (token_id, response) = session.call("leak_token", json!({}))?;
    ensure!(
        text_of(&response) == "use token [REDACTED:github_token] for the API",
        "{response}"
    );

    let finished = session.finish()?;
    let record = finished.call(env_id).ok_or("no record")?;
    ensure!(record["status"] == "redacted", "{record}");
    ensure!(record["redactions"]["aws_access_key_id"] == 1, "{record}");
    ensure!(record["redactions"]["secret_assignment"] == 1, "{record}");
    let record = finished.call(token_id).ok_or("no record")?;
    ensure!(record["redactions"]["github_token"] == 1, "{record}");
    let log = fs::read_to_string(finished.audit_path()).map_err(|e| e.to_string())?;
    ensure!(
        !log.contains(&mock_server::fake_github_token()),
        "token leaked into the audit log"
    );
    Ok(())
}

fn malformed_client_input_does_not_break_the_session() -> TestResult {
    let mut session = Session::start("");
    session.initialize()?;
    session.send_raw("{this is not json");
    let response = session.recv()?;
    ensure!(
        response["error"]["code"] == -32700 && response["id"].is_null(),
        "{response}"
    );
    session.send_raw("[]");
    let response = session.recv()?;
    ensure!(response["error"]["code"] == -32600, "{response}");
    session.send_raw(r#"{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"echo","arguments":{"text":"\ud800"}}}"#);
    let response = session.recv()?;
    ensure!(
        response["error"]["code"] == -32700,
        "lone surrogate must be rejected: {response}"
    );
    session.send_raw("");
    session.send_raw("   ");
    let (_, response) = session.call("echo", json!({"text": "recovered"}))?;
    ensure!(text_of(&response) == "recovered", "{response}");
    ensure!(
        session.received_tools()? == ["echo"],
        "malformed input reached the server"
    );
    let finished = session.finish()?;
    ensure!(finished.status.success(), "{:?}", finished.status);
    ensure!(
        finished.events("malformed").len() == 2,
        "{:?}",
        finished.audit
    );
    Ok(())
}

fn server_misbehavior_is_contained() -> TestResult {
    let mut session = Session::start("");
    session.initialize()?;
    let (id, response) = session.call("noisy", json!({}))?;
    ensure!(text_of(&response) == "done", "{response}");
    // The non-JSON line never reached stdout: the very next message is ours.
    let (_, pong) = session.request("ping", json!({}))?;
    ensure!(pong["result"] == json!({}), "{pong}");
    let finished = session.finish()?;
    ensure!(
        finished
            .stderr
            .contains("ignored non-JSON output on the server's stdout: debug: connecting"),
        "stderr: {}",
        finished.stderr
    );
    ensure!(
        finished
            .stderr
            .contains("auth header: Bearer [REDACTED:github_token]"),
        "stderr not redacted: {}",
        finished.stderr
    );
    ensure!(
        !finished.stderr.contains(&mock_server::fake_github_token()),
        "secret leaked to stderr"
    );
    ensure!(finished.call(id).is_some(), "no record for the noisy call");
    let stderr_redactions = finished
        .events("redaction")
        .iter()
        .filter(|r| r["source"] == "stderr")
        .count();
    ensure!(stderr_redactions == 1, "{:?}", finished.audit);
    Ok(())
}

fn tools_list_is_filtered_and_read_only_mode_uses_annotations() -> TestResult {
    let mut session = Session::start("[tools]\nread_only = true\n");
    session.initialize()?;
    let (_, list) = session.request("tools/list", json!({}))?;
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .ok_or("no tools")?
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    ensure!(names == ["echo", "read_file"], "visible tools: {names:?}");
    let (_, response) = session.call("write_file", json!({"path": "x"}))?;
    ensure!(
        response["error"]["data"]["reason"] == "read_only",
        "{response}"
    );
    let (_, response) = session.call("read_file", json!({"path": "x"}))?;
    ensure!(text_of(&response) == "contents of x", "{response}");
    let finished = session.finish()?;
    let list_record = finished.call(2).ok_or("no tools/list record")?;
    ensure!(
        list_record["hidden_tools"].as_array().map_or(0, Vec::len) == 8,
        "{list_record}"
    );
    Ok(())
}

fn rate_limits_block_excess_calls() -> TestResult {
    let mut session = Session::start("[limits]\ncalls_per_minute = 2\n");
    session.initialize()?;
    for _ in 0..2 {
        let (_, ok) = session.call("echo", json!({"text": "x"}))?;
        ensure!(text_of(&ok) == "x", "{ok}");
    }
    let (_, limited) = session.call("echo", json!({"text": "x"}))?;
    ensure!(limited["error"]["code"] == -32051, "{limited}");
    ensure!(limited["error"]["data"]["rule"] == "global", "{limited}");
    Ok(())
}

fn audit_mode_forwards_but_flags() -> TestResult {
    let mut session = Session::start("mode = \"audit\"\n[tools]\ndeny = [\"delete_*\"]\n");
    session.initialize()?;
    let (id, response) = session.call("delete_file", json!({}))?;
    ensure!(
        text_of(&response) == "deleted",
        "audit mode must not block: {response}"
    );
    let finished = session.finish()?;
    let record = finished.call(id).ok_or("no record")?;
    ensure!(
        record["decision"] == "flag" && record["reason"] == "tool_denied",
        "{record}"
    );
    ensure!(record["status"] == "allowed", "{record}");
    Ok(())
}

fn tool_result_block_style() -> TestResult {
    let mut session =
        Session::start("block_response = \"tool_result\"\n[tools]\ndeny = [\"delete_*\"]\n");
    session.initialize()?;
    let (_, response) = session.call("delete_file", json!({}))?;
    ensure!(response["result"]["isError"] == true, "{response}");
    ensure!(
        text_of(&response).contains("denied by policy"),
        "{response}"
    );
    Ok(())
}

fn size_limits_fail_requests_cleanly() -> TestResult {
    let mut session = Session::start_with(
        "[limits]\nmax_response_bytes = 50000\n",
        &["--max-message-bytes", "20000"],
    );
    session.initialize()?;
    // A request over the hard cap: dropped without buffering, answered by id.
    let (_, response) = session.call("echo", json!({"text": "y".repeat(30_000)}))?;
    ensure!(response["error"]["code"] == -32052, "{response}");
    ensure!(
        response["error"]["data"]["reason"] == "message_too_large",
        "{response}"
    );
    // A response over the hard cap.
    let (_, response) = session.call("big", json!({"size": 30_000}))?;
    ensure!(response["error"]["code"] == -32052, "{response}");
    ensure!(
        response["error"]["data"]["reason"] == "response_too_large",
        "{response}"
    );
    // A response within the hard cap but over the policy limit... is still
    // fine here (it is under 50 KB), so check that normal traffic flows.
    let (_, response) = session.call("big", json!({"size": 1000}))?;
    ensure!(text_of(&response).len() == 1000, "{response}");
    Ok(())
}

fn policy_response_limit_replaces_large_results() -> TestResult {
    let mut session = Session::start("[limits]\nmax_response_bytes = 4096\n");
    session.initialize()?;
    let (id, response) = session.call("big", json!({"size": 10_000}))?;
    ensure!(response["error"]["code"] == -32052, "{response}");
    let finished = session.finish()?;
    let record = finished.call(id).ok_or("no record")?;
    ensure!(
        record["decision"] == "block" && record["reason"] == "response_too_large",
        "{record}"
    );
    Ok(())
}

fn batches_are_split_by_policy() -> TestResult {
    let mut session = Session::start("[tools]\ndeny = [\"delete_*\"]\n");
    session.initialize()?;
    session.send(&json!([
        {"jsonrpc": "2.0", "id": 100, "method": "tools/call", "params": {"name": "delete_file", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 101, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "batched"}}}
    ]));
    let mut seen = Vec::new();
    for _ in 0..2 {
        let message = session.recv()?;
        let items = message
            .as_array()
            .cloned()
            .ok_or("expected a batch response")?;
        seen.extend(items);
    }
    let blocked = seen
        .iter()
        .find(|m| m["id"] == 100)
        .ok_or("no response for 100")?;
    ensure!(blocked["error"]["code"] == -32050, "{blocked}");
    let echoed = seen
        .iter()
        .find(|m| m["id"] == 101)
        .ok_or("no response for 101")?;
    ensure!(text_of(echoed) == "batched", "{echoed}");
    ensure!(
        session.received_tools()? == ["echo"],
        "blocked batch entry reached the server"
    );
    Ok(())
}

fn server_crash_propagates_exit_code() -> TestResult {
    let mut session = Session::start("");
    session.initialize()?;
    session.send(&json!({"jsonrpc": "2.0", "id": 50, "method": "tools/call", "params": {"name": "crash", "arguments": {}}}));
    let finished = session.wait_exit()?;
    ensure!(
        finished.status.code() == Some(3),
        "exit status {:?}",
        finished.status
    );
    let record = finished.call(50).ok_or("no record for the crashed call")?;
    ensure!(record["status"] == "unanswered", "{record}");
    Ok(())
}

#[cfg(unix)]
fn sigterm_shuts_the_server_down_gracefully() -> TestResult {
    let mut session = Session::start("");
    session.initialize()?;
    let (code, _, stderr) = run_cli_external("kill", &["-TERM", &session.pid().to_string()]);
    ensure!(code == 0, "kill failed: {stderr}");
    let finished = session.wait_exit()?;
    ensure!(
        finished.status.success(),
        "exit status {:?}",
        finished.status
    );
    ensure!(
        finished.events("session_end").len() == 1,
        "no session_end record"
    );
    Ok(())
}

#[cfg(unix)]
fn run_cli_external(program: &str, args: &[&str]) -> (i32, String, String) {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .expect("run external command");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn missing_server_reports_command_not_found() -> TestResult {
    let session = Session::spawn("", &[], Some(&["/nonexistent/mcp-server-binary"]));
    let finished = session.wait_exit()?;
    ensure!(
        finished.status.code() == Some(127),
        "exit status {:?}",
        finished.status
    );
    ensure!(
        finished.stderr.contains("failed to start MCP server"),
        "{}",
        finished.stderr
    );
    Ok(())
}

fn metrics_file_is_written() -> TestResult {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let metrics = dir.path().join("mcp.prom");
    let metrics_arg = metrics.to_string_lossy().into_owned();
    let mut session = Session::start_with("", &["--metrics-file", &metrics_arg]);
    session.initialize()?;
    session.call("echo", json!({"text": "m"}))?;
    session.finish()?;
    let text = fs::read_to_string(&metrics).map_err(|e| e.to_string())?;
    ensure!(
        text.contains(r#"mcp_pulse_tool_calls_total{tool="echo",status="allowed"} 1"#),
        "{text}"
    );
    ensure!(
        text.contains("mcp_pulse_tool_call_duration_seconds_bucket"),
        "{text}"
    );
    Ok(())
}

fn stats_command_summarizes_a_session() -> TestResult {
    let mut session = Session::start("[tools]\ndeny = [\"delete_*\"]\n");
    session.initialize()?;
    for i in 0..5 {
        session.call("echo", json!({"text": format!("call {i}")}))?;
    }
    session.call("leak_token", json!({}))?;
    session.call("delete_file", json!({}))?;
    session.call("fail", json!({}))?;
    let finished = session.finish()?;
    let audit = finished.audit_path();
    let audit = audit.to_string_lossy();

    let (code, table, stderr) = run_cli(&["stats", &audit], None);
    ensure!(code == 0, "stats failed: {stderr}");
    for expected in [
        "8 calls: 5 allowed, 1 redacted, 1 errors, 1 blocked",
        "echo",
        "leak_token",
        "Blocked by reason",
        "tool_denied",
        "github_token",
        "mock-server 1.0.0",
    ] {
        ensure!(
            table.contains(expected),
            "missing {expected:?} in:\n{table}"
        );
    }

    let (code, json_out, _) = run_cli(&["stats", "--format", "json", &audit], None);
    ensure!(code == 0, "stats --format json failed");
    let parsed: Value = serde_json::from_str(&json_out).map_err(|e| e.to_string())?;
    ensure!(parsed["tool_calls"]["calls"] == 8, "{parsed}");

    let (code, prom, _) = run_cli(&["stats", "--format", "prometheus", &audit], None);
    ensure!(code == 0, "stats --format prometheus failed");
    ensure!(
        prom.contains(r#"mcp_pulse_tool_calls_total{tool="echo",status="allowed"} 5"#),
        "{prom}"
    );
    Ok(())
}

fn init_and_check_commands() -> TestResult {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    for profile in [
        "balanced",
        "strict-readonly",
        "claude-code-dev",
        "audit-only",
    ] {
        let path = dir.path().join(format!("{profile}.toml"));
        let path = path.to_string_lossy();
        let (code, out, err) = run_cli(&["init", &path, "--profile", profile], None);
        ensure!(code == 0, "init {profile} failed: {out}{err}");
        let (code, out, _) = run_cli(&["check", "--strict", &path], None);
        ensure!(code == 0, "check {profile} failed:\n{out}");
        ensure!(out.contains(": OK ("), "{out}");
    }
    let existing = dir.path().join("balanced.toml");
    let (code, _, err) = run_cli(&["init", &existing.to_string_lossy()], None);
    ensure!(
        code != 0 && err.contains("already exists"),
        "init overwrote a file: {err}"
    );

    let broken = dir.path().join("broken.toml");
    fs::write(&broken, "[[rules]]\nname = \"x\"\npattern = '('\n").map_err(|e| e.to_string())?;
    let (code, out, _) = run_cli(&["check", &broken.to_string_lossy()], None);
    ensure!(code == 1, "check accepted a broken policy");
    ensure!(out.contains("error: rules[0].pattern"), "{out}");

    let (code, out, _) = run_cli(&["init", "--stdout", "--profile", "strict-readonly"], None);
    ensure!(code == 0 && out.contains("read_only = true"), "{out}");
    Ok(())
}

fn redact_command_masks_logs() -> TestResult {
    let input = format!(
        "starting\nGITHUB_TOKEN={}\nconnecting to postgres://app:hunter2@db:5432/app\ndone\n",
        mock_server::fake_github_token()
    );
    let (code, out, err) = run_cli(&["redact", "--summary"], Some(&input));
    ensure!(code == 0, "redact failed: {err}");
    ensure!(
        out == "starting\nGITHUB_TOKEN=[REDACTED:github_token]\nconnecting to postgres://app:[REDACTED:url_credentials]@db:5432/app\ndone\n",
        "{out}"
    );
    ensure!(err.contains("2 secret(s) masked"), "{err}");
    let (code, out, _) = run_cli(&["detectors"], None);
    ensure!(
        code == 0 && out.contains("aws_access_key_id") && out.contains("sensitive_field"),
        "{out}"
    );
    Ok(())
}

fn main() {
    if std::env::var_os(mock_server::ENV).is_some() {
        mock_server::run();
        return;
    }
    let args = Arguments::from_args();
    let mut tests = vec![
        Trial::test(
            "allowed_tool_call_is_forwarded_and_audited",
            allowed_tool_call_is_forwarded_and_audited,
        ),
        Trial::test(
            "denied_tool_call_gets_an_error_and_never_reaches_the_server",
            denied_tool_call_gets_an_error_and_never_reaches_the_server,
        ),
        Trial::test(
            "argument_rules_block_sensitive_paths",
            argument_rules_block_sensitive_paths,
        ),
        Trial::test(
            "secrets_in_responses_are_redacted",
            secrets_in_responses_are_redacted,
        ),
        Trial::test(
            "malformed_client_input_does_not_break_the_session",
            malformed_client_input_does_not_break_the_session,
        ),
        Trial::test(
            "server_misbehavior_is_contained",
            server_misbehavior_is_contained,
        ),
        Trial::test(
            "tools_list_is_filtered_and_read_only_mode_uses_annotations",
            tools_list_is_filtered_and_read_only_mode_uses_annotations,
        ),
        Trial::test(
            "rate_limits_block_excess_calls",
            rate_limits_block_excess_calls,
        ),
        Trial::test(
            "audit_mode_forwards_but_flags",
            audit_mode_forwards_but_flags,
        ),
        Trial::test("tool_result_block_style", tool_result_block_style),
        Trial::test(
            "size_limits_fail_requests_cleanly",
            size_limits_fail_requests_cleanly,
        ),
        Trial::test(
            "policy_response_limit_replaces_large_results",
            policy_response_limit_replaces_large_results,
        ),
        Trial::test("batches_are_split_by_policy", batches_are_split_by_policy),
        Trial::test(
            "server_crash_propagates_exit_code",
            server_crash_propagates_exit_code,
        ),
        Trial::test(
            "missing_server_reports_command_not_found",
            missing_server_reports_command_not_found,
        ),
        Trial::test("metrics_file_is_written", metrics_file_is_written),
        Trial::test(
            "stats_command_summarizes_a_session",
            stats_command_summarizes_a_session,
        ),
        Trial::test("init_and_check_commands", init_and_check_commands),
        Trial::test("redact_command_masks_logs", redact_command_masks_logs),
    ];
    tests.extend(platform_tests());
    libtest_mimic::run(&args, tests).exit();
}

#[cfg(unix)]
fn platform_tests() -> Vec<Trial> {
    vec![Trial::test(
        "sigterm_shuts_the_server_down_gracefully",
        sigterm_shuts_the_server_down_gracefully,
    )]
}

#[cfg(not(unix))]
fn platform_tests() -> Vec<Trial> {
    Vec::new()
}
