//! The `mcp-pulse` command-line interface.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use tracing_subscriber::filter::LevelFilter;

use mcp_pulse::audit::AuditLog;
use mcp_pulse::check::{self, Severity};
use mcp_pulse::config::{Mode, PolicyFile};
use mcp_pulse::metrics::Telemetry;
use mcp_pulse::policy::Policy;
use mcp_pulse::proxy::{self, ProxyError, ProxyOptions};
use mcp_pulse::redact::{self, LineRedactor, Redactor, Report};
use mcp_pulse::{stats, templates};

#[derive(Debug, Parser)]
#[command(
    name = "mcp-pulse",
    version,
    about = "Security and observability proxy for MCP servers: policy guard, secret redaction and per-call metrics.",
    long_about = None,
    propagate_version = true,
    after_help = "Run `mcp-pulse <command> --help` for details. Docs: https://github.com/KiRiaN-maker/mcp-sandbox-fs"
)]
struct Cli {
    /// Verbosity of mcp-pulse's own diagnostics, written to stderr.
    #[arg(long, global = true, value_enum, default_value_t = LogLevel::Warn, env = "MCP_PULSE_LOG")]
    log_level: LogLevel,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LogLevel {
    Off,
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run an MCP server behind the proxy (stdio).
    #[command(visible_alias = "proxy")]
    Wrap(WrapArgs),
    /// Validate a policy file and report conflicts.
    Check(CheckArgs),
    /// Write a starter policy file.
    Init(InitArgs),
    /// Summarize a JSONL audit log.
    Stats(StatsArgs),
    /// Mask secrets in text read from a file or stdin.
    Redact(RedactArgs),
    /// List the built-in secret detectors.
    Detectors,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Example:\n  mcp-pulse wrap --config mcp-pulse.toml --audit-log audit.jsonl -- npx -y @modelcontextprotocol/server-filesystem ."
)]
struct WrapArgs {
    /// Policy file. Without one, every request is allowed and secrets are redacted.
    #[arg(short, long, value_name = "FILE", env = "MCP_PULSE_CONFIG")]
    config: Option<PathBuf>,

    /// Append JSONL audit records to FILE (overrides [audit].path).
    #[arg(long, value_name = "FILE")]
    audit_log: Option<PathBuf>,

    /// Write Prometheus text-format metrics to FILE (rewritten periodically and on exit).
    #[arg(long, value_name = "FILE")]
    metrics_file: Option<PathBuf>,

    /// Seconds between metrics file updates.
    #[arg(long, value_name = "SECONDS", default_value_t = 10)]
    metrics_interval: u64,

    /// Override the policy's mode.
    #[arg(long, value_enum)]
    mode: Option<ModeArg>,

    /// Hard cap on a single JSON-RPC message in either direction, in bytes.
    #[arg(long, value_name = "BYTES", default_value_t = proxy::DEFAULT_MAX_MESSAGE_BYTES)]
    max_message_bytes: usize,

    /// Seconds to wait for the server to exit after its stdin closes before killing it.
    #[arg(long, value_name = "SECONDS", default_value_t = 5)]
    shutdown_timeout: u64,

    /// The MCP server command and its arguments (after `--`).
    #[arg(
        required = true,
        trailing_var_arg = true,
        allow_hyphen_values = true,
        value_name = "COMMAND"
    )]
    command: Vec<OsString>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ModeArg {
    Enforce,
    Audit,
}

impl From<ModeArg> for Mode {
    fn from(mode: ModeArg) -> Self {
        match mode {
            ModeArg::Enforce => Mode::Enforce,
            ModeArg::Audit => Mode::Audit,
        }
    }
}

#[derive(Debug, Args)]
struct CheckArgs {
    /// Policy file to validate.
    #[arg(default_value = "mcp-pulse.toml")]
    path: PathBuf,

    /// Treat warnings as errors.
    #[arg(long)]
    strict: bool,

    /// Only print problems.
    #[arg(short, long)]
    quiet: bool,
}

#[derive(Debug, Args)]
struct InitArgs {
    /// Where to write the policy.
    #[arg(default_value = "mcp-pulse.toml")]
    path: PathBuf,

    /// Starter profile.
    #[arg(long, value_enum, default_value_t = Profile::Balanced)]
    profile: Profile,

    /// Overwrite an existing file.
    #[arg(long)]
    force: bool,

    /// Print the policy instead of writing a file.
    #[arg(long)]
    stdout: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Profile {
    /// Block destructive tools and credential files, mask secrets.
    Balanced,
    /// Read-only tools only, tight limits.
    StrictReadonly,
    /// Coding agents: block destructive shell/git commands, log arguments.
    ClaudeCodeDev,
    /// Block nothing, record what would be blocked.
    AuditOnly,
}

impl Profile {
    fn name(self) -> &'static str {
        match self {
            Profile::Balanced => "balanced",
            Profile::StrictReadonly => "strict-readonly",
            Profile::ClaudeCodeDev => "claude-code-dev",
            Profile::AuditOnly => "audit-only",
        }
    }
}

#[derive(Debug, Args)]
struct StatsArgs {
    /// Audit log to read (`-` for stdin).
    path: PathBuf,

    /// Output format.
    #[arg(long, value_enum, default_value_t = StatsFormat::Table)]
    format: StatsFormat,

    /// Number of tools to show in the table.
    #[arg(long, default_value_t = 20)]
    top: usize,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum StatsFormat {
    Table,
    Json,
    Prometheus,
}

#[derive(Debug, Args)]
struct RedactArgs {
    /// File to read (stdin when omitted).
    path: Option<PathBuf>,

    /// Policy file whose [redaction] settings (disabled and custom detectors) to use.
    #[arg(short, long, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Print the number of secrets masked per detector to stderr.
    #[arg(long)]
    summary: bool,
}

fn init_logging(level: LogLevel) {
    let filter = match level {
        LogLevel::Off => LevelFilter::OFF,
        LogLevel::Error => LevelFilter::ERROR,
        LogLevel::Warn => LevelFilter::WARN,
        LogLevel::Info => LevelFilter::INFO,
        LogLevel::Debug => LevelFilter::DEBUG,
        LogLevel::Trace => LevelFilter::TRACE,
    };
    // Ignore the error if a subscriber is already installed.
    let _ = tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_max_level(filter)
        .with_ansi(io::stderr().is_terminal())
        .try_init();
}

fn exit_status(code: i32) -> ExitCode {
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

fn wrap(args: WrapArgs) -> Result<ExitCode> {
    let mut file = match &args.config {
        Some(path) => PolicyFile::load(path)?,
        None => PolicyFile::default(),
    };
    if let Some(mode) = args.mode {
        file.mode = mode.into();
    }
    let policy = Policy::from_config(&file)?;
    let redactor = if file.redaction.enabled {
        Some(Redactor::from_config(&file.redaction)?)
    } else {
        None
    };
    let audit = match args.audit_log.as_ref().or(file.audit.path.as_ref()) {
        Some(path) => Some(
            AuditLog::open(path)
                .with_context(|| format!("cannot open audit log {}", path.display()))?,
        ),
        None => None,
    };
    let telemetry = Arc::new(Telemetry::new(audit));

    let mut command = args.command.into_iter();
    let program = command.next().context("missing server command")?;
    let mut options = ProxyOptions::new(program, command.collect());
    options.max_message_bytes = args.max_message_bytes;
    options.shutdown_timeout = Duration::from_secs(args.shutdown_timeout);
    options.metrics_file = args.metrics_file;
    options.metrics_interval = Duration::from_secs(args.metrics_interval);
    options.redact_stderr = file.redaction.stderr;
    options.include_arguments = file.audit.include_arguments;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to start the async runtime")?;
    let result = runtime.block_on(proxy::run(options, policy, redactor, telemetry));
    // Reading stdin happens on a blocking thread that cannot be interrupted;
    // don't wait for it.
    runtime.shutdown_background();
    match result {
        Ok(code) => Ok(exit_status(code)),
        Err(err @ ProxyError::Spawn { .. }) => {
            let code = match &err {
                ProxyError::Spawn { source, .. } if source.kind() == io::ErrorKind::NotFound => 127,
                ProxyError::Spawn { source, .. }
                    if source.kind() == io::ErrorKind::PermissionDenied =>
                {
                    126
                }
                _ => 1,
            };
            eprintln!("mcp-pulse: {err}");
            Ok(exit_status(code))
        }
        Err(err) => Err(err.into()),
    }
}

fn check_command(args: CheckArgs) -> ExitCode {
    let report = check::check_file(&args.path);
    for finding in &report.findings {
        if args.quiet && finding.severity == Severity::Note {
            continue;
        }
        println!("{}: {}", finding.severity, finding.message);
    }
    let passed = report.passed(args.strict);
    if !args.quiet {
        match (&report.summary, passed) {
            (Some(summary), true) => println!("{}: OK ({summary})", args.path.display()),
            _ => println!(
                "{}: {} error(s), {} warning(s){}",
                args.path.display(),
                report.errors(),
                report.warnings(),
                if args.strict && report.errors() == 0 {
                    " (--strict)"
                } else {
                    ""
                }
            ),
        }
    }
    if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn init(args: InitArgs) -> Result<ExitCode> {
    let template = templates::find(args.profile.name()).context("unknown profile")?;
    if args.stdout {
        print!("{}", template.source);
        return Ok(ExitCode::SUCCESS);
    }
    if args.path.exists() && !args.force {
        bail!(
            "{} already exists (use --force to overwrite)",
            args.path.display()
        );
    }
    fs::write(&args.path, template.source)
        .with_context(|| format!("cannot write {}", args.path.display()))?;
    println!(
        "Wrote {} ({} profile: {}).\nNext: mcp-pulse check {}",
        args.path.display(),
        template.name,
        template.description,
        args.path.display()
    );
    Ok(ExitCode::SUCCESS)
}

fn stats_command(args: StatsArgs) -> Result<ExitCode> {
    let reader: Box<dyn BufRead> = if args.path.as_os_str() == "-" {
        Box::new(io::stdin().lock())
    } else {
        let file = File::open(&args.path)
            .with_context(|| format!("cannot open {}", args.path.display()))?;
        Box::new(BufReader::new(file))
    };
    let summary = stats::summarize(reader).context("failed to read the audit log")?;
    let rendered = match args.format {
        StatsFormat::Table => stats::render_table(&summary, args.top),
        StatsFormat::Json => stats::render_json(&summary)? + "\n",
        StatsFormat::Prometheus => stats::render_prometheus(&summary),
    };
    io::stdout().write_all(rendered.as_bytes())?;
    Ok(ExitCode::SUCCESS)
}

fn redact_command(args: RedactArgs) -> Result<ExitCode> {
    let section = match &args.config {
        Some(path) => PolicyFile::load(path)?.redaction,
        None => Default::default(),
    };
    let redactor = Redactor::from_config(&section)?;
    let mut input: Box<dyn BufRead> = match &args.path {
        Some(path) => Box::new(BufReader::new(
            File::open(path).with_context(|| format!("cannot open {}", path.display()))?,
        )),
        None => Box::new(io::stdin().lock()),
    };
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    let mut lines = LineRedactor::new(&redactor);
    let mut report = Report::default();
    let mut buffer = Vec::new();
    loop {
        buffer.clear();
        if input.read_until(b'\n', &mut buffer)? == 0 {
            break;
        }
        let newline = buffer.last() == Some(&b'\n');
        let content = if newline {
            &buffer[..buffer.len() - 1]
        } else {
            &buffer[..]
        };
        let text = String::from_utf8_lossy(content);
        if let Some(redacted) = lines.redact_line(&text, &mut report) {
            out.write_all(redacted.as_bytes())?;
            if newline {
                out.write_all(b"\n")?;
            }
        }
    }
    out.flush()?;
    if args.summary {
        eprintln!("{} secret(s) masked", report.total());
        for (name, count) in report.counts() {
            eprintln!("  {name}: {count}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn detectors() -> ExitCode {
    let detectors = redact::builtin_detectors();
    let width = detectors.iter().map(|d| d.name.len()).max().unwrap_or(0);
    for detector in detectors {
        println!("{:<width$}  {}", detector.name, detector.description);
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_logging(cli.log_level);
    let result = match cli.command {
        Command::Wrap(args) => wrap(args),
        Command::Check(args) => Ok(check_command(args)),
        Command::Init(args) => init(args),
        Command::Stats(args) => stats_command(args),
        Command::Redact(args) => redact_command(args),
        Command::Detectors => Ok(detectors()),
    };
    match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("mcp-pulse: error: {err:#}");
            ExitCode::from(2)
        }
    }
}
