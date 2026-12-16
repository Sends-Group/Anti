//! `antibody` command-line skeleton.
//!
//! S1 freezes the command tree and the globally repeatable `--data-dir` option so
//! downstream stages can fill in handlers without changing the CLI surface.
//! Every command currently returns an explicit "not implemented yet" error rather
//! than pretending to succeed.

use std::fmt;
use std::path::PathBuf;

use antibody_types::ErrorCode;
use clap::{Args, Parser, Subcommand};

pub use antibody_store::{Store, CURRENT_SCHEMA_VERSION};

/// Control protocol identifier spoken over the local UDS (S5).
pub const CONTROL_PROTOCOL: &str = antibody_agent::CONTROL_PROTOCOL;

#[derive(Debug, Parser)]
#[command(
    name = "antibody",
    version,
    about = "Antibody V1 - offline host-side behavioral detection and response",
    long_about = "Antibody V1: a single-host, fully offline, explainable behavioral detection and response loop.\n\
                  This S1 binary exposes the command skeleton; handlers are implemented in later stages."
)]
pub struct Cli {
    /// Data directory (default: ~/.local/share/antibody)
    #[arg(long, global = true, value_name = "DIR")]
    pub data_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Replay an antibody.trace.v1 NDJSON trace
    Replay(ReplayArgs),
    /// Run and control the resident Agent
    Agent(AgentArgs),
    /// Show the Agent status snapshot (antibody.status.v1)
    Status(StatusArgs),
    /// Diagnose config, sources and capabilities
    Doctor(DoctorArgs),
    /// Query ingested events
    Events(EventsArgs),
    /// Query and export alerts
    Alerts(AlertsArgs),
    /// Manage rule packs
    Rules(RulesArgs),
    /// Manage learned baselines
    Baseline(BaselineArgs),
    /// Record operator feedback on alerts
    Feedback(FeedbackArgs),
    /// Manage suppression rules
    Suppressions(SuppressionsArgs),
    /// Get or set detection mode
    Mode(ModeArgs),
    /// Get or set response mode
    ResponseMode(ResponseModeArgs),
}

#[derive(Debug, Args)]
pub struct ReplayArgs {
    /// Path to an antibody.trace.v1 NDJSON trace file
    pub trace: PathBuf,
    /// Use a temporary data directory and clean it up afterwards
    #[arg(long)]
    pub ephemeral: bool,
    /// Detection mode
    #[arg(long, default_value = "detect", value_parser = ["detect", "learn"])]
    pub mode: String,
    /// Response tier
    #[arg(long, default_value = "notify", value_parser = ["dry-run", "notify", "block"])]
    pub response_mode: String,
    /// Response executor for replay; `simulate` is side-effect free and default
    #[arg(long, default_value = "simulate", value_parser = ["simulate", "os"])]
    pub replay_actions: String,
    /// Rules directory override
    #[arg(long, value_name = "DIR")]
    pub rules_dir: Option<PathBuf>,
    /// Baseline ID override
    #[arg(long, value_name = "ID")]
    pub baseline: Option<String>,
    /// Write resulting alerts JSON to this file
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct AgentArgs {
    #[command(subcommand)]
    pub command: AgentCommand,
}

#[derive(Debug, Subcommand)]
pub enum AgentCommand {
    /// Start the resident agent loop
    Run(AgentRunArgs),
}

#[derive(Debug, Args)]
pub struct AgentRunArgs {
    /// Detection mode
    #[arg(long, default_value = "detect", value_parser = ["detect", "learn"])]
    pub mode: String,
    /// Response tier (default: notify; block needs explicit opt-in)
    #[arg(long, default_value = "notify", value_parser = ["dry-run", "notify", "block"])]
    pub response_mode: String,
    /// Event source backend
    #[arg(long, default_value = "live", value_parser = ["live", "replay"])]
    pub event_source: String,
    /// Trace file consumed when `--event-source replay` is used
    #[arg(long, value_name = "FILE")]
    pub trace_in: Option<PathBuf>,
    /// Tee normalized events into an antibody.trace.v1 file
    #[arg(long, value_name = "FILE")]
    pub record: Option<PathBuf>,
    /// Optional configuration file
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Emit an antibody.status.v1 JSON object
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Exit with code 2 when degraded or any source is unavailable
    #[arg(long)]
    pub strict: bool,
    /// Emit JSON diagnostics
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct EventsArgs {
    #[command(subcommand)]
    pub command: EventsCommand,
}

#[derive(Debug, Subcommand)]
pub enum EventsCommand {
    /// List stored events
    List(EventsListArgs),
}

#[derive(Debug, Args)]
pub struct EventsListArgs {
    /// Emit JSON
    #[arg(long)]
    pub json: bool,
    /// Filter by event kind (e.g. process.exec)
    #[arg(long)]
    pub kind: Option<String>,
    /// Filter by process id
    #[arg(long)]
    pub pid: Option<u32>,
    /// Filter events at or after this RFC3339 timestamp
    #[arg(long)]
    pub since: Option<String>,
    /// Maximum number of events to return
    #[arg(long, default_value_t = 100)]
    pub limit: u32,
}

#[derive(Debug, Args)]
pub struct AlertsArgs {
    #[command(subcommand)]
    pub command: AlertsCommand,
}

#[derive(Debug, Subcommand)]
pub enum AlertsCommand {
    /// List alerts
    List(AlertsListArgs),
    /// Show one alert with evidence and response outcome
    Show(AlertsShowArgs),
    /// Export alerts as JSON
    Export(AlertsExportArgs),
}

#[derive(Debug, Args)]
pub struct AlertsListArgs {
    /// Emit JSON
    #[arg(long)]
    pub json: bool,
    /// Maximum number of alerts to return
    #[arg(long, default_value_t = 100)]
    pub limit: u32,
    /// Filter by alert status
    #[arg(long, value_parser = ["open", "confirmed", "false_positive", "suppressed"])]
    pub status: Option<String>,
}

#[derive(Debug, Args)]
pub struct AlertsShowArgs {
    /// Alert identifier (al_...)
    pub alert_id: String,
    /// Emit JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct AlertsExportArgs {
    /// Output file (defaults to stdout)
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct RulesArgs {
    #[command(subcommand)]
    pub command: RulesCommand,
}

#[derive(Debug, Subcommand)]
pub enum RulesCommand {
    /// List the active rule pack
    List(RulesListArgs),
    /// Validate a rule pack without loading it
    Validate(RulesValidateArgs),
    /// Reload rule packs from the rules directory
    Reload(RulesReloadArgs),
}

#[derive(Debug, Args)]
pub struct RulesListArgs {
    /// Emit JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RulesValidateArgs {
    /// Rule pack file (defaults to the active rules directory)
    #[arg(long, value_name = "FILE")]
    pub file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct RulesReloadArgs {
    /// Rules directory override
    #[arg(long, value_name = "DIR")]
    pub rules_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct BaselineArgs {
    #[command(subcommand)]
    pub command: BaselineCommand,
}

#[derive(Debug, Subcommand)]
pub enum BaselineCommand {
    /// Learn a baseline from a clean trace
    Learn(BaselineLearnArgs),
    /// List learned baselines
    List(BaselineListArgs),
    /// Show one baseline
    Show(BaselineShowArgs),
    /// Activate a baseline without restarting the Agent
    Activate(BaselineActivateArgs),
    /// Export a baseline as JSON
    Export(BaselineExportArgs),
    /// Import a baseline JSON file
    Import(BaselineImportArgs),
}

#[derive(Debug, Args)]
pub struct BaselineLearnArgs {
    /// Clean trace file used for learning
    #[arg(long = "from-trace", value_name = "FILE")]
    pub from_trace: PathBuf,
    /// Optional human-readable baseline name
    #[arg(long)]
    pub name: Option<String>,
}

#[derive(Debug, Args)]
pub struct BaselineListArgs {
    /// Emit JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct BaselineShowArgs {
    /// Baseline identifier (bl_...)
    pub baseline_id: String,
    /// Emit JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct BaselineActivateArgs {
    /// Baseline identifier (bl_...)
    pub baseline_id: String,
}

#[derive(Debug, Args)]
pub struct BaselineExportArgs {
    /// Baseline identifier (bl_...)
    pub baseline_id: String,
    /// Output file (defaults to stdout)
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct BaselineImportArgs {
    /// Baseline JSON file
    pub file: PathBuf,
}

#[derive(Debug, Args)]
pub struct FeedbackArgs {
    #[command(subcommand)]
    pub command: FeedbackCommand,
}

#[derive(Debug, Subcommand)]
pub enum FeedbackCommand {
    /// Mark an alert as false positive or confirmed
    Mark(FeedbackMarkArgs),
}

#[derive(Debug, Args)]
pub struct FeedbackMarkArgs {
    /// Alert identifier (al_...)
    pub alert_id: String,
    /// Operator verdict
    #[arg(long, value_parser = ["false_positive", "confirmed"])]
    pub verdict: String,
    /// Optional note stored with the feedback record
    #[arg(long)]
    pub note: Option<String>,
}

#[derive(Debug, Args)]
pub struct SuppressionsArgs {
    #[command(subcommand)]
    pub command: SuppressionsCommand,
}

#[derive(Debug, Subcommand)]
pub enum SuppressionsCommand {
    /// List active and inactive suppressions
    List(SuppressionsListArgs),
}

#[derive(Debug, Args)]
pub struct SuppressionsListArgs {
    /// Emit JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ModeArgs {
    #[command(subcommand)]
    pub command: ModeCommand,
}

#[derive(Debug, Subcommand)]
pub enum ModeCommand {
    /// Print the current detection mode
    Get,
    /// Set the detection mode
    Set(ModeSetArgs),
}

#[derive(Debug, Args)]
pub struct ModeSetArgs {
    /// Detection mode
    #[arg(value_parser = ["detect", "learn"])]
    pub mode: String,
}

#[derive(Debug, Args)]
pub struct ResponseModeArgs {
    #[command(subcommand)]
    pub command: ResponseModeCommand,
}

#[derive(Debug, Subcommand)]
pub enum ResponseModeCommand {
    /// Print the current response tier
    Get,
    /// Set the response tier
    Set(ResponseModeSetArgs),
}

#[derive(Debug, Args)]
pub struct ResponseModeSetArgs {
    /// Response tier
    #[arg(value_parser = ["dry-run", "notify", "block"])]
    pub mode: String,
    /// Required when switching to `block`
    #[arg(long)]
    pub confirm: bool,
}

/// Explicit error emitted by scaffolded commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    pub code: ErrorCode,
    pub message: String,
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

fn command_plan(command: &Command) -> (&'static str, &'static str) {
    match command {
        Command::Replay(_) => ("replay", "S2"),
        Command::Agent(_) => ("agent run", "S5"),
        Command::Status(_) => ("status", "S5"),
        Command::Doctor(_) => ("doctor", "S2/S5"),
        Command::Events(_) => ("events list", "S2"),
        Command::Alerts(_) => ("alerts", "S3"),
        Command::Rules(_) => ("rules", "S3/S5"),
        Command::Baseline(_) => ("baseline", "S4"),
        Command::Feedback(_) => ("feedback mark", "S7"),
        Command::Suppressions(_) => ("suppressions list", "S7"),
        Command::Mode(_) => ("mode", "S5"),
        Command::ResponseMode(_) => ("response-mode", "S5/S6"),
    }
}

/// Dispatch a parsed CLI invocation. In S1 every command is an explicit stub.
pub fn run(cli: Cli) -> Result<(), CliError> {
    let Cli {
        data_dir: _,
        command,
    } = cli;
    let (name, stage) = command_plan(&command);
    Err(CliError {
        code: ErrorCode::Internal,
        message: format!(
            "command `{name}` is scaffolded in S1 and not implemented yet (planned for {stage})"
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_replay_with_global_data_dir_after_subcommand() {
        let cli = Cli::try_parse_from([
            "antibody",
            "replay",
            "fixtures/traces/attack-chain-001.ndjson",
            "--data-dir",
            "./lab",
            "--mode",
            "detect",
            "--response-mode",
            "notify",
        ])
        .expect("replay args should parse");
        assert_eq!(cli.data_dir.as_deref(), Some(std::path::Path::new("./lab")));
        match cli.command {
            Command::Replay(args) => {
                assert_eq!(args.mode, "detect");
                assert_eq!(args.response_mode, "notify");
                assert_eq!(args.replay_actions, "simulate");
                assert!(!args.ephemeral);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parses_feedback_mark_and_agent_run() {
        let cli = Cli::try_parse_from([
            "antibody",
            "feedback",
            "mark",
            "al_9d6ef1ca9b862ca1",
            "--verdict",
            "false_positive",
        ])
        .expect("feedback mark parses");
        assert!(matches!(cli.command, Command::Feedback(_)));

        let cli = Cli::try_parse_from([
            "antibody",
            "agent",
            "run",
            "--event-source",
            "replay",
            "--trace-in",
            "fixtures/traces/clean-001.ndjson",
        ])
        .expect("agent run parses");
        assert!(matches!(cli.command, Command::Agent(_)));
    }

    #[test]
    fn rejects_invalid_response_mode() {
        assert!(Cli::try_parse_from(["antibody", "response-mode", "set", "kill"]).is_err());
        assert!(
            Cli::try_parse_from(["antibody", "replay", "trace.ndjson", "--mode", "bogus"]).is_err()
        );
    }

    #[test]
    fn scaffold_command_returns_explicit_not_implemented_error() {
        let cli = Cli::try_parse_from(["antibody", "status", "--json"]).expect("status parses");
        let err = run(cli).expect_err("S1 stub must not report success");
        assert_eq!(err.code, ErrorCode::Internal);
        assert!(err.message.contains("not implemented"));
        assert!(err.message.contains("S5"));
    }
}
