use anyhow::{anyhow, Context, Result};
use chachawall::{detector::Detector, rules::RulesConfig, ui, wrapper};
use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum DetectMode {
    Block,
    Warn,
}

#[derive(Debug, Parser)]
#[command(
    name = "chacha",
    version,
    about = "Heuristic security wrapper for MCP stdio servers"
)]
struct Cli {
    #[arg(long, global = true, value_enum, default_value_t = DetectMode::Block)]
    on_detect: DetectMode,
    #[arg(long, global = true)]
    json_log: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Proxy MCP JSON-RPC stdio and inspect tool calls.
    Wrap(ExecArgs),
    /// Run a command and scan its captured output for suspicious content.
    Ducky {
        #[command(subcommand)]
        command: DuckyCommand,
    },
    /// Inspect the active rule set.
    Rules {
        #[command(subcommand)]
        command: RulesCommand,
    },
}

#[derive(Debug, Args)]
struct ExecArgs {
    /// Command and arguments, separated from ChachaWall options by `--`.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

#[derive(Debug, Subcommand)]
enum DuckyCommand {
    Scan(ExecArgs),
}

#[derive(Debug, Subcommand)]
enum RulesCommand {
    List,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let config = RulesConfig::load()?;
    let detector = Detector::new(config)?;
    let json_log = cli.json_log;
    match cli.command {
        Command::Wrap(args) => {
            let (program, rest) = args
                .command
                .split_first()
                .ok_or_else(|| anyhow!("a command is required after `chacha wrap --`"))?;
            wrapper::run(program, rest, detector, mode(cli.on_detect), json_log).await
        }
        Command::Ducky {
            command: DuckyCommand::Scan(args),
        } => {
            let (program, rest) = args
                .command
                .split_first()
                .ok_or_else(|| anyhow!("a command is required after `chacha ducky scan --`"))?;
            scan_command(program, rest, &detector, mode(cli.on_detect), json_log).await
        }
        Command::Rules {
            command: RulesCommand::List,
        } => {
            for rule in detector.rules() {
                println!("{} [{}] {}", rule.id, rule.severity, rule.description);
            }
            Ok(())
        }
    }
}

fn mode(mode: DetectMode) -> wrapper::OnDetect {
    match mode {
        DetectMode::Block => wrapper::OnDetect::Block,
        DetectMode::Warn => wrapper::OnDetect::Warn,
    }
}

async fn scan_command(
    program: &str,
    args: &[String],
    detector: &Detector,
    on_detect: wrapper::OnDetect,
    json_log: bool,
) -> Result<()> {
    let output = tokio::process::Command::new(program)
        .args(args)
        .output()
        .await
        .with_context(|| format!("failed to run `{program}`"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let findings = detector.inspect_text(&stdout, "command output");
    for finding in &findings {
        ui::report(finding, json_log);
    }
    std::io::Write::write_all(&mut std::io::stdout(), &output.stdout)?;
    std::io::Write::write_all(&mut std::io::stderr(), &output.stderr)?;

    if !findings.is_empty() && matches!(on_detect, wrapper::OnDetect::Block) {
        return Err(anyhow!("suspicious command output detected; scan blocked"));
    }
    if !output.status.success() {
        return Err(anyhow!("command `{program}` exited with {}", output.status));
    }
    Ok(())
}
