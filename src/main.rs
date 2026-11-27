//! RCheck command-line entry point.

use clap::Parser;
use tracing_subscriber::EnvFilter;

use rcheck::cli::{commands, Cli, Command};

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    init_tracing(&cli);
    match commands::execute(cli).await {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("error: {error}");
            std::process::exit(error.exit_code());
        }
    }
}

fn init_tracing(cli: &Cli) {
    let (verbose, quiet) = match &cli.command {
        Command::Scan(args) | Command::Tree(args) | Command::Audit(args) | Command::Check(args) => {
            (args.verbose, args.quiet)
        }
        Command::Info(args) => (args.verbose, args.quiet),
        Command::Report(args) => (args.scan.verbose, args.scan.quiet),
        Command::Imports(args) => (args.verbose, args.quiet),
        Command::Outdated(args) => (args.verbose, args.quiet),
        Command::Graph(args) => (args.scan.verbose, args.scan.quiet),
        Command::Cache(_) => (false, false),
    };
    let default_level = if verbose {
        "debug"
    } else if quiet {
        "error"
    } else {
        "warn"
    };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .without_time()
        .try_init();
}
