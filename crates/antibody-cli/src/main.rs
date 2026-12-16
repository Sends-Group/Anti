use std::process::ExitCode;

use antibody_cli::Cli;
use clap::Parser;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match antibody_cli::run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("antibody: {err}");
            ExitCode::from(1)
        }
    }
}
