use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "luminol",
    version,
    about = "Reveal hidden traces in network traffic"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print packet, protocol and flow counts for a pcap file
    Summary {
        /// Classic pcap file with an Ethernet link type
        file: PathBuf,
    },
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Summary { file } => match luminol_parse::summarise_file(&file) {
            Ok(summary) => {
                print!("{summary}");
                if summary.truncated {
                    eprintln!(
                        "warning: {}: the capture ends with a truncated or invalid record; \
                         counts cover the records before it",
                        file.display()
                    );
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error: {}: {err}", file.display());
                ExitCode::FAILURE
            }
        },
    }
}
