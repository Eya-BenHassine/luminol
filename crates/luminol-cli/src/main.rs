use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use luminol_parse::Options;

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
    /// Print packet, protocol and flow counts for a capture file
    Summary {
        /// Capture file, classic pcap or pcapng
        file: PathBuf,
        /// Most TCP and UDP flows tracked at once; packets of further flows are counted as dropped
        #[arg(long, default_value_t = Options::DEFAULT_MAX_FLOWS)]
        max_flows: usize,
    },
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Summary { file, max_flows } => {
            match luminol_parse::summarise_file(&file, &Options { max_flows }) {
                Ok(summary) => {
                    print!("{summary}");
                    if let Some(record) = summary.oversized {
                        eprintln!(
                            "warning: {}: the record at offset {} claims {} bytes, more than luminol \
                         reads; the last {} bytes of the file were not read",
                            file.display(),
                            record.offset,
                            record.claimed_len,
                            record.bytes_unread
                        );
                    }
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
            }
        }
    }
}
