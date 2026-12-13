use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use luminol_core::Record;
use luminol_detect::{Coverage, Engine};
use luminol_parse::{Options, PcapSummary};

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
    /// Print the events found in a capture file, then the alerts, one JSON object per line
    Events {
        /// Capture file, classic pcap or pcapng
        file: PathBuf,
        /// Most TCP and UDP flows tracked at once; packets of further flows are counted as dropped
        #[arg(long, default_value_t = Options::DEFAULT_MAX_FLOWS)]
        max_flows: usize,
        /// Directory of rules, one subdirectory with a rule.yml per rule, instead of the rules
        /// built into luminol
        #[arg(long)]
        rules: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    let (file, result) = match Cli::parse().command {
        Command::Summary { file, max_flows } => {
            let result = luminol_parse::summarise_file(
                &file,
                &Options {
                    max_flows,
                    ..Options::default()
                },
            )
            .map_err(|err| format!("{}: {err}", file.display()))
            .inspect(|summary| print!("{summary}"));
            (file, result)
        }
        Command::Events {
            file,
            max_flows,
            rules,
        } => {
            let result = events(
                &file,
                &Options {
                    max_flows,
                    ..Options::default()
                },
                rules.as_deref(),
            );
            (file, result)
        }
    };

    match result {
        Ok(summary) => {
            warn_about_unread_parts(&file, &summary);
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn events(file: &Path, options: &Options, rules: Option<&Path>) -> Result<PcapSummary, String> {
    let rules = match rules {
        Some(dir) => luminol_detect::load_rules(dir),
        None => luminol_detect::builtin_rules(),
    }
    .map_err(|err| format!("rules: {err}"))?;
    let mut engine = Engine::new(rules);

    let mut out = BufWriter::new(io::stdout().lock());
    let mut failure = None;
    let mut next_seq = 0;

    let summary = luminol_parse::analyse_file(file, options, |record| {
        engine.observe(record);
        next_seq = record.seq + 1;
        if failure.is_none() {
            failure = luminol_core::write_jsonl(&mut out, record).err();
        }
    })
    .map_err(|err| format!("{}: {err}", file.display()))?;

    let coverage = Coverage {
        flow_packets_dropped: summary.flow_packets_dropped,
    };
    for (seq, (ts, alert)) in (next_seq..).zip(engine.finish(coverage)) {
        if failure.is_some() {
            break;
        }
        let record = Record::new(seq, ts, luminol_core::Event::Alert(alert));
        failure = luminol_core::write_jsonl(&mut out, &record).err();
    }

    match failure.or_else(|| out.flush().err()) {
        None => Ok(summary),
        // The reader went away, as `head` does: there is nobody left to tell.
        Some(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(summary),
        Some(err) => Err(format!("cannot write the events: {err}")),
    }
}

fn warn_about_unread_parts(file: &Path, summary: &PcapSummary) {
    if let Some(record) = summary.oversized {
        eprintln!(
            "warning: {}: the record at offset {} claims {} bytes, more than luminol reads; the \
             last {} bytes of the file were not read",
            file.display(),
            record.offset,
            record.claimed_len,
            record.bytes_unread
        );
    }
    if summary.truncated {
        eprintln!(
            "warning: {}: the capture ends with a truncated or invalid record; counts cover the \
             records before it",
            file.display()
        );
    }
}
