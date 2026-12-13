//! Rules engine: runs the detectors named by rule files over the event stream.
//!
//! Events are handed over one at a time as the parser emits them. Alerts come out once the
//! capture has been read, because flows are only emitted then and windows are counted in
//! capture time, which the emission order does not follow.

mod detectors;
mod readiness;
mod rule;
mod window;

use luminol_core::{Alert, Event, Record, Timestamp};

pub use detectors::{Coverage, MAX_REMEMBERED_NAMES, MAX_SAMPLE_TARGETS};
pub use readiness::MAX_REPORTED_NAMES;
pub use rule::{
    Detection, Level, PortScanParameters, RULE_FILE, Rule, RuleError, SshConnectionsParameters,
    Status, SuspiciousDnsParameters, builtin_rules, load_rules,
};

use detectors::{Finding, PortScan, Seen, SshConnections, SuspiciousDns};
use readiness::Readiness;

enum Detector {
    PortScan(PortScan),
    SshConnections(SshConnections),
    SuspiciousDns(SuspiciousDns),
    PqReadiness(Readiness),
}

impl Detector {
    fn new(detection: &Detection) -> Self {
        match *detection {
            Detection::PortScan(parameters) => Self::PortScan(PortScan::new(parameters)),
            Detection::SshConnections(parameters) => {
                Self::SshConnections(SshConnections::new(parameters))
            }
            Detection::SuspiciousDns(parameters) => {
                Self::SuspiciousDns(SuspiciousDns::new(parameters))
            }
            Detection::PqReadiness => Self::PqReadiness(Readiness::default()),
        }
    }

    fn observe(&mut self, record: &Record) -> Seen {
        match self {
            Self::PortScan(detector) => detector.observe(record),
            Self::SshConnections(detector) => detector.observe(record),
            Self::SuspiciousDns(detector) => detector.observe(record),
            Self::PqReadiness(detector) => {
                detector.observe(record);
                Seen::Taken
            }
        }
    }
}

pub struct Engine {
    rules: Vec<(Rule, Detector)>,
    untimed_events_excluded: u64,
}

impl Engine {
    #[must_use]
    pub fn new(rules: Vec<Rule>) -> Self {
        Self {
            rules: rules
                .into_iter()
                .map(|rule| {
                    let detector = Detector::new(&rule.detection);
                    (rule, detector)
                })
                .collect(),
            untimed_events_excluded: 0,
        }
    }

    pub fn observe(&mut self, record: &Record) {
        let mut untimed = false;
        for (_, detector) in &mut self.rules {
            untimed |= detector.observe(record) == Seen::Untimed;
        }
        if untimed {
            self.untimed_events_excluded += 1;
        }
    }

    /// Events a windowed rule would have counted but that carry no capture time, so were left
    /// out. Each event counts once, however many rules left it out.
    #[must_use]
    pub fn untimed_events_excluded(&self) -> u64 {
        self.untimed_events_excluded
    }

    /// Every alert, ordered by time (alerts without one last), then by rule as given to
    /// [`Engine::new`], then by subject; then the readiness report, one line per server, ordered
    /// by address and port.
    #[must_use]
    pub fn finish(self, coverage: Coverage) -> Vec<(Option<Timestamp>, Event)> {
        let mut alerts = Vec::new();
        let mut reports = Vec::new();
        for (order, (rule, detector)) in self.rules.into_iter().enumerate() {
            let attack = rule.attack();
            let findings = match detector {
                Detector::PortScan(detector) => detector.finish(coverage),
                Detector::SshConnections(detector) => detector.finish(coverage),
                Detector::SuspiciousDns(detector) => detector.finish(),
                Detector::PqReadiness(detector) => {
                    reports.extend(
                        detector
                            .finish(&rule.id, &attack, coverage)
                            .into_iter()
                            .map(|(ts, report)| (ts, Event::PqReadiness(report))),
                    );
                    continue;
                }
            };
            for Finding {
                ts,
                subject,
                evidence,
            } in findings
            {
                alerts.push((
                    (ts.is_none(), ts, order),
                    ts,
                    Alert {
                        rule: rule.id.clone(),
                        title: rule.title.clone(),
                        level: rule.level.as_str().to_owned(),
                        attack: attack.clone(),
                        subject,
                        evidence,
                    },
                ));
            }
        }
        alerts.sort_by(|a, b| (&a.0, &a.2.subject).cmp(&(&b.0, &b.2.subject)));
        alerts
            .into_iter()
            .map(|(_, ts, alert)| (ts, Event::Alert(alert)))
            .chain(reports)
            .collect()
    }
}
