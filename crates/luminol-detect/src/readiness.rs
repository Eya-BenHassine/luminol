//! Which key exchange each TLS server chose, from the hellos alone.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};

use luminol_core::{
    CategoryCounts, Event, Group, GroupKind, HelloDirection, Incomplete, PQ_ATTACK_NOTE,
    PqCategory, PqReadiness, Record, Timestamp,
};

use crate::detectors::Coverage;

/// Server names listed per server, to keep a report line short.
pub const MAX_REPORTED_NAMES: usize = 8;

/// One TCP connection that carried a TLS hello, as far as the hellos show it.
#[derive(Default)]
struct Handshake {
    first: Option<Timestamp>,
    /// `None` until a ClientHello is seen; then whether it offered a post-quantum group.
    offered_pq: Option<bool>,
    name: Option<String>,
    /// `None` until a ServerHello is seen; then the group it selected, if it names one. The
    /// last ServerHello wins, so a HelloRetryRequest counts until the hello that follows it.
    selected: Option<Option<Group>>,
}

impl Handshake {
    fn seen(&mut self, ts: Option<Timestamp>) {
        if let Some(ts) = ts {
            self.first = Some(self.first.map_or(ts, |first| first.min(ts)));
        }
    }

    fn category(&self) -> PqCategory {
        let classical = match self.offered_pq {
            Some(true) => PqCategory::ClassicalServerDeclined,
            Some(false) => PqCategory::ClassicalClientNoPq,
            None => PqCategory::Unknown,
        };
        match self.selected {
            None => PqCategory::Unknown,
            // Before TLS 1.3 the ServerHello names no group, and no post-quantum group is
            // defined for those versions.
            Some(None) => classical,
            Some(Some(group)) => match group.kind() {
                Some(GroupKind::PqHybrid) => PqCategory::PqHybrid,
                Some(GroupKind::PqOnly) => PqCategory::PqOnly,
                Some(GroupKind::PqHybridDraft) => PqCategory::PqHybridDraft,
                Some(GroupKind::Classical) => classical,
                None => PqCategory::Unknown,
            },
        }
    }
}

fn is_pq(group: &Group) -> bool {
    matches!(
        group.kind(),
        Some(GroupKind::PqHybrid | GroupKind::PqOnly | GroupKind::PqHybridDraft)
    )
}

#[derive(Default)]
pub(crate) struct Readiness {
    /// Keyed by interface, client and server, as a TCP connection is.
    handshakes: HashMap<(u32, SocketAddr, SocketAddr), Handshake>,
}

impl Readiness {
    pub(crate) fn observe(&mut self, record: &Record) {
        let handshake = match &record.event {
            Event::TlsClientHello(hello) => {
                let endpoints = &hello.endpoints;
                let key = (
                    endpoints.iface,
                    SocketAddr::new(endpoints.src, endpoints.sport),
                    SocketAddr::new(endpoints.dst, endpoints.dport),
                );
                let handshake = self.handshakes.entry(key).or_default();
                let offered = hello.supported_groups.iter().any(is_pq);
                handshake.offered_pq = Some(handshake.offered_pq.unwrap_or(false) || offered);
                if handshake.name.is_none() {
                    handshake.name.clone_from(&hello.sni);
                }
                handshake
            }
            Event::TlsServerHello(hello) => {
                let endpoints = &hello.endpoints;
                let key = (
                    endpoints.iface,
                    SocketAddr::new(endpoints.dst, endpoints.dport),
                    SocketAddr::new(endpoints.src, endpoints.sport),
                );
                let handshake = self.handshakes.entry(key).or_default();
                handshake.selected = Some(hello.selected_group);
                handshake
            }
            Event::TlsIncomplete(incomplete) => {
                let endpoints = &incomplete.endpoints;
                let sender = SocketAddr::new(endpoints.src, endpoints.sport);
                let receiver = SocketAddr::new(endpoints.dst, endpoints.dport);
                let key = match incomplete.direction {
                    HelloDirection::ClientToServer => (endpoints.iface, sender, receiver),
                    HelloDirection::ServerToClient => (endpoints.iface, receiver, sender),
                };
                self.handshakes.entry(key).or_default()
            }
            _ => return,
        };
        handshake.seen(record.ts);
    }

    pub(crate) fn finish(
        self,
        rule: &str,
        attack: &[String],
        coverage: Coverage,
    ) -> Vec<(Option<Timestamp>, PqReadiness)> {
        let mut servers: BTreeMap<(IpAddr, u16), Vec<Handshake>> = BTreeMap::new();
        for ((_, _, server), handshake) in self.handshakes {
            servers
                .entry((server.ip(), server.port()))
                .or_default()
                .push(handshake);
        }

        servers
            .into_iter()
            .map(|((server, port), mut handshakes)| {
                // Map iteration order is not fixed; the report must be.
                handshakes.sort_by_key(|handshake| (handshake.first.is_none(), handshake.first));
                let mut connections = CategoryCounts::default();
                let mut names: Vec<String> = Vec::new();
                let mut names_truncated = false;
                let mut groups: Vec<Group> = Vec::new();
                let mut first: Option<Timestamp> = None;
                for handshake in &handshakes {
                    connections.add(handshake.category());
                    if let Some(name) = &handshake.name
                        && !names.contains(name)
                    {
                        if names.len() < MAX_REPORTED_NAMES {
                            names.push(name.clone());
                        } else {
                            names_truncated = true;
                        }
                    }
                    if let Some(Some(group)) = handshake.selected
                        && !groups.contains(&group)
                    {
                        groups.push(group);
                    }
                    if let Some(ts) = handshake.first {
                        first = Some(first.map_or(ts, |first| first.min(ts)));
                    }
                }
                groups.sort_by_key(|group| group.id);
                let category = PqCategory::ALL
                    .into_iter()
                    .find(|&category| connections.get(category) > 0)
                    .unwrap_or(PqCategory::Unknown);
                (
                    first,
                    PqReadiness {
                        rule: rule.to_owned(),
                        attack: attack.to_vec(),
                        attack_note: PQ_ATTACK_NOTE,
                        server,
                        port,
                        names,
                        names_truncated,
                        category,
                        selected_groups: groups,
                        incomplete: Incomplete::from_dropped(coverage.flow_packets_dropped),
                        connections,
                    },
                )
            })
            .collect()
    }
}
