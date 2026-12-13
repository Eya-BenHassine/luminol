//! The post-quantum readiness report: which key exchange each TLS server chose.

use std::net::IpAddr;

use serde::Serialize;

use crate::alert::Incomplete;
use crate::groups::Group;

/// Why "harvest now, decrypt later" relates to this report. The report detects nothing: it
/// describes the key exchange a server negotiates.
pub const PQ_ATTACK_NOTE: &str = "related threat, not a detection";

/// Readiness of one TLS server, an address and port, over every handshake with it in the
/// capture. One line per server is written after the alerts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PqReadiness {
    /// The `id` of the rule file.
    pub rule: String,
    /// ATT&CK techniques from the rule's tags, with [`PQ_ATTACK_NOTE`] to say how they relate.
    pub attack: Vec<String>,
    pub attack_note: &'static str,
    pub server: IpAddr,
    pub port: u16,
    /// Server names the clients asked for, escaped, in order, without repeats. Attacker-chosen
    /// text, like every name.
    pub names: Vec<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub names_truncated: bool,
    pub category: PqCategory,
    /// Groups the server selected, ordered by codepoint, without repeats.
    pub selected_groups: Vec<Group>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incomplete: Option<Incomplete>,
    /// Handshakes with the server, by the category each one falls in.
    pub connections: CategoryCounts,
}

/// What one handshake, or a server over all its handshakes, shows. Listed from the strongest
/// evidence of readiness to the weakest; a server takes the first category any of its
/// handshakes falls in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PqCategory {
    /// The server selected a hybrid group, such as X25519MLKEM768.
    PqHybrid,
    /// The server selected an ML-KEM group on its own.
    PqOnly,
    /// The server selected a group from before ML-KEM was standardised, such as
    /// X25519Kyber768Draft00.
    PqHybridDraft,
    /// The client offered a post-quantum group and the server chose a classical one.
    ClassicalServerDeclined,
    /// The client offered no post-quantum group, so the server's readiness is not known.
    ClassicalClientNoPq,
    /// No group choice can be read: no ServerHello was seen, the ClientHello was not seen
    /// either, or the server chose a codepoint the registry does not name.
    Unknown,
}

impl PqCategory {
    pub const ALL: [Self; 6] = [
        Self::PqHybrid,
        Self::PqOnly,
        Self::PqHybridDraft,
        Self::ClassicalServerDeclined,
        Self::ClassicalClientNoPq,
        Self::Unknown,
    ];

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PqHybrid => "pq_hybrid",
            Self::PqOnly => "pq_only",
            Self::PqHybridDraft => "pq_hybrid_draft",
            Self::ClassicalServerDeclined => "classical_server_declined",
            Self::ClassicalClientNoPq => "classical_client_no_pq",
            Self::Unknown => "unknown",
        }
    }
}

/// Handshakes by category. Categories with none are left out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct CategoryCounts {
    #[serde(skip_serializing_if = "is_zero")]
    pub pq_hybrid: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub pq_only: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub pq_hybrid_draft: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub classical_server_declined: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub classical_client_no_pq: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub unknown: u64,
}

impl CategoryCounts {
    pub fn add(&mut self, category: PqCategory) {
        *self.get_mut(category) += 1;
    }

    #[must_use]
    pub fn get(&self, category: PqCategory) -> u64 {
        match category {
            PqCategory::PqHybrid => self.pq_hybrid,
            PqCategory::PqOnly => self.pq_only,
            PqCategory::PqHybridDraft => self.pq_hybrid_draft,
            PqCategory::ClassicalServerDeclined => self.classical_server_declined,
            PqCategory::ClassicalClientNoPq => self.classical_client_no_pq,
            PqCategory::Unknown => self.unknown,
        }
    }

    fn get_mut(&mut self, category: PqCategory) -> &mut u64 {
        match category {
            PqCategory::PqHybrid => &mut self.pq_hybrid,
            PqCategory::PqOnly => &mut self.pq_only,
            PqCategory::PqHybridDraft => &mut self.pq_hybrid_draft,
            PqCategory::ClassicalServerDeclined => &mut self.classical_server_declined,
            PqCategory::ClassicalClientNoPq => &mut self.classical_client_no_pq,
            PqCategory::Unknown => &mut self.unknown,
        }
    }
}

// Serde hands the field over by reference.
#[expect(clippy::trivially_copy_pass_by_ref)]
fn is_zero(value: &u64) -> bool {
    *value == 0
}

#[expect(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}
