//! Names of the TLS key exchange groups.

use serde::Serialize;

/// What kind of key exchange a group performs, as far as post-quantum readiness goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GroupKind {
    /// Elliptic-curve or finite-field Diffie-Hellman only.
    Classical,
    /// A classical exchange combined with ML-KEM, as standardised.
    PqHybrid,
    /// A classical exchange combined with a pre-standard Kyber draft. The registry marks these
    /// obsolete.
    PqHybridDraft,
    /// ML-KEM alone.
    PqOnly,
}

/// A TLS supported group as seen on the wire, with its registry name when it has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct Group {
    pub id: u16,
    pub name: Option<&'static str>,
}

impl Group {
    #[must_use]
    pub fn from_id(id: u16) -> Self {
        Self {
            id,
            name: lookup(id).map(|(name, _)| name),
        }
    }

    /// `None` for a codepoint the table does not hold, which includes the GREASE values.
    #[must_use]
    pub fn kind(self) -> Option<GroupKind> {
        lookup(self.id).map(|(_, kind)| kind)
    }
}

fn lookup(id: u16) -> Option<(&'static str, GroupKind)> {
    GROUPS
        .binary_search_by_key(&id, |(id, _, _)| *id)
        .ok()
        .and_then(|index| GROUPS.get(index))
        .map(|(_, name, kind)| (*name, *kind))
}

// Source: IANA "TLS Supported Groups" registry,
// https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8
// (machine-readable: .../tls-parameters/tls-parameters-8.csv), registry last updated
// 2026-11-05, retrieved 2026-12-13.
//
// Every row with a single value and a name is listed, in registry order. Rows the registry
// marks "Unassigned" or "Reserved" (the GREASE values among them) and the private-use ranges
// are left out, so those codepoints get no name. The two Kyber draft groups are named without
// the registry's "(OBSOLETE)" suffix.
//
// The names and codepoints come from the registry. The third column does not: it is luminol's
// reading of the registry's Comment column ("FIPS 203 version of ML-KEM", "Combining ... with
// ML-KEM", "Pre-standards version of Kyber768").
const GROUPS: &[(u16, &str, GroupKind)] = &[
    (1, "sect163k1", GroupKind::Classical),
    (2, "sect163r1", GroupKind::Classical),
    (3, "sect163r2", GroupKind::Classical),
    (4, "sect193r1", GroupKind::Classical),
    (5, "sect193r2", GroupKind::Classical),
    (6, "sect233k1", GroupKind::Classical),
    (7, "sect233r1", GroupKind::Classical),
    (8, "sect239k1", GroupKind::Classical),
    (9, "sect283k1", GroupKind::Classical),
    (10, "sect283r1", GroupKind::Classical),
    (11, "sect409k1", GroupKind::Classical),
    (12, "sect409r1", GroupKind::Classical),
    (13, "sect571k1", GroupKind::Classical),
    (14, "sect571r1", GroupKind::Classical),
    (15, "secp160k1", GroupKind::Classical),
    (16, "secp160r1", GroupKind::Classical),
    (17, "secp160r2", GroupKind::Classical),
    (18, "secp192k1", GroupKind::Classical),
    (19, "secp192r1", GroupKind::Classical),
    (20, "secp224k1", GroupKind::Classical),
    (21, "secp224r1", GroupKind::Classical),
    (22, "secp256k1", GroupKind::Classical),
    (23, "secp256r1", GroupKind::Classical),
    (24, "secp384r1", GroupKind::Classical),
    (25, "secp521r1", GroupKind::Classical),
    (26, "brainpoolP256r1", GroupKind::Classical),
    (27, "brainpoolP384r1", GroupKind::Classical),
    (28, "brainpoolP512r1", GroupKind::Classical),
    (29, "x25519", GroupKind::Classical),
    (30, "x448", GroupKind::Classical),
    (31, "brainpoolP256r1tls13", GroupKind::Classical),
    (32, "brainpoolP384r1tls13", GroupKind::Classical),
    (33, "brainpoolP512r1tls13", GroupKind::Classical),
    (34, "GC256A", GroupKind::Classical),
    (35, "GC256B", GroupKind::Classical),
    (36, "GC256C", GroupKind::Classical),
    (37, "GC256D", GroupKind::Classical),
    (38, "GC512A", GroupKind::Classical),
    (39, "GC512B", GroupKind::Classical),
    (40, "GC512C", GroupKind::Classical),
    (41, "curveSM2", GroupKind::Classical),
    (42, "bign-curve256v1", GroupKind::Classical),
    (43, "bign-curve384v1", GroupKind::Classical),
    (44, "bign-curve512v1", GroupKind::Classical),
    (256, "ffdhe2048", GroupKind::Classical),
    (257, "ffdhe3072", GroupKind::Classical),
    (258, "ffdhe4096", GroupKind::Classical),
    (259, "ffdhe6144", GroupKind::Classical),
    (260, "ffdhe8192", GroupKind::Classical),
    (512, "MLKEM512", GroupKind::PqOnly),
    (513, "MLKEM768", GroupKind::PqOnly),
    (514, "MLKEM1024", GroupKind::PqOnly),
    (4585, "SecP256r1MLKEM512", GroupKind::PqHybrid),
    (4586, "MLKEM512X25519", GroupKind::PqHybrid),
    (4587, "SecP256r1MLKEM768", GroupKind::PqHybrid),
    (4588, "X25519MLKEM768", GroupKind::PqHybrid),
    (4589, "SecP384r1MLKEM1024", GroupKind::PqHybrid),
    (4590, "curveSM2MLKEM768", GroupKind::PqHybrid),
    (4591, "MLKEM1024X448", GroupKind::PqHybrid),
    (25497, "X25519Kyber768Draft00", GroupKind::PqHybridDraft),
    (25498, "SecP256r1Kyber768Draft00", GroupKind::PqHybridDraft),
    (
        65281,
        "arbitrary_explicit_prime_curves",
        GroupKind::Classical,
    ),
    (
        65282,
        "arbitrary_explicit_char2_curves",
        GroupKind::Classical,
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted_so_that_lookup_can_bisect() {
        assert!(GROUPS.windows(2).all(|pair| pair[0].0 < pair[1].0));
    }

    #[test]
    fn names_the_groups_the_readiness_report_depends_on() {
        let named = |id| (Group::from_id(id).name, Group::from_id(id).kind());

        assert_eq!(named(29), (Some("x25519"), Some(GroupKind::Classical)));
        assert_eq!(named(23), (Some("secp256r1"), Some(GroupKind::Classical)));
        assert_eq!(
            named(4588),
            (Some("X25519MLKEM768"), Some(GroupKind::PqHybrid))
        );
        assert_eq!(named(513), (Some("MLKEM768"), Some(GroupKind::PqOnly)));
        assert_eq!(
            named(25497),
            (
                Some("X25519Kyber768Draft00"),
                Some(GroupKind::PqHybridDraft)
            )
        );
    }

    #[test]
    fn leaves_unknown_and_grease_codepoints_unnamed() {
        for id in [0, 45, 2570, 25499, 65000] {
            assert_eq!(Group::from_id(id), Group { id, name: None });
            assert_eq!(Group::from_id(id).kind(), None);
        }
    }
}
