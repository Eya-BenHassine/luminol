#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Measures the memory luminol allocates while reading hostile input. The allocator counts for
//! the whole process, so this binary holds a single test: no other test can run beside it and
//! add to the peak.

mod common;

use common::Conversation;
use luminol_parse::{Options, analyse};
use pcap_file::DataLink;
use peak_alloc::PeakAlloc;
use proptest::prelude::*;

#[global_allocator]
static ALLOCATOR: PeakAlloc = PeakAlloc;

/// Most memory one read of a small input may take at its peak. The largest legitimate buffers
/// are one pcapng block (320 KiB, refused above that) and, per TCP stream, one hello and its
/// out-of-order segments (16 KiB each). A length field trusted as an allocation size would
/// claim up to 4 GiB and go far past this.
const PEAK_LIMIT: usize = 1024 * 1024;

const PCAPNG_MAGIC: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];

/// A classic pcap file header, in either byte order, followed by arbitrary bytes for records.
fn arbitrary_pcap_records() -> impl Strategy<Value = Vec<u8>> {
    (any::<bool>(), prop::collection::vec(any::<u8>(), 0..2048)).prop_map(|(swap, body)| {
        let mut file = common::pcap(DataLink::ETHERNET, &[]);
        if swap {
            file[..4].reverse();
            for field in [4..6, 6..8, 8..12, 12..16, 16..20, 20..24] {
                file[field].reverse();
            }
        }
        file.extend(body);
        file
    })
}

/// Arbitrary bytes after the pcapng magic, read as blocks.
fn arbitrary_pcapng_blocks() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 0..2048).prop_map(|body| [&PCAPNG_MAGIC[..], &body].concat())
}

/// A classic pcap record header with an arbitrary captured length, the field that sizes the
/// record buffer, and too few bytes to fill it. Half the lengths fall around the 256 KiB cap.
fn claimed_record_length() -> impl Strategy<Value = Vec<u8>> {
    (
        prop_oneof![any::<u32>(), 200_000_u32..300_000],
        prop::collection::vec(any::<u8>(), 0..64),
    )
        .prop_map(|(length, body)| {
            let mut file = common::pcap(DataLink::ETHERNET, &[]);
            file.extend([0; 8]);
            file.extend(length.to_le_bytes());
            file.extend(length.to_le_bytes());
            file.extend(body);
            file
        })
}

/// A TCP connection whose streams open with a TLS handshake header carrying arbitrary record
/// and message lengths, the fields that size the hello buffer, then arbitrary bytes.
fn arbitrary_tls_streams() -> impl Strategy<Value = Vec<u8>> {
    (
        any::<u16>(),
        any::<[u8; 3]>(),
        prop::collection::vec(prop::collection::vec(any::<u8>(), 0..600), 0..8),
        prop::collection::vec(prop::collection::vec(any::<u8>(), 0..600), 0..8),
    )
        .prop_map(|(record_len, message_len, client, server)| {
            let [high, low] = record_len.to_be_bytes();
            let [a, b, c] = message_len;
            let mut conversation = Conversation::open(49200, 443);
            conversation.client(&[22, 3, 1, high, low, 1, a, b, c]);
            conversation.server(&[22, 3, 3, high, low, 2, a, b, c]);
            for index in 0..client.len().max(server.len()) {
                if let Some(payload) = client.get(index) {
                    conversation.client(payload);
                }
                if let Some(payload) = server.get(index) {
                    conversation.server(payload);
                }
            }
            common::pcap(DataLink::ETHERNET, &conversation.frames)
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn hostile_input_never_panics_and_allocates_within_the_limit(
        file in prop_oneof![
            prop::collection::vec(any::<u8>(), 0..2048),
            arbitrary_pcap_records(),
            arbitrary_pcapng_blocks(),
            claimed_record_length(),
            arbitrary_tls_streams(),
        ],
    ) {
        let before = ALLOCATOR.current_usage();
        ALLOCATOR.reset_peak_usage();

        let _ = analyse(file.as_slice(), &Options::default(), |_| {});

        let peak = ALLOCATOR.peak_usage().saturating_sub(before);
        prop_assert!(peak <= PEAK_LIMIT, "peak {peak} bytes for a {}-byte input", file.len());
    }
}
