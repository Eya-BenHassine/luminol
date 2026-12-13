//! Reads DNS messages (RFC 1035) far enough to report their questions and answers.
//!
//! Every byte here is chosen by whoever sent the packet, so each loop is bounded: by the length
//! of the message, by a number of entries, or by a number of compression jumps.

use std::net::{Ipv4Addr, Ipv6Addr};

use luminol_core::{
    Dns, DnsAnswer, DnsQuestion, Endpoints, MAX_NAME_BYTES, Untrusted, dns_type_name, push_escaped,
};

/// Questions reported per message. Real queries carry one.
pub const MAX_DNS_QUESTIONS: usize = 4;

/// Answers reported per message.
pub const MAX_DNS_ANSWERS: usize = 32;

/// Compression pointers followed while reading one name. Names found in real traffic need a
/// handful; a message that needs more is counted as unparsed.
const MAX_JUMPS: usize = 32;

const HEADER_LEN: usize = 12;
const CLASS_IN: u16 = 1;

const TYPE_A: u16 = 1;
const TYPE_NS: u16 = 2;
const TYPE_CNAME: u16 = 5;
const TYPE_PTR: u16 = 12;
const TYPE_AAAA: u16 = 28;

/// Parses a DNS message.
///
/// Returns `None` when the header or the question section does not parse. The answer section
/// is read as far as it goes: a capture with a short snapshot length cuts answers off, and the
/// questions before them are still worth reporting. The header's `ancount` then exceeds the
/// number of answers returned. The authority and additional sections are not read.
pub(crate) fn parse(endpoints: Endpoints, message: &[u8]) -> Option<Dns> {
    let id = u16_at(message, 0)?;
    let flags = u16_at(message, 2)?;
    let qdcount = u16_at(message, 4)?;
    let ancount = u16_at(message, 6)?;
    // The header also holds two counts that are not used; it must still be whole.
    message.get(..HEADER_LEN)?;

    let mut position = HEADER_LEN;
    let mut questions = Vec::new();
    for index in 0..usize::from(qdcount) {
        // Questions past the limit are stepped over, to find where the answers start. Each
        // takes at least five bytes, so the message length bounds this loop.
        if index < MAX_DNS_QUESTIONS {
            let (name, after) = read_name(message, position)?;
            questions.push(DnsQuestion {
                name: name.text,
                truncated: name.truncated,
                qtype: dns_type_name(u16_at(message, after)?),
            });
            position = after;
        } else {
            position = skip_name(message, position)?;
        }
        // Type and class.
        message.get(position..position.checked_add(4)?)?;
        position += 4;
    }

    let mut answers = Vec::new();
    for _ in 0..usize::from(ancount).min(MAX_DNS_ANSWERS) {
        let Some((answer, after)) = read_answer(message, position) else {
            break;
        };
        answers.push(answer);
        position = after;
    }

    Some(Dns {
        endpoints,
        id,
        response: flags & 0x8000 != 0,
        opcode: ((flags >> 11) & 0x0f) as u8,
        rcode: (flags & 0x0f) as u8,
        qdcount,
        ancount,
        questions,
        answers,
    })
}

fn read_answer(message: &[u8], start: usize) -> Option<(DnsAnswer, usize)> {
    let (name, fixed) = read_name(message, start)?;
    let rtype = u16_at(message, fixed)?;
    let class = u16_at(message, fixed.checked_add(2)?)?;
    let ttl = u32_at(message, fixed.checked_add(4)?)?;
    let rdlength = usize::from(u16_at(message, fixed.checked_add(8)?)?);
    let rdata_start = fixed.checked_add(10)?;
    let after = rdata_start.checked_add(rdlength)?;
    let rdata = message.get(rdata_start..after)?;

    let data = match (class, rtype) {
        (CLASS_IN, TYPE_A) => <[u8; 4]>::try_from(rdata).ok().map(|octets| Untrusted {
            text: Ipv4Addr::from(octets).to_string(),
            truncated: false,
        }),
        (CLASS_IN, TYPE_AAAA) => <[u8; 16]>::try_from(rdata).ok().map(|octets| Untrusted {
            text: Ipv6Addr::from(octets).to_string(),
            truncated: false,
        }),
        // The name may be compressed against the rest of the message, so it is read in place.
        (_, TYPE_NS | TYPE_CNAME | TYPE_PTR) => {
            read_name(message, rdata_start).map(|(name, _)| name)
        }
        _ => None,
    };
    let (data, data_truncated) = match data {
        Some(data) => (Some(data.text), data.truncated),
        None => (None, false),
    };

    Some((
        DnsAnswer {
            name: name.text,
            truncated: name.truncated,
            rtype: dns_type_name(rtype),
            ttl,
            data,
            data_truncated,
        },
        after,
    ))
}

/// Reads the name that starts at `start`, following compression pointers, and returns it with
/// the offset of the first byte after it.
///
/// Labels are joined with dots and a dot inside a label is escaped, so a dot in the text is
/// always a label boundary. The root is a single dot. A name of more than [`MAX_NAME_BYTES`]
/// bytes is cut there and flagged; no valid name is that long.
fn read_name(message: &[u8], start: usize) -> Option<(Untrusted, usize)> {
    let mut text = String::new();
    let mut kept = 0;
    let mut truncated = false;

    let mut position = start;
    // Where the labels being read began. A pointer must lead to before that point: a name can
    // only be compressed against an earlier one, and the rule makes a pointer loop impossible.
    let mut run_start = start;
    let mut jumps = 0;
    // Set at the first pointer or at the root label, whichever ends the name where it started.
    let mut after = None;

    loop {
        let length = *message.get(position)?;
        match length {
            0 => {
                after.get_or_insert(position.checked_add(1)?);
                break;
            }
            1..=63 => {
                let label_start = position.checked_add(1)?;
                let label_end = label_start.checked_add(usize::from(length))?;
                let label = message.get(label_start..label_end)?;
                if !truncated {
                    let separator: &[u8] = if text.is_empty() { b"" } else { b"." };
                    for (index, &byte) in separator.iter().chain(label).enumerate() {
                        if kept == MAX_NAME_BYTES {
                            truncated = true;
                            break;
                        }
                        if index < separator.len() {
                            text.push('.');
                        } else {
                            push_escaped(&mut text, byte, b".");
                        }
                        kept += 1;
                    }
                }
                position = label_end;
            }
            // The two top bits set: a pointer.
            192..=255 => {
                let low = *message.get(position.checked_add(1)?)?;
                let target = usize::from(length & 0x3f) << 8 | usize::from(low);
                after.get_or_insert(position.checked_add(2)?);
                jumps += 1;
                if target >= run_start || jumps > MAX_JUMPS {
                    return None;
                }
                position = target;
                run_start = target;
            }
            // 0b01 and 0b10 are label types that were never standardised for use.
            _ => return None,
        }
        // Once the text is full, only the end of the name in place is still needed.
        if truncated && after.is_some() {
            break;
        }
    }

    if text.is_empty() {
        text.push('.');
    }
    Some((Untrusted { text, truncated }, after?))
}

/// Returns the offset of the first byte after the name that starts at `start`, without reading
/// the name.
fn skip_name(message: &[u8], start: usize) -> Option<usize> {
    let mut position = start;
    loop {
        let length = *message.get(position)?;
        match length {
            0 => return position.checked_add(1),
            1..=63 => position = position.checked_add(1 + usize::from(length))?,
            192..=255 => return position.checked_add(2),
            _ => return None,
        }
    }
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let pair = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes(pair.try_into().ok()?))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let word = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_be_bytes(word.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use proptest::prelude::*;

    use super::*;

    fn endpoints() -> Endpoints {
        Endpoints {
            iface: 0,
            src: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            sport: 53124,
            dst: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)),
            dport: 53,
        }
    }

    fn header(flags: u16, qdcount: u16, ancount: u16) -> Vec<u8> {
        let mut out = vec![0x1a, 0x2b];
        out.extend(flags.to_be_bytes());
        out.extend(qdcount.to_be_bytes());
        out.extend(ancount.to_be_bytes());
        out.extend([0; 4]);
        out
    }

    fn name(labels: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for label in labels {
            out.push(u8::try_from(label.len()).unwrap());
            out.extend(*label);
        }
        out.push(0);
        out
    }

    fn question(labels: &[&[u8]], qtype: u16) -> Vec<u8> {
        let mut out = name(labels);
        out.extend(qtype.to_be_bytes());
        out.extend(CLASS_IN.to_be_bytes());
        out
    }

    fn answer(owner: &[u8], rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
        let mut out = owner.to_vec();
        out.extend(rtype.to_be_bytes());
        out.extend(CLASS_IN.to_be_bytes());
        out.extend(ttl.to_be_bytes());
        out.extend(u16::try_from(rdata.len()).unwrap().to_be_bytes());
        out.extend(rdata);
        out
    }

    /// A pointer to the name of the first question.
    const TO_QUESTION: [u8; 2] = [0xc0, 0x0c];

    fn parsed(message: &[u8]) -> Dns {
        parse(endpoints(), message).unwrap()
    }

    #[test]
    fn reads_a_query() {
        let message = [header(0x0100, 1, 0), question(&[b"example", b"com"], 28)].concat();

        let dns = parsed(&message);

        assert_eq!(
            (dns.id, dns.response, dns.opcode, dns.rcode),
            (0x1a2b, false, 0, 0)
        );
        assert_eq!((dns.qdcount, dns.ancount), (1, 0));
        assert_eq!(
            dns.questions,
            [DnsQuestion {
                name: "example.com".to_owned(),
                truncated: false,
                qtype: "AAAA".to_owned(),
            }]
        );
        assert!(dns.answers.is_empty());
    }

    #[test]
    fn reads_answers_with_compressed_names() {
        // www.example.com CNAME host.example.com, then host.example.com A and AAAA.
        let cname_rdata = [&[4][..], b"host", &[0xc0, 0x10]].concat(); // "example.com" at 16
        let host = [0xc0, 0x2d]; // the CNAME target, at 12 + 21 + 12
        let message = [
            header(0x8183, 1, 4),
            question(&[b"www", b"example", b"com"], 1),
            answer(&TO_QUESTION, TYPE_CNAME, 300, &cname_rdata),
            answer(&host, TYPE_A, 60, &[192, 0, 2, 80]),
            answer(
                &host,
                TYPE_AAAA,
                60,
                &[
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80,
                ],
            ),
            answer(&host, 16, 5, b"\x05hello"),
        ]
        .concat();

        let dns = parsed(&message);

        assert!(dns.response);
        assert_eq!(dns.rcode, 3);
        let seen: Vec<_> = dns
            .answers
            .iter()
            .map(|answer| {
                (
                    answer.name.as_str(),
                    answer.rtype.as_str(),
                    answer.ttl,
                    answer.data.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                ("www.example.com", "CNAME", 300, Some("host.example.com")),
                ("host.example.com", "A", 60, Some("192.0.2.80")),
                ("host.example.com", "AAAA", 60, Some("2001:db8::80")),
                ("host.example.com", "TXT", 5, None),
            ]
        );
    }

    #[test]
    fn an_address_record_of_the_wrong_size_has_no_data() {
        let message = [
            header(0x8180, 1, 1),
            question(&[b"example", b"com"], 1),
            answer(&TO_QUESTION, TYPE_A, 60, &[192, 0, 2]),
        ]
        .concat();

        assert_eq!(parsed(&message).answers[0].data, None);
    }

    #[test]
    fn the_root_name_is_a_single_dot() {
        let message = [header(0x0100, 1, 0), question(&[], 2)].concat();

        assert_eq!(parsed(&message).questions[0].name, ".");
    }

    #[test]
    fn escapes_hostile_label_bytes_and_dots_inside_labels() {
        let message = [
            header(0x0100, 1, 0),
            question(&[b"a.b", b"x\ny\\", b"caf\xc3\xa9"], 1),
        ]
        .concat();

        assert_eq!(
            parsed(&message).questions[0].name,
            "a\\x2Eb.x\\x0Ay\\x5C.caf\\xC3\\xA9"
        );
    }

    #[test]
    fn a_name_longer_than_the_cap_is_cut_and_flagged() {
        // Five labels of 63 bytes: 319 bytes with their dots, which no valid name reaches.
        let label = [b'a'; 63];
        let message = [
            header(0x0100, 1, 0),
            question(&[&label, &label, &label, &label, &label], 1),
        ]
        .concat();

        let dns = parsed(&message);

        let question = &dns.questions[0];
        assert!(question.truncated);
        assert_eq!(question.name.len(), MAX_NAME_BYTES);
        assert!(question.name.ends_with(&"a".repeat(63)));
        // The type after the name is still found.
        assert_eq!(question.qtype, "A");
    }

    #[test]
    fn a_long_name_built_from_pointers_is_cut_and_flagged() {
        // Each answer's data is a 63-byte label followed by a pointer to the previous one, so
        // the last name is far longer than any single stretch of the message.
        let label = [b'b'; 63];
        let mut message = [header(0x8180, 1, 6), question(&[b"example", b"com"], 1)].concat();
        let mut previous = 12;
        for _ in 0..6 {
            let pointer = 0xc000 | u16::try_from(previous).unwrap();
            let rdata = [&[63][..], &label, &pointer.to_be_bytes()].concat();
            previous = message.len() + 12;
            message.extend(answer(&TO_QUESTION, TYPE_CNAME, 1, &rdata));
        }

        let dns = parsed(&message);

        assert_eq!(dns.answers.len(), 6);
        let last = &dns.answers[5];
        assert!(last.data_truncated);
        assert_eq!(last.data.as_ref().unwrap().len(), MAX_NAME_BYTES);
        assert!(!dns.answers[0].data_truncated);
    }

    #[test]
    fn rejects_a_pointer_that_does_not_lead_backwards() {
        for target in [[0xc0, 0x0c], [0xc0, 0x0e], [0xc0, 0xff]] {
            let message = [&header(0x0100, 1, 0)[..], &target, &[0, 1, 0, 1], &[0; 8]].concat();
            assert_eq!(parse(endpoints(), &message), None, "{target:?}");
        }
    }

    #[test]
    fn rejects_a_pointer_loop() {
        // The name at 12 is "a" then a pointer to 12: it would never end.
        let message = [
            &header(0x0100, 1, 0)[..],
            &[1, b'a', 0xc0, 0x0c, 0, 1, 0, 1],
        ]
        .concat();

        assert_eq!(parse(endpoints(), &message), None);
    }

    #[test]
    fn rejects_a_chain_of_more_pointers_than_the_limit() {
        // Pointer after pointer, each leading two bytes back, down to a root label.
        let mut message = header(0x0100, 1, 0);
        message.push(0);
        let chain_start = message.len();
        for index in 0..=MAX_JUMPS {
            let target = if index == 0 {
                12
            } else {
                chain_start + 2 * (index - 1)
            };
            message.extend((0xc000 | u16::try_from(target).unwrap()).to_be_bytes());
        }
        let last = message.len() - 2;

        assert!(read_name(&message, last - 2).is_some());
        assert_eq!(read_name(&message, last), None);
    }

    #[test]
    fn rejects_reserved_label_types() {
        for length in [0x40, 0x80, 0xbf] {
            let message = [&header(0x0100, 1, 0)[..], &[length, 0, 0, 1, 0, 1]].concat();
            assert_eq!(parse(endpoints(), &message), None, "{length:#x}");
        }
    }

    #[test]
    fn rejects_a_cut_header_or_question() {
        let message = [header(0x0100, 1, 0), question(&[b"example", b"com"], 1)].concat();

        for length in 0..message.len() {
            assert_eq!(parse(endpoints(), &message[..length]), None, "{length}");
        }
        assert!(parse(endpoints(), &message).is_some());
    }

    #[test]
    fn keeps_the_answers_that_came_before_a_cut() {
        let message = [
            header(0x8180, 1, 2),
            question(&[b"example", b"com"], 1),
            answer(&TO_QUESTION, TYPE_A, 60, &[192, 0, 2, 80]),
            answer(&TO_QUESTION, TYPE_A, 60, &[192, 0, 2, 81]),
        ]
        .concat();

        let dns = parsed(&message[..message.len() - 1]);

        assert_eq!(dns.ancount, 2);
        assert_eq!(dns.answers.len(), 1);
        assert_eq!(dns.answers[0].data.as_deref(), Some("192.0.2.80"));
    }

    #[test]
    fn reports_no_more_entries_than_the_limits() {
        let questions = u16::try_from(MAX_DNS_QUESTIONS + 2).unwrap();
        let answers = u16::try_from(MAX_DNS_ANSWERS + 3).unwrap();
        let mut message = header(0x8180, questions, answers);
        for _ in 0..questions {
            message.extend(question(&[b"example", b"com"], 1));
        }
        for _ in 0..answers {
            message.extend(answer(&TO_QUESTION, TYPE_A, 60, &[192, 0, 2, 80]));
        }

        let dns = parsed(&message);

        assert_eq!((dns.qdcount, dns.ancount), (questions, answers));
        assert_eq!(dns.questions.len(), MAX_DNS_QUESTIONS);
        assert_eq!(dns.answers.len(), MAX_DNS_ANSWERS);
        // The answers were found behind the questions that were stepped over.
        assert_eq!(dns.answers[0].name, "example.com");
    }

    fn printable(text: &str) -> bool {
        text.bytes().all(|byte| matches!(byte, b' '..=b'~'))
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic_and_give_bounded_printable_output(
            message in prop::collection::vec(any::<u8>(), 0..600),
        ) {
            if let Some(dns) = parse(endpoints(), &message) {
                prop_assert!(dns.questions.len() <= MAX_DNS_QUESTIONS);
                prop_assert!(dns.answers.len() <= MAX_DNS_ANSWERS);
                // One source byte becomes at most four characters.
                let longest = 4 * MAX_NAME_BYTES;
                for question in &dns.questions {
                    prop_assert!(printable(&question.name) && question.name.len() <= longest);
                }
                for answer in &dns.answers {
                    prop_assert!(printable(&answer.name) && answer.name.len() <= longest);
                    if let Some(data) = &answer.data {
                        prop_assert!(printable(data) && data.len() <= longest);
                    }
                }
            }
        }

        // Random bytes rarely get past the question section, so this starts from a valid
        // response and damages it.
        #[test]
        fn a_damaged_response_never_panics(
            flips in prop::collection::vec((0usize..200, any::<u8>()), 0..6),
            length in 0usize..200,
        ) {
            let cname = [&[4][..], b"host", &[0xc0, 0x0c]].concat();
            let mut message = [
                header(0x8180, 1, 3),
                question(&[b"example", b"com"], 1),
                answer(&TO_QUESTION, TYPE_CNAME, 300, &cname),
                answer(&[0xc0, 0x29], TYPE_A, 60, &[192, 0, 2, 80]),
                answer(&[0xc0, 0x29], TYPE_PTR, 60, &[0xc0, 0x0c]),
            ]
            .concat();
            for (index, value) in flips {
                if let Some(byte) = message.get_mut(index) {
                    *byte = value;
                }
            }
            message.truncate(length);

            let _ = parse(endpoints(), &message);
        }
    }
}
