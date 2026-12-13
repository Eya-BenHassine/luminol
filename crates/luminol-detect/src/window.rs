//! Sliding windows over capture time.

use std::collections::HashMap;
use std::hash::Hash;
use std::time::Duration;

use luminol_core::Timestamp;

/// The window, among all that start at an event, holding the most distinct values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Busiest {
    pub distinct: usize,
    /// Indexes of the first and last events in the window, and their times.
    pub first: usize,
    pub last: usize,
    pub start: Timestamp,
    pub end: Timestamp,
}

/// Slides a window of length `span` over `events`, which must be sorted by time, and returns
/// the first window holding the most distinct values. Two events are in one window when the
/// later one comes less than `span` after the earlier.
pub(crate) fn busiest<T: Eq + Hash + Copy>(
    events: &[(Timestamp, T)],
    span: Duration,
) -> Option<Busiest> {
    let mut counts: HashMap<T, usize> = HashMap::new();
    let mut best: Option<Busiest> = None;
    let mut first = 0;
    for (last, &(time, value)) in events.iter().enumerate() {
        *counts.entry(value).or_insert(0) += 1;
        while let Some(&(start, old)) = events.get(first) {
            if time.since_epoch().saturating_sub(start.since_epoch()) < span {
                break;
            }
            if let Some(count) = counts.get_mut(&old) {
                *count -= 1;
                if *count == 0 {
                    counts.remove(&old);
                }
            }
            first += 1;
        }
        if best.is_none_or(|best| counts.len() > best.distinct)
            && let Some(&(start, _)) = events.get(first)
        {
            best = Some(Busiest {
                distinct: counts.len(),
                first,
                last,
                start,
                end: time,
            });
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(millis: u64, value: u32) -> (Timestamp, u32) {
        (
            Timestamp::from_unix(Duration::from_millis(millis)).unwrap(),
            value,
        )
    }

    const MINUTE: Duration = Duration::from_secs(60);

    #[test]
    fn counts_distinct_values_only() {
        let events = [at(0, 1), at(10, 1), at(20, 2)];
        let best = busiest(&events, MINUTE).unwrap();
        assert_eq!((best.distinct, best.first, best.last), (2, 0, 2));
        assert_eq!((best.start, best.end), (events[0].0, events[2].0));
    }

    #[test]
    fn events_a_full_window_apart_are_not_in_one_window() {
        let events = [at(0, 1), at(60_000, 2)];
        assert_eq!(busiest(&events, MINUTE).unwrap().distinct, 1);

        let events = [at(0, 1), at(59_999, 2)];
        assert_eq!(busiest(&events, MINUTE).unwrap().distinct, 2);
    }

    #[test]
    fn finds_the_busiest_window_anywhere_in_the_capture() {
        let events = [
            at(0, 1),
            at(100_000, 2),
            at(100_001, 3),
            at(100_002, 4),
            at(200_000, 5),
        ];
        let best = busiest(&events, MINUTE).unwrap();
        assert_eq!((best.distinct, best.first, best.last), (3, 1, 3));
    }

    #[test]
    fn a_value_seen_again_after_leaving_the_window_counts_again() {
        let events = [at(0, 1), at(70_000, 1), at(70_001, 2)];
        assert_eq!(busiest(&events, MINUTE).unwrap().distinct, 2);
    }

    #[test]
    fn no_events_give_no_window() {
        assert_eq!(busiest::<u32>(&[], MINUTE), None);
    }
}
