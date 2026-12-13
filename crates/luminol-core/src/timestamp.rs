use std::fmt;
use std::time::Duration;

use serde::{Serialize, Serializer};
use time::OffsetDateTime;

/// Last second of the year 9999, the largest year RFC 3339 can express.
const MAX_SECS: u64 = 253_402_300_799;

/// A capture timestamp: time since the Unix epoch, in UTC, to the nanosecond.
///
/// It is written as an RFC 3339 string with nine fractional digits rather than as a number,
/// because nanoseconds since the epoch do not fit the 53 bits a JSON number keeps in most
/// readers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(Duration);

impl Timestamp {
    /// Returns `None` for a time after the year 9999, which RFC 3339 cannot express. Capture
    /// files can hold such values; they are treated as having no timestamp.
    #[must_use]
    pub fn from_unix(since_epoch: Duration) -> Option<Self> {
        (since_epoch.as_secs() <= MAX_SECS).then_some(Self(since_epoch))
    }

    #[must_use]
    pub fn since_epoch(self) -> Duration {
        self.0
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let seconds = i64::try_from(self.0.as_secs()).map_err(|_| fmt::Error)?;
        let date_time = OffsetDateTime::from_unix_timestamp(seconds).map_err(|_| fmt::Error)?;
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:09}Z",
            date_time.year(),
            u8::from(date_time.month()),
            date_time.day(),
            date_time.hour(),
            date_time.minute(),
            date_time.second(),
            self.0.subsec_nanos()
        )
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(secs: u64, nanos: u32) -> String {
        Timestamp::from_unix(Duration::new(secs, nanos))
            .unwrap()
            .to_string()
    }

    #[test]
    fn formats_as_rfc_3339_with_nine_fractional_digits() {
        assert_eq!(text(0, 0), "1970-01-01T00:00:00.000000000Z");
        assert_eq!(text(1_700_000_000, 7), "2023-11-14T22:13:20.000000007Z");
        // A leap day, and the last instant RFC 3339 can express.
        assert_eq!(text(1_709_164_800, 0), "2024-02-29T00:00:00.000000000Z");
        assert_eq!(
            text(MAX_SECS, 999_999_999),
            "9999-12-31T23:59:59.999999999Z"
        );
    }

    #[test]
    fn rejects_times_past_the_year_9999() {
        assert_eq!(
            Timestamp::from_unix(Duration::from_secs(MAX_SECS + 1)),
            None
        );
        assert_eq!(Timestamp::from_unix(Duration::MAX), None);
    }

    #[test]
    fn orders_by_time() {
        let earlier = Timestamp::from_unix(Duration::new(5, 1)).unwrap();
        let later = Timestamp::from_unix(Duration::new(5, 2)).unwrap();
        assert!(earlier < later);
    }
}
