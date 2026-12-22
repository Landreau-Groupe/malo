use std::time::{SystemTime, UNIX_EPOCH};

/// Returns seconds since Unix epoch, or `None` if the system clock precedes 1970-01-01.
#[must_use]
pub fn now_epoch_secs_checked() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

#[must_use]
pub fn now_epoch_secs() -> u64 {
    now_epoch_secs_checked().unwrap_or(0)
}

#[must_use]
pub fn now_rfc3339() -> String {
    format_epoch_rfc3339(now_epoch_secs())
}

/// Pure-std UTC RFC 3339 formatter using Howard Hinnant's civil-from-days algorithm.
#[must_use]
pub fn format_epoch_rfc3339(epoch_secs: u64) -> String {
    let days = i64::try_from(epoch_secs / 86_400).unwrap_or(0);
    let secs_of_day = epoch_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // `days` is non-negative (`u64`), so `z >= 719_468` always holds.
    let z = days.saturating_add(719_468);
    let era = z / 146_097;
    let doe = u64::try_from(z.saturating_sub(era.saturating_mul(146_097))).unwrap_or(0);
    let yoe = (doe
        .saturating_sub(doe / 1_460)
        .saturating_add(doe / 36_524)
        .saturating_sub(doe / 146_096))
        / 365;
    let y = i64::try_from(yoe)
        .unwrap_or(0)
        .saturating_add(era.saturating_mul(400));
    let doy = doe.saturating_sub(
        365_u64
            .saturating_mul(yoe)
            .saturating_add(yoe / 4)
            .saturating_sub(yoe / 100),
    );
    let mp = (5_u64.saturating_mul(doy).saturating_add(2)) / 153;
    let day = doy
        .saturating_sub((153_u64.saturating_mul(mp).saturating_add(2)) / 5)
        .saturating_add(1);
    let month = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    let year = if month <= 2 { y.saturating_add(1) } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_timestamps() {
        assert_eq!(format_epoch_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_epoch_rfc3339(1_704_067_200), "2024-01-01T00:00:00Z");
        assert_eq!(format_epoch_rfc3339(1_709_164_799), "2024-02-28T23:59:59Z");
        assert_eq!(format_epoch_rfc3339(1_709_251_199), "2024-02-29T23:59:59Z");
    }
}
