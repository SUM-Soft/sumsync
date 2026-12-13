//! `Retry-After` header parsing (RFC 9110), bounded exponential backoff, CSPRNG jitter,
//! and pluggable async sleep abstraction for deterministic tests.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;

/// Pluggable async sleeper used by [`crate::GraphClient`] for retry delays.
///
/// Production code uses [`TokioSleeper`]; tests may inject a recording sleeper to verify
/// exact `Retry-After` and jitter bounds without real wall-clock waits.
#[async_trait]
pub trait Sleeper: Send + Sync + fmt::Debug {
    /// Sleeps asynchronously for `duration`.
    async fn sleep(&self, duration: Duration);
}

/// Production [`Sleeper`] backed by [`tokio::time::sleep`].
#[derive(Debug, Default, Clone, Copy)]
pub struct TokioSleeper;

#[async_trait]
impl Sleeper for TokioSleeper {
    async fn sleep(&self, duration: Duration) {
        if !duration.is_zero() {
            tokio::time::sleep(duration).await;
        }
    }
}

/// Parses an HTTP `Retry-After` header value (RFC 9110 §10.2.3) as either:
/// - `delay-seconds`: a non-negative decimal integer (e.g. `"5"`, `"120"`), or
/// - `HTTP-date`: IMF-fixdate (e.g. `"Wed, 21 Oct 2015 07:28:00 GMT"`), RFC 850, or
///   ANSI C `asctime()` format.
///
/// Dates in the past clamp to [`Duration::ZERO`]. Returns `None` if unparseable.
pub fn parse_retry_after(header_value: &str, now: SystemTime) -> Option<Duration> {
    let trimmed = header_value.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }

    let target = parse_http_date(trimmed)?;
    Some(target.duration_since(now).unwrap_or(Duration::ZERO))
}

/// Computes bounded exponential backoff (`base_backoff * 2^attempt`, capped at `max_backoff`).
pub fn compute_backoff_delay(
    attempt: u32,
    base_backoff: Duration,
    max_backoff: Duration,
) -> Duration {
    let shift = attempt.min(31);
    let factor = 1u32 << shift;
    let scaled = base_backoff.saturating_mul(factor);
    scaled.min(max_backoff)
}

/// Computes a positive random jitter duration in `0..=max_jitter` using OS entropy (`getrandom`).
///
/// Adding positive jitter to a server-specified `Retry-After` guarantees we strictly honor
/// the server's minimum wait duration while desynchronizing concurrent clients.
pub fn compute_jitter(max_jitter: Duration) -> Duration {
    if max_jitter.is_zero() {
        return Duration::ZERO;
    }

    let max_millis = u64::try_from(max_jitter.as_millis()).unwrap_or(u64::MAX);
    if max_millis == 0 {
        let max_micros = u64::try_from(max_jitter.as_micros()).unwrap_or(u64::MAX);
        if max_micros == 0 {
            return Duration::ZERO;
        }
        return Duration::from_micros(random_u64_inclusive(max_micros));
    }

    Duration::from_millis(random_u64_inclusive(max_millis))
}

/// Converts a [`Duration`] into whole seconds (rounding up any sub-second remainder,
/// returning `0` only for [`Duration::ZERO`]) for reporting in `StorageError::Throttled`.
pub fn duration_to_retry_after_secs(duration: Duration) -> u64 {
    if duration.is_zero() {
        0
    } else if duration.subsec_nanos() > 0 {
        duration.as_secs().saturating_add(1)
    } else {
        duration.as_secs()
    }
}

fn random_u64_inclusive(max_inclusive: u64) -> u64 {
    let mut buf = [0u8; 8];
    if getrandom::fill(&mut buf).is_err() {
        return max_inclusive / 2;
    }
    let sample = u64::from_le_bytes(buf);
    match max_inclusive.checked_add(1) {
        Some(span) => sample % span,
        None => sample,
    }
}

/// Parses RFC 9110 §5.6.7 HTTP-date formats into a UTC [`SystemTime`].
///
/// Supports:
/// 1. IMF-fixdate: `Sun, 06 Nov 1994 08:49:37 GMT`
/// 2. Obsolete RFC 850: `Sunday, 06-Nov-94 08:49:37 GMT`
/// 3. ANSI C `asctime()`: `Sun Nov  6 08:49:37 1994`
fn parse_http_date(input: &str) -> Option<SystemTime> {
    if let Some((_wkday, rest)) = input.split_once(',') {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() == 5 && parts[4].eq_ignore_ascii_case("GMT") {
            // IMF-fixdate: DD Mon YYYY HH:MM:SS GMT
            let day: u32 = parts[0].parse().ok()?;
            let month = parse_month(parts[1])?;
            let year: i32 = parts[2].parse().ok()?;
            let (hour, min, sec) = parse_hms(parts[3])?;
            return utc_to_system_time(year, month, day, hour, min, sec);
        }
        if parts.len() == 3 && parts[2].eq_ignore_ascii_case("GMT") {
            // RFC 850: DD-Mon-YY HH:MM:SS GMT
            let date_parts: Vec<&str> = parts[0].split('-').collect();
            if date_parts.len() != 3 {
                return None;
            }
            let day: u32 = date_parts[0].parse().ok()?;
            let month = parse_month(date_parts[1])?;
            let short_year: i32 = date_parts[2].parse().ok()?;
            let year = if short_year >= 70 {
                1900 + short_year
            } else {
                2000 + short_year
            };
            let (hour, min, sec) = parse_hms(parts[1])?;
            return utc_to_system_time(year, month, day, hour, min, sec);
        }
        return None;
    }

    // ANSI C asctime(): Sun Nov  6 08:49:37 1994
    let parts: Vec<&str> = input.split_whitespace().collect();
    if parts.len() == 5 {
        let month = parse_month(parts[1])?;
        let day: u32 = parts[2].parse().ok()?;
        let (hour, min, sec) = parse_hms(parts[3])?;
        let year: i32 = parts[4].parse().ok()?;
        return utc_to_system_time(year, month, day, hour, min, sec);
    }

    None
}

fn parse_month(m: &str) -> Option<u32> {
    match m.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

fn parse_hms(s: &str) -> Option<(u32, u32, u32)> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 3 {
        return None;
    }
    let h: u32 = parts[0].parse().ok()?;
    let m: u32 = parts[1].parse().ok()?;
    let sec: u32 = parts[2].parse().ok()?;
    if h > 23 || m > 59 || sec > 60 {
        return None;
    }
    Some((h, m, sec.min(59)))
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

/// Howard Hinnant's civil-from-days / days-from-civil conversion to Unix epoch seconds.
fn utc_to_system_time(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
) -> Option<SystemTime> {
    if year < 1970 {
        return None;
    }
    let max_day = days_in_month(year, month)?;
    if day == 0 || day > max_day {
        return None;
    }

    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_since_epoch = era * 146_097 + doe - 719_468;
    if days_since_epoch < 0 {
        return None;
    }

    let total_secs = u64::try_from(days_since_epoch)
        .ok()?
        .checked_mul(86_400)?
        .checked_add(u64::from(hour) * 3_600)?
        .checked_add(u64::from(min) * 60)?
        .checked_add(u64::from(sec))?;

    UNIX_EPOCH.checked_add(Duration::from_secs(total_secs))
}
