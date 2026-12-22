//! The trust layer on plain Git (docs/HOW_IT_WORKS.md): agent keys that sign
//! ordinary commits, grants and revocations on `refs/tenun/trust`, local
//! guard hooks, and `tenun verify` for CI and auditors. Grant chains,
//! scopes and revocation reuse `tenun_core::caps`.

pub mod agent;
pub mod audit;
pub mod cli;
pub mod export;
pub mod github;
pub mod gitx;
pub mod guard;
pub mod mergedrv;
pub mod sshkey;
pub mod store;
pub mod tty;
pub mod vendor;
pub mod verify;

/// Text safe to print on a terminal: control characters (including ANSI
/// escapes and carriage returns) and invisible characters become visible
/// `\u{..}` escapes (finding R3-M3).
pub fn clean_text(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() || tenun_core::path::is_invisible(c) {
            o.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            o.push(c);
        }
    }
    o
}

/// Days since 1970-01-01 for a civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `2026-11-01T12:00:00Z` for a time in ms since the epoch.
pub fn fmt_time(ms: i64) -> String {
    let s = ms.div_euclid(1000);
    let (y, m, d) = civil_from_days(s.div_euclid(86400));
    let r = s.rem_euclid(86400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        r / 3600,
        (r / 60) % 60,
        r % 60
    )
}

/// A time as ms since the epoch: unix seconds, unix ms (13+ digits), a date
/// (`2026-11-01`, midnight UTC) or RFC 3339 (`2026-11-01T12:00:00Z`,
/// `…+02:00`, fractional seconds ignored).
pub fn parse_time(s: &str) -> crate::Result<i64> {
    let s = s.trim();
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()) {
        let n: i64 = s
            .parse()
            .map_err(|_| crate::Error(format!("bad time `{s}`")))?;
        return Ok(if s.len() >= 13 { n } else { n * 1000 });
    }
    let bad = || {
        crate::Error(format!(
            "bad time `{s}` (use 2026-11-01, 2026-11-01T12:00:00Z or unix seconds)"
        ))
    };
    let (date, time) = match s.split_once(['T', ' ']) {
        Some((d, t)) => (d, Some(t)),
        None => (s, None),
    };
    let dp: Vec<i64> = date
        .split('-')
        .map(|x| x.parse().map_err(|_| bad()))
        .collect::<crate::Result<_>>()?;
    if dp.len() != 3 || !(1..=12).contains(&dp[1]) || !(1..=31).contains(&dp[2]) {
        return Err(bad());
    }
    let mut secs = days_from_civil(dp[0], dp[1], dp[2]) * 86400;
    if let Some(t) = time {
        let (clock, off) = if let Some(c) = t.strip_suffix('Z').or_else(|| t.strip_suffix('z')) {
            (c, 0)
        } else if let Some(i) = t.rfind(['+', '-']) {
            let (c, o) = t.split_at(i);
            let sign = if o.starts_with('-') { -1 } else { 1 };
            let o = &o[1..];
            let (oh, om) = o
                .split_once(':')
                .unwrap_or((o.get(..2).unwrap_or(o), o.get(2..).unwrap_or("0")));
            let oh: i64 = oh.parse().map_err(|_| bad())?;
            let om: i64 = if om.is_empty() {
                0
            } else {
                om.parse().map_err(|_| bad())?
            };
            (c, sign * (oh * 3600 + om * 60))
        } else {
            (t, 0)
        };
        let clock = clock.split('.').next().unwrap_or(clock);
        let cp: Vec<i64> = clock
            .split(':')
            .map(|x| x.parse().map_err(|_| bad()))
            .collect::<crate::Result<_>>()?;
        if cp.len() < 2 || cp.len() > 3 {
            return Err(bad());
        }
        secs += cp[0] * 3600 + cp[1] * 60 + cp.get(2).copied().unwrap_or(0) - off;
    }
    Ok(secs * 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_round_trip() {
        let t = parse_time("2026-11-01T12:34:56Z").unwrap();
        assert_eq!(fmt_time(t), "2026-11-01T12:34:56Z");
        assert_eq!(parse_time("2026-11-01T14:34:56+02:00").unwrap(), t);
        assert_eq!(parse_time("2026-11-01T12:34:56.789Z").unwrap(), t);
        assert_eq!(parse_time(&(t / 1000).to_string()).unwrap(), t);
        assert_eq!(parse_time(&t.to_string()).unwrap(), t);
        assert_eq!(
            fmt_time(parse_time("2026-11-01").unwrap()),
            "2026-11-01T00:00:00Z"
        );
        assert!(parse_time("yesterday").is_err());
        assert_eq!(fmt_time(0), "1970-01-01T00:00:00Z");
    }
}
