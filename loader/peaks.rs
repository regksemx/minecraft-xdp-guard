//! Traffic peaks for `xdp-loader tune`. While `[metrics]` is on, the loader
//! samples the in-kernel counters every second and keeps, per day, the
//! highest rate of each kind of new work the budgets limit, counted only in
//! seconds without a flood. They are kept in `peaks.json` next to the config.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use log::warn;
use serde::{Deserialize, Serialize};

use crate::metrics::{FLOOD_LOG_PPS, Stat, Statistics};

/// Name of the file next to the config.
pub const FILE: &str = "peaks.json";
/// Days kept in the file.
const KEEP_DAYS: usize = 28;
/// How often the recorder writes the file; it also writes it when it stops.
const SAVE_EVERY: Duration = Duration::from_secs(300);

/// The `[attack]` budgets, in the order of the config file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Budget {
    Syn,
    Login,
    Status,
    Ping,
    UdpSession,
}

impl Budget {
    pub const ALL: [Budget; 5] = [
        Budget::Syn,
        Budget::Login,
        Budget::Status,
        Budget::Ping,
        Budget::UdpSession,
    ];

    /// Its option in `[attack]`.
    pub fn key(self) -> &'static str {
        match self {
            Budget::Syn => "syn_budget",
            Budget::Login => "login_budget",
            Budget::Status => "status_budget",
            Budget::Ping => "ping_budget",
            Budget::UdpSession => "udp_session_budget",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Budget::Syn => "tcp connections",
            Budget::Login => "java logins",
            Budget::Status => "java status",
            Budget::Ping => "pings",
            Budget::UdpSession => "udp sessions",
        }
    }
}

/// New work per second (or in total), by budget.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Openers {
    pub syn: u64,
    pub login: u64,
    pub status: u64,
    pub ping: u64,
    pub udp_session: u64,
}

impl Openers {
    /// The work behind each budget between two totals of the counters. They
    /// count what got through (SYNs: everything), proven players included,
    /// so they are an upper bound of what the budgets see.
    pub fn between(old: &Statistics, new: &Statistics) -> Openers {
        let d = |stat| new.get(stat).saturating_sub(old.get(stat));
        Openers {
            syn: d(Stat::TcpSyn),
            login: d(Stat::JavaVerified),
            status: d(Stat::JavaStatus),
            ping: d(Stat::RaknetPing) + d(Stat::VoicePing),
            udp_session: d(Stat::RaknetOpen)
                + d(Stat::IceVerified)
                + d(Stat::VoiceVerified)
                + d(Stat::UdpguardVerified),
        }
    }

    pub fn get(&self, budget: Budget) -> u64 {
        match budget {
            Budget::Syn => self.syn,
            Budget::Login => self.login,
            Budget::Status => self.status,
            Budget::Ping => self.ping,
            Budget::UdpSession => self.udp_session,
        }
    }

    fn map(self, f: impl Fn(u64) -> u64) -> Openers {
        Openers {
            syn: f(self.syn),
            login: f(self.login),
            status: f(self.status),
            ping: f(self.ping),
            udp_session: f(self.udp_session),
        }
    }

    /// Rates from counts over `secs` seconds, rounded up.
    pub fn per_sec(self, secs: f64) -> Openers {
        self.map(|n| (n as f64 / secs).ceil() as u64)
    }

    pub fn max(self, other: Openers) -> Openers {
        Openers {
            syn: self.syn.max(other.syn),
            login: self.login.max(other.login),
            status: self.status.max(other.status),
            ping: self.ping.max(other.ping),
            udp_session: self.udp_session.max(other.udp_session),
        }
    }
}

/// One day of samples, by local date.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Day {
    /// `YYYY-MM-DD`
    pub date: String,
    /// Seconds sampled without a flood: the peaks come from these.
    pub quiet_secs: u64,
    /// Seconds with a flood, left out of the peaks.
    pub flood_secs: u64,
    /// Highest rate per second of each kind of new work in a quiet second.
    pub peak: Openers,
    /// Openers the budgets dropped in quiet seconds: a budget that drops
    /// anything without a flood is too tight.
    pub budget_dropped: u64,
}

#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct History {
    pub days: Vec<Day>,
}

impl History {
    /// `peaks.json` next to the config at `config_path`.
    pub fn path(config_path: &Path) -> PathBuf {
        crate::config::beside(config_path, FILE)
    }

    /// The history at `path`; empty if there is none or it is unreadable.
    pub fn load(path: &Path) -> History {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    /// Writes the file whole or not at all.
    fn save(&self, path: &Path) -> std::io::Result<()> {
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(self)? + "\n")?;
        std::fs::rename(&tmp, path)
    }

    /// The entry of `date`, appended if it is new.
    fn day(&mut self, date: &str) -> &mut Day {
        if self.days.last().is_none_or(|d| d.date != date) {
            self.days.push(Day {
                date: date.into(),
                ..Day::default()
            });
            if self.days.len() > KEEP_DAYS {
                self.days.drain(..self.days.len() - KEEP_DAYS);
            }
        }
        self.days.last_mut().unwrap()
    }

    /// The last `days` days.
    pub fn recent(&self, days: usize) -> &[Day] {
        &self.days[self.days.len().saturating_sub(days)..]
    }
}

/// Samples the counters of the running filter into the history.
pub struct Recorder {
    path: PathBuf,
    history: History,
    last: Option<(Statistics, Instant)>,
    saved: Instant,
    save_failed: bool,
}

impl Recorder {
    pub fn new(path: PathBuf) -> Recorder {
        Recorder {
            history: History::load(&path),
            path,
            last: None,
            saved: Instant::now(),
            save_failed: false,
        }
    }

    /// Takes the totals of the counters at `now`; `date` is today's local
    /// date. Saves the file every few minutes.
    pub fn sample(&mut self, total: &Statistics, now: Instant, date: &str) {
        self.record(total, now, date);
        if now.duration_since(self.saved) >= SAVE_EVERY {
            self.save();
        }
    }

    fn record(&mut self, total: &Statistics, now: Instant, date: &str) {
        let Some((last, then)) = self.last.replace((*total, now)) else {
            return;
        };
        let elapsed = now.duration_since(then);
        // a new program starts its counters over
        if total.get(Stat::IncomingPackets) < last.get(Stat::IncomingPackets)
            || elapsed < Duration::from_millis(500)
        {
            return;
        }
        let secs = elapsed.as_secs_f64();
        let delta = |stat| total.get(stat).saturating_sub(last.get(stat));
        let day = self.history.day(date);
        let whole = (secs.round() as u64).max(1);
        if delta(Stat::DroppedPackets) as f64 / secs >= FLOOD_LOG_PPS as f64 {
            day.flood_secs += whole;
            return;
        }
        day.quiet_secs += whole;
        day.peak = day.peak.max(Openers::between(&last, total).per_sec(secs));
        day.budget_dropped += delta(Stat::TcpBudgetDropped) + delta(Stat::UdpBudgetDropped);
    }

    pub fn save(&mut self) {
        self.saved = Instant::now();
        match self.history.save(&self.path) {
            Ok(()) => self.save_failed = false,
            Err(e) if !self.save_failed => {
                self.save_failed = true;
                warn!(
                    "Failed to write traffic peaks to '{}' (xdp-loader tune needs them): {e}",
                    self.path.display()
                );
            }
            Err(_) => {}
        }
    }
}

/// Today's local date as kept in the history.
pub fn today() -> String {
    chrono::Local::now().format("%Y-%m-%d").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn totals(values: &[(Stat, u64)]) -> Statistics {
        let mut s = Statistics::default();
        for &(stat, value) in values {
            s.set(stat, value);
        }
        s
    }

    #[test]
    fn openers_follow_the_counters_behind_each_budget() {
        let old = Statistics::default();
        let new = totals(&[
            (Stat::TcpSyn, 10),
            (Stat::JavaVerified, 2),
            (Stat::JavaStatus, 3),
            (Stat::RaknetPing, 4),
            (Stat::VoicePing, 1),
            (Stat::RaknetOpen, 1),
            (Stat::IceVerified, 1),
            (Stat::VoiceVerified, 1),
            (Stat::UdpguardVerified, 1),
            (Stat::DroppedPackets, 99),
        ]);
        let o = Openers::between(&old, &new);
        assert_eq!(
            o,
            Openers {
                syn: 10,
                login: 2,
                status: 3,
                ping: 5,
                udp_session: 4
            }
        );
        assert_eq!(o.per_sec(2.0).syn, 5);
        assert_eq!(o.per_sec(2.0).login, 1);
        assert_eq!(o.per_sec(2.0).status, 2, "rounded up");
    }

    fn recorder() -> Recorder {
        Recorder::new(PathBuf::from("/nonexistent/peaks.json"))
    }

    #[test]
    fn keeps_the_peak_of_quiet_seconds_only() {
        let mut r = recorder();
        let t = Instant::now();
        let s = |secs| t + Duration::from_secs(secs);
        r.record(&totals(&[]), s(0), "2026-12-01");
        r.record(&totals(&[(Stat::TcpSyn, 30)]), s(1), "2026-12-01");
        r.record(&totals(&[(Stat::TcpSyn, 40)]), s(2), "2026-12-01");
        // a flood second: its SYNs are not a peak of players
        r.record(
            &totals(&[(Stat::TcpSyn, 90_040), (Stat::DroppedPackets, 90_000)]),
            s(3),
            "2026-12-01",
        );
        r.record(
            &totals(&[
                (Stat::TcpSyn, 90_060),
                (Stat::DroppedPackets, 90_000),
                (Stat::TcpBudgetDropped, 3),
            ]),
            s(5),
            "2026-12-01",
        );
        let day = &r.history.days[0];
        assert_eq!(day.peak.syn, 30);
        assert_eq!((day.quiet_secs, day.flood_secs), (4, 1));
        assert_eq!(day.budget_dropped, 3);
    }

    #[test]
    fn starts_a_day_per_date_and_keeps_four_weeks() {
        let mut r = recorder();
        let t = Instant::now();
        r.record(&totals(&[]), t, "d0");
        for i in 1..=30u64 {
            r.record(
                &totals(&[(Stat::TcpSyn, i)]),
                t + Duration::from_secs(i),
                &format!("d{i}"),
            );
        }
        assert_eq!(r.history.days.len(), KEEP_DAYS);
        assert_eq!(r.history.days.last().unwrap().date, "d30");
        assert_eq!(r.history.recent(2).len(), 2);
        assert_eq!(r.history.recent(99).len(), KEEP_DAYS);
    }

    #[test]
    fn a_restarted_program_is_not_a_negative_peak() {
        let mut r = recorder();
        let t = Instant::now();
        let busy = totals(&[(Stat::IncomingPackets, 1000), (Stat::TcpSyn, 500)]);
        r.record(&busy, t, "d");
        r.record(
            &totals(&[(Stat::IncomingPackets, 10)]),
            t + Duration::from_secs(1),
            "d",
        );
        r.record(
            &totals(&[(Stat::IncomingPackets, 20), (Stat::TcpSyn, 7)]),
            t + Duration::from_secs(2),
            "d",
        );
        assert_eq!(r.history.days[0].peak.syn, 7);
        assert_eq!(r.history.days[0].quiet_secs, 1);
    }

    #[test]
    fn history_round_trips() {
        let dir = std::env::temp_dir().join(format!("peaks-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(FILE);
        let mut r = Recorder::new(path.clone());
        let t = Instant::now();
        r.record(&totals(&[]), t, "2026-12-01");
        r.record(
            &totals(&[(Stat::JavaVerified, 3)]),
            t + Duration::from_secs(1),
            "2026-12-01",
        );
        r.save();
        assert_eq!(History::load(&path), r.history);
        assert_eq!(History::load(&path).days[0].peak.login, 3);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
