//! `xdp-loader tune [-c <FILE>] [--days <N>] [--apply]`: suggests the
//! `[attack]` budgets from the traffic peaks the loader recorded (see
//! peaks.rs) and the challenge table size from the speed of the network
//! card, and writes them into the config on request.

use std::path::Path;

use anyhow::{Context, Result, bail};
use colored::Colorize;

use crate::config::Config;
use crate::ebpf;
use crate::peaks::{Budget, History};

const USAGE: &str = "\
Usage: xdp-loader tune [-c <FILE>] [--days <N>] [--apply]

Suggests the [attack] budgets from the peaks of new connections, logins,
status requests, pings and sessions the loader saw without a flood (it
records them while [metrics] is on), and a challenge table that fits the
speed of the network card.

Options:
  -c, --config <FILE>  the config [default: /etc/minecraft-xdp/config.toml,
                       else ./config.toml]; the peaks are next to it
      --days <N>       look at the last N days [default: 14]
      --apply          write the suggestions into the config (after at
                       least a day of peaks); reload to apply them";

/// Budgets are the peak times this: a few times what players need.
const HEADROOM: u64 = 4;
/// A budget closer to the peak than this (in tenths) is too tight.
const TIGHT_TENTHS: u64 = 15;
/// Seconds without a flood needed before the suggestions are written.
pub const MIN_QUIET_SECS: u64 = 24 * 3600;

/// One budget: its peak and what to set.
#[derive(Debug, PartialEq)]
pub struct Row {
    pub budget: Budget,
    pub peak: u64,
    /// Day of the peak, empty when there was none.
    pub peak_date: String,
    pub current: u32,
    pub suggested: u32,
}

impl Row {
    /// Set, and closer to the peak than players can bear.
    pub fn tight(&self) -> bool {
        self.current != 0 && (self.current as u64) * 10 < self.peak * TIGHT_TENTHS
    }
}

/// What the recorded days say about the budgets.
pub struct Analysis {
    pub days: usize,
    pub quiet_secs: u64,
    pub flood_secs: u64,
    pub budget_dropped: u64,
    /// The budgets of the protections that are on.
    pub rows: Vec<Row>,
}

pub fn analyse(config: &Config, history: &History, days: usize, cpus: u64) -> Analysis {
    let recent = history.recent(days);
    let rows = Budget::ALL
        .into_iter()
        .filter(|&b| applies(config, b))
        .map(|budget| {
            let (peak, peak_date) = recent
                .iter()
                .map(|d| (d.peak.get(budget), d.date.as_str()))
                .filter(|&(peak, _)| peak > 0)
                .max_by_key(|&(peak, _)| peak)
                .unwrap_or((0, ""));
            Row {
                budget,
                peak,
                peak_date: peak_date.into(),
                current: current(config, budget),
                suggested: suggest(budget, peak, cpus),
            }
        })
        .collect();
    Analysis {
        days: recent.len(),
        quiet_secs: recent.iter().map(|d| d.quiet_secs).sum(),
        flood_secs: recent.iter().map(|d| d.flood_secs).sum(),
        budget_dropped: recent.iter().map(|d| d.budget_dropped).sum(),
        rows,
    }
}

/// Whether a budget limits anything with the protections that are on.
pub(crate) fn applies(c: &Config, budget: Budget) -> bool {
    let java = c.java.start_port != 0;
    let bedrock = c.bedrock.start_port != 0;
    let voice = c.voice.start_port != 0;
    match budget {
        Budget::Syn => java || c.tcp_guard.start_port != 0,
        Budget::Login | Budget::Status => java,
        Budget::Ping => bedrock || voice,
        Budget::UdpSession => {
            bedrock || voice || c.nethernet.ice_start_port != 0 || c.udp_guard.start_port != 0
        }
    }
}

pub(crate) fn current(c: &Config, budget: Budget) -> u32 {
    match budget {
        Budget::Syn => c.attack.syn_budget,
        Budget::Login => c.attack.login_budget,
        Budget::Status => c.attack.status_budget,
        Budget::Ping => c.attack.ping_budget,
        Budget::UdpSession => c.attack.udp_session_budget,
    }
}

/// The peak with headroom, never so low that a few newcomers at once
/// (the budgets are split over the cpus) would hit it.
fn suggest(budget: Budget, peak: u64, cpus: u64) -> u32 {
    let floor = match budget {
        Budget::Syn | Budget::Ping => 50,
        Budget::Status => 20,
        Budget::Login | Budget::UdpSession => 10,
    };
    let want = peak
        .saturating_mul(HEADROOM)
        .max(floor)
        .max(cpus.saturating_mul(3));
    round_up(want).min(u32::MAX as u64) as u32
}

/// Rounds up to two significant digits: 37, 130, 1300, 57000.
fn round_up(n: u64) -> u64 {
    let mut step = 1;
    while n / step >= 100 {
        step *= 10;
    }
    n.div_ceil(step) * step
}

/// Size of the challenge table: one slot for every packet of a flood at
/// line rate within retry_max_ms, as far as memory and the config allow.
pub fn suggest_slots(speed_mbps: u64, retry_max_ms: u64, mem_bytes: u64) -> u32 {
    // the smallest frame takes 84 bytes on the wire
    let line_pps = speed_mbps * 1_000_000 / (84 * 8);
    let need = (line_pps * retry_max_ms / 1000).max(1).next_power_of_two();
    // at most a sixteenth of the memory, 8 bytes a slot
    let mem_slots = (mem_bytes / 16 / 8).max(1);
    let mem_cap = 1u64 << (63 - mem_slots.leading_zeros());
    need.min(mem_cap).clamp(1 << 10, 1 << 26) as u32
}

fn link_speed_mbps(interface: &str) -> Option<u64> {
    std::fs::read_to_string(format!("/sys/class/net/{interface}/speed"))
        .ok()?
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|&s| s > 0)
        .map(|s| s as u64)
}

fn mem_total_bytes() -> Option<u64> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    let kb: u64 = meminfo
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))?
        .trim()
        .trim_end_matches("kB")
        .trim()
        .parse()
        .ok()?;
    Some(kb * 1024)
}

pub fn run(args: &[String]) -> Result<bool> {
    let mut config_path = None;
    let mut days = 14;
    let mut apply = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(true);
            }
            "-c" | "--config" => {
                config_path = Some(args.next().context("missing value for --config")?.clone())
            }
            "--days" => {
                days = args
                    .next()
                    .context("missing value for --days")?
                    .parse()
                    .context("--days")?
            }
            "--apply" => apply = true,
            _ => bail!("unexpected argument '{arg}'\n\n{USAGE}"),
        }
    }
    let config_path = crate::config::locate(config_path).unwrap_or("config.toml".into());
    let config_path = Path::new(&config_path);
    if !config_path.exists() {
        bail!("config file '{}' not found", config_path.display());
    }
    let config = Config::load(config_path)?;
    let history_path = History::path(config_path);
    let history = History::load(&history_path);

    println!("minecraft-xdp-guard {} tune", env!("CARGO_PKG_VERSION"));
    if !config.metrics.enabled {
        println!(
            "  {} [metrics] is off, so the filter counts nothing to tune by",
            "✗".red().bold()
        );
        println!(
            "      {} set [metrics] enabled = true, reload, and come back after a few days",
            "→".dimmed()
        );
        return Ok(false);
    }
    if history.days.is_empty() {
        println!(
            "  {} no traffic peaks in {} yet",
            "!".yellow().bold(),
            history_path.display()
        );
        println!(
            "      {} the running loader writes them every 5 minutes; come back after a few days",
            "→".dimmed()
        );
        return Ok(false);
    }

    let cpus = aya::util::nr_cpus().map_or(1, |n| n.get() as u64);
    let a = analyse(&config, &history, days, cpus);
    println!(
        "  {} of traffic: {} sampled without a flood, {} of floods left out",
        plural(a.days, "day"),
        duration(a.quiet_secs),
        duration(a.flood_secs)
    );

    println!(
        "\n  {:<20} {:>8}  {:<10}  {:>9}  {:>9}",
        "", "peak/s", "on", "now", "suggested"
    );
    for row in &a.rows {
        let now = if row.current == 0 {
            "off".to_string()
        } else {
            row.current.to_string()
        };
        let line = format!(
            "  {:<20} {:>8}  {:<10}  {:>9}  {:>9}",
            row.budget.key(),
            row.peak,
            if row.peak_date.is_empty() {
                "-"
            } else {
                &row.peak_date
            },
            now,
            row.suggested
        );
        if row.tight() {
            println!("{}  {}", line, "too tight".red());
        } else {
            println!("{line}");
        }
    }

    let mut values: Vec<(&str, u64)> = a
        .rows
        .iter()
        .map(|r| (r.budget.key(), r.suggested as u64))
        .collect();

    let interfaces = ebpf::attached_interfaces(&config);
    let speed = interfaces
        .iter()
        .filter_map(|i| Some((link_speed_mbps(i)?, i.as_str())))
        .max();
    match (speed, mem_total_bytes()) {
        (Some((mbps, interface)), Some(mem)) => {
            let slots = suggest_slots(mbps, config.attack.retry_max_ms, mem);
            let current = config.attack.retry_table_slots;
            let suggested = slots.max(current);
            println!(
                "  {:<20} {:>8}  {:<10}  {:>9}  {:>9}  {}",
                "retry_table_slots",
                "",
                "",
                current,
                suggested,
                format!(
                    "{interface} at {}, {} MiB",
                    speed_name(mbps),
                    (suggested as u64 * 8) >> 20
                )
                .dimmed()
            );
            if suggested > current {
                values.push(("retry_table_slots", suggested as u64));
            }
        }
        _ => println!(
            "  {:<20} {}",
            "retry_table_slots",
            "the speed of the network card is unknown; see docs/configuration.md".dimmed()
        ),
    }

    println!(
        "\n  {}\n  {}",
        format!("Budgets: the peaks × {HEADROOM}, rounded up, never below a small floor.").dimmed(),
        "Proven players do not spend them.".dimmed()
    );
    if a.budget_dropped > 0 {
        println!(
            "  {} the budgets dropped {} openers outside of floods: players were held back",
            "!".yellow().bold(),
            a.budget_dropped
        );
    }
    let enough = a.quiet_secs >= MIN_QUIET_SECS;
    if !enough {
        println!(
            "  {} only {} without a flood so far: busy evenings and weekends may be missing",
            "!".yellow().bold(),
            duration(a.quiet_secs)
        );
    }

    let current_text = std::fs::read_to_string(config_path)
        .with_context(|| format!("cannot read '{}'", config_path.display()))?;
    let edited = set_attack_values(&current_text, &values);

    if !apply {
        println!("\n  [attack]");
        for (key, value) in &values {
            println!("  {key} = {value}");
        }
        if edited != current_text {
            println!(
                "\n  Write them into the config: {}, then systemctl reload minecraft-xdp",
                format!("xdp-loader tune --apply -c {}", config_path.display()).bold()
            );
        }
        return Ok(true);
    }
    if !enough {
        bail!(
            "--apply waits for at least {} of traffic without a flood; set the values above by hand to go ahead",
            duration(MIN_QUIET_SECS)
        );
    }
    if edited == current_text {
        println!("\n  {} the config already has these values", "✓".green());
        return Ok(true);
    }
    check_edit(&edited, &values).with_context(|| {
        format!(
            "could not edit '{}', set the values by hand",
            config_path.display()
        )
    })?;
    let backup = config_path.with_extension("toml.bak");
    std::fs::copy(config_path, &backup)
        .with_context(|| format!("cannot write '{}'", backup.display()))?;
    std::fs::write(config_path, &edited)
        .with_context(|| format!("cannot write '{}'", config_path.display()))?;
    println!(
        "\n  {} wrote {} (the previous one is {}); apply it: systemctl reload minecraft-xdp",
        "✓".green(),
        config_path.display(),
        backup.display()
    );
    Ok(true)
}

/// Sets `key = value` in the `[attack]` section of a config file, keeping
/// everything else (comments, order, other sections) as it is. Keys that
/// are missing go at the end of the section, a missing section at the end.
pub fn set_attack_values(text: &str, values: &[(&str, u64)]) -> String {
    let header = |line: &str| line.split('#').next().unwrap_or("").trim().to_string();
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    let start = match lines.iter().position(|l| header(l) == "[attack]") {
        Some(h) => h + 1,
        None => {
            if lines.last().is_some_and(|l| !l.trim().is_empty()) {
                lines.push(String::new());
            }
            lines.push("[attack]".into());
            lines.len()
        }
    };
    let mut end = lines[start..]
        .iter()
        .position(|l| l.trim_start().starts_with('['))
        .map_or(lines.len(), |i| start + i);
    for &(key, value) in values {
        match (start..end).find(|&i| key_of(&lines[i]) == Some(key)) {
            Some(i) => {
                let (head, rest) = lines[i].split_once('=').unwrap();
                lines[i] = match rest.find('#') {
                    Some(c) => format!("{head}= {value} {}", &rest[c..]),
                    None => format!("{head}= {value}"),
                };
            }
            None => {
                let mut at = end;
                while at > start && lines[at - 1].trim().is_empty() {
                    at -= 1;
                }
                lines.insert(at, format!("{key} = {value}"));
                end += 1;
            }
        }
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// The key of a `key = value` line, `None` for comments and the rest.
fn key_of(line: &str) -> Option<&str> {
    let line = line.trim_start();
    if line.starts_with('#') {
        return None;
    }
    line.split_once('=').map(|(key, _)| key.trim())
}

/// The edited config parses, is valid and has the values.
fn check_edit(text: &str, values: &[(&str, u64)]) -> Result<()> {
    let config: Config = toml::from_str(text)?;
    config.validate()?;
    let attack: toml::Table = toml::from_str::<toml::Table>(text)?
        .get("attack")
        .and_then(|a| a.as_table())
        .cloned()
        .context("no [attack] section")?;
    for &(key, value) in values {
        if attack.get(key).and_then(|v| v.as_integer()) != Some(value as i64) {
            bail!("{key} did not take the value {value}");
        }
    }
    Ok(())
}

fn speed_name(mbps: u64) -> String {
    if mbps >= 1000 && mbps.is_multiple_of(1000) {
        format!("{} Gbit/s", mbps / 1000)
    } else {
        format!("{mbps} Mbit/s")
    }
}

fn plural(n: usize, what: &str) -> String {
    if n == 1 {
        format!("1 {what}")
    } else {
        format!("{n} {what}s")
    }
}

/// `3 d 4 h`, `5 h 12 min`, `7 min`, `45 s`
pub fn duration(secs: u64) -> String {
    let (d, h, m) = (secs / 86400, secs / 3600 % 24, secs / 60 % 60);
    if d > 0 {
        format!("{d} d {h} h")
    } else if h > 0 {
        format!("{h} h {m} min")
    } else if m > 0 {
        format!("{m} min")
    } else {
        format!("{secs} s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peaks::{Day, Openers};

    fn day(date: &str, quiet_secs: u64, peak: Openers) -> Day {
        Day {
            date: date.into(),
            quiet_secs,
            peak,
            ..Day::default()
        }
    }

    #[test]
    fn rounds_up_to_two_digits() {
        assert_eq!(round_up(37), 37);
        assert_eq!(round_up(123), 130);
        assert_eq!(round_up(1201), 1300);
        assert_eq!(round_up(1300), 1300);
        assert_eq!(round_up(56_789), 57_000);
    }

    #[test]
    fn suggests_the_peak_with_headroom_above_a_floor() {
        assert_eq!(suggest(Budget::Syn, 212, 8), 850);
        assert_eq!(suggest(Budget::Login, 1, 4), 12, "a few per cpu");
        assert_eq!(suggest(Budget::Login, 0, 1), 10, "the floor");
        assert_eq!(suggest(Budget::Status, 33, 1), 140);
    }

    #[test]
    fn analyses_only_the_protections_that_are_on() {
        let mut c = Config::default();
        c.attack.login_budget = 20;
        let history = History {
            days: vec![
                day(
                    "2026-11-30",
                    86_400,
                    Openers {
                        syn: 100,
                        login: 15,
                        status: 5,
                        ping: 999,
                        ..Openers::default()
                    },
                ),
                day(
                    "2026-12-01",
                    3600,
                    Openers {
                        syn: 150,
                        login: 3,
                        ..Openers::default()
                    },
                ),
            ],
        };
        let a = analyse(&c, &history, 14, 4);
        assert_eq!(a.days, 2);
        assert_eq!(a.quiet_secs, 90_000);
        // the default config protects Java only
        let keys: Vec<_> = a.rows.iter().map(|r| r.budget.key()).collect();
        assert_eq!(keys, ["syn_budget", "login_budget", "status_budget"]);
        assert_eq!(a.rows[0].peak, 150);
        assert_eq!(a.rows[0].peak_date, "2026-12-01");
        assert_eq!(a.rows[0].suggested, 600);
        assert_eq!(a.rows[1].peak, 15);
        assert_eq!(a.rows[1].current, 20);
        assert!(a.rows[1].tight(), "20 is not 1.5 times 15");
        assert!(!a.rows[0].tight(), "an unset budget is not tight");
        // only the last day
        let a = analyse(&c, &history, 1, 4);
        assert_eq!(a.rows[1].peak, 3);
        assert!(!a.rows[1].tight());
    }

    #[test]
    fn sizes_the_challenge_table_for_the_line_rate() {
        let gib = 1u64 << 30;
        assert_eq!(suggest_slots(1000, 10_000, 64 * gib), 1 << 24);
        assert_eq!(suggest_slots(100, 10_000, 64 * gib), 1 << 21);
        assert_eq!(
            suggest_slots(10_000, 10_000, 64 * gib),
            1 << 26,
            "the most the config takes"
        );
        assert_eq!(
            suggest_slots(1000, 10_000, gib),
            1 << 23,
            "a sixteenth of the memory"
        );
    }

    #[test]
    fn edits_the_attack_section_in_place() {
        let text = "\
[java]
start_port = 25565 # java
syn_budget = 1

[attack]
# a comment = with an equals sign
syn_budget = 0
  login_budget=300   # keep me
good_after_secs = 180

[lists]
allow = []
";
        let out = set_attack_values(
            text,
            &[
                ("syn_budget", 850),
                ("login_budget", 40),
                ("ping_budget", 200),
            ],
        );
        assert_eq!(
            out,
            "\
[java]
start_port = 25565 # java
syn_budget = 1

[attack]
# a comment = with an equals sign
syn_budget = 850
  login_budget= 40 # keep me
good_after_secs = 180
ping_budget = 200

[lists]
allow = []
"
        );
    }

    #[test]
    fn adds_a_missing_attack_section() {
        let out = set_attack_values("[java]\nstart_port = 25565", &[("syn_budget", 850)]);
        assert_eq!(
            out,
            "[java]\nstart_port = 25565\n\n[attack]\nsyn_budget = 850\n"
        );
        check_edit(&out, &[("syn_budget", 850)]).unwrap();
    }

    #[test]
    fn the_written_default_config_takes_the_values() {
        let values = [("syn_budget", 850), ("retry_table_slots", 1 << 24)];
        let out = set_attack_values(crate::config::DEFAULT_CONFIG_TOML, &values);
        check_edit(&out, &values).unwrap();
        assert_eq!(
            out.lines().count(),
            crate::config::DEFAULT_CONFIG_TOML.lines().count()
        );
        assert!(check_edit(&out, &[("login_budget", 5)]).is_err());
    }

    #[test]
    fn durations() {
        assert_eq!(duration(45), "45 s");
        assert_eq!(duration(7 * 60 + 5), "7 min");
        assert_eq!(duration(5 * 3600 + 12 * 60), "5 h 12 min");
        assert_eq!(duration(3 * 86400 + 4 * 3600 + 59), "3 d 4 h");
    }
}
