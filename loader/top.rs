//! `xdp-loader top`: a live view of the running filter, read straight from
//! the kernel: players, packets, why packets are dropped, and the new work
//! of each kind against its budget. Loads and changes nothing.

use std::collections::VecDeque;
use std::io::{IsTerminal, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use aya::Pod;
use aya::maps::{Map, MapData, PerCpuArray};
use colored::Colorize;

use crate::config::{ChallengeMode, Config};
use crate::metrics::{self, DROP_REASONS, FLOOD_LOG_PPS, Stat, Statistics};
use crate::peaks::{Budget, Openers};
use crate::telemetry::{self, Players};
use crate::{doctor, ebpf, tune};

const USAGE: &str = "\
Usage: xdp-loader top [-c <FILE>] [--once] [--interval <SECS>]

Shows what the running filter does, refreshed every second: players,
packets, why packets are dropped, and new connections, logins, pings and
sessions against their budgets. Needs root and [metrics] enabled = true
for the counters. Ctrl-C quits.

Options:
  -c, --config <FILE>  the config of the filter [default:
                       /etc/minecraft-xdp/config.toml, else ./config.toml]
      --once           print one view after one interval and exit (also
                       when the output is not a terminal)
      --interval <SECS>  refresh interval [default: 1]";

/// Seconds kept for the maxima and the sparklines.
const HISTORY: usize = 60;
/// How often the players are counted (a walk over the verified tables).
const PLAYERS_EVERY: Duration = Duration::from_secs(5);

/// `struct cpu_state` in xdp/common.h.
#[repr(C)]
#[allow(dead_code)]
#[derive(Copy, Clone)]
struct CpuState {
    sec_start: u64,
    challenge_until: u64,
    unknown: u32,
    used: [u32; 5],
}

// SAFETY: repr(C) plain integers without padding (40 bytes, like the C
// struct), valid for any bit pattern.
unsafe impl Pod for CpuState {}

/// The tables of the program attached right now.
struct Live {
    interface: String,
    mode: Option<String>,
    program_id: u32,
    stats: PerCpuArray<MapData, Statistics>,
    cpu: Option<PerCpuArray<MapData, CpuState>>,
}

impl Live {
    fn open(config: &Config) -> Result<Live> {
        let interfaces = ebpf::attached_interfaces(config);
        let interface = interfaces.first().with_context(|| {
            format!(
                "no running filter: nothing is attached from {}",
                ebpf::state_dir(config).display()
            )
        })?;
        let program_id = ebpf::attached_program(config, interface)?;
        let stats = PerCpuArray::try_from(Map::PerCpuArray(ebpf::program_map(
            program_id,
            "stats_map",
        )?))
        .context("the counters of the filter do not fit this version")?;
        let cpu = ebpf::program_map(program_id, "cpu_table")
            .ok()
            .and_then(|map| PerCpuArray::try_from(Map::PerCpuArray(map)).ok());
        Ok(Live {
            interface: interface.clone(),
            mode: doctor::attached_mode(interface),
            program_id,
            stats,
            cpu,
        })
    }

    /// A new loader took over with a new program, or the filter is gone.
    fn replaced(&self, config: &Config) -> bool {
        ebpf::attached_program(config, &self.interface).map_or(true, |id| id != self.program_id)
    }

    /// Whether the retransmit challenge is armed on any cpu.
    fn challenge_armed(&self) -> Option<bool> {
        let now = telemetry::monotonic_ns();
        let cpus = self.cpu.as_ref()?.get(&0, 0).ok()?;
        Some(cpus.iter().any(|c| c.challenge_until > now))
    }
}

/// One interval: rates per second.
struct Sample {
    rates: Statistics,
    openers: Openers,
}

impl Sample {
    fn new(rates: Statistics) -> Sample {
        Sample {
            openers: Openers::between(&Statistics::default(), &rates),
            rates,
        }
    }
}

enum Challenge {
    Off,
    Always,
    Armed(bool),
    Unknown,
}

/// Everything one view shows.
struct Frame<'a> {
    interface: &'a str,
    mode: Option<&'a str>,
    program_id: u32,
    clock: String,
    players: Option<&'a Players>,
    metrics_on: bool,
    samples: &'a VecDeque<Sample>,
    flood_secs: Option<u64>,
    challenge: Challenge,
    /// The budgets of the protections that are on, with their values.
    budgets: Vec<(Budget, u32)>,
    width: usize,
}

pub fn run(args: &[String]) -> Result<()> {
    let mut config_path = None;
    let mut once = false;
    let mut interval = Duration::from_secs(1);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            "-c" | "--config" => {
                config_path = Some(args.next().context("missing value for --config")?.clone())
            }
            "--once" => once = true,
            "--interval" => {
                let secs: f64 = args
                    .next()
                    .context("missing value for --interval")?
                    .parse()
                    .context("--interval")?;
                if !(0.2..=60.0).contains(&secs) {
                    bail!("--interval takes 0.2 to 60 seconds");
                }
                interval = Duration::from_secs_f64(secs);
            }
            _ => bail!("unexpected argument '{arg}'\n\n{USAGE}"),
        }
    }
    let config = crate::deny::load_config(crate::config::locate(config_path).as_deref())?;
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        bail!("top reads the tables of the running filter from the kernel: run it as root");
    }

    let stop = Arc::new(AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        signal_hook::flag::register(signal, stop.clone())?;
    }
    let screen = std::io::stdout().is_terminal() && !once;
    if screen {
        // the alternate screen keeps the shell's scrollback as it was
        print!("\x1b[?1049h\x1b[?25l\x1b[H\x1b[2Jreading the counters…");
        std::io::stdout().flush()?;
    }
    let result = watch(&config, interval, screen, &stop);
    if screen {
        print!("\x1b[?25h\x1b[?1049l");
        std::io::stdout().flush()?;
    }
    result
}

fn watch(config: &Config, interval: Duration, screen: bool, stop: &AtomicBool) -> Result<()> {
    let mut live = Live::open(config)?;
    let budgets: Vec<(Budget, u32)> = Budget::ALL
        .into_iter()
        .filter(|&b| tune::applies(config, b))
        .map(|b| (b, tune::current(config, b)))
        .collect();
    let state_dir = ebpf::state_dir(config);
    let count_players = || {
        telemetry::count_players(
            &state_dir,
            config.limits.tcp_idle_secs * 1_000_000_000,
            config.limits.udp_idle_secs * 1_000_000_000,
            true,
        )
        .ok()
    };

    let mut samples: VecDeque<Sample> = VecDeque::with_capacity(HISTORY);
    let mut players = count_players();
    let mut players_at = Instant::now();
    let mut flood_since: Option<Instant> = None;
    let mut prev = (metrics::sum(&live.stats)?, Instant::now());

    loop {
        let deadline = Instant::now() + interval;
        while Instant::now() < deadline {
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50).min(interval));
        }

        if live.replaced(config) {
            // reloaded: the new program counts from zero
            live = Live::open(config).context("the filter is gone")?;
            prev = (metrics::sum(&live.stats)?, Instant::now());
            continue;
        }
        let now = Instant::now();
        let total = metrics::sum(&live.stats)?;
        let secs = now.duration_since(prev.1).as_secs_f64();
        let sample = Sample::new(total.rates_since(&prev.0, secs));
        prev = (total, now);

        if sample.rates.get(Stat::DroppedPackets) >= FLOOD_LOG_PPS {
            flood_since.get_or_insert(now);
        } else {
            flood_since = None;
        }
        if samples.len() == HISTORY {
            samples.pop_front();
        }
        samples.push_back(sample);
        if now.duration_since(players_at) >= PLAYERS_EVERY {
            players = count_players();
            players_at = now;
        }

        let frame = Frame {
            interface: &live.interface,
            mode: live.mode.as_deref(),
            program_id: live.program_id,
            clock: chrono::Local::now().format("%H:%M:%S").to_string(),
            players: players.as_ref(),
            metrics_on: config.metrics.enabled,
            samples: &samples,
            flood_secs: flood_since.map(|t| now.duration_since(t).as_secs()),
            challenge: match config.attack.challenge {
                ChallengeMode::Off => Challenge::Off,
                ChallengeMode::Always => Challenge::Always,
                ChallengeMode::Auto => live
                    .challenge_armed()
                    .map_or(Challenge::Unknown, Challenge::Armed),
            },
            budgets: budgets.clone(),
            width: if screen { terminal_width() } else { 80 },
        };
        let lines = render(&frame);
        let mut out = std::io::stdout().lock();
        if screen {
            // overwrite in place instead of clearing, so nothing flickers
            write!(out, "\x1b[H{}\x1b[K\x1b[J", lines.join("\x1b[K\r\n"))?;
        } else {
            writeln!(out, "{}", lines.join("\n"))?;
        }
        out.flush()?;
        if !screen {
            return Ok(());
        }
    }
}

fn render(f: &Frame) -> Vec<String> {
    let mut lines = Vec::new();
    let title = format!(
        "minecraft-xdp-guard {} top · {} {} · program {}",
        env!("CARGO_PKG_VERSION"),
        f.interface,
        f.mode.unwrap_or("?"),
        f.program_id
    );
    let pad = f
        .width
        .saturating_sub(title.chars().count() + f.clock.len() + 1);
    lines.push(format!("{}{} {}", title.bold(), " ".repeat(pad), f.clock));
    lines.push(match f.players {
        Some(p) => format!(
            "players  {} java · {} bedrock · {} nethernet · {} voice",
            p.java, p.bedrock, p.nethernet, p.voice
        ),
        None => "players  unknown (the tables are not pinned)".into(),
    });

    let challenge = match f.challenge {
        Challenge::Off => "challenge off".normal(),
        Challenge::Always => "challenge always on".normal(),
        Challenge::Armed(true) => "challenge armed".yellow().bold(),
        Challenge::Armed(false) => "challenge waiting".normal(),
        Challenge::Unknown => "challenge unknown".normal(),
    };
    let state = match f.flood_secs {
        Some(secs) => format!("FLOOD for {}", short_duration(secs)).red().bold(),
        None => "no flood".green(),
    };
    lines.push(format!("{state} · {challenge}"));

    if !f.metrics_on {
        lines.push(String::new());
        lines.push(format!(
            "{} [metrics] is off: the filter counts nothing. Set [metrics] enabled = true and reload.",
            "!".yellow().bold()
        ));
        lines.push(String::new());
        lines.push("Ctrl-C quits".dimmed().to_string());
        return lines;
    }
    let Some(last) = f.samples.back() else {
        return lines;
    };
    let series = |stat: Stat| -> Vec<u64> { f.samples.iter().map(|s| s.rates.get(stat)).collect() };
    let spark_width = f.width.saturating_sub(42).clamp(10, HISTORY);

    lines.push(String::new());
    lines.push(format!(
        "{:<16}{:>12}{:>12}   last {} s",
        "packets/s".bold(),
        "now",
        "max",
        f.samples.len()
    ));
    for (name, stat) in [
        ("incoming", Stat::IncomingPackets),
        ("dropped", Stat::DroppedPackets),
    ] {
        let values = series(stat);
        lines.push(format!(
            "  {name:<14}{:>12}{:>12}   {}",
            group(last.rates.get(stat)),
            group(values.iter().copied().max().unwrap_or(0)),
            sparkline(&values, spark_width)
        ));
    }
    let passed = last
        .rates
        .get(Stat::IncomingPackets)
        .saturating_sub(last.rates.get(Stat::DroppedPackets));
    lines.push(format!("  {:<14}{:>12}", "passed", group(passed)));

    lines.push(String::new());
    lines.push(format!("{}", "dropped/s by reason".bold()));
    let mut reasons: Vec<(u64, &str)> = DROP_REASONS
        .iter()
        .map(|&(stat, name)| (last.rates.get(stat), name))
        .filter(|&(rate, _)| rate > 0)
        .collect();
    reasons.sort_unstable_by_key(|r| std::cmp::Reverse(r.0));
    if reasons.is_empty() {
        lines.push("  nothing dropped".dimmed().to_string());
    }
    let top = reasons.first().map_or(1, |r| r.0);
    let bar_width = f.width.saturating_sub(34).clamp(10, 40);
    for &(rate, name) in reasons.iter().take(8) {
        lines.push(format!(
            "  {name:<18}{:>12}  {}",
            group(rate),
            bar(rate, top, bar_width).red()
        ));
    }

    lines.push(String::new());
    lines.push(format!(
        "{:<20}{:>8}{:>10}{:>10}",
        "new work/s".bold(),
        "now",
        "max",
        "budget"
    ));
    for &(budget, value) in &f.budgets {
        let max = f
            .samples
            .iter()
            .map(|s| s.openers.get(budget))
            .max()
            .unwrap_or(0);
        let line = format!(
            "  {:<18}{:>8}{:>10}{:>10}",
            budget.label(),
            group(last.openers.get(budget)),
            group(max),
            if value == 0 {
                "off".into()
            } else {
                group(value as u64)
            }
        );
        // the counts include proven players, which the budget leaves out:
        // reaching it is a hint, not proof, that newcomers were held back.
        // During a flood they also include what the challenge and the per
        // IP limits drop before the budget, so they say nothing about it
        if value != 0 && max >= value as u64 && f.flood_secs.is_none() {
            lines.push(line.yellow().to_string());
        } else {
            lines.push(line);
        }
    }
    if f.flood_secs.is_some() {
        lines.push(
            "  during a flood these include what the challenge and the limits drop"
                .dimmed()
                .to_string(),
        );
    }
    lines.push(String::new());
    lines.push(
        "Ctrl-C quits · budgets: xdp-loader tune"
            .dimmed()
            .to_string(),
    );
    lines
}

/// `1 234 567`
fn group(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

/// The last `width` values as a bar per value, scaled to their maximum.
fn sparkline(values: &[u64], width: usize) -> String {
    const LEVELS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let values = &values[values.len().saturating_sub(width)..];
    let max = values.iter().copied().max().unwrap_or(0);
    values
        .iter()
        .map(|&v| {
            if max == 0 {
                LEVELS[0]
            } else {
                LEVELS[((v * 7).div_ceil(max)) as usize]
            }
        })
        .collect()
}

/// A bar of `width` cells for `value` out of `max`, at least a sliver.
fn bar(value: u64, max: u64, width: usize) -> String {
    let cells = (value as u128 * width as u128 / max.max(1) as u128) as usize;
    if cells == 0 {
        "▏".into()
    } else {
        "█".repeat(cells)
    }
}

/// `45 s`, `2 min 13 s`, `1 h 5 min`
fn short_duration(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs} s"),
        60..3600 => format!("{} min {} s", secs / 60, secs % 60),
        _ => format!("{} h {} min", secs / 3600, secs / 60 % 60),
    }
}

fn terminal_width() -> usize {
    // SAFETY: TIOCGWINSZ only writes into the winsize it is given.
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) } == 0
        && size.ws_col > 0
    {
        size.ws_col as usize
    } else {
        80
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_digits() {
        assert_eq!(group(0), "0");
        assert_eq!(group(999), "999");
        assert_eq!(group(1000), "1 000");
        assert_eq!(group(1_234_567), "1 234 567");
    }

    #[test]
    fn draws_sparklines_and_bars() {
        assert_eq!(sparkline(&[0, 0], 10), "▁▁");
        assert_eq!(sparkline(&[0, 1, 2, 7], 10), "▁▂▃█");
        assert_eq!(sparkline(&[5, 0, 7], 2), "▁█", "only the last values");
        assert_eq!(bar(10, 10, 4), "████");
        assert_eq!(bar(1, 1000, 4), "▏");
        assert_eq!(bar(500, 1000, 4), "██");
    }

    #[test]
    fn short_durations() {
        assert_eq!(short_duration(45), "45 s");
        assert_eq!(short_duration(133), "2 min 13 s");
        assert_eq!(short_duration(3900), "1 h 5 min");
    }

    #[test]
    fn renders_a_flood() {
        colored::control::set_override(false);
        let mut rates = Statistics::default();
        rates.set(Stat::IncomingPackets, 1_200_000);
        rates.set(Stat::DroppedPackets, 1_199_000);
        rates.set(Stat::ChallengeDropped, 1_100_000);
        rates.set(Stat::SynThrottled, 99_000);
        rates.set(Stat::TcpSyn, 1_200_000);
        rates.set(Stat::JavaVerified, 3);
        let samples: VecDeque<Sample> = [Sample::new(Statistics::default()), Sample::new(rates)]
            .into_iter()
            .collect();
        let players = Players {
            java: 412,
            ..Players::default()
        };
        let frame = Frame {
            interface: "eth0",
            mode: Some("driver"),
            program_id: 42,
            clock: "14:03:22".into(),
            players: Some(&players),
            metrics_on: true,
            samples: &samples,
            flood_secs: Some(133),
            challenge: Challenge::Armed(true),
            budgets: vec![(Budget::Syn, 6000), (Budget::Login, 0)],
            width: 80,
        };
        let text = render(&frame).join("\n");
        assert!(text.contains("eth0 driver · program 42"), "{text}");
        assert!(text.contains("players  412 java"), "{text}");
        assert!(
            text.contains("FLOOD for 2 min 13 s · challenge armed"),
            "{text}"
        );
        assert!(
            text.contains("  incoming         1 200 000   1 200 000   ▁█"),
            "{text}"
        );
        assert!(text.contains("  passed               1 000"), "{text}");
        let challenge = text.find("challenge   ").unwrap();
        assert!(
            challenge < text.find("syn per ip").unwrap(),
            "biggest reason first"
        );
        assert!(
            text.contains("  tcp connections   1 200 000 1 200 000     6 000"),
            "{text}"
        );
        assert!(
            text.contains("  java logins              3         3       off"),
            "{text}"
        );
        assert!(text.contains("during a flood these include"), "{text}");
        for line in text.lines() {
            assert!(line.chars().count() <= 80, "too wide: {line}");
        }
    }

    #[test]
    fn says_when_metrics_are_off() {
        colored::control::set_override(false);
        let samples = VecDeque::new();
        let frame = Frame {
            interface: "eth0",
            mode: None,
            program_id: 1,
            clock: "00:00:00".into(),
            players: None,
            metrics_on: false,
            samples: &samples,
            flood_secs: None,
            challenge: Challenge::Off,
            budgets: vec![],
            width: 80,
        };
        let text = render(&frame).join("\n");
        assert!(text.contains("[metrics] is off"), "{text}");
        assert!(text.contains("no flood · challenge off"), "{text}");
    }
}
