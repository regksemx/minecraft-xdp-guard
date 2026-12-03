//! Deny lists fetched from URLs: `[lists] deny_urls`.
//!
//! Bot waves rent their addresses where they are cheap, and public lists of
//! open proxies are one such place. The loader fetches every list on start
//! and then every `refresh_hours`, and bans what it lists for three refresh
//! periods: an address that drops off a list is let go by itself, and a list
//! that can not be fetched for a while keeps working until then. The bans
//! live in the pinned deny maps, next to those of `xdp-loader deny`, and
//! like those they survive a restart.

use std::collections::HashSet;
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use anyhow::{Context, Result};
use log::{info, warn};

use crate::config::{Config, IpNet};
use crate::deny;
use crate::ebpf::{monotonic_ns, state_dir};
use crate::shutdown::Shutdown;

const NSEC_PER_SEC: u64 = 1_000_000_000;

/// Most entries taken from all lists together: the deny maps hold 65536
/// per address family, and the config file and `xdp-loader deny` need room.
pub const MAX_ENTRIES: usize = 50_000;

/// Largest list that is read; the proxy lists worth using are far smaller.
const MAX_BODY: u64 = 16 << 20;

/// Starts the refresh thread if `[lists] deny_urls` is set.
pub fn start(config: &Config, shutdown: &Arc<Shutdown>) -> Result<Option<JoinHandle<()>>> {
    if config.lists.deny_urls.is_empty() {
        return Ok(None);
    }
    let feeds = Feeds {
        urls: config.lists.deny_urls.clone(),
        interval: Duration::from_secs(config.lists.refresh_hours * 3600),
        dir: state_dir(config),
    };
    let shutdown = shutdown.clone();
    let handle = thread::Builder::new()
        .name("deny-feeds".into())
        .spawn(move || feeds.run(&shutdown))
        .context("failed to start the deny list thread")?;
    Ok(Some(handle))
}

struct Feeds {
    urls: Vec<String>,
    interval: Duration,
    dir: PathBuf,
}

impl Feeds {
    fn run(&self, shutdown: &Shutdown) {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(60)))
            .user_agent(format!("minecraft-xdp-guard/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        loop {
            if let Err(e) = self.refresh(&agent) {
                warn!("Deny lists: {e:#}");
            }
            if !shutdown.sleep(self.interval) {
                return;
            }
        }
    }

    fn refresh(&self, agent: &ureq::Agent) -> Result<()> {
        let mut nets = Vec::new();
        let mut seen = HashSet::new();
        for url in &self.urls {
            let body = match fetch(agent, url) {
                Ok(body) => body,
                Err(e) => {
                    // its bans from earlier runs stay until they expire
                    warn!("Deny list {url}: {e:#}");
                    continue;
                }
            };
            let list = parse_list(&body);
            let before = nets.len();
            for net in list.nets {
                if nets.len() == MAX_ENTRIES {
                    break;
                }
                if seen.insert(net.to_string()) {
                    nets.push(net);
                }
            }
            info!(
                "Deny list {url}: {} entries, {} new, {} lines skipped",
                list.count,
                nets.len() - before,
                list.skipped
            );
            if nets.len() == MAX_ENTRIES {
                warn!("Deny lists: only the first {MAX_ENTRIES} entries are used");
                break;
            }
        }
        if nets.is_empty() {
            return Ok(());
        }
        let until = monotonic_ns()? + 3 * self.interval.as_secs() * NSEC_PER_SEC;
        let set = deny::ban_until(&self.dir, &nets, until)?;
        info!(
            "Deny lists: {set} addresses banned for {}h",
            3 * self.interval.as_secs() / 3600
        );
        Ok(())
    }
}

fn fetch(agent: &ureq::Agent, url: &str) -> Result<String> {
    let response = agent.get(url).call().context("request failed")?;
    let mut body = String::new();
    response
        .into_body()
        .into_reader()
        .take(MAX_BODY)
        .read_to_string(&mut body)
        .context("failed to read the list")?;
    Ok(body)
}

/// What one list holds.
#[derive(Debug, Default)]
struct List {
    nets: Vec<IpNet>,
    /// Entries found, also those beyond MAX_ENTRIES.
    count: usize,
    /// Lines that are neither empty, a comment nor an address.
    skipped: usize,
}

/// Reads a list in the formats the public lists use: one address or network
/// per line, optionally followed by more columns or a `#` / `;` comment;
/// `address:port` lines of proxy lists count as the address.
fn parse_list(body: &str) -> List {
    let mut list = List::default();
    for line in body.lines() {
        let line = line.split(['#', ';']).next().unwrap_or_default();
        let Some(word) = line.split_whitespace().next() else {
            continue;
        };
        match parse_entry(word) {
            Some(net) => {
                list.count += 1;
                if list.nets.len() < MAX_ENTRIES {
                    list.nets.push(net);
                }
            }
            None => list.skipped += 1,
        }
    }
    list
}

fn parse_entry(word: &str) -> Option<IpNet> {
    if let Ok(net) = IpNet::parse(word) {
        return Some(net);
    }
    // 203.0.113.7:1080
    let (addr, port) = word.rsplit_once(':')?;
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    addr.parse::<Ipv4Addr>().ok()?;
    IpNet::parse(addr).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_public_list_formats() {
        let body = "\
# firehol ipset
#
1.0.19.98
198.51.100.0/24
203.0.113.7:1080
2001:db8::/48
192.0.2.1 # with a comment
192.0.2.2\tsocks5 DE
; spamhaus style comment
192.0.2.3 ; SBL123
not-an-address
192.0.2.4:http
";
        let list = parse_list(body);
        let nets: Vec<String> = list.nets.iter().map(ToString::to_string).collect();
        assert_eq!(
            nets,
            [
                "1.0.19.98/32",
                "198.51.100.0/24",
                "203.0.113.7/32",
                "2001:db8::/48",
                "192.0.2.1/32",
                "192.0.2.2/32",
                "192.0.2.3/32"
            ]
        );
        assert_eq!(list.count, 7);
        assert_eq!(list.skipped, 2);
    }

    #[test]
    fn caps_a_huge_list() {
        let body: String = (0..MAX_ENTRIES + 10)
            .map(|i| format!("10.{}.{}.{}\n", i >> 16 & 255, i >> 8 & 255, i & 255))
            .collect();
        let list = parse_list(&body);
        assert_eq!(list.nets.len(), MAX_ENTRIES);
        assert_eq!(list.count, MAX_ENTRIES + 10);
    }
}
