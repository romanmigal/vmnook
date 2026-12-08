use super::{Mode, Record};
use crate::cli::{Failure, Result};
use crate::platform::Host;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Write;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};
use std::time::Duration;
use wait_timeout::ChildExt;

pub const DNS_ADDRESS: &str = "192.0.0.53";
pub const DNS_PORT: u16 = 15353;
pub const HTTP_PORT: u16 = 15080;
pub const HTTPS_PORT: u16 = 15443;
pub const FORWARD_MARK: &str = "0x40000000";
pub const NFT: &str = "/usr/sbin/nft";
const SPECIAL: &str = "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/3";

fn table(name: &str) -> String {
    format!("vmnook_internet_{}", name.replace('-', "_"))
}

pub fn proxy_mark(slot: u8) -> u32 {
    0x20000000 | u32::from(slot)
}

fn nft(script: &str) -> Result<()> {
    let mut input = tempfile::tempfile()?;
    input.write_all(script.as_bytes())?;
    std::io::Seek::rewind(&mut input)?;
    let mut child = Command::new(NFT)
        .args(["-f", "-"])
        .stdin(input)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    if child.wait_timeout(Duration::from_secs(8))?.is_none() {
        child.kill()?;
        child.wait()?;
        return Err(Failure::failed("Internet firewall update timed out"));
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(Failure::failed(format!(
            "Internet firewall update failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

pub fn remove(name: &str) -> Result<()> {
    let table = table(name);
    nft(&format!("add table ip {table}\ndelete table ip {table}\n"))
}

/// None keeps local services while the persistent policy or worker is changing.
pub fn replace(host: &Host, record: &Record, mode: Option<Mode>) -> Result<()> {
    let gateways = if mode.is_some() {
        gateways(host, &record.uplink)?
    } else {
        BTreeSet::new()
    };
    nft(&rules(record, mode, &gateways))
}

fn gateways(host: &Host, uplink: &str) -> Result<BTreeSet<Ipv4Addr>> {
    let routes = super::super::ensure(
        host,
        "ip",
        &["-j", "-4", "route", "show", "table", "all", "dev", uplink],
    )?;
    let routes: Vec<Value> = serde_json::from_slice(&routes.stdout)?;
    Ok(routes
        .iter()
        .flat_map(|route| {
            std::iter::once(route).chain(route["nexthops"].as_array().into_iter().flatten())
        })
        .filter_map(|route| route["gateway"].as_str()?.parse().ok())
        .collect())
}

fn rules(record: &Record, mode: Option<Mode>, gateways: &BTreeSet<Ipv4Addr>) -> String {
    let Record {
        tap,
        uplink,
        guest,
        gateway,
        ..
    } = record;
    let table = table(&record.name);
    let mut rules =
        format!("add table ip {table}\ndelete table ip {table}\nadd table ip {table}\n");
    let mut add = |line: &str| writeln!(rules, "add {line}").unwrap();
    add(&format!(
        "chain ip {table} host_input {{ type filter hook input priority -5; }}"
    ));
    add(&format!(
        "chain ip {table} guest_forward {{ type filter hook forward priority -5; }}"
    ));
    add(&format!(
        "chain ip {table} host_output {{ type filter hook output priority -5; }}"
    ));
    add(&format!(
        "set ip {table} special {{ type ipv4_addr; flags interval; elements = {{ {SPECIAL} }}; }}"
    ));
    if mode.is_some() {
        add(&format!(
            "set ip {table} uplink_gateways {{ type ipv4_addr; }}"
        ));
        if !gateways.is_empty() {
            let gateways = gateways
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            add(&format!(
                "element ip {table} uplink_gateways {{ {gateways} }}"
            ));
        }
    }
    if mode == Some(Mode::Except) {
        add(&format!("set ip {table} denied {{ type ipv4_addr; }}"));
        add(&format!(
            "set ip {table} lease {{ type ipv4_addr; flags timeout; }}"
        ));
    }
    let services = if mode == Some(Mode::Only) {
        format!("{DNS_PORT}, {HTTP_PORT}, {HTTPS_PORT}")
    } else {
        DNS_PORT.to_string()
    };
    if mode.is_some() {
        add(&format!(
            "chain ip {table} guest_nat {{ type nat hook prerouting priority -105; }}"
        ));
        for protocol in ["udp", "tcp"] {
            add(&format!(
                "rule ip {table} guest_nat iifname \"{tap}\" ip saddr {guest} ip daddr {DNS_ADDRESS} {protocol} dport 53 dnat to {gateway}:{DNS_PORT}"
            ));
        }
        if mode == Some(Mode::Only) {
            for (original, internal) in [(80, HTTP_PORT), (443, HTTPS_PORT)] {
                add(&format!(
                    "rule ip {table} guest_nat iifname \"{tap}\" ip saddr {guest} ip daddr != @special fib daddr type unicast tcp dport {original} dnat to {gateway}:{internal}"
                ));
            }
            let mark = proxy_mark(record.slot);
            add(&format!(
                "rule ip {table} host_output meta mark {mark} oifname \"{uplink}\" ip daddr != @special ip daddr != @uplink_gateways rt nexthop @uplink_gateways accept"
            ));
        }
        add(&format!(
            "rule ip {table} host_input iifname \"{tap}\" ip saddr {guest} ip daddr {gateway} ct status dnat tcp dport {{ {services} }} accept"
        ));
        add(&format!(
            "rule ip {table} host_input iifname \"{tap}\" ip saddr {guest} ip daddr {gateway} ct status dnat udp dport {DNS_PORT} accept"
        ));
    }
    add(&format!(
        "rule ip {table} host_input iifname \"{tap}\" ip daddr {gateway} tcp dport {{ {DNS_PORT}, {HTTP_PORT}, {HTTPS_PORT} }} drop"
    ));
    add(&format!(
        "rule ip {table} host_input iifname \"{tap}\" ip daddr {gateway} udp dport {DNS_PORT} drop"
    ));
    let mark = proxy_mark(record.slot);
    add(&format!(
        "rule ip {table} host_output meta mark {mark} drop"
    ));
    if mode.is_none() {
        add(&format!(
            "rule ip {table} host_output oifname \"{tap}\" ip saddr {gateway} tcp sport {{ {DNS_PORT}, {HTTP_PORT}, {HTTPS_PORT} }} drop"
        ));
        add(&format!(
            "rule ip {table} host_output oifname \"{tap}\" ip saddr {gateway} udp sport {DNS_PORT} drop"
        ));
    }
    if matches!(mode, Some(Mode::All | Mode::Except)) {
        let outbound = format!(
            "iifname \"{tap}\" oifname \"{uplink}\" ip saddr {guest} ip daddr != @special ct original ip daddr != @special ip daddr != @uplink_gateways rt nexthop @uplink_gateways"
        );
        let inbound = format!(
            "iifname \"{uplink}\" oifname \"{tap}\" ip daddr {guest} ip saddr != @special ct original ip daddr != @special"
        );
        let (send, receive) = if mode == Some(Mode::Except) {
            (
                "ip saddr @lease ip daddr != @denied ct original ip daddr != @denied",
                "ip daddr @lease ip saddr != @denied ct original ip daddr != @denied",
            )
        } else {
            ("", "")
        };
        add(&format!(
            "rule ip {table} guest_forward {outbound} {send} ct direction original meta mark set meta mark | {FORWARD_MARK} accept"
        ));
        add(&format!(
            "rule ip {table} guest_forward {inbound} {receive} ct direction reply ct state established,related meta mark set meta mark | {FORWARD_MARK} accept"
        ));
    }
    add(&format!(
        "rule ip {table} guest_forward iifname \"{tap}\" drop"
    ));
    add(&format!(
        "rule ip {table} guest_forward oifname \"{tap}\" drop"
    ));
    rules
}

pub fn refresh(record: &Record, denied: &BTreeSet<Ipv4Addr>, remaining: Duration) -> Result<()> {
    let table = table(&record.name);
    let mut script = format!("flush set ip {table} denied\nflush set ip {table} lease\n");
    if !denied.is_empty() {
        let addresses = denied
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(script, "add element ip {table} denied {{ {addresses} }}").unwrap();
    }
    if remaining.as_millis() > 0 {
        writeln!(
            script,
            "add element ip {table} lease {{ {} timeout {}ms }}",
            record.guest,
            remaining.as_millis()
        )
        .unwrap();
    }
    nft(&script)
}

pub fn exists(name: &str) -> Result<bool> {
    let path = std::path::Path::new(NFT);
    if !path.exists() {
        return Ok(false);
    }
    let output = crate::platform::run(path, &["-j", "list", "tables"], Duration::from_secs(5))?;
    if !output.status.success() {
        return Err(Failure::failed("Could not inspect internet firewall rules"));
    }
    let expected = table(name);
    let listing: Value = serde_json::from_slice(&output.stdout)?;
    Ok(listing["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|entry| entry["table"]["family"] == "ip" && entry["table"]["name"] == expected))
}
