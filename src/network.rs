pub mod internet;
pub mod transactions;

use crate::{
    cli::{Failure, Result},
    inspect::{self, truthy},
    platform::{self, Host},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Output;
use std::time::Duration;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    schema: u8,
    name: String,
    class: String,
    slot: u8,
    tap: String,
    guest: Ipv4Addr,
    gateway: Ipv4Addr,
    mac: String,
    uplink: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Egress {
    destination: Ipv4Addr,
    port: u16,
    reason: String,
    #[serde(rename = "type")]
    kind: String,
}

pub fn addresses(slot: u8) -> Option<Value> {
    (slot < 64).then(|| {
        let octet = slot * 4;
        json!({"tap":format!("tap{slot}"),"gateway":format!("172.16.0.{}",octet+1),
            "guest":format!("172.16.0.{}",octet+2),"mac":format!("06:00:ac:10:00:{:02x}",octet+2)})
    })
}

pub fn valid_uplink(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:".contains(&byte))
}

pub fn run(host: &Host, name: &str) -> Result<u8> {
    if name == "root" || !inspect::vm_name(name) {
        return Err(Failure::refused(format!("Invalid VM name: {name}")));
    }
    let root = host.vms.join(name);
    let paths = root.join(".lifecycle");
    let config = inspect::config(host)?;
    let options = config.get(name);
    let state = platform::optional_json(&paths.join("registry.json"))?.unwrap_or(Value::Null);
    // Launch keeps the admission lock while systemd starts networking. A running
    // restart can get that lock itself, and an unmanaged launch cannot bypass
    // the slot reservation used by the legacy factory.
    let admission = if options.is_some() && state["phase"] == "running" {
        Some(platform::lock_file(
            &paths.join("admission.lock"),
            libc::LOCK_EX | libc::LOCK_NB,
            true,
        )?)
    } else {
        None
    };
    let _assignment = platform::assignment_lock(&host.vms)?;
    let metadata_path = root.join("vm.json");
    let metadata: Value =
        serde_json::from_reader(platform::open_owned(&metadata_path, 0o022, false)?)?;
    if truthy(&metadata["slot_transaction"]) || metadata["slot"].is_null() {
        return Err(Failure::refused(format!(
            "{name}: no available network slot; see vmnook slot status"
        )));
    }
    let record = read_record(&root, name, &metadata)?;
    let owners: Vec<_> = inspect::inventory(host)?
        .into_iter()
        .filter(|row| row["slot"] == record.slot)
        .collect();
    if owners.len() != 1 || owners[0]["name"] != name {
        return Err(Failure::refused(format!(
            "{name}: network slot ownership changed"
        )));
    }
    if let Some(options) = options {
        let check = crate::enrollment::status(host, &paths, name, Some(options));
        if check["state"] != "complete"
            || metadata["assignment_generation"]
                .as_str()
                .is_none_or(str::is_empty)
        {
            return Err(Failure::refused(format!(
                "{name}: complete host lifecycle enrollment and verify assignment first"
            )));
        }
        let policy = crate::policy::report(host, &root, name)?;
        if policy.is_mismatch() {
            return Err(Failure::refused(format!(
                "{name}: policy mismatch; stop VM and run policy bump"
            )));
        }
        let current = platform::optional_json(&paths.join("registry.json"))?.unwrap_or(Value::Null);
        match current["phase"].as_str() {
            Some("running")
                if admission.is_some() && running_process(host, name, &current["process"])? =>
            {
                if !command(host, "ip", &["link", "show", &record.tap])?
                    .status
                    .success()
                {
                    return Err(Failure::refused(format!(
                        "{name}: live TAP is gone; stop the VM and start it through vmnook"
                    )));
                }
            }
            Some("starting" | "restoring") if admission.is_none() => {
                let owner = platform::optional_json(Path::new("/run/vm-lifecycle/slots.json"))?
                    .unwrap_or(Value::Null);
                if !host.alive(&owner[name]) {
                    return Err(Failure::refused(format!(
                        "{name}: start this managed unit through vmnook start"
                    )));
                }
            }
            _ => {
                return Err(Failure::refused(format!(
                    "{name}: cannot confirm the running Firecracker process"
                )));
            }
        }
    } else if metadata.get("assignment_generation").is_some() {
        return Err(Failure::refused(format!(
            "{name}: complete host lifecycle enrollment first"
        )));
    }
    let interfaces = json!([{"iface_id":"net1","host_dev_name":record.tap,"guest_mac":record.mac}]);
    if platform::read_json(&root.join("firecracker.json"))?["network-interfaces"] != interfaces {
        return Err(Failure::refused(format!(
            "{name}: Firecracker network does not match the slot assignment"
        )));
    }
    let entries: Vec<Egress> =
        serde_json::from_value(metadata["egress"].clone()).map_err(|_| {
            Failure::refused("Each egress entry needs destination, port, reason and type")
        })?;
    crate::proxy::dlp::host::validate_vm(host, &metadata)?;
    let grant = internet::from_metadata(&metadata)?;
    validate_entries(host, &record, &entries, grant.is_none())?;
    apply(host, &record, &entries, grant.as_ref())?;
    println!(
        "Applied egress policy for {name} ({}): {}",
        record.class,
        crate::json::python_json(&metadata["egress"], true)?
    );
    Ok(0)
}

fn running_process(host: &Host, name: &str, identity: &Value) -> Result<bool> {
    if !host.alive(identity) {
        return Ok(false);
    }
    let unit = format!("firecracker-{name}.service");
    let output = platform::run(
        &host.systemctl,
        &["show", "--property=MainPID,ActiveState", &unit],
        Duration::from_secs(5),
    )?;
    let fields = String::from_utf8_lossy(&output.stdout);
    let pid = fields.lines().find_map(|line| {
        line.strip_prefix("MainPID=")
            .and_then(|value| value.parse::<u64>().ok())
    });
    Ok(output.status.success()
        && fields.lines().any(|line| line == "ActiveState=active")
        && pid == identity[1].as_u64())
}

fn read_record(root: &Path, name: &str, metadata: &Value) -> Result<Record> {
    let invalid = || Failure::refused(format!("{name}: invalid network.sh data record"));
    let file =
        platform::open_owned(&root.join("network.sh"), 0o022, false).map_err(|_| invalid())?;
    let data = platform::read_bounded(file, 64 << 10).map_err(|_| invalid())?;
    let record = serde_json::from_slice(&data).map_err(|_| invalid())?;
    verify_record(name, &record, metadata)?;
    Ok(record)
}

fn verify_record(name: &str, record: &Record, metadata: &Value) -> Result<()> {
    let identity =
        addresses(record.slot).ok_or_else(|| Failure::refused("Use a slot from 0 to 63"))?;
    let matched = [
        ("tap", record.tap.clone()),
        ("guest", record.guest.to_string()),
        ("gateway", record.gateway.to_string()),
        ("mac", record.mac.clone()),
    ]
    .iter()
    .all(|(key, value)| metadata[key] == *value && identity[key] == *value);
    if record.schema != 1
        || record.name != name
        || metadata["name"] != name
        || metadata["slot"] != record.slot
        || !matched
    {
        return Err(Failure::refused(
            "VM identity or addressing does not match network record",
        ));
    }
    if !valid_uplink(&record.uplink)
        || metadata["class"] != record.class
        || !matches!(record.class.as_str(), "member" | "test" | "service")
    {
        return Err(Failure::refused(
            "VM class or uplink does not match network record",
        ));
    }
    Ok(())
}

fn validate_entries(host: &Host, record: &Record, entries: &[Egress], direct: bool) -> Result<()> {
    for entry in entries {
        if entry.port == 0 {
            return Err(Failure::refused("Invalid TCP port"));
        }
        if entry.reason.trim().is_empty()
            || entry.reason.bytes().any(|byte| byte < 32 || byte == 127)
        {
            return Err(Failure::refused("A single-line reason is required"));
        }
        match entry.kind.as_str() {
            "nfs"
                if record.class == "member"
                    && entry.destination == record.gateway
                    && entry.port == 2049 => {}
            "nfs" => {
                return Err(Failure::refused(
                    "NFS is only allowed for members to their gateway on TCP/2049",
                ));
            }
            "model-proxy"
                if (record.class != "service" || crate::proxy::dlp::host::required(host)?)
                    && entry.destination == record.gateway
                    && entry.port == 18443 => {}
            "model-proxy" => {
                return Err(Failure::refused(
                    "The model proxy is only allowed to the VM gateway on TCP/18443 for member or test VMs",
                ));
            }
            "model-provider" | "other"
                if entry.kind == "model-provider" || record.class != "member" =>
            {
                crate::proxy::dlp::host::forbid_direct(host)?;
                if !external(entry.destination) {
                    return Err(Failure::refused(
                        "External destinations must be global IPv4 addresses",
                    ));
                }
                if !direct {
                    continue;
                }
                let route = ensure(
                    host,
                    "ip",
                    &["-4", "route", "get", &entry.destination.to_string()],
                )?;
                let route = String::from_utf8_lossy(&route.stdout);
                let words: Vec<_> = route.split_whitespace().collect();
                if !words.windows(2).any(|pair| pair[0] == "via")
                    || !words
                        .windows(2)
                        .any(|pair| pair[0] == "dev" && pair[1] == record.uplink)
                {
                    return Err(Failure::refused(
                        "External destination must route through the uplink gateway",
                    ));
                }
            }
            _ => {
                return Err(Failure::refused(
                    "Entry type is not allowed for this VM class",
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn external(ip: Ipv4Addr) -> bool {
    let [a, b, c, d] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_documentation()
        || a == 0
        || a >= 240
        || (a == 100 && (64..=127).contains(&b))
        || (a == 198 && (b == 18 || b == 19))
        || (a == 192 && b == 0 && c == 0 && d != 9 && d != 10))
}

fn command(host: &Host, tool: &str, args: &[&str]) -> Result<Output> {
    let path = match tool {
        "ip" => &host.ip,
        "iptables" => &host.iptables,
        "ip6tables" => &host.ip6tables,
        "sysctl" => &host.sysctl,
        _ => unreachable!("trusted network tool"),
    };
    Ok(platform::run(path, args, Duration::from_secs(10))?)
}

fn ensure(host: &Host, tool: &str, args: &[&str]) -> Result<Output> {
    let output = command(host, tool, args)?;
    if !output.status.success() {
        return Err(Failure::failed(format!(
            "{tool} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim_end()
        )));
    }
    Ok(output)
}

fn rule(host: &Host, tool: &str, action: &str, words: &[&str]) -> Result<bool> {
    let mut args = vec!["-w", "5", action];
    args.extend_from_slice(words);
    if action == "-C" {
        let status = command(host, tool, &args)?.status;
        if status.code() == Some(1) {
            return Ok(false);
        }
        if !status.success() {
            return Err(Failure::failed(format!(
                "{tool} could not check firewall rule"
            )));
        }
    } else {
        ensure(host, tool, &args)?;
    }
    Ok(true)
}

fn apply(
    host: &Host,
    record: &Record,
    entries: &[Egress],
    grant: Option<&internet::Grant>,
) -> Result<()> {
    apply_with_services(host, record, entries, grant, || {
        internet::firewall_and_worker(host, record, grant)
    })
}

fn apply_with_services(
    host: &Host,
    record: &Record,
    entries: &[Egress],
    grant: Option<&internet::Grant>,
    services: impl FnOnce() -> Result<()>,
) -> Result<()> {
    if grant.is_some() {
        crate::proxy::dlp::host::forbid_direct(host)?;
    }
    let tap = &record.tap;
    let guest = format!("{}/32", record.guest);
    let gateway = format!("{}/32", record.gateway);
    let incoming = format!("FC_{}_IN", record.name);
    let forward = format!("FC_{}_FWD", record.name);
    let comment = format!("fc-{}-guard", record.name);
    let gates = [
        ("INPUT", "-i", &incoming),
        ("FORWARD", "-i", &forward),
        ("FORWARD", "-o", &forward),
    ];
    for tool in ["iptables", "ip6tables"] {
        for (chain, direction, _) in gates {
            let words = [
                chain,
                direction,
                tap,
                "-m",
                "comment",
                "--comment",
                &comment,
                "-j",
                "DROP",
            ];
            if tool == "iptables" || !rule(host, tool, "-C", &words)? {
                rule(host, tool, "-I", &words)?;
            }
        }
    }
    if !command(host, "ip", &["link", "show", tap])?
        .status
        .success()
    {
        ensure(host, "ip", &["tuntap", "add", "dev", tap, "mode", "tap"])?;
    }
    ensure(
        host,
        "ip",
        &[
            "addr",
            "replace",
            &format!("{}/30", record.gateway),
            "dev",
            tap,
        ],
    )?;
    ensure(host, "ip", &["link", "set", tap, "up"])?;
    ensure(host, "sysctl", &["-w", "net.ipv4.ip_forward=1"])?;
    let append = |words: &[&str]| rule(host, "iptables", "-A", words);
    for chain in [&incoming, &forward] {
        if !command(host, "iptables", &["-w", "5", "-nL", chain])?
            .status
            .success()
        {
            rule(host, "iptables", "-N", &[chain])?;
        }
        rule(host, "iptables", "-F", &[chain])?;
    }
    const REPLIES: &[&str] = &[
        "-m",
        "conntrack",
        "--ctstate",
        "ESTABLISHED,RELATED",
        "--ctdir",
        "REPLY",
        "-j",
        "ACCEPT",
    ];
    append(&[&incoming, "!", "-s", &guest, "-j", "DROP"])?;
    append(&[&[incoming.as_str()][..], REPLIES].concat())?;
    append(&[&forward, "-i", tap, "!", "-s", &guest, "-j", "DROP"])?;
    for entry in entries {
        let dest = format!("{}/32", entry.destination);
        let port = entry.port.to_string();
        match entry.kind.as_str() {
            "nfs" => append(&[
                &incoming, "-d", &gateway, "-p", "tcp", "--dport", &port, "-j", "ACCEPT",
            ])?,
            "model-proxy" => append(&[
                &incoming, "-s", &guest, "-d", &gateway, "-p", "tcp", "--dport", &port, "-j",
                "ACCEPT",
            ])?,
            _ if grant.is_none() => {
                append(&[
                    &forward,
                    "-i",
                    tap,
                    "-o",
                    &record.uplink,
                    "-s",
                    &guest,
                    "-d",
                    &dest,
                    "-p",
                    "tcp",
                    "--dport",
                    &port,
                    "-j",
                    "ACCEPT",
                ])?;
                append(
                    &[
                        &[
                            &forward,
                            "-i",
                            record.uplink.as_str(),
                            "-o",
                            tap,
                            "-d",
                            &guest,
                            "-m",
                            "conntrack",
                            "--ctproto",
                            "tcp",
                            "--ctorigdst",
                            &dest,
                            "--ctorigdstport",
                            &port,
                        ][..],
                        REPLIES,
                    ]
                    .concat(),
                )?;
                true
            }
            _ => true,
        };
    }
    if grant.is_some() {
        let mark = format!("{}/{}", internet::FORWARD_MARK, internet::FORWARD_MARK);
        for (input, output) in [(tap, &record.uplink), (&record.uplink, tap)] {
            append(&[
                &forward, "-i", input, "-o", output, "-m", "mark", "--mark", &mark, "-j", "ACCEPT",
            ])?;
        }
        for (protocol, port) in [
            ("udp", internet::DNS_PORT),
            ("tcp", internet::DNS_PORT),
            ("tcp", internet::HTTP_PORT),
            ("tcp", internet::HTTPS_PORT),
        ] {
            append(&[
                &incoming,
                "-s",
                &guest,
                "-d",
                &gateway,
                "-p",
                protocol,
                "--dport",
                &port.to_string(),
                "-m",
                "conntrack",
                "--ctstate",
                "DNAT",
                "-j",
                "ACCEPT",
            ])?;
        }
    }
    // Fail blocked DNS immediately so synchronous lookups cannot stall guest services.
    append(&[
        &forward,
        "-i",
        tap,
        "-s",
        &guest,
        "-p",
        "udp",
        "--dport",
        "53",
        "-j",
        "REJECT",
        "--reject-with",
        "icmp-port-unreachable",
    ])?;
    for chain in [&incoming, &forward] {
        append(&[chain, "-j", "DROP"])?;
    }
    for (chain, direction, target) in gates {
        let link = [chain, direction, tap, "-j", target];
        clear_rule(host, &link)?;
        // Keep the new jumps behind the guards until both chains and NAT are ready.
        let position = if chain == "INPUT" { "2" } else { "3" };
        rule(
            host,
            "iptables",
            "-I",
            &[chain, position, direction, tap, "-j", target],
        )?;
    }
    let nat = |verb| {
        command(
            host,
            "iptables",
            &[
                "-w",
                "5",
                "-t",
                "nat",
                verb,
                "POSTROUTING",
                "-s",
                &guest,
                "-o",
                &record.uplink,
                "-j",
                "MASQUERADE",
            ],
        )
    };
    let nat_status = nat("-C")?.status;
    if !(nat_status.success() || nat_status.code() == Some(1) && nat("-A")?.status.success()) {
        return Err(Failure::failed("iptables could not set up guest NAT"));
    }
    services()?;
    for (chain, direction, _) in gates {
        clear_rule(
            host,
            &[
                chain,
                direction,
                tap,
                "-m",
                "comment",
                "--comment",
                &comment,
                "-j",
                "DROP",
            ],
        )?;
    }
    Ok(())
}

fn clear_rule(host: &Host, rule_args: &[&str]) -> Result<()> {
    for _ in 0..1024 {
        if !rule(host, "iptables", "-C", rule_args)? {
            return Ok(());
        }
        rule(host, "iptables", "-D", rule_args)?;
    }
    Err(Failure::failed("iptables rule count exceeded limit"))
}
