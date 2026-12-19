use std::fs;

use serde_json::{Value, json};

use crate::{network, platform::Host};

const NETWORK: &str = include_str!("../../../tests/fixtures/reference/network-legacy-test.txt");

pub(super) fn metadata(row: &Value) -> Option<Value> {
    if !matches!(row["class"].as_str(), None | Some("test"))
        || (!row["class"].is_null() && row["class"] != "test")
        || (!row["egress"].is_null() && row["egress"] != json!([]))
        || !row["assignment_generation"].is_null()
    {
        return None;
    }
    let mut next = row.clone();
    next["class"] = json!("test");
    next["egress"] = json!([]);
    Some(next)
}

pub(super) fn network(bytes: &[u8], row: &Value) -> Option<Value> {
    let next = metadata(row)?;
    if let Some(record) = super::network_record(bytes, &next) {
        return (serde_json::from_slice::<Value>(bytes).ok()? == record).then_some(record);
    }
    let script = std::str::from_utf8(bytes).ok()?;
    let uplink = script
        .lines()
        .find_map(|line| {
            line.strip_prefix("# Uplink interface recorded when this VM was created: ")
        })
        .filter(|uplink| network::valid_uplink(uplink))?;
    let slot = row["slot"].as_u64()?.try_into().ok()?;
    let addresses = network::addresses(slot)?;
    if addresses
        .as_object()?
        .iter()
        .any(|(key, value)| row[key] != *value)
    {
        return None;
    }
    let name = row["name"].as_str()?;
    let tap = row["tap"].as_str()?;
    let gateway = row["gateway"].as_str()?;
    let guest = row["guest"].as_str()?;
    // Render the known fixture in one pass. A VM named "ip" must never
    // change the ip command or another substitution in the script.
    let fields = regex::Regex::new(r"historical|172\.16\.0\.1[34]|tap3|eth0").unwrap();
    let expected = fields.replace_all(NETWORK, |m: &regex::Captures<'_>| match &m[0] {
        "historical" => name,
        "172.16.0.13" => gateway,
        "172.16.0.14" => guest,
        "tap3" => tap,
        "eth0" => uplink,
        _ => unreachable!(),
    });
    (script == expected).then(|| {
        json!({
            "schema": 1, "name": name, "slot": slot, "tap": tap, "gateway": gateway,
            "guest": guest, "mac": row["mac"], "class": "test", "uplink": uplink
        })
    })
}

#[cfg(test)]
#[test]
fn match_short_names_without_rewriting_script_commands() {
    let mut row = network::addresses(3).unwrap();
    row["slot"] = json!(3);
    for name in ["ip", "in", "sh", "for", "tap3", "eth0"] {
        row["name"] = json!(name);
        let script = NETWORK.replace("historical", name);
        assert_eq!(network(script.as_bytes(), &row).unwrap()["name"], name);
        let altered = script.replacen("ip link", "ip  link", 1);
        assert!(network(altered.as_bytes(), &row).is_none());
    }
}

pub(super) fn stale(host: &Host, state: &Value) -> bool {
    state["phase"] == "running"
        && state["snapshot"].is_null()
        && state["request"].is_null()
        && state["process"].as_array().is_some_and(|process| {
            process.len() == 3
                && process[1].as_u64().is_some_and(|pid| pid != 0)
                && process[2]
                    .as_str()
                    .is_some_and(|ticks| ticks.parse::<u64>().is_ok())
                && process[0].as_str().is_some_and(|boot| {
                    fs::read_to_string(host.proc.join("sys/kernel/random/boot_id"))
                        .is_ok_and(|current| !boot.is_empty() && boot != current.trim())
                })
        })
}

pub(super) fn service(host: &Host, name: &str) -> String {
    let path = host.vms.join(name);
    let path = path.display();
    let firecracker = host.firecracker.display();
    format!(
        "[Unit]\nDescription={name} Firecracker VM\nRequires=firecracker-network-{name}.service\nAfter=firecracker-network-{name}.service\n\n[Service]\nType=simple\nWorkingDirectory={path}\nRuntimeDirectory=firecracker-{name}\nRuntimeDirectoryMode=0700\nExecStart={firecracker} --api-sock /run/firecracker-{name}/api.sock --config-file {path}/firecracker.json\nRestart=no\nStandardInput=null\nStandardOutput=journal\nStandardError=journal\n"
    )
}

pub(super) fn launcher(name: &str) -> String {
    format!(
        "[Service]\nExecStart=\nExecStart=/usr/bin/python3 /usr/local/libexec/harness-{name}/vm-lifecycle.py --config /etc/harness-{name}/controller.json launch {name}\n"
    )
}
