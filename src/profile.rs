use crate::platform::{self, Host};
use std::collections::HashSet;
use std::path::Path;
use yaml_serde::Value;

pub fn configured_model(host: &Host, disk: &Path, name: &str) -> Option<String> {
    platform::open_owned(disk, 0o077, false).ok()?;
    let passwd = guest_file(host, disk, "/etc/passwd")?;
    let home = passwd.lines().find_map(|line| {
        let fields = line.split(':').collect::<Vec<_>>();
        (fields.len() == 7 && fields[0] == name).then(|| fields[5])
    })?;
    if home.len() < 2
        || !home.starts_with('/')
        || home.split('/').any(|part| part == "..")
        || !home
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_./-".contains(&byte))
    {
        return None;
    }
    let path = format!("{home}/.dsh/profiles/web/cordis.patch.yml");
    model(&guest_file(host, disk, &path)?)
}

pub(crate) fn parse(profile: &str) -> Option<Value> {
    if !crate::model::plain_yaml(profile.as_bytes()) {
        return None;
    }
    yaml_serde::from_str(profile).ok()
}

pub(crate) fn model(profile: &str) -> Option<String> {
    let parsed = parse(profile)?;
    let entries = parsed.as_sequence()?;
    let mut ids = HashSet::new();
    let mut result = None;
    for entry in entries {
        let id = entry.get("id")?.as_str()?;
        if !ids.insert(id) {
            return None;
        }
        if id == "agent-default-model" {
            let config = entry.get("config")?;
            let printable = |key| {
                config
                    .get(key)?
                    .as_str()
                    .filter(|value| !value.is_empty() && !value.chars().any(char::is_control))
            };
            result = Some(format!(
                "{}/{}",
                printable("provider")?,
                printable("model")?
            ));
        }
    }
    result
}

fn guest_file(host: &Host, disk: &Path, path: &str) -> Option<String> {
    let info = platform::debugfs(host, disk, &format!("stat {path}"), 2)?;
    let size = info
        .split_whitespace()
        .collect::<Vec<_>>()
        .windows(2)
        .find_map(|pair| (pair[0] == "Size:").then(|| pair[1]))?
        .parse::<u64>()
        .ok()?;
    if size > 1 << 20 || !info.contains("Type: regular ") {
        return None;
    }
    platform::debugfs(host, disk, &format!("cat {path}"), 2)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reads_harness_yaml_and_rejects_duplicate_entries() {
        let profile = "- id: agent-default-model\n  config:\n    provider: deepseek\n    model: 'deepseek-chat'\n";
        assert_eq!(model(profile).as_deref(), Some("deepseek/deepseek-chat"));
        assert_eq!(model(&profile.repeat(2)), None);
        for provider in ["&source deepseek", "!!str deepseek"] {
            assert!(
                model(&profile.replace("provider: deepseek", &format!("provider: {provider}")))
                    .is_none()
            );
        }
        assert!(parse("- &base {id: foo}\n- *base").is_none());
        assert!(model(&format!("{profile}    model: twice\n")).is_none());
    }
}
