use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSpec {
    pub kind: String,
    pub value: String,
    /// Which of a direct session's nodes carries the target. 0, the default
    /// node, for every caller that sends one node or none.
    #[serde(default)]
    pub node: u8,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct InterceptionPlan {
    pub mode: String,
    pub backend: String,
    pub application_paths: Vec<String>,
    pub folder_prefixes: Vec<String>,
    pub hostnames: Vec<String>,
    pub ip_networks: Vec<String>,
    pub protocols: Vec<String>,
    /// The node of every target not carried by the default one, keyed by its
    /// normalised value.
    #[serde(skip)]
    pub nodes: HashMap<String, u8>,
}

impl InterceptionPlan {
    /// The node that carries `target`, a normalised value from this plan.
    pub fn node_of(&self, target: &str) -> u8 {
        self.nodes.get(target).copied().unwrap_or(0)
    }
}

pub fn compile(mode: &str, rules: &[RuleSpec]) -> Result<InterceptionPlan, String> {
    if mode == "split" && rules.is_empty() {
        return Err("split mode requires at least one target".into());
    }
    compile_capture(mode, rules)
}

/// Disabling the last target on a running session leaves shared pings and
/// remote DNS active. Starting a new session still requires a target.
pub fn compile_capture(mode: &str, rules: &[RuleSpec]) -> Result<InterceptionPlan, String> {
    if mode == "all" {
        return Ok(InterceptionPlan {
            mode: mode.into(),
            backend: "wintun".into(),
            application_paths: Vec::new(),
            folder_prefixes: Vec::new(),
            hostnames: Vec::new(),
            ip_networks: Vec::new(),
            protocols: vec!["udp".into(), "tcp".into(), "icmp".into()],
            nodes: HashMap::new(),
        });
    }
    if mode != "split" {
        return Err("traffic mode must be all or split".into());
    }

    let mut plan = InterceptionPlan {
        mode: mode.into(),
        backend: "wfp".into(),
        application_paths: Vec::new(),
        folder_prefixes: Vec::new(),
        hostnames: Vec::new(),
        ip_networks: Vec::new(),
        protocols: vec!["udp".into(), "tcp".into(), "icmp".into()],
        nodes: HashMap::new(),
    };
    for rule in rules {
        let value = rule.value.trim();
        if value.is_empty() {
            return Err(format!("{} target cannot be empty", rule.kind));
        }
        let target = match rule.kind.as_str() {
            "application" => {
                let path = Path::new(value);
                if !path.is_absolute()
                    || !path
                        .extension()
                        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
                {
                    return Err(format!(
                        "application target must be an absolute .exe path: {value}"
                    ));
                }
                let path = normalize_windows_path(value);
                plan.application_paths.push(path.clone());
                path
            }
            "folder" => {
                if !Path::new(value).is_absolute() {
                    return Err(format!("folder target must be an absolute path: {value}"));
                }
                let folder = normalize_windows_path(value)
                    .trim_end_matches('\\')
                    .to_owned();
                plan.folder_prefixes.push(folder.clone());
                folder
            }
            "hostname" => {
                let hostname = normalize_hostname(value)?;
                plan.hostnames.push(hostname.clone());
                hostname
            }
            "ip" => {
                let network = normalize_ip_network(value)?;
                plan.ip_networks.push(network.clone());
                network
            }
            other => return Err(format!("unsupported target type: {other}")),
        };
        if rule.node == 0 {
            plan.nodes.remove(&target);
        } else {
            plan.nodes.insert(target, rule.node);
        }
    }
    Ok(plan)
}

fn normalize_windows_path(value: &str) -> String {
    value.replace('/', "\\").to_lowercase()
}

fn normalize_hostname(value: &str) -> Result<String, String> {
    let value = value.trim().trim_end_matches('.').to_lowercase();
    let host = value.strip_prefix("*.").unwrap_or(&value);
    if host.is_empty()
        || host.contains("://")
        || host.contains('/')
        || host.split('.').any(|label| {
            label.is_empty()
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || character == '-')
        })
    {
        return Err(format!("invalid hostname target: {value}"));
    }
    Ok(if value.starts_with("*.") {
        format!("*.{host}")
    } else {
        host.into()
    })
}

fn normalize_ip_network(value: &str) -> Result<String, String> {
    let (address, prefix) = value
        .split_once('/')
        .map_or((value, None), |(address, prefix)| (address, Some(prefix)));
    let address: IpAddr = address
        .parse()
        .map_err(|_| format!("invalid IP target: {value}"))?;
    let max_prefix = if address.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        Some(prefix) => prefix
            .parse::<u8>()
            .map_err(|_| format!("invalid CIDR prefix: {value}"))?,
        None => max_prefix,
    };
    if prefix > max_prefix {
        return Err(format!("CIDR prefix is out of range: {value}"));
    }
    Ok(format!("{address}/{prefix}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_traffic_uses_wintun_without_rules() {
        let plan = compile("all", &[]).unwrap();
        assert_eq!(plan.backend, "wintun");
    }

    #[test]
    fn shared_capture_survives_disabling_the_last_target() {
        assert!(compile("split", &[]).is_err());
        let plan = compile_capture("split", &[]).unwrap();
        assert!(plan.ip_networks.is_empty());
        assert_eq!(plan.protocols, ["udp", "tcp", "icmp"]);
    }

    #[test]
    fn split_rules_compile_to_wfp_policy() {
        let rules = vec![
            RuleSpec {
                kind: "application".into(),
                value: r"C:\Games\Demo\game.exe".into(),
                node: 0,
            },
            RuleSpec {
                kind: "folder".into(),
                value: r"C:\Games\Demo".into(),
                node: 0,
            },
            RuleSpec {
                kind: "hostname".into(),
                value: "*.Game.Example.COM".into(),
                node: 0,
            },
            RuleSpec {
                kind: "ip".into(),
                value: "203.0.113.0/24".into(),
                node: 0,
            },
        ];
        let plan = compile("split", &rules).unwrap();
        assert_eq!(plan.backend, "wfp");
        assert_eq!(plan.hostnames, ["*.game.example.com"]);
        assert_eq!(plan.ip_networks, ["203.0.113.0/24"]);
    }

    #[test]
    fn each_target_keeps_the_node_its_rule_names() {
        let rules = [
            RuleSpec {
                kind: "application".into(),
                value: r"C:\Apps\Chat.exe".into(),
                node: 2,
            },
            RuleSpec {
                kind: "hostname".into(),
                value: "*.Example.com".into(),
                node: 1,
            },
            RuleSpec {
                kind: "ip".into(),
                value: "198.51.100.7".into(),
                node: 0,
            },
        ];
        let plan = compile("split", &rules).unwrap();
        assert_eq!(plan.node_of(r"c:\apps\chat.exe"), 2);
        assert_eq!(plan.node_of("*.example.com"), 1);
        assert_eq!(plan.node_of("198.51.100.7/32"), 0);
        // Only targets off the default node are stored.
        assert_eq!(plan.nodes.len(), 2);
    }

    #[test]
    fn bad_cidr_is_rejected() {
        let rules = [RuleSpec {
            kind: "ip".into(),
            value: "10.0.0.0/44".into(),
            node: 0,
        }];
        assert!(compile("split", &rules).is_err());
    }
}
