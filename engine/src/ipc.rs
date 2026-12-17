//! The JSON-RPC vocabulary the service speaks to the engine over stdio.
//!
//! Every request the engine accepts is deserialised into one of these, so the
//! shape of the protocol is readable in one place rather than spread across
//! the handlers that act on it.

use gamepath_engine::direct_list::DirectSpec;
use gamepath_engine::policy::RuleSpec;
use gamepath_engine::relay_path::{NodeSpec, SessionMode};
use gamepath_engine::scheduler::Strategy;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Deserialize)]
pub(crate) struct Request {
    pub(crate) id: u64,
    pub(crate) command: String,
    #[serde(default)]
    pub(crate) payload: Value,
}

#[derive(Debug, Serialize)]
pub(crate) struct Response {
    pub(crate) id: u64,
    pub(crate) ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PrepareRequest {
    pub(crate) route_ids: Vec<String>,
    pub(crate) traffic_mode: String,
    pub(crate) rules: Vec<RuleSpec>,
    /// Absent for callers written before direct sessions existed.
    #[serde(default)]
    pub(crate) mode: SessionMode,
    /// A direct session has no relay, so these three carry nothing there.
    #[serde(default)]
    pub(crate) relay_host: String,
    #[serde(default)]
    pub(crate) relay_port: u16,
    #[serde(default)]
    pub(crate) enrollment_token: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProbeRequest {
    pub(crate) relay_host: String,
    pub(crate) relay_port: u16,
    pub(crate) enrollment_token: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WireGuardProbeRequest {
    pub(crate) relay_host: String,
    pub(crate) relay_port: u16,
    pub(crate) enrollment_token: String,
    pub(crate) wireguard_configs: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SessionRequest {
    /// Absent for callers written before direct sessions existed, all of which
    /// meant a relay session.
    #[serde(default)]
    pub(crate) mode: SessionMode,
    /// A direct session has no relay, so these three carry nothing there.
    #[serde(default)]
    pub(crate) relay_host: String,
    #[serde(default)]
    pub(crate) relay_port: u16,
    #[serde(default)]
    pub(crate) enrollment_token: String,
    #[serde(default)]
    pub(crate) nodes: Vec<NodeSpec>,
    #[serde(default)]
    pub(crate) wireguard_configs: Vec<String>,
    #[serde(default)]
    pub(crate) route_labels: Vec<String>,
    /// Smart is the safe default; all-paths is an explicit user choice for
    /// sending each packet on every healthy enabled route.
    #[serde(default = "default_relay_strategy")]
    pub(crate) strategy: Strategy,
}

fn default_relay_strategy() -> Strategy {
    Strategy::Adaptive
}

impl SessionRequest {
    /// Callers may send the tagged node list or, for WireGuard-only sessions,
    /// the original flat configuration list.
    pub(crate) fn resolved_nodes(&self) -> Vec<NodeSpec> {
        if !self.nodes.is_empty() {
            return self.nodes.clone();
        }
        self.wireguard_configs
            .iter()
            .enumerate()
            .map(|(index, config)| NodeSpec::WireGuard {
                config: config.clone(),
                label: self.route_labels.get(index).cloned(),
            })
            .collect()
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Socks5ProbeRequest {
    pub(crate) relay_host: String,
    pub(crate) relay_port: u16,
    pub(crate) enrollment_token: String,
    pub(crate) host: String,
    pub(crate) port: u16,
    #[serde(default)]
    pub(crate) username: Option<String>,
    #[serde(default)]
    pub(crate) password: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PacketCaptureRequest {
    pub(crate) traffic_mode: String,
    #[serde(default = "enabled")]
    pub(crate) other_session_app_dns: bool,
    #[serde(default)]
    pub(crate) rules: Vec<RuleSpec>,
    /// Whether name resolution should follow the tunnel.
    ///
    /// Defaults on, and defaults on for a caller that predates the setting:
    /// leaving lookups with the local resolver is what leaks them to the ISP,
    /// and on a filtered connection hands back poisoned answers while the
    /// tunnel beside them is healthy. Someone who wants the old behaviour is
    /// choosing it; someone who never heard of the setting should be protected.
    #[serde(default = "enabled")]
    pub(crate) remote_dns: bool,
    #[serde(default = "enabled")]
    pub(crate) automatic_icmp: bool,
    /// Answer repeated tunnelled lookups from an optimistic cache, see
    /// [`gamepath_engine::dns_cache`].
    #[serde(default = "enabled")]
    pub(crate) dns_cache: bool,
    /// Drop rule-selected traffic the session cannot carry rather than let it
    /// out on the normal connection. Off unless asked for, which is how every
    /// session behaved before the setting existed.
    #[serde(default)]
    pub(crate) kill_switch: bool,
    /// Where the other session's tunnel traffic goes. Kept out of this
    /// capture, and routed around this tunnel when it owns the default route,
    /// so neither session ever carries the other.
    #[serde(default)]
    pub(crate) foreign_bypass: Vec<std::net::Ipv4Addr>,
    /// GamePath's own node and relay names. Their lookups are neither
    /// redirected nor tunnelled, so each session resolves its own servers as
    /// if the other were off; a game node resolved through the VPN's proxy got
    /// a fake-IP answer and its route then ran through the VPN.
    #[serde(default)]
    pub(crate) own_hostnames: Vec<String>,
    /// The other session is starting or running. The VPN then leaves the
    /// machine's name lookups to the game and redirects only its own apps'.
    #[serde(default)]
    pub(crate) other_session_active: bool,
    /// Destinations that keep the normal connection, see
    /// [`gamepath_engine::direct_list`]. Only the VPN sends one.
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) direct: DirectSpec,
}

/// A field sent as `null` means the same as one left out.
fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

const fn enabled() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use gamepath_engine::relay_path::NodeSpec;
    use serde_json::json;

    fn session_request(payload: Value) -> SessionRequest {
        serde_json::from_value(payload).unwrap()
    }

    /// A caller that predates the setting means the protective behaviour. The
    /// opposite default would quietly leak every lookup to the local resolver
    /// after an upgrade, which on a filtered connection is also how a healthy
    /// tunnel comes to look broken.
    #[test]
    fn a_capture_request_without_the_setting_resolves_through_the_tunnel() {
        let request: PacketCaptureRequest =
            serde_json::from_value(json!({ "trafficMode": "split" })).unwrap();
        assert!(request.remote_dns);
    }

    #[test]
    fn a_request_from_before_the_vpn_keeps_its_old_behaviour() {
        let request: PacketCaptureRequest =
            serde_json::from_value(json!({ "trafficMode": "split" })).unwrap();
        assert!(!request.kill_switch);
        assert!(request.foreign_bypass.is_empty());
        let request: PacketCaptureRequest = serde_json::from_value(json!({
            "trafficMode": "split",
            "killSwitch": true,
            "foreignBypass": ["198.51.100.7"],
        }))
        .unwrap();
        assert!(request.kill_switch);
        assert_eq!(
            request.foreign_bypass,
            [std::net::Ipv4Addr::new(198, 51, 100, 7)]
        );
    }

    /// The game's capture request carries no direct list, and a `null` one
    /// must not fail a capture start either.
    #[test]
    fn a_missing_or_null_direct_list_is_empty() {
        for request in [
            json!({ "trafficMode": "split" }),
            json!({ "trafficMode": "split", "direct": null }),
        ] {
            let request: PacketCaptureRequest = serde_json::from_value(request).unwrap();
            assert_eq!(request.direct, DirectSpec::default());
        }
        let request: PacketCaptureRequest = serde_json::from_value(json!({
            "trafficMode": "all",
            "direct": { "networks": ["2.144.0.0/14"], "domains": ["*.ir"] },
        }))
        .unwrap();
        assert_eq!(request.direct.networks, ["2.144.0.0/14"]);
        assert_eq!(request.direct.domains, ["*.ir"]);
    }

    #[test]
    fn the_setting_is_carried_through_when_it_is_given() {
        for asked in [true, false] {
            let request: PacketCaptureRequest =
                serde_json::from_value(json!({ "trafficMode": "all", "remoteDns": asked }))
                    .unwrap();
            assert_eq!(request.remote_dns, asked);
        }
    }

    #[test]
    fn automatic_echo_routing_defaults_on_and_respects_opt_out() {
        let mut payload = json!({"trafficMode": "split"});
        let request: PacketCaptureRequest = serde_json::from_value(payload.clone()).unwrap();
        assert!(request.automatic_icmp);
        payload["automaticIcmp"] = json!(false);
        let request: PacketCaptureRequest = serde_json::from_value(payload).unwrap();
        assert!(!request.automatic_icmp);
    }

    /// On unless switched off, including for a service that predates it.
    #[test]
    fn the_dns_cache_is_on_unless_switched_off() {
        let request: PacketCaptureRequest =
            serde_json::from_value(json!({ "trafficMode": "all" })).unwrap();
        assert!(request.dns_cache);
        let request: PacketCaptureRequest =
            serde_json::from_value(json!({ "trafficMode": "all", "dnsCache": false })).unwrap();
        assert!(!request.dns_cache);
    }

    #[test]
    fn a_tagged_node_list_keeps_its_order_and_kinds() {
        let request = session_request(json!({
            "relayHost": "relay.example",
            "relayPort": 51821,
            "enrollmentToken": "gpe1_token",
            "nodes": [
                { "kind": "wireguard", "config": "[Interface]", "label": "Provider A" },
                { "kind": "socks5", "host": "127.0.0.1", "port": 2080, "label": "Local proxy" },
                { "kind": "socks5", "host": "proxy.example", "port": 1080,
                  "username": "player", "password": "secret" },
            ],
        }));
        let nodes = request.resolved_nodes();
        assert_eq!(nodes.len(), 3);
        assert!(matches!(nodes[0], NodeSpec::WireGuard { .. }));
        assert_eq!(nodes[0].label().as_deref(), Some("Provider A"));
        assert_eq!(nodes[1].label().as_deref(), Some("Local proxy"));
        assert_eq!(nodes[1].describe(), "SOCKS5 proxy 127.0.0.1:2080");
        assert_eq!(nodes[2].label(), None);
        assert_eq!(nodes[2].default_label(3), "SOCKS5 route 3");
        assert!(matches!(
            &nodes[2],
            NodeSpec::Socks5 { username, password, .. }
                if username.as_deref() == Some("player") && password.as_deref() == Some("secret")
        ));
    }

    #[test]
    fn a_wireguard_only_request_still_works_without_the_node_list() {
        let request = session_request(json!({
            "relayHost": "relay.example",
            "relayPort": 51821,
            "enrollmentToken": "gpe1_token",
            "wireguardConfigs": ["[Interface] one", "[Interface] two"],
            "routeLabels": ["Falcon", "  "],
        }));
        let nodes = request.resolved_nodes();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].label().as_deref(), Some("Falcon"));
        // A blank label falls back to the generated route name.
        assert_eq!(nodes[1].label(), None);
        assert_eq!(nodes[1].default_label(2), "WireGuard route 2");
    }

    #[test]
    fn a_request_without_a_mode_still_means_a_relay_session() {
        let request = session_request(json!({
            "relayHost": "relay.example",
            "relayPort": 51821,
            "enrollmentToken": "gpe1_token",
            "wireguardConfigs": ["[Interface] one"],
        }));
        assert_eq!(request.mode, SessionMode::Relay);
        assert_eq!(request.strategy, Strategy::Adaptive);
    }

    #[test]
    fn a_manual_request_keeps_all_healthy_paths_enabled() {
        let request = session_request(json!({
            "relayHost": "relay.example",
            "relayPort": 51821,
            "enrollmentToken": "gpe1_token",
            "strategy": "all-paths",
            "wireguardConfigs": ["[Interface] one"],
        }));
        assert_eq!(request.strategy, Strategy::AllPaths);
    }

    #[test]
    fn a_direct_request_carries_no_relay_details() {
        let request = session_request(json!({
            "mode": "direct",
            "nodes": [{ "kind": "wireguard", "config": "[Interface]", "label": "Provider A" }],
        }));
        assert_eq!(request.mode, SessionMode::Direct);
        assert_eq!(request.mode.as_str(), "direct");
        assert!(request.relay_host.is_empty());
        assert_eq!(request.relay_port, 0);
        assert!(request.enrollment_token.is_empty());
        assert_eq!(request.resolved_nodes().len(), 1);
    }
}
