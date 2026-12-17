#![cfg(windows)]

use crate::session::{DataReceiver, SenderCache, SessionNodes, WireGuardSessionManager};
use gamepath_engine::direct_list::{DirectList, DirectSpec, MAX_LEARNED};
use gamepath_engine::dns_cache::{Delivery as DnsDelivery, DnsCache, Outcome as DnsOutcome};
use gamepath_engine::fragment_router::{
    Action as FragmentAction, FragmentRouter, Route as FragmentRoute, Ticket as FragmentTicket,
};
use gamepath_engine::mtu::EffectiveMtu;
use gamepath_engine::policy::{InterceptionPlan, RuleSpec, compile_capture as compile};
use gamepath_engine::role::Role;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ffi::{CString, OsString, c_char, c_void};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, ToSocketAddrs};
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::NetworkManagement::IpHelper::TCP_TABLE_OWNER_PID_ALL;
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

mod echo;

type OpenFn = unsafe extern "C" fn(*const c_char, u32, i16, u64) -> isize;
type RecvFn = unsafe extern "C" fn(isize, *mut c_void, u32, *mut u32, *mut Address) -> i32;
type SendFn = unsafe extern "C" fn(isize, *const c_void, u32, *mut u32, *const Address) -> i32;
type CloseFn = unsafe extern "C" fn(isize) -> i32;
type ShutdownFn = unsafe extern "C" fn(isize, u32) -> i32;
type SetParamFn = unsafe extern "C" fn(isize, u32, u64) -> i32;
type ChecksumsFn = unsafe extern "C" fn(*mut c_void, u32, *mut Address, u64) -> i32;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NetworkData {
    interface_index: u32,
    subinterface_index: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SocketData {
    endpoint_id: u64,
    _parent_endpoint_id: u64,
    process_id: u32,
    _local_address: [u32; 4],
    _remote_address: [u32; 4],
    local_port: u16,
    remote_port: u16,
    protocol: u8,
    _padding: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
union AddressData {
    network: NetworkData,
    socket: SocketData,
    reserved: [u8; 64],
}

impl Default for AddressData {
    fn default() -> Self {
        Self { reserved: [0; 64] }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct Address {
    _timestamp: i64,
    flags: u32,
    _reserved: u32,
    data: AddressData,
}

impl Address {
    fn event(self) -> u8 {
        ((self.flags >> 8) & 0xff) as u8
    }

    fn network_data(self) -> NetworkData {
        unsafe { self.data.network }
    }

    fn socket_data(self) -> SocketData {
        unsafe { self.data.socket }
    }

    fn inbound(interface_index: u32, subinterface_index: u32) -> Self {
        Self {
            data: AddressData {
                network: NetworkData {
                    interface_index,
                    subinterface_index,
                },
            },
            ..Self::default()
        }
    }
}

struct Api {
    _library: libloading::Library,
    recv: RecvFn,
    send: SendFn,
    close: CloseFn,
    shutdown: ShutdownFn,
    set_param: SetParamFn,
    checksums: ChecksumsFn,
}

unsafe impl Send for Api {}
unsafe impl Sync for Api {}

pub(crate) struct Handle {
    api: Arc<Api>,
    raw: isize,
}

unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Handle {
    pub(crate) fn open(
        path: &Path,
        filter: &str,
        layer: u32,
        priority: i16,
        flags: u64,
    ) -> Result<Self, String> {
        let filter = CString::new(filter).map_err(|_| "WinDivert filter contains NUL")?;
        unsafe {
            let library = libloading::Library::new(path)
                .map_err(|error| format!("could not load WinDivert: {error}"))?;
            let open = *library
                .get::<OpenFn>(b"WinDivertOpen\0")
                .map_err(|error| error.to_string())?;
            let api = Arc::new(Api {
                recv: *library
                    .get::<RecvFn>(b"WinDivertRecv\0")
                    .map_err(|error| error.to_string())?,
                send: *library
                    .get::<SendFn>(b"WinDivertSend\0")
                    .map_err(|error| error.to_string())?,
                close: *library
                    .get::<CloseFn>(b"WinDivertClose\0")
                    .map_err(|error| error.to_string())?,
                shutdown: *library
                    .get::<ShutdownFn>(b"WinDivertShutdown\0")
                    .map_err(|error| error.to_string())?,
                set_param: *library
                    .get::<SetParamFn>(b"WinDivertSetParam\0")
                    .map_err(|error| error.to_string())?,
                checksums: *library
                    .get::<ChecksumsFn>(b"WinDivertHelperCalcChecksums\0")
                    .map_err(|error| error.to_string())?,
                _library: library,
            });
            let raw = open(filter.as_ptr(), layer, priority, flags);
            if raw == -1 {
                return Err(format!(
                    "WinDivertOpen failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(Self { api, raw })
        }
    }

    fn recv(&self, capacity: usize) -> Result<(Vec<u8>, Address), String> {
        let mut packet = vec![0_u8; capacity];
        let mut length = 0;
        let mut address = Address::default();
        let pointer = if capacity == 0 {
            std::ptr::null_mut()
        } else {
            packet.as_mut_ptr().cast()
        };
        if unsafe {
            (self.api.recv)(
                self.raw,
                pointer,
                capacity as u32,
                &mut length,
                &mut address,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error().to_string());
        }
        packet.truncate(length as usize);
        Ok((packet, address))
    }

    pub(crate) fn recv_into(&self, packet: &mut [u8]) -> Result<(usize, Address), std::io::Error> {
        let mut length = 0;
        let mut address = Address::default();
        if unsafe {
            (self.api.recv)(
                self.raw,
                packet.as_mut_ptr().cast(),
                packet.len() as u32,
                &mut length,
                &mut address,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        Ok((length as usize, address))
    }

    pub(crate) fn send(&self, packet: &[u8], address: &Address) -> Result<(), String> {
        let mut sent = 0;
        if unsafe {
            (self.api.send)(
                self.raw,
                packet.as_ptr().cast(),
                packet.len() as u32,
                &mut sent,
                address,
            )
        } == 0
            || sent as usize != packet.len()
        {
            Err(std::io::Error::last_os_error().to_string())
        } else {
            Ok(())
        }
    }

    pub(crate) fn set_param(&self, parameter: u32, value: u64) -> Result<(), String> {
        if unsafe { (self.api.set_param)(self.raw, parameter, value) } == 0 {
            Err(std::io::Error::last_os_error().to_string())
        } else {
            Ok(())
        }
    }

    fn checksums(&self, packet: &mut [u8], address: &mut Address) -> Result<(), String> {
        self.checksums_with(packet, address, 0)
    }

    /// The IPv4 header checksum alone, for a fragment: the helper refuses to
    /// compute a transport checksum over a datagram it only has part of.
    fn ip_checksum(&self, packet: &mut [u8], address: &mut Address) -> Result<(), String> {
        // WINDIVERT_HELPER_NO_ICMP_CHECKSUM | NO_TCP_CHECKSUM | NO_UDP_CHECKSUM
        self.checksums_with(packet, address, 2 | 8 | 16)
    }

    fn checksums_with(
        &self,
        packet: &mut [u8],
        address: &mut Address,
        flags: u64,
    ) -> Result<(), String> {
        if unsafe {
            (self.api.checksums)(
                packet.as_mut_ptr().cast(),
                packet.len() as u32,
                address,
                flags,
            )
        } == 0
        {
            Err(std::io::Error::last_os_error().to_string())
        } else {
            Ok(())
        }
    }

    pub(crate) fn shutdown_receive(&self) {
        unsafe {
            (self.api.shutdown)(self.raw, 1);
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            (self.api.close)(self.raw);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct ReturnKey {
    protocol: u8,
    remote_ip: Ipv4Addr,
    local_port: u16,
    remote_port: u16,
}

#[derive(Clone)]
struct ReturnPath {
    local_ip: Ipv4Addr,
    interface_index: u32,
    subinterface_index: u32,
    process_id: Option<u32>,
    usage: Arc<AppUsage>,
    last_seen: Instant,
    /// Set for a redirected lookup: replies are rewritten to come from it.
    resolver: Option<Ipv4Addr>,
    /// The node carrying the flow. It keeps it until the flow ends, so a
    /// rule edit never moves a live connection to another source address.
    node: u8,
}

#[derive(Default)]
struct AppUsage {
    sent: AtomicU64,
    received: AtomicU64,
}

#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct HandledConnection {
    application: String,
    destination_ip: Ipv4Addr,
    destination_port: u16,
    protocol: String,
    started_at: u64,
    /// Filled in when diagnostics are read, off the capture loop.
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    #[serde(skip)]
    process_id: Option<u32>,
    /// The node carrying it, so the window can say which one each app uses.
    node: u8,
}

/// A packet that is not ours, waiting to be put back on the network stack.
///
/// Reinjection is a syscall, and on this configuration it happens for every
/// outbound packet on the machine that is not selected. Doing it on the capture
/// loop puts the game's packets behind a download's: they share one loop, so
/// each reinject syscall is latency the next selected packet inherits. Handing
/// them to a dedicated thread takes that cost off the path game traffic uses.
struct Bypass {
    packet: Vec<u8>,
    address: Address,
}

/// Bypass packets held before the capture loop reinjects inline instead.
///
/// Deep enough to absorb a burst, and overflow is never a drop: the packet
/// belongs to some other application, and losing it to make room would break
/// that application's connection.
const BYPASS_QUEUE_DEPTH: usize = 2048;

/// Bytes the bypass queue may hold, checked alongside the depth.
///
/// The depth alone does not bound memory: with send offload Windows hands
/// WinDivert segments far larger than an MTU, so 2048 of them could be well
/// over a hundred megabytes. This is the bound that actually holds.
const BYPASS_QUEUE_BYTES: usize = 4 * 1024 * 1024;

/// Packet processing above this duration can be felt by the selected game
/// even when every tunnel probe remains healthy.
const SLOW_CAPTURE_LOOP: Duration = Duration::from_millis(100);

/// Capture anomalies are combined into one line and never emitted more often
/// than this, even during a large burst.
const CAPTURE_ANOMALY_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// Soft ceiling for reply routing state.
///
/// Socket close notifications normally remove these entries. The ceiling is a
/// second line of defence for providers, drivers, or abrupt process exits that
/// fail to produce a close event. An active path is never evicted to enforce it.
const RETURN_PATH_TARGET: usize = 4096;

/// Dead process checks are deliberately off the packet path. Two seconds is
/// quick enough for the UI and port reuse while remaining negligible beside
/// the socket-event stream.
const PROCESS_REAP_INTERVAL: Duration = Duration::from_secs(2);

/// Never tear down a route from one fallible system snapshot. Socket close
/// events are authoritative; fallback cleanup requires about 30 seconds of
/// consecutive evidence so a protected process or a table race cannot disrupt
/// an active game.
const STALE_FLOW_CONFIRMATIONS: u8 = 15;

/// The connection list is a live view, not session history. A flow remains
/// visible briefly between packets so ordinary game traffic does not flicker.
const ACTIVE_CONNECTION_WINDOW: Duration = Duration::from_secs(30);

/// Each selected remote endpoint is logged once per window, at most
/// `DESTINATION_LOG_LIMIT` of them. A per-session cap was spent within two
/// seconds of a Steam game starting - its SDR ping-location probes reach ~60
/// Valve relays - so the match server joined minutes later was never logged.
const DESTINATION_LOG_LIMIT: usize = 64;
const DESTINATION_LOG_WINDOW: Duration = Duration::from_secs(10 * 60);

struct DestinationLog {
    window_started: Instant,
    logged: HashSet<(u8, Ipv4Addr, u16)>,
}

impl DestinationLog {
    fn new() -> Self {
        Self {
            window_started: Instant::now(),
            logged: HashSet::new(),
        }
    }

    fn first_seen(&mut self, destination: (u8, Ipv4Addr, u16), now: Instant) -> bool {
        if now.saturating_duration_since(self.window_started) >= DESTINATION_LOG_WINDOW {
            self.window_started = now;
            self.logged.clear();
        }
        self.logged.len() < DESTINATION_LOG_LIMIT && self.logged.insert(destination)
    }
}

/// Capture threads reading the shared WinDivert handle.
///
/// WinDivert supports concurrent receives on one handle, which is what stops a
/// burst of unrelated traffic from queueing ahead of the game's packets. Kept
/// small: the work each thread does per packet is a parse and a hash lookup,
/// and the tunnel enqueue serialises anyway, so a handful is enough to keep the
/// driver's queue drained.
fn capture_thread_count() -> usize {
    // Overridable so a machine that misbehaves with concurrent receives can be
    // pinned to a single reader without a rebuild.
    if let Some(count) = std::env::var("GAMEPATH_CAPTURE_THREADS")
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
    {
        return count.clamp(1, 8);
    }
    // Never more readers than the machine has cores: on a single-core box the
    // extra threads would only take turns, and a capture thread blocked in
    // `recv` is not what needs parallelising there.
    std::thread::available_parallelism()
        .map(|count| count.get().min(4))
        .unwrap_or(1)
}

struct PendingSyn {
    packet: Vec<u8>,
    address: Address,
    fields: Ipv4Fields,
    deadline: std::time::Instant,
}

/// Read-optimised view of the selector set.
///
/// Every captured packet is classified against this, so classification has to
/// be a couple of hash lookups and a binary search rather than a linear scan of
/// a map held under a mutex. Selectors change when a connection opens or
/// closes, which is rare enough that rebuilding the whole table then is far
/// cheaper than paying for the scan on every packet.
#[derive(Default)]
struct SelectorTable {
    /// Destination ranges with the node that carries each, sorted by their
    /// first address and disjoint, so at most one range contains any address.
    destinations: Vec<(u32, u32, u8)>,
    /// Keyed by the exact tuple a packet presents, so both the port-specific
    /// and the any-port form of a flow selector are direct lookups.
    flows: HashMap<(u8, u16, Option<u16>), Selection>,
    len: usize,
}

#[derive(Debug, Default, Eq, PartialEq)]
struct Selection {
    application: Option<String>,
    process_id: Option<u32>,
    node: u8,
}

/// What a packet the table selects is: the application it belongs to, when a
/// flow matched, and the node that carries it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Match<'a> {
    application: Option<&'a str>,
    process_id: Option<u32>,
    node: u8,
}

/// Which node of a direct session carries each target. A session with one
/// node answers 0, the default node, for everything.
#[derive(Default)]
struct TargetNodes {
    applications: HashMap<String, u8>,
    /// Longest first, so the first folder that matches is the most specific.
    folders: Vec<(String, u8)>,
    hostnames: Vec<(String, u8)>,
}

impl TargetNodes {
    fn of(plan: &InterceptionPlan) -> Self {
        let mut folders = plan
            .folder_prefixes
            .iter()
            .map(|folder| (folder.clone(), plan.node_of(folder)))
            .collect::<Vec<_>>();
        folders.sort_by_key(|(folder, _)| std::cmp::Reverse(folder.len()));
        Self {
            applications: plan
                .application_paths
                .iter()
                .map(|path| (path.clone(), plan.node_of(path)))
                .collect(),
            folders,
            hostnames: plan
                .hostnames
                .iter()
                .map(|hostname| (hostname.clone(), plan.node_of(hostname)))
                .collect(),
        }
    }

    /// An application rule outranks the folder it sits in.
    fn for_path(&self, path: &str) -> u8 {
        if let Some(node) = self.applications.get(path) {
            return *node;
        }
        self.folders
            .iter()
            .find(|(folder, _)| folder_contains(folder, path))
            .map_or(0, |(_, node)| *node)
    }

    /// The node of the hostname rule `name` falls under, if any.
    fn for_name(&self, name: &str) -> Option<u8> {
        let rule = most_specific_rule(name, self.hostnames.iter().map(|(rule, _)| rule))?;
        self.for_rule(rule)
    }

    fn for_rule(&self, rule: &str) -> Option<u8> {
        self.hostnames
            .iter()
            .find(|(hostname, _)| hostname == rule)
            .map(|(_, node)| *node)
    }
}

/// Lays `ranges` over each other so that a narrower range wins over a wider
/// one it sits in: a website's address carried by its own node even when an
/// IP rule for its whole network names another. The result is disjoint and
/// sorted, with neighbours on the same node merged.
fn layer_destinations(mut ranges: Vec<(u32, u32, u8)>) -> Vec<(u32, u32, u8)> {
    ranges.sort_by_key(|(first, last, _)| std::cmp::Reverse(last - first));
    let mut layered: std::collections::BTreeMap<u32, (u32, u8)> = Default::default();
    for (first, last, node) in ranges {
        // Disjoint and sorted, so the ranges it overlaps are the last ones
        // starting at or before its end.
        let covered = layered
            .range(..=last)
            .rev()
            .take_while(|(_, (end, _))| *end >= first)
            .map(|(start, value)| (*start, *value))
            .collect::<Vec<_>>();
        for (start, (end, held)) in covered {
            layered.remove(&start);
            if start < first {
                layered.insert(start, (first - 1, held));
            }
            if end > last {
                layered.insert(last + 1, (end, held));
            }
        }
        layered.insert(first, (last, node));
    }
    let mut merged: Vec<(u32, u32, u8)> = Vec::with_capacity(layered.len());
    for (first, (last, node)) in layered {
        match merged.last_mut() {
            Some(previous) if previous.2 == node && first <= previous.1.saturating_add(1) => {
                previous.1 = previous.1.max(last);
            }
            _ => merged.push((first, last, node)),
        }
    }
    merged
}

#[derive(Clone, Debug)]
struct FlowOwner {
    endpoint_id: Option<u64>,
    process_id: u32,
    path: String,
    stale_observations: u8,
}

#[derive(Default)]
struct SelectorState {
    selectors: HashMap<TrafficSelector, Option<String>>,
    flow_owners: HashMap<TrafficSelector, Vec<FlowOwner>>,
    /// The node of each destination selector; absent means the default.
    destination_nodes: HashMap<TrafficSelector, u8>,
}

impl SelectorTable {
    #[cfg(test)]
    fn build(selectors: &HashMap<TrafficSelector, Option<String>>) -> Self {
        Self::build_with_owners(
            selectors,
            &HashMap::new(),
            &HashMap::new(),
            &TargetNodes::default(),
        )
    }

    fn build_state(state: &SelectorState, targets: &TargetNodes) -> Self {
        Self::build_with_owners(
            &state.selectors,
            &state.flow_owners,
            &state.destination_nodes,
            targets,
        )
    }

    fn build_with_owners(
        selectors: &HashMap<TrafficSelector, Option<String>>,
        flow_owners: &HashMap<TrafficSelector, Vec<FlowOwner>>,
        destination_nodes: &HashMap<TrafficSelector, u8>,
        targets: &TargetNodes,
    ) -> Self {
        let mut destinations = Vec::new();
        let mut flows = HashMap::new();
        for (selector, application) in selectors {
            match *selector {
                TrafficSelector::Destination { first, last } => destinations.push((
                    first,
                    last,
                    destination_nodes.get(selector).copied().unwrap_or(0),
                )),
                TrafficSelector::Flow {
                    protocol,
                    local_port,
                    remote_port,
                } => {
                    let owner = flow_owners.get(selector).and_then(|owners| owners.last());
                    flows.insert(
                        (protocol, local_port, remote_port),
                        Selection {
                            application: application.clone(),
                            process_id: owner.map(|owner| owner.process_id),
                            node: owner.map_or(0, |owner| targets.for_path(&owner.path)),
                        },
                    );
                }
            }
        }
        Self {
            // Overlapping rules are ordinary - a /24 and a host inside it -
            // and layering them is what lets the search stop at the first
            // candidate.
            destinations: layer_destinations(destinations),
            flows,
            len: selectors.len(),
        }
    }

    /// What a packet is selected for, or `None` when nothing matches. A
    /// destination match has no application attached to it.
    fn lookup(&self, fields: Ipv4Fields) -> Option<Match<'_>> {
        let destination = self.destination_node(fields.destination);
        // Flows are checked first for the application: they name the process
        // that owns the connection. A website or IP rule still decides the
        // node, because it applies in whichever app opens that site.
        if let Some(flow) = self
            .flows
            .get(&(
                fields.protocol,
                fields.source_port,
                Some(fields.destination_port),
            ))
            .or_else(|| self.flows.get(&(fields.protocol, fields.source_port, None)))
        {
            return Some(Match {
                application: flow.application.as_deref(),
                process_id: flow.process_id,
                node: destination.unwrap_or(flow.node),
            });
        }
        destination.map(|node| Match {
            application: None,
            process_id: None,
            node,
        })
    }

    fn destination_node(&self, address: Ipv4Addr) -> Option<u8> {
        let destination = u32::from(address);
        let index = self
            .destinations
            .partition_point(|(first, _, _)| *first <= destination);
        let (_, last, node) = self.destinations.get(index.checked_sub(1)?)?;
        (destination <= *last).then_some(*node)
    }
}

struct Registry {
    packet_diagnostics: gamepath_engine::packet_diagnostics::PacketDiagnostics,
    capture_id: u64,
    dll: PathBuf,
    bypass: String,
    /// Drop rule-selected traffic on failure. Remote DNS always fails closed independently.
    kill_switch: bool,
    automatic_icmp: AtomicBool,
    /// See `SplitOptions::relay_reassembles`.
    relay_reassembles: bool,
    dns_cache: Option<Arc<DnsCache>>,
    /// Packets dropped by the kill switch.
    held_packets: AtomicU64,
    /// Remote DNS: lookups to a LAN resolver are answered by
    /// [`TUNNEL_RESOLVER`] through the tunnel, see [`is_outside_name_resolution`].
    redirect_dns: AtomicBool,
    /// Redirect only lookups this session's rules select: the other session
    /// owns the rest. See `PacketCaptureRequest::other_session_active`.
    dns_own_apps_only: AtomicBool,
    /// The game, while the VPN runs: leave alone the name lookups an ordinary
    /// application sends itself, so the VPN resolves its own apps' names.
    yield_foreign_lookups: AtomicBool,
    /// Whether each recently seen lookup socket belongs to an ordinary
    /// application, by local port, and each process by id.
    lookup_owners: Mutex<LookupOwners>,
    udp_classifier: Mutex<crate::udp_classifier::UdpClassifier>,
    fragments: Mutex<FragmentRouter<Address>>,
    redirected_dns: AtomicU64,
    /// The nodes flows are pinned to, and what each can carry unfragmented.
    nodes: Arc<SessionNodes>,
    limits: Vec<NodeLimits>,
    targets: TargetNodes,
    /// Nodes that are SOCKS5 proxies, by bit.
    proxy_nodes: u64,
    /// The proxy that fake-IP addresses belong to when no rule names one:
    /// such an address reaches nothing but a proxy.
    fake_ip_node: Option<u8>,
    /// The proxies' own processes, when they run on this machine.
    proxies: Vec<(u8, crate::proxy_identity::ProxyIdentity)>,
    /// See `PacketCaptureRequest::own_hostnames`.
    own_hostnames: HashSet<String>,
    /// The hostname rule each address was learned for, so a connection it
    /// carries is shown and counted as that site rather than as an anonymous
    /// "matched destination".
    destination_labels: RwLock<HashMap<Ipv4Addr, Arc<str>>>,
    /// The VPN's direct list. A destination on it is never selected, except
    /// for a flow the tunnel already carries; see `run_selected_capture`.
    direct: DirectList,
    /// Addresses answered for direct names, with the name each was for.
    direct_learned: RwLock<HashMap<Ipv4Addr, Arc<str>>>,
    /// Packets a rule selected that left directly because of the list.
    direct_packets: AtomicU64,
    fake_ip_packets: AtomicU64,
    handles: Mutex<Vec<Arc<Handle>>>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    selector_state: Mutex<SelectorState>,
    /// Rebuilt from `selectors` on every change. Behind an `RwLock` so
    /// classifying a packet never contends with another classifier.
    table: RwLock<Arc<SelectorTable>>,
    /// Bumped with every `table` swap, so the capture loop can hold its own
    /// copy and take the lock only when the set has actually changed.
    table_version: AtomicU64,
    handled_connections: Mutex<HashMap<ReturnKey, HandledConnection>>,
    app_usage: Mutex<HashMap<String, Arc<AppUsage>>>,
    logged_destinations: Mutex<DestinationLog>,
    capture_loop_buckets: [AtomicU64; 8],
    capture_loop_peak_us: AtomicU64,
    slow_capture_loops: AtomicU64,
    capture_receive_errors: AtomicU64,
    pending_syn_depth: AtomicU64,
    pending_syn_peak: AtomicU64,
    pending_syn_overflow: AtomicU64,
    applications: Vec<String>,
    folders: Vec<String>,
    matched_sockets: AtomicU64,
    /// Times the bypass queue was full and the capture loop had to reinject
    /// inline. A climbing count means the reinjector cannot keep up.
    bypass_queue_full: AtomicU64,
    /// Bytes currently sitting in the bypass queue, so memory is bounded by
    /// size and not only by packet count.
    bypass_queued_bytes: AtomicUsize,
    capture_threads: AtomicU64,
    /// Oversized Don't Fragment packets answered with "fragmentation needed".
    fragmentation_needed_sent: AtomicU64,
    /// Answers that could not be injected; those packets were carried instead.
    fragmentation_needed_failed: AtomicU64,
    /// Fragmented datagrams given up on, in either direction.
    fragments_discarded: AtomicU64,
    /// ICMP errors about a tunnelled packet, delivered to its sender.
    icmp_errors_delivered: AtomicU64,
    /// Later fragments sent into the tunnel after their first fragment.
    outbound_fragments_followed: AtomicU64,
    captured_packets: AtomicU64,
    captured_bytes: AtomicU64,
    relayed_packets: AtomicU64,
    bypassed_packets: AtomicU64,
    relay_return_packets: AtomicU64,
    /// Name lookups sent through the tunnel that no rule selected. Visible
    /// because it is the one thing split mode captures without being asked
    /// to, and a zero here on a machine that is resolving names means the
    /// queries are going out some other way.
    tunnelled_dns: AtomicU64,
    /// Packets a rule selected whose destination the relay cannot reach, so
    /// they were left on the local network instead. A steadily climbing count
    /// means a selected application is talking to something on the LAN.
    local_destinations: AtomicU64,
    injected_return_packets: AtomicU64,
    /// Replies the relay delivered in fragments and that were rebuilt whole.
    reassembled_return_packets: AtomicU64,
    /// Return packets that could not be delivered, split by why. They sum to
    /// [`Registry::unmatched_return_packets`], and exist because the three
    /// causes want different answers: a malformed packet is a bug here, a
    /// wrong destination means the relay sent something unexpected, and no
    /// flow means the table lost a connection the far end still believes in.
    return_not_ipv4: AtomicU64,
    return_wrong_destination: AtomicU64,
    return_without_flow: AtomicU64,
    /// A few of the replies counted in `return_without_flow`, described, for
    /// the next anomaly line: the count alone cannot say what they were.
    no_flow_samples: Mutex<Vec<String>>,
    unmatched_return_packets: AtomicU64,
    return_injection_errors: AtomicU64,
}

static NEXT_CAPTURE_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum TrafficSelector {
    Destination {
        first: u32,
        last: u32,
    },
    Flow {
        protocol: u8,
        local_port: u16,
        remote_port: Option<u16>,
    },
}

impl TrafficSelector {
    /// The plain definition of a match. [`SelectorTable`] is the indexed form
    /// used on the hot path; a test asserts the two agree, which is what this
    /// is kept for.
    #[cfg(test)]
    fn matches(self, fields: Ipv4Fields) -> bool {
        match self {
            Self::Destination { first, last } => {
                let destination = u32::from(fields.destination);
                destination >= first && destination <= last
            }
            Self::Flow {
                protocol,
                local_port,
                remote_port,
            } => {
                fields.protocol == protocol
                    && fields.source_port == local_port
                    && remote_port.is_none_or(|port| fields.destination_port == port)
            }
        }
    }
}

/// What one node can carry, fixed when capture starts.
#[derive(Clone, Copy)]
struct NodeLimits {
    /// MSS advertised on captured TCP handshakes, derived from what the
    /// node's transport adds to a packet rather than fixed at a guess.
    tcp_mss: u16,
    /// The largest packet that crosses the node unfragmented.
    tunnel_mtu: u16,
}

impl NodeLimits {
    fn of(mtu: EffectiveMtu) -> Self {
        // Clamped to what crosses unfragmented, which on a narrow link is
        // under the floored tunnel MTU.
        Self {
            tcp_mss: mtu.unfragmented() - 40,
            tunnel_mtu: mtu.unfragmented(),
        }
    }
}

impl Registry {
    fn limits(&self, node: u8) -> NodeLimits {
        self.limits
            .get(usize::from(node))
            .copied()
            .unwrap_or(self.limits[0])
    }

    fn is_proxy_node(&self, node: u8) -> bool {
        self.proxy_nodes & 1_u64.checked_shl(u32::from(node)).unwrap_or(0) != 0
    }

    fn is_proxy_upstream(&self, node: u8, fields: Ipv4Fields) -> bool {
        is_proxy_upstream(&self.proxies, node, fields)
    }
}

fn is_proxy_upstream(
    proxies: &[(u8, crate::proxy_identity::ProxyIdentity)],
    node: u8,
    fields: Ipv4Fields,
) -> bool {
    fields.protocol == 6
        && proxies.iter().any(|(proxy_node, proxy)| {
            *proxy_node == node
                && proxy.owns_tcp_flow(
                    fields.source,
                    fields.source_port,
                    fields.destination,
                    fields.destination_port,
                )
        })
}

/// Session choices a split capture is started with, beyond its rules.
pub struct SplitOptions {
    pub kill_switch: bool,
    pub automatic_icmp: bool,
    pub remote_dns: bool,
    pub own_apps_only: bool,
    pub yield_foreign_lookups: bool,
    /// See `PacketCaptureRequest::own_hostnames`.
    pub own_hostnames: Vec<String>,
    /// The flows of the capture this one replaces.
    pub carried: Option<CarriedFlows>,
    /// End the selected applications' connections that opened before this
    /// capture, so they reconnect through it; see [`crate::tcp_reset`].
    pub reset_existing: bool,
    /// See `PacketCaptureRequest::direct`.
    pub direct: DirectSpec,
    /// A relay rebuilds what this capture splits, so a Don't Fragment packet
    /// too large for the link is split rather than refused.
    pub relay_reassembles: bool,
    /// Answers repeated remote lookups, see [`gamepath_engine::dns_cache`].
    pub dns_cache: Option<Arc<DnsCache>>,
}

/// What a replaced capture hands its successor. A rule edit, or the other
/// session starting or stopping, reopens the kernel filter; without this every
/// live connection's replies were dropped until it next sent something.
/// Observed: 101 replies dropped in the ten seconds after the game started.
/// The capture id is kept too, so usage keeps counting where it left off.
pub struct CarriedFlows {
    capture_id: u64,
    return_paths: HashMap<ReturnKey, ReturnPath>,
    handled_connections: HashMap<ReturnKey, HandledConnection>,
    app_usage: HashMap<String, Arc<AppUsage>>,
    fragments: FragmentRouter<Address>,
    destination_labels: HashMap<Ipv4Addr, Arc<str>>,
    direct_learned: HashMap<Ipv4Addr, Arc<str>>,
}

impl CarriedFlows {
    pub(crate) fn close_tcp_connections(&self) -> usize {
        let flows = tcp_flow_owners(&self.return_paths);
        crate::tcp_reset::close_matching(|connection| {
            flows
                .get(&(connection.local, connection.remote))
                .is_some_and(|owner| owner.is_none_or(|pid| pid == connection.process_id))
        })
    }
}

fn tcp_flow_owners(
    paths: &HashMap<ReturnKey, ReturnPath>,
) -> HashMap<(SocketAddrV4, SocketAddrV4), Option<u32>> {
    paths
        .iter()
        .filter(|(key, _)| key.protocol == 6)
        .map(|(key, path)| {
            (
                (
                    SocketAddrV4::new(path.local_ip, key.local_port),
                    SocketAddrV4::new(path.resolver.unwrap_or(key.remote_ip), key.remote_port),
                ),
                path.process_id,
            )
        })
        .collect()
}

pub struct SplitPacketCapture {
    stop: Arc<AtomicBool>,
    registry: Arc<Registry>,
    return_paths: Arc<Mutex<HashMap<ReturnKey, ReturnPath>>>,
    target_count: usize,
    scope: CaptureScope,
}

/// How much of the outbound stream the kernel filter admits.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaptureScope {
    /// WinDivert filter clause narrowing the capture.
    clause: String,
    /// True when the clause admits every outbound IPv4 packet, so unselected
    /// traffic is classified in user space and reinjected.
    broad: bool,
    /// Why the broad filter was needed, for diagnostics.
    reason: &'static str,
}

/// The kernel-filter half of [`is_name_resolution`].
const DNS_CLAUSE: &str = "(udp.DstPort == 53 or tcp.DstPort == 53)";

/// Where split mode's remote DNS sends a lookup aimed at a LAN resolver.
pub const TUNNEL_RESOLVER: Ipv4Addr = gamepath_engine::dns::FALLBACK_RESOLVERS[0];

/// 198.18.0.0/15 as a selector range, see [`crate::netutil::is_fake_ip`].
const FAKE_IP_RANGE: (u32, u32) = (0xc612_0000, 0xc613_ffff);

/// Priority of the send-only handle that injects replies inbound.
///
/// WinDivert diverts an injected packet only to handles *below* the priority
/// of the handle that injected it, and only once per priority level. The DNS
/// observers of both engines are sniff handles at their capture priority, so
/// a reply injected at that same priority was invisible to the observer that
/// most needed it: every tunnelled DNS answer, which is how wildcard and
/// changing hostname targets learn new addresses. Injecting from above every
/// capture priority lets each observer see every answer, whichever session's
/// tunnel it came back through. The handle diverts nothing (`"false"`), so
/// sharing this level between the two engines cannot clash.
const INJECT_PRIORITY: i16 = 1000;

/// Ranges beyond which a destination filter stops being worth building. Each
/// range costs two comparisons in the kernel's filter program, and past this
/// the scan is no cheaper than classifying in user space.
const MAX_FILTER_RANGES: usize = 48;

/// Builds the narrowest kernel filter the plan allows.
fn capture_scope(plan: &InterceptionPlan, destinations: &[(u32, u32)]) -> CaptureScope {
    let broad = |reason| CaptureScope {
        clause: "true".to_owned(),
        broad: true,
        reason,
    };
    if !plan.application_paths.is_empty() || !plan.folder_prefixes.is_empty() {
        // The ports these rules match are only known once the process opens a
        // socket, which is after this filter is fixed.
        return broad("application and folder rules are classified in user space");
    }
    if !plan.hostnames.is_empty() {
        // A hostname's addresses can change mid-session as DNS answers arrive.
        return broad("hostname rules resolve to addresses while the session runs");
    }
    if destinations.is_empty() {
        return CaptureScope {
            clause: format!("({DNS_CLAUSE} or {} or fragment)", echo::CLAUSE),
            broad: false,
            reason: "only shared DNS and public pings remain",
        };
    }
    if destinations.len() > MAX_FILTER_RANGES {
        return broad("too many destination ranges for a kernel filter");
    }
    let clause = destinations
        .iter()
        .map(|(first, last)| {
            let first = Ipv4Addr::from(*first);
            let last = Ipv4Addr::from(*last);
            if first == last {
                format!("ip.DstAddr == {first}")
            } else {
                format!("(ip.DstAddr >= {first} and ip.DstAddr <= {last})")
            }
        })
        .collect::<Vec<_>>()
        .join(" or ");
    CaptureScope {
        // Name resolution is added to every narrow filter, because the
        // classifier behind it selects DNS whoever asked for it and a packet
        // the kernel never hands up cannot be selected at all.
        clause: format!(
            "(({clause}) or {DNS_CLAUSE} or {} or fragment)",
            echo::CLAUSE
        ),
        broad: false,
        reason: "destination rules are matched in the kernel",
    }
}

impl SplitPacketCapture {
    /// `mtus` holds each node's MTU, in the order of `nodes`.
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        rules: &[RuleSpec],
        nodes: Arc<SessionNodes>,
        mtus: &[EffectiveMtu],
        bypass_ips: &[Ipv4Addr],
        sessions: Arc<Mutex<WireGuardSessionManager>>,
        data_receiver: Arc<DataReceiver>,
        options: SplitOptions,
    ) -> Result<Self, String> {
        let SplitOptions {
            kill_switch,
            automatic_icmp,
            remote_dns,
            own_apps_only,
            yield_foreign_lookups,
            own_hostnames,
            carried,
            reset_existing,
            direct,
            relay_reassembles,
            dns_cache,
        } = options;
        let plan = compile("split", rules)?;
        let direct = DirectList::compile(&direct);
        let (
            capture_id,
            carried_paths,
            carried_handled,
            carried_usage,
            fragments,
            labels,
            direct_learned,
        ) = match carried {
            Some(flows) => (
                flows.capture_id,
                flows.return_paths,
                flows.handled_connections,
                flows.app_usage,
                flows.fragments,
                flows.destination_labels,
                flows.direct_learned,
            ),
            None => (
                NEXT_CAPTURE_ID.fetch_add(1, Ordering::Relaxed),
                HashMap::new(),
                HashMap::new(),
                HashMap::new(),
                FragmentRouter::default(),
                HashMap::new(),
                HashMap::new(),
            ),
        };
        // Learned addresses outlive a list edit only while the list still
        // names what they were learned for.
        let direct_learned = direct_learned
            .into_iter()
            .filter(|(address, name)| direct.matches_name(name) && !direct.contains(*address))
            .collect();
        let proxies = nodes.socks_proxies().collect::<Vec<_>>();
        let proxy_nodes = proxies
            .iter()
            .fold(0_u64, |mask, (node, _)| mask | 1_u64 << node);
        // The default node when it is a proxy, else the first proxy: the one
        // most of the machine's lookups are answered through.
        let fake_ip_node = proxies.first().map(|(node, _)| *node);
        if proxies.len() > 1 {
            gamepath_engine::log_warn!(
                "{} SOCKS5 proxies share this session; fake-IP addresses no rule claims go \
                 through node {}",
                proxies.len(),
                fake_ip_node.unwrap_or(0) + 1
            );
        }
        let proxy_fake_ips = fake_ip_node.is_some();
        let limits = mtus.iter().copied().map(NodeLimits::of).collect::<Vec<_>>();
        if limits.is_empty() {
            return Err("the session has no node to capture into".into());
        }
        let registry = Arc::new(Registry {
            capture_id,
            dll: dll_path()?,
            bypass: bypass_clause(bypass_ips),
            kill_switch,
            automatic_icmp: AtomicBool::new(automatic_icmp),
            relay_reassembles,
            dns_cache,
            held_packets: AtomicU64::new(0),
            redirect_dns: AtomicBool::new(remote_dns),
            dns_own_apps_only: AtomicBool::new(own_apps_only),
            yield_foreign_lookups: AtomicBool::new(yield_foreign_lookups),
            lookup_owners: Mutex::new(LookupOwners::default()),
            udp_classifier: Mutex::new(crate::udp_classifier::UdpClassifier::default()),
            fragments: Mutex::new(fragments),
            redirected_dns: AtomicU64::new(0),
            nodes,
            limits,
            targets: TargetNodes::of(&plan),
            proxy_nodes,
            fake_ip_node,
            proxies: proxies
                .iter()
                .filter_map(|(node, proxy)| {
                    Some((
                        *node,
                        crate::proxy_identity::ProxyIdentity::for_endpoint(*proxy)?,
                    ))
                })
                .collect(),
            own_hostnames: own_hostnames
                .iter()
                .map(|name| name.trim_end_matches('.').to_ascii_lowercase())
                .collect(),
            fake_ip_packets: AtomicU64::new(0),
            destination_labels: RwLock::new(HashMap::new()),
            direct,
            direct_learned: RwLock::new(direct_learned),
            direct_packets: AtomicU64::new(0),
            handles: Mutex::new(Vec::new()),
            workers: Mutex::new(Vec::new()),
            selector_state: Mutex::new(SelectorState::default()),
            table: RwLock::new(Arc::new(SelectorTable::default())),
            table_version: AtomicU64::new(0),
            handled_connections: Mutex::new(carried_handled),
            app_usage: Mutex::new(carried_usage),
            logged_destinations: Mutex::new(DestinationLog::new()),
            capture_loop_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            capture_loop_peak_us: AtomicU64::new(0),
            slow_capture_loops: AtomicU64::new(0),
            capture_receive_errors: AtomicU64::new(0),
            pending_syn_depth: AtomicU64::new(0),
            pending_syn_peak: AtomicU64::new(0),
            pending_syn_overflow: AtomicU64::new(0),
            applications: plan.application_paths.clone(),
            folders: plan.folder_prefixes.clone(),
            matched_sockets: AtomicU64::new(0),
            bypass_queue_full: AtomicU64::new(0),
            bypass_queued_bytes: AtomicUsize::new(0),
            capture_threads: AtomicU64::new(0),
            captured_packets: AtomicU64::new(0),
            captured_bytes: AtomicU64::new(0),
            relayed_packets: AtomicU64::new(0),
            bypassed_packets: AtomicU64::new(0),
            relay_return_packets: AtomicU64::new(0),
            tunnelled_dns: AtomicU64::new(0),
            local_destinations: AtomicU64::new(0),
            injected_return_packets: AtomicU64::new(0),
            reassembled_return_packets: AtomicU64::new(0),
            return_not_ipv4: AtomicU64::new(0),
            return_wrong_destination: AtomicU64::new(0),
            return_without_flow: AtomicU64::new(0),
            no_flow_samples: Mutex::new(Vec::new()),
            packet_diagnostics: Default::default(),
            unmatched_return_packets: AtomicU64::new(0),
            return_injection_errors: AtomicU64::new(0),
            fragmentation_needed_sent: AtomicU64::new(0),
            fragmentation_needed_failed: AtomicU64::new(0),
            fragments_discarded: AtomicU64::new(0),
            icmp_errors_delivered: AtomicU64::new(0),
            outbound_fragments_followed: AtomicU64::new(0),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let return_paths = Arc::new(Mutex::new(carried_paths));
        let send_handle = Arc::new(Handle::open(
            &registry.dll,
            "false",
            0,
            INJECT_PRIORITY,
            0x0008,
        )?);

        for (selector, node) in destination_selectors(&plan)? {
            add_selector(&registry, selector, node);
        }
        for (ip, hostname) in retained_hostname_addresses(labels, &plan.hostnames) {
            add_hostname_address(&registry, ip, &hostname);
        }

        if !plan.application_paths.is_empty() || !plan.folder_prefixes.is_empty() {
            spawn_process_tracker(
                &plan,
                Arc::clone(&registry),
                Arc::clone(&return_paths),
                Arc::clone(&stop),
            )?;
        }
        if !plan.hostnames.is_empty() || registry.direct.has_domains() {
            spawn_dns_tracker(
                plan.hostnames.clone(),
                Arc::clone(&registry),
                Arc::clone(&stop),
            )?;
        }

        // Keep one network handle open before applications create connections.
        // Classification happens in memory, removing the race where a TCP SYN
        // escaped while a new per-socket WinDivert handle was being created.
        //
        // When every rule names a destination, that whole set is expressible in
        // the kernel filter and unrelated traffic never leaves the kernel at
        // all. Process and hostname rules cannot be: a WinDivert filter is
        // fixed when the handle opens, while those two learn new addresses and
        // ports while the session runs, so they need the broad filter and the
        // in-memory classifier behind it.
        let mut destinations = selector_table(&registry)
            .destinations
            .iter()
            .map(|(first, last, _)| (*first, *last))
            .collect::<Vec<_>>();
        if proxy_fake_ips {
            destinations.push(FAKE_IP_RANGE);
        }
        let scope = capture_scope(&plan, &destinations);
        let network_filter = format!(
            "outbound and ip and (!loopback or {DNS_CLAUSE}) and {} and {}",
            scope.clause, registry.bypass
        );
        let network_handle = Arc::new(Handle::open(
            &registry.dll,
            &network_filter,
            0,
            Role::current().capture_priority(),
            0,
        )?);
        network_handle.set_param(0, 1024)?;
        network_handle.set_param(1, 100)?;
        network_handle.set_param(2, 8 * 1024 * 1024)?;
        registry
            .handles
            .lock()
            .unwrap()
            .push(Arc::clone(&network_handle));
        let (pending_tx, pending_rx) = mpsc::sync_channel(256);
        let pending_handle = Arc::clone(&network_handle);
        let pending_stop = Arc::clone(&stop);
        let pending_sessions = Arc::clone(&sessions);
        let pending_returns = Arc::clone(&return_paths);
        let pending_registry = Arc::clone(&registry);
        let worker = thread::Builder::new()
            .name("gamepath-windivert-pending-syn".into())
            .spawn(move || {
                gamepath_engine::thread_priority::raise_current_for_data_plane();
                run_pending_syns(
                    pending_handle,
                    pending_stop,
                    pending_sessions,
                    pending_returns,
                    pending_registry,
                    pending_rx,
                )
            })
            .map_err(|error| format!("could not start pending SYN classifier: {error}"))?;
        registry.workers.lock().unwrap().push(worker);
        let (bypass_tx, bypass_rx) = mpsc::sync_channel(BYPASS_QUEUE_DEPTH);
        let bypass_handle = Arc::clone(&network_handle);
        let bypass_stop = Arc::clone(&stop);
        let bypass_registry = Arc::clone(&registry);
        let worker = thread::Builder::new()
            .name("gamepath-windivert-bypass".into())
            .spawn(move || {
                gamepath_engine::thread_priority::raise_current_for_data_plane();
                run_bypass_injector(bypass_handle, bypass_stop, bypass_registry, bypass_rx)
            })
            .map_err(|error| format!("could not start the bypass injector: {error}"))?;
        registry.workers.lock().unwrap().push(worker);

        let threads = capture_thread_count();
        registry
            .capture_threads
            .store(threads as u64, Ordering::Relaxed);
        for index in 0..threads {
            let capture_handle = Arc::clone(&network_handle);
            let capture_registry = Arc::clone(&registry);
            let capture_stop = Arc::clone(&stop);
            let capture_sessions = Arc::clone(&sessions);
            let capture_returns = Arc::clone(&return_paths);
            let capture_pending = pending_tx.clone();
            let capture_bypass = bypass_tx.clone();
            let capture_answers = Arc::clone(&send_handle);
            let worker = thread::Builder::new()
                .name(format!("gamepath-windivert-selected-{}", index + 1))
                .spawn(move || {
                    gamepath_engine::thread_priority::raise_current_for_data_plane();
                    run_selected_capture(
                        capture_handle,
                        capture_stop,
                        capture_sessions,
                        capture_returns,
                        capture_registry,
                        capture_pending,
                        capture_bypass,
                        capture_answers,
                    )
                })
                .map_err(|error| format!("could not start selected packet capture: {error}"))?;
            registry.workers.lock().unwrap().push(worker);
        }

        let inject_stop = Arc::clone(&stop);
        let inject_returns = Arc::clone(&return_paths);
        let inject_registry = Arc::clone(&registry);
        let worker = thread::Builder::new()
            .name("gamepath-windivert-inject".into())
            .spawn(move || {
                gamepath_engine::thread_priority::raise_current_for_data_plane();
                run_reply_injector(
                    send_handle,
                    inject_stop,
                    data_receiver,
                    inject_returns,
                    inject_registry,
                )
            })
            .map_err(|error| format!("could not start split reply injector: {error}"))?;
        registry.workers.lock().unwrap().push(worker);

        let diagnostic_stop = Arc::clone(&stop);
        let diagnostic_registry = Arc::clone(&registry);
        let worker = thread::Builder::new()
            .name("gamepath-capture-diagnostics".into())
            .spawn(move || run_capture_diagnostics(diagnostic_stop, diagnostic_registry))
            .map_err(|error| format!("could not start capture diagnostics: {error}"))?;
        registry.workers.lock().unwrap().push(worker);

        // Resolve only after DNS capture and reply injection are running. A stalled
        // resolver must never hold the control loop or a capture teardown open.
        spawn_hostname_seed(plan.hostnames, &registry, &stop)?;

        // Only now, with capture open, so the reconnection is caught.
        if reset_existing {
            let closed = close_preexisting_connections(&registry, &return_paths);
            if closed > 0 {
                gamepath_engine::log_info!(
                    "ended {closed} connection(s) the selected apps opened before this session, \
                     so they reconnect through it"
                );
            }
        }

        Ok(Self {
            stop,
            registry,
            return_paths,
            target_count: rules.len(),
            scope,
        })
    }

    pub fn set_automatic_icmp(&self, enabled: bool) {
        self.registry
            .automatic_icmp
            .store(enabled, Ordering::Relaxed);
    }

    /// Remote DNS stays assigned to this tunnel even while its paths are down.
    pub fn set_redirect_dns(&self, redirect: bool, own_apps_only: bool) {
        self.registry
            .dns_own_apps_only
            .store(own_apps_only, Ordering::Relaxed);
        self.registry
            .redirect_dns
            .store(redirect, Ordering::Relaxed);
    }

    pub fn set_yield_foreign_lookups(&self, yield_lookups: bool) {
        if self
            .registry
            .yield_foreign_lookups
            .swap(yield_lookups, Ordering::Relaxed)
            != yield_lookups
        {
            gamepath_engine::log_info!(
                "{}",
                if yield_lookups {
                    "the VPN is running: name lookups apps outside this session send themselves go to it"
                } else {
                    "the VPN stopped: this session resolves every name lookup again"
                }
            );
        }
    }

    /// `None` when lookups are not redirected, else whether only this
    /// session's own apps' are.
    pub fn dns_mode(&self) -> Option<bool> {
        self.registry
            .redirect_dns
            .load(Ordering::Relaxed)
            .then(|| self.registry.dns_own_apps_only.load(Ordering::Relaxed))
    }

    pub fn target_count(&self) -> usize {
        self.target_count
    }

    pub fn diagnostics(&self) -> serde_json::Value {
        let observed_at = Instant::now();
        let return_paths = self.return_paths.lock().unwrap();
        let mut handled_connections = self
            .registry
            .handled_connections
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(key, connection)| {
                return_paths
                    .get(key)
                    .is_some_and(|path| {
                        observed_at.saturating_duration_since(path.last_seen)
                            <= ACTIVE_CONNECTION_WINDOW
                    })
                    .then_some(connection.clone())
            })
            .collect::<Vec<_>>();
        drop(return_paths);
        let active_processes = handled_connections
            .iter()
            .filter_map(|connection| connection.process_id)
            .collect::<HashSet<_>>();
        // Reuse the path the socket tracker already resolved rather than query
        // the process again: anti-cheat drivers watch handles opened to games.
        let process_paths = self
            .registry
            .selector_state
            .lock()
            .unwrap()
            .flow_owners
            .values()
            .flatten()
            .filter(|owner| active_processes.contains(&owner.process_id))
            .map(|owner| (owner.process_id, owner.path.clone()))
            .collect::<HashMap<_, _>>();
        for connection in &mut handled_connections {
            connection.path = connection
                .process_id
                .and_then(|process_id| process_paths.get(&process_id).cloned());
        }
        handled_connections.sort_by_key(|connection| std::cmp::Reverse(connection.started_at));
        let capture_loop_histogram = [10_u64, 25, 50, 100, 250, 500, 1000, u64::MAX]
            .into_iter()
            .zip(self.registry.capture_loop_buckets.iter())
            .map(|(upper_bound_us, count)| {
                serde_json::json!({
                    "upperBoundUs": (upper_bound_us != u64::MAX).then_some(upper_bound_us),
                    "count": count.load(Ordering::Relaxed),
                })
            })
            .collect::<Vec<_>>();
        let app_usage = self
            .registry
            .app_usage
            .lock()
            .unwrap()
            .iter()
            .map(|(name, usage)| {
                serde_json::json!({
                    "application": name,
                    "bytesSent": usage.sent.load(Ordering::Relaxed),
                    "bytesReceived": usage.received.load(Ordering::Relaxed),
                })
            })
            .collect::<Vec<_>>();
        let mut status = serde_json::json!({
            "captureId": self.registry.capture_id,
            "packetFailures": self.registry.packet_diagnostics.status(),
            "matchedSockets": self.registry.matched_sockets.load(Ordering::Relaxed),
            "captureFilterCount": selector_table(&self.registry).len,
            "captureScope": if self.scope.broad { "all-outbound" } else { "destinations" },
            "captureThreads": self.registry.capture_threads.load(Ordering::Relaxed),
            "bypassQueueFull": self.registry.bypass_queue_full.load(Ordering::Relaxed),
            "bypassQueuedBytes": self.registry.bypass_queued_bytes.load(Ordering::Relaxed),
            "captureScopeReason": self.scope.reason,
            "captureFilter": self.scope.clause,
            "tcpMss": self.registry.limits.iter().map(|limits| limits.tcp_mss).collect::<Vec<_>>(),
            "capturedPackets": self.registry.captured_packets.load(Ordering::Relaxed),
            "capturedBytes": self.registry.captured_bytes.load(Ordering::Relaxed),
            "relayedPackets": self.registry.relayed_packets.load(Ordering::Relaxed),
            "bypassedPackets": self.registry.bypassed_packets.load(Ordering::Relaxed),
            "killSwitch": self.registry.kill_switch,
            "automaticIcmp": self.registry.automatic_icmp.load(Ordering::Relaxed),
            "heldPackets": self.registry.held_packets.load(Ordering::Relaxed),
            "handledConnections": handled_connections,
            "appUsage": app_usage,
            "captureLoopHistogram": capture_loop_histogram,
            "captureLoopPeakUs": self.registry.capture_loop_peak_us.load(Ordering::Relaxed),
            "slowCaptureLoops": self.registry.slow_capture_loops.load(Ordering::Relaxed),
            "captureReceiveErrors": self.registry.capture_receive_errors.load(Ordering::Relaxed),
            "pendingSynDepth": self.registry.pending_syn_depth.load(Ordering::Relaxed),
            "pendingSynPeak": self.registry.pending_syn_peak.load(Ordering::Relaxed),
            "pendingSynOverflow": self.registry.pending_syn_overflow.load(Ordering::Relaxed),
            "relayReturnPackets": self.registry.relay_return_packets.load(Ordering::Relaxed),
            "injectedReturnPackets": self.registry.injected_return_packets.load(Ordering::Relaxed),
            "unmatchedReturnPackets": self.registry.unmatched_return_packets.load(Ordering::Relaxed),
            "unmatchedReturnsNotIpv4": self.registry.return_not_ipv4.load(Ordering::Relaxed),
            "unmatchedReturnsWrongDestination": self.registry.return_wrong_destination.load(Ordering::Relaxed),
            "unmatchedReturnsWithoutFlow": self.registry.return_without_flow.load(Ordering::Relaxed),
            "tunnelledDnsQueries": self.registry.tunnelled_dns.load(Ordering::Relaxed),
            "redirectDns": self.registry.redirect_dns.load(Ordering::Relaxed),
            "dnsOwnAppsOnly": self.registry.dns_own_apps_only.load(Ordering::Relaxed),
            "redirectedDnsQueries": self.registry.redirected_dns.load(Ordering::Relaxed),
            "fakeIpPackets": self.registry.fake_ip_packets.load(Ordering::Relaxed),
            "localDestinationsLeftUntunnelled": self.registry.local_destinations.load(Ordering::Relaxed),
            "returnInjectionErrors": self.registry.return_injection_errors.load(Ordering::Relaxed),
            "driverQueueTimeMs": 100,
        });
        status["direct"] = serde_json::json!({
            "ranges": self.registry.direct.range_count(),
            "domains": self.registry.direct.domain_count(),
            "learned": self.registry.direct_learned.read().unwrap().len(),
            "packets": self.registry.direct_packets.load(Ordering::Relaxed),
        });
        status["fragments"] = serde_json::json!({
            "reassembledReturns": self.registry.reassembled_return_packets.load(Ordering::Relaxed),
            "fragmentationNeededSent": self.registry.fragmentation_needed_sent.load(Ordering::Relaxed),
            "fragmentationNeededFailed": self.registry.fragmentation_needed_failed.load(Ordering::Relaxed),
            "outboundFollowed": self.registry.outbound_fragments_followed.load(Ordering::Relaxed),
            "discarded": self.registry.fragments_discarded.load(Ordering::Relaxed),
            "icmpErrorsDelivered": self.registry.icmp_errors_delivered.load(Ordering::Relaxed),
        });
        status
    }
}

impl SplitPacketCapture {
    /// Stops this capture and hands its flows to the one replacing it.
    pub fn into_carried(self) -> CarriedFlows {
        let registry = Arc::clone(&self.registry);
        let return_paths = Arc::clone(&self.return_paths);
        drop(self);
        CarriedFlows {
            capture_id: registry.capture_id,
            return_paths: std::mem::take(&mut *return_paths.lock().unwrap()),
            handled_connections: std::mem::take(&mut *registry.handled_connections.lock().unwrap()),
            app_usage: std::mem::take(&mut *registry.app_usage.lock().unwrap()),
            fragments: std::mem::take(&mut *registry.fragments.lock().unwrap()),
            destination_labels: std::mem::take(&mut *registry.destination_labels.write().unwrap()),
            direct_learned: std::mem::take(&mut *registry.direct_learned.write().unwrap()),
        }
    }
}

impl Drop for SplitPacketCapture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for handle in self.registry.handles.lock().unwrap().iter() {
            handle.shutdown_receive();
        }
        let workers = std::mem::take(&mut *self.registry.workers.lock().unwrap());
        for worker in workers {
            crate::teardown::step(format!(
                "split capture thread {}",
                worker.thread().name().unwrap_or("unnamed")
            ));
            let _ = worker.join();
        }
    }
}

/// Ends the TCP connections this capture's rules select but that are not yet
/// going through the session, because they opened before it: an application
/// that was already running when the session started, or one a rule just
/// added. Connections the session already carries are left alone.
fn close_preexisting_connections(
    registry: &Registry,
    return_paths: &Mutex<HashMap<ReturnKey, ReturnPath>>,
) -> usize {
    let table = selector_table(registry);
    let carried = return_paths.lock().unwrap();
    let mut paths: HashMap<u32, Option<String>> = HashMap::new();
    let mut closed = 0;
    for connection in crate::tcp_reset::connections() {
        let fields = Ipv4Fields {
            source: *connection.local.ip(),
            destination: *connection.remote.ip(),
            protocol: 6,
            source_port: connection.local.port(),
            destination_port: connection.remote.port(),
        };
        if !crate::netutil::is_globally_routable_ipv4(fields.destination)
            || carried.contains_key(&ReturnKey::outbound(fields))
        {
            continue;
        }
        let owner = paths
            .entry(connection.process_id)
            .or_insert_with(|| process_path(connection.process_id))
            .as_deref();
        let by_process =
            owner.is_some_and(|path| path_matches(path, &registry.applications, &registry.folders));
        let selected = table.lookup(fields);
        let node = selected.map_or_else(
            || owner.map_or(0, |path| registry.targets.for_path(path)),
            |found| found.node,
        );
        if (by_process || selected.is_some())
            && !registry.is_proxy_upstream(node, fields)
            && !is_exit_socket(fields)
            && crate::tcp_reset::close(&connection)
        {
            closed += 1;
        }
    }
    closed
}

fn add_selector(registry: &Registry, selector: TrafficSelector, node: u8) {
    let mut state = registry.selector_state.lock().unwrap();
    let added = state.selectors.insert(selector, None).is_none();
    // A shared CDN address learned for two websites goes with the latest.
    let moved = state.destination_nodes.insert(selector, node) != Some(node);
    if added || moved {
        publish_selectors(registry, &state);
    }
}

fn add_process_selector(
    registry: &Registry,
    selector: TrafficSelector,
    path: String,
    process_id: u32,
    endpoint_id: Option<u64>,
) {
    let application = process_name(&path);
    let owner = FlowOwner {
        endpoint_id,
        process_id,
        path,
        stale_observations: 0,
    };
    let mut state = registry.selector_state.lock().unwrap();
    let owners = state.flow_owners.entry(selector).or_default();
    // A packet-table lookup may discover a flow before WinDivert's socket
    // notification arrives. Replace that PID-only fallback with the
    // endpoint-owned record so the later CLOSE notification can remove it.
    if endpoint_id.is_some() {
        owners.retain(|held| !(held.endpoint_id.is_none() && held.process_id == process_id));
    }
    let owner_added = match owners.iter_mut().find(|held| {
        held.endpoint_id == owner.endpoint_id
            && held.process_id == owner.process_id
            && held.path == owner.path
    }) {
        Some(held) => {
            held.stale_observations = 0;
            false
        }
        None => {
            owners.push(owner);
            true
        }
    };
    let label_changed =
        state.selectors.insert(selector, Some(application.clone())) != Some(Some(application));
    if owner_added || label_changed {
        publish_selectors(registry, &state);
    }
}

/// Swaps in a fresh classification table. Called with the selector lock held so
/// the table is never built from a half-applied change.
fn publish_selectors(registry: &Registry, state: &SelectorState) {
    *registry.table.write().unwrap() =
        Arc::new(SelectorTable::build_state(state, &registry.targets));
    registry.table_version.fetch_add(1, Ordering::Release);
}

/// The current classification table. The read lock is released before any
/// packet work, so a selector change is never blocked behind one.
fn selector_table(registry: &Registry) -> Arc<SelectorTable> {
    Arc::clone(&registry.table.read().unwrap())
}

struct CaptureLoopTimer<'a> {
    started: Instant,
    registry: &'a Registry,
}

impl Drop for CaptureLoopTimer<'_> {
    fn drop(&mut self) {
        let elapsed = self.started.elapsed().as_micros() as u64;
        self.registry
            .capture_loop_peak_us
            .fetch_max(elapsed, Ordering::Relaxed);
        if elapsed >= SLOW_CAPTURE_LOOP.as_micros() as u64 {
            self.registry
                .slow_capture_loops
                .fetch_add(1, Ordering::Relaxed);
        }
        let bucket = [10_u64, 25, 50, 100, 250, 500, 1000]
            .iter()
            .position(|upper| elapsed <= *upper)
            .unwrap_or(7);
        self.registry.capture_loop_buckets[bucket].fetch_add(1, Ordering::Relaxed);
    }
}

#[allow(clippy::too_many_arguments)]
fn run_selected_capture(
    handle: Arc<Handle>,
    stop: Arc<AtomicBool>,
    sessions: Arc<Mutex<WireGuardSessionManager>>,
    return_paths: Arc<Mutex<HashMap<ReturnKey, ReturnPath>>>,
    registry: Arc<Registry>,
    pending_syns: mpsc::SyncSender<PendingSyn>,
    bypass: mpsc::SyncSender<Bypass>,
    // The reply injector's handle: an answer injected below it would be
    // invisible to the hostname tracker, see `INJECT_PRIORITY`.
    answers: Arc<Handle>,
) {
    let mut packet_buffer = vec![0_u8; 65_535];
    let mut tunnel_buffer = Vec::with_capacity(65_535);
    // The table is swapped only when a connection opens or closes, so the loop
    // keeps its own copy and touches the lock on the versions that change.
    let mut table_version = registry.table_version.load(Ordering::Acquire);
    let mut table = selector_table(&registry);
    let mut sender = SenderCache::new(Arc::clone(&sessions));
    while !stop.load(Ordering::Acquire) {
        let (packet_length, address) = match handle.recv_into(&mut packet_buffer) {
            Ok(packet) => packet,
            Err(error) => {
                if !stop.load(Ordering::Acquire) {
                    registry
                        .capture_receive_errors
                        .fetch_add(1, Ordering::Relaxed);
                }
                if !stop.load(Ordering::Acquire) && matches!(error.raw_os_error(), Some(122 | 232))
                {
                    continue;
                }
                break;
            }
        };
        let _loop_timer = CaptureLoopTimer {
            started: Instant::now(),
            registry: &registry,
        };
        let current_version = registry.table_version.load(Ordering::Acquire);
        if current_version != table_version {
            table = selector_table(&registry);
            table_version = current_version;
        }
        let packet = &packet_buffer[..packet_length];
        // Its bytes where the ports would be are payload, so it can only go
        // wherever its first fragment went. Checked before the fields are
        // read, because a final fragment can be shorter than a port pair.
        if gamepath_engine::ipv4_fragments::is_later_fragment(packet) {
            let action = {
                let mut fragments = registry.fragments.lock().unwrap();
                let action = fragments.later(packet, address, Instant::now());
                registry
                    .fragments_discarded
                    .fetch_add(fragments.take_discarded(), Ordering::Relaxed);
                action
            };
            if let FragmentAction::Route(route) = action {
                dispatch_fragment(
                    &handle,
                    &bypass,
                    &mut sender,
                    &registry,
                    packet,
                    address,
                    &mut tunnel_buffer,
                    route,
                );
            }
            continue;
        }
        let first_fragment =
            gamepath_engine::ipv4_fragments::is_first_fragment(packet).then(|| {
                registry
                    .fragments
                    .lock()
                    .unwrap()
                    .begin(packet, Instant::now())
            });
        let Some(fields) = ipv4_fields(packet) else {
            if let Some(ticket) = first_fragment {
                finish_fragments(
                    &handle,
                    &bypass,
                    &mut sender,
                    &registry,
                    ticket,
                    FragmentRoute::Drop,
                    &mut tunnel_buffer,
                );
            } else {
                reinject(&handle, &bypass, &registry, packet, address);
            }
            continue;
        };
        let (mut selected, application, mut process_id, mut node) = match table.lookup(fields) {
            Some(found) => (
                true,
                found.application.map(Cow::Borrowed),
                found.process_id,
                found.node,
            ),
            None => (false, None, None, 0),
        };
        // Windows IP Helper echoes have no owning TCP/UDP socket. The Game
        // handle sees them first. Only packets it reinjects reach the VPN.
        let echo = if fields.protocol == 1 {
            echo::classify(
                packet,
                fields.destination,
                registry.automatic_icmp.load(Ordering::Relaxed),
            )
        } else {
            echo::Echo::Other
        };
        match echo {
            echo::Echo::Public => selected = true,
            echo::Echo::Internal => selected = false,
            echo::Echo::Other => {}
        }
        // Name resolution is never direct: remote DNS fails closed, and the
        // list only learns its names from answers that come back.
        let direct = !(matches!(fields.protocol, 6 | 17) && fields.destination_port == 53)
            && registry.is_direct(fields.destination);
        let mut application = application;
        let mut uncertain_dns_owner = false;
        // A socket an adapter node opened is already leaving through that
        // node's VPN; selected again, it would loop back into the stack. It
        // belongs to no application, so no socket table is searched for it.
        let exit_socket = is_exit_socket(fields);
        if !selected
            && !exit_socket
            && matches!(fields.protocol, 6 | 17)
            && fields.destination_port == 53
        {
            match dns_socket_process(fields) {
                Some((pid, path))
                    if path_matches(&path, &registry.applications, &registry.folders) =>
                {
                    application = Some(Cow::Owned(process_name(&path)));
                    process_id = Some(pid);
                    node = registry.targets.for_path(&path);
                    add_process_selector(
                        &registry,
                        process_socket_selector(
                            fields.protocol,
                            fields.source_port,
                            fields.destination_port,
                        ),
                        path,
                        pid,
                        None,
                    );
                    selected = true;
                }
                Some(_) => {}
                None => uncertain_dns_owner = true,
            }
        }
        // Discord's first UDP discovery packet raced the socket observer and
        // learned the ISP address; later voice packets used the VPN address.
        // Resolve ownership before that first datagram can leave directly.
        if !selected
            && !direct
            && !exit_socket
            && fields.protocol == 17
            && (!registry.applications.is_empty() || !registry.folders.is_empty())
            && (crate::netutil::is_globally_routable_ipv4(fields.destination)
                || fields.destination_port == 53)
        {
            let owner = registry.udp_classifier.lock().unwrap().selected_owner(
                fields.source,
                fields.source_port,
                |pid| {
                    process_path(pid).filter(|path| {
                        path_matches(path, &registry.applications, &registry.folders)
                    })
                },
            );
            if let Some((pid, path)) = owner {
                application = Some(Cow::Owned(process_name(&path)));
                process_id = Some(pid);
                node = registry.targets.for_path(&path);
                add_process_selector(
                    &registry,
                    process_socket_selector(17, fields.source_port, fields.destination_port),
                    path,
                    pid,
                    None,
                );
                registry.matched_sockets.fetch_add(1, Ordering::Relaxed);
                selected = true;
            }
        }
        // Name resolution goes through the tunnel no matter which process asked
        // for it, and this is the only place it can be caught.
        //
        // An application rule cannot do it. Windows applications do not send
        // DNS themselves: they call the resolver, and the DNS Client service
        // inside svchost.exe sends the query. So a rule naming a game selects
        // every packet that game sends and still leaves its name lookups going
        // out untunnelled, owned by a process the user never selected. On a
        // connection that filters DNS by name, the game then resolves its own
        // servers to a blackhole address while the tunnel beside it is
        // perfectly healthy - which looks like the tunnel failing and is not.
        // Measured on such a connection: `steamcommunity.com` and
        // `discord.com` resolved to 10.10.34.36, while unlisted names resolved
        // correctly.
        //
        // TCP as well as UDP: a truncated answer is retried over TCP, so
        // selecting only UDP would leak exactly the largest replies.
        //
        // Remote DNS must fail closed even when the general kill switch is off.
        let question = lookup_name(packet, fields);
        // GamePath resolving its own nodes: left exactly as it would go with
        // this session off, whichever session's capture sees it first.
        let own_lookup = exit_socket
            || (fields.destination_port == 53
                && registry
                    .proxies
                    .iter()
                    .any(|(_, proxy)| match fields.protocol {
                        6 => proxy.owns_tcp_flow(
                            fields.source,
                            fields.source_port,
                            fields.destination,
                            fields.destination_port,
                        ),
                        17 => proxy.owns_udp_port(fields.source_port),
                        _ => false,
                    }))
            || (question
                .as_deref()
                .is_some_and(|name| registry.own_hostnames.contains(name))
                && !registry.lookup_is_from_an_application(fields.protocol, fields.source_port));
        let rule_selected = selected;
        // Discord and Chrome resolve with their own DNS client. Taken here, a
        // VPN app's lookups went out through the game's tunnel, and a game
        // route in a country that blocks the app (Turkey blocks Discord)
        // answered with nothing usable. Windows' own resolver, which most
        // applications and games use, still resolves through the game.
        let own_apps_only = registry.dns_own_apps_only.load(Ordering::Relaxed);
        let remote_enabled = registry.redirect_dns.load(Ordering::Relaxed);
        let dns_packet = matches!(fields.protocol, 6 | 17) && fields.destination_port == 53;
        if dns_packet
            && remote_enabled
            && own_apps_only
            && uncertain_dns_owner
            && !own_lookup
            && !rule_selected
        {
            registry.held_packets.fetch_add(1, Ordering::Relaxed);
            if let Some(ticket) = first_fragment {
                finish_fragments(
                    &handle,
                    &bypass,
                    &mut sender,
                    &registry,
                    ticket,
                    FragmentRoute::Drop,
                    &mut tunnel_buffer,
                );
            }
            continue;
        }
        let foreign_application = dns_packet
            && !rule_selected
            && registry.yield_foreign_lookups.load(Ordering::Relaxed)
            && registry.lookup_is_from_an_application(fields.protocol, fields.source_port);
        let remote_dns = dns_packet
            && gamepath_engine::dns_policy::route(
                remote_enabled,
                own_apps_only,
                registry.yield_foreign_lookups.load(Ordering::Relaxed),
                rule_selected,
                foreign_application,
                own_lookup,
            ) == gamepath_engine::dns_policy::DnsRoute::Remote;
        if dns_packet {
            selected = remote_dns;
            if remote_dns {
                registry.tunnelled_dns.fetch_add(1, Ordering::Relaxed);
                // A website's names resolve through the website's node, from
                // whichever app; an app's own lookups through the app's node;
                // everything else, Windows' resolver included, through the
                // default node.
                node = question
                    .as_deref()
                    .and_then(|name| registry.targets.for_name(name))
                    .unwrap_or(if rule_selected { node } else { 0 });
            }
        }
        // Remote DNS without touching Windows' resolver settings: a lookup to
        // the router is answered by a public resolver through the tunnel, and
        // the reply is rewritten to come from the router. Pointing a tunnel
        // adapter at a resolver instead does not work in split mode. Windows
        // asks every adapter's resolvers at once and takes the first answer, so
        // the router's filtered reply wins; and a query sent from an adapter
        // with no route to its resolver never leaves the machine at all.
        // Whoever sent it: Chromium-based apps (Chrome, Discord, Electron)
        // resolve with their own DNS client, so a selected app's lookup
        // arrives here already selected by its rule, and would otherwise be
        // sent to the router because the router is a LAN address.
        let mut redirect = None;
        if remote_dns && is_outside_name_resolution(fields) {
            if registry.redirected_dns.fetch_add(1, Ordering::Relaxed) == 0 {
                gamepath_engine::log_info!(
                    "name lookups to {} are answered by {TUNNEL_RESOLVER} through the tunnel",
                    fields.destination
                );
            }
            redirect = Some(fields.destination);
            selected = true;
        }
        // An address the proxy invented reaches nothing but the proxy, whoever
        // looked it up.
        let fake_ip =
            registry.fake_ip_node.is_some() && crate::netutil::is_fake_ip(fields.destination);
        if fake_ip {
            // An app pinned to a proxy resolved through that proxy, so the
            // address is that proxy's to answer.
            if !(selected && registry.is_proxy_node(node)) {
                node = registry.fake_ip_node.unwrap_or(0);
            }
            if registry.fake_ip_packets.fetch_add(1, Ordering::Relaxed) == 0 {
                gamepath_engine::log_info!(
                    "the proxy answers name lookups with fake-IP addresses; connections to {} \
                     and the rest of 198.18.0.0/15 go through it whichever app made them",
                    fields.destination
                );
            }
            selected = true;
        }
        // CONNECT and the first TCP SYN can run on different scheduler threads.
        // Briefly hold only an unmatched SYN so the socket observer can classify it.
        if !selected
            && !direct
            && !dns_packet
            && !exit_socket
            && first_fragment.is_none()
            && is_tcp_syn(packet)
        {
            if let Some((matched_process_id, path)) =
                tcp_socket_process(fields, &registry.applications, &registry.folders)
            {
                application = Some(Cow::Owned(process_name(&path)));
                process_id = Some(matched_process_id);
                node = registry.targets.for_path(&path);
                add_process_selector(
                    &registry,
                    TrafficSelector::Flow {
                        protocol: 6,
                        local_port: fields.source_port,
                        remote_port: Some(fields.destination_port),
                    },
                    path,
                    matched_process_id,
                    None,
                );
                registry.matched_sockets.fetch_add(1, Ordering::Relaxed);
                selected = true;
            } else {
                let pending = PendingSyn {
                    packet: packet.to_vec(),
                    address,
                    fields,
                    deadline: Instant::now() + Duration::from_millis(3),
                };
                let depth = registry.pending_syn_depth.fetch_add(1, Ordering::Relaxed) + 1;
                match pending_syns.try_send(pending) {
                    Ok(()) => {
                        registry
                            .pending_syn_peak
                            .fetch_max(depth, Ordering::Relaxed);
                    }
                    Err(mpsc::TrySendError::Full(pending)) => {
                        registry.pending_syn_depth.fetch_sub(1, Ordering::Relaxed);
                        registry
                            .pending_syn_overflow
                            .fetch_add(1, Ordering::Relaxed);
                        send_bypass(&handle, &registry, &pending.packet, &pending.address);
                    }
                    Err(mpsc::TrySendError::Disconnected(pending)) => {
                        registry.pending_syn_depth.fetch_sub(1, Ordering::Relaxed);
                        send_bypass(&handle, &registry, &pending.packet, &pending.address);
                    }
                }
                continue;
            }
        }
        // A local proxy's upstream sockets must not be sent back into that
        // same proxy when an IP or hostname rule matches their destination,
        // nor an adapter node's sockets into any node.
        if selected && (exit_socket || (!dns_packet && registry.is_proxy_upstream(node, fields))) {
            selected = false;
        }
        // A rule says which traffic the user wants carried; it cannot say the
        // relay is able to carry it. A private, link-local or multicast
        // destination means something different at the far end of the tunnel -
        // the relay resolving `192.168.1.10` would find its own LAN or nothing
        // at all - so selecting one does not redirect the packet, it discards
        // it. Observed live: an application rule sent the launcher's mDNS
        // discovery to `224.0.0.251:5353` down the tunnel.
        //
        // This is the general form of the check `is_name_resolution` makes for
        // itself. It applies to every way a packet can be selected, because a
        // rule naming an application selects a LAN game server, a printer or a
        // NAS exactly as readily as it selects the game's own servers.
        if selected
            && !fake_ip
            && redirect.is_none()
            && !crate::netutil::is_globally_routable_ipv4(fields.destination)
        {
            selected = false;
            registry.local_destinations.fetch_add(1, Ordering::Relaxed);
        }
        // A flow the tunnel already carries stays there: an address learned
        // mid-connection, or a list edit, would otherwise move it to another
        // source address and the far end would reset it.
        if selected
            && direct
            && !fake_ip
            && redirect.is_none()
            && !return_paths
                .lock()
                .unwrap()
                .contains_key(&ReturnKey::outbound(fields))
        {
            selected = false;
            registry.direct_packets.fetch_add(1, Ordering::Relaxed);
        }
        if !selected {
            reinject(&handle, &bypass, &registry, packet, address);
            if let Some(ticket) = first_fragment {
                finish_fragments(
                    &handle,
                    &bypass,
                    &mut sender,
                    &registry,
                    ticket,
                    FragmentRoute::Bypass,
                    &mut tunnel_buffer,
                );
            }
            continue;
        }
        if remote_dns && first_fragment.is_none() {
            match answer_from_cache(&answers, &registry, packet, address, fields, node) {
                Cached::Answered => continue,
                // The app already has its answer and closes its socket, which
                // removes every flow it owns. Owned by nobody, the refresh's
                // reply still finds its way back to the cache.
                Cached::Refresh => process_id = None,
                Cached::Missed => {}
            }
        }
        let hold_on_failure = registry.kill_switch || remote_dns || echo == echo::Echo::Public;
        let carried = route_selected_packet(
            &handle,
            &mut sender,
            &return_paths,
            &registry,
            packet,
            address,
            fields,
            application.as_deref(),
            process_id,
            node,
            &mut tunnel_buffer,
            hold_on_failure,
            redirect,
        );
        // A held first fragment counts as tunnelled: its later fragments are
        // then dropped with it rather than leaving on their own.
        if let Some(ticket) = first_fragment {
            let route = if let Some(node) = carried {
                FragmentRoute::Tunnel(redirect, node)
            } else if hold_on_failure {
                FragmentRoute::Drop
            } else {
                FragmentRoute::Bypass
            };
            finish_fragments(
                &handle,
                &bypass,
                &mut sender,
                &registry,
                ticket,
                route,
                &mut tunnel_buffer,
            );
        }
    }
}

enum Cached {
    /// Answered from the cache; nothing is left to send.
    Answered,
    /// Answered from the cache, and the query still goes out to refresh it.
    Refresh,
    /// Not answered: the query goes out for its client.
    Missed,
}

/// Answers a remote lookup from the cache, injected as if from the resolver
/// it asked.
fn answer_from_cache(
    answers: &Handle,
    registry: &Registry,
    packet: &[u8],
    address: Address,
    fields: Ipv4Fields,
    node: u8,
) -> Cached {
    let Some(cache) = &registry.dns_cache else {
        return Cached::Missed;
    };
    let Some(query) =
        gamepath_engine::dns_cache::datagram(packet).filter(|query| query.destination.port() == 53)
    else {
        return Cached::Missed;
    };
    let network = address.network_data();
    let route = (u64::from(network.interface_index) << 32) | u64::from(network.subinterface_index);
    let outcome = cache.on_query(
        node,
        query.source,
        fields.destination,
        query.message,
        route,
        Instant::now(),
    );
    let DnsOutcome::Answer { reply, forward } = outcome else {
        return Cached::Missed;
    };
    let mut answer = gamepath_engine::dns_cache::reply_packet(&query, &reply);
    if !inject_answer(answers, registry, &mut answer, route) {
        // Unanswered, the lookup still has to reach its resolver for its client.
        return Cached::Missed;
    }
    if forward {
        Cached::Refresh
    } else {
        Cached::Answered
    }
}

/// Injects a DNS answer inbound on the interface `route` names, as
/// [`answer_from_cache`] encodes it.
fn inject_answer(handle: &Handle, registry: &Registry, answer: &mut [u8], route: u64) -> bool {
    let mut inbound = Address::inbound((route >> 32) as u32, route as u32);
    let injected = handle
        .checksums(answer, &mut inbound)
        .and_then(|()| handle.send(answer, &inbound));
    if let Err(error) = &injected {
        registry.packet_diagnostics.record_error(
            gamepath_engine::packet_diagnostics::Reason::ReturnInject,
            answer,
            error,
        );
    }
    injected.is_ok()
}

/// Answers every lookup the resolver has kept waiting past its deadline with
/// the older answer the cache holds.
fn deliver_rescued(handle: &Handle, registry: &Registry) {
    let Some(cache) = &registry.dns_cache else {
        return;
    };
    for rescued in cache.overdue(Instant::now()) {
        let mut answer = gamepath_engine::dns_cache::reply_from(
            rescued.resolver,
            rescued.client,
            &rescued.reply,
        );
        inject_answer(handle, registry, &mut answer, rescued.route);
    }
}

/// Settles a reply with the cache. False when it must not be delivered: its
/// client already has an answer. A failed reply may become an older answer.
fn settle_with_cache(registry: &Registry, packet: &mut Vec<u8>) -> bool {
    let Some(cache) = &registry.dns_cache else {
        return true;
    };
    let delivery = gamepath_engine::dns_cache::datagram(packet)
        .filter(|reply| reply.source.port() == 53)
        .map(|reply| {
            let delivery = cache.on_response(
                reply.destination,
                *reply.source.ip(),
                reply.message,
                Instant::now(),
            );
            (*reply.source.ip(), reply.destination, delivery)
        });
    match delivery {
        Some((_, _, DnsDelivery::Drop)) => false,
        Some((resolver, client, DnsDelivery::Replace(older))) => {
            *packet = gamepath_engine::dns_cache::reply_from(resolver, client, &older);
            true
        }
        _ => true,
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_fragment(
    handle: &Handle,
    bypass: &mpsc::SyncSender<Bypass>,
    sender: &mut SenderCache,
    registry: &Registry,
    packet: &[u8],
    address: Address,
    tunnel_buffer: &mut Vec<u8>,
    route: FragmentRoute,
) {
    match route {
        FragmentRoute::Tunnel(redirect, node) => route_later_fragment(
            handle,
            sender,
            registry,
            packet,
            address,
            tunnel_buffer,
            redirect,
            node,
        ),
        FragmentRoute::Bypass => reinject(handle, bypass, registry, packet, address),
        FragmentRoute::Drop => {
            registry.fragments_discarded.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_fragments(
    handle: &Handle,
    bypass: &mpsc::SyncSender<Bypass>,
    sender: &mut SenderCache,
    registry: &Registry,
    ticket: FragmentTicket,
    route: FragmentRoute,
    tunnel_buffer: &mut Vec<u8>,
) {
    let waiting = {
        let mut fragments = registry.fragments.lock().unwrap();
        let waiting = fragments.finish(ticket, route, Instant::now());
        registry
            .fragments_discarded
            .fetch_add(fragments.take_discarded(), Ordering::Relaxed);
        waiting
    };
    for (packet, address) in waiting {
        dispatch_fragment(
            handle,
            bypass,
            sender,
            registry,
            &packet,
            address,
            tunnel_buffer,
            route,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn route_later_fragment(
    handle: &Handle,
    sender: &mut SenderCache,
    registry: &Registry,
    packet: &[u8],
    address: Address,
    tunnel_buffer: &mut Vec<u8>,
    redirect: Option<Ipv4Addr>,
    node: u8,
) {
    tunnel_buffer.clear();
    tunnel_buffer.extend_from_slice(packet);
    tunnel_buffer[12..16].copy_from_slice(&registry.nodes.address(node).octets());
    if redirect.is_some() {
        tunnel_buffer[16..20].copy_from_slice(&TUNNEL_RESOLVER.octets());
    }
    let mut checksum_address = address;
    let forwarded = handle
        .ip_checksum(tunnel_buffer, &mut checksum_address)
        .is_ok()
        && send_within(
            sender,
            tunnel_buffer,
            node,
            registry.limits(node).tunnel_mtu,
            registry.relay_reassembles,
        )
        .is_ok();
    // Never fails open: the first fragment is already in the tunnel, and half
    // a datagram on each path reassembles nowhere.
    if forwarded {
        registry
            .outbound_fragments_followed
            .fetch_add(1, Ordering::Relaxed);
        registry.relayed_packets.fetch_add(1, Ordering::Relaxed);
    } else {
        registry.fragments_discarded.fetch_add(1, Ordering::Relaxed);
    }
}

/// Sends `packet` into the tunnel, split first, as an adapter of `mtu` bytes
/// would split it, when it is too large to cross the link whole. Split mode
/// takes packets before any adapter sees them, so nothing else does this.
/// Observed live on an Iranian uplink: anything over ~1430 bytes vanished,
/// Don't Fragment or not, with no ICMP answer, so a 1300-byte game datagram
/// plus encapsulation never arrived.
///
/// With a relay rebuilding the pieces, a Don't Fragment packet is split too:
/// the game server receives it whole, DF intact. Refused instead, Windows
/// lowered its path MTU for the server to 1228 and Overwatch's larger sends
/// failed, while a plain WireGuard tunnel with a 1300-byte MTU carried them.
fn send_within(
    sender: &mut SenderCache,
    packet: &[u8],
    node: u8,
    mtu: u16,
    relay_reassembles: bool,
) -> Result<bool, String> {
    let split = if relay_reassembles {
        gamepath_engine::ipv4_fragments::split_for_tunnel(packet, usize::from(mtu))
    } else {
        gamepath_engine::ipv4_fragments::fragment(packet, usize::from(mtu))
    };
    let Some(pieces) = split else {
        return sender.send(packet, node);
    };
    let mut sent = false;
    for piece in &pieces {
        sent |= sender.send(piece, node)?;
    }
    Ok(sent)
}

/// Answers a packet the tunnel cannot carry whole as a router on the path
/// would, so the sender's path MTU discovery learns the tunnel's size.
///
/// False when the answer could not be injected. The packet is then carried
/// after all: dropping it with nobody told is the black hole this prevents.
fn signal_fragmentation_needed(
    handle: &Handle,
    registry: &Registry,
    mut reply: Vec<u8>,
    address: Address,
) -> bool {
    let network = address.network_data();
    let mut inbound = Address::inbound(network.interface_index, network.subinterface_index);
    let sent =
        handle.checksums(&mut reply, &mut inbound).is_ok() && handle.send(&reply, &inbound).is_ok();
    let counter = if sent {
        &registry.fragmentation_needed_sent
    } else {
        &registry.fragmentation_needed_failed
    };
    counter.fetch_add(1, Ordering::Relaxed);
    sent
}

#[derive(Default)]
struct LookupOwners {
    ports: HashMap<(u8, u16), (bool, Instant)>,
    processes: HashMap<u32, (bool, Instant)>,
}

/// How long a lookup socket's owner, or a process's verdict, is trusted.
/// Short for ports, which are reused; longer for processes.
const LOOKUP_PORT_TTL: Duration = Duration::from_secs(2);
const LOOKUP_PROCESS_TTL: Duration = Duration::from_secs(60);

impl Registry {
    fn is_direct(&self, destination: Ipv4Addr) -> bool {
        self.direct.contains(destination)
            || (self.direct.has_domains()
                && self
                    .direct_learned
                    .read()
                    .unwrap()
                    .contains_key(&destination))
    }

    fn learn_direct(&self, packet: &[u8]) {
        if !self.direct.has_domains() || !gamepath_engine::direct_list::is_dns_reply(packet) {
            return;
        }
        let addresses = self.direct.answered_addresses(packet);
        if addresses.is_empty() {
            return;
        }
        let name: Arc<str> = gamepath_engine::direct_list::reply_question(packet)
            .unwrap_or_default()
            .into();
        let mut learned = self.direct_learned.write().unwrap();
        for address in addresses {
            if crate::netutil::is_globally_routable_ipv4(address)
                && !self.direct.contains(address)
                && (learned.len() < MAX_LEARNED || learned.contains_key(&address))
            {
                learned.insert(address, Arc::clone(&name));
            }
        }
    }

    /// Whether the UDP socket on `port` belongs to an ordinary application,
    /// one installed outside Windows' own folder. Windows' DNS Client (svchost)
    /// and other system processes are not.
    fn lookup_is_from_an_application(&self, protocol: u8, port: u16) -> bool {
        let now = Instant::now();
        let mut owners = self.lookup_owners.lock().unwrap();
        if let Some((verdict, at)) = owners.ports.get(&(protocol, port)) {
            if now.duration_since(*at) < LOOKUP_PORT_TTL {
                return *verdict;
            }
        }
        let process_id = if protocol == 17 {
            crate::proxy_identity::udp_owner(port)
        } else {
            crate::socket_table::tcp_rows(TCP_TABLE_OWNER_PID_ALL).and_then(|rows| {
                rows.into_iter()
                    .find(|row| u16::from_be(row.dwLocalPort as u16) == port)
                    .map(|row| row.dwOwningPid)
            })
        };
        let verdict =
            process_id.is_some_and(|process_id| match owners.processes.get(&process_id) {
                Some((verdict, at)) if now.duration_since(*at) < LOOKUP_PROCESS_TTL => *verdict,
                _ => {
                    let verdict =
                        process_path(process_id).is_some_and(|path| is_application_path(&path));
                    owners.processes.insert(process_id, (verdict, now));
                    verdict
                }
            });
        owners
            .ports
            .retain(|_, (_, at)| now.duration_since(*at) < LOOKUP_PORT_TTL);
        owners
            .processes
            .retain(|_, (_, at)| now.duration_since(*at) < LOOKUP_PROCESS_TTL);
        owners.ports.insert((protocol, port), (verdict, now));
        verdict
    }
}

/// Outside Windows' own folder. `path` is lowercase, as `process_path` gives.
pub(crate) fn is_application_path(path: &str) -> bool {
    let windows = std::env::var("SystemRoot")
        .unwrap_or_else(|_| r"C:\Windows".to_owned())
        .to_ascii_lowercase();
    !path.starts_with(&format!("{}\\", windows.trim_end_matches('\\')))
}

/// The name a UDP lookup asks for. TCP lookups are not parsed: they are rare,
/// and a stream's first segment carries no question.
fn dns_socket_process(fields: Ipv4Fields) -> Option<(u32, String)> {
    let pid = if fields.protocol == 17 {
        crate::socket_table::udp_rows()?
            .into_iter()
            .find(|row| {
                let address = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                u16::from_be(row.dwLocalPort as u16) == fields.source_port
                    && (address.is_unspecified() || address == fields.source)
            })?
            .dwOwningPid
    } else {
        crate::socket_table::tcp_rows(TCP_TABLE_OWNER_PID_ALL)?
            .into_iter()
            .find(|row| {
                u16::from_be(row.dwLocalPort as u16) == fields.source_port
                    && Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()) == fields.source
                    && u16::from_be(row.dwRemotePort as u16) == fields.destination_port
            })?
            .dwOwningPid
    };
    Some((pid, process_path(pid)?))
}

fn lookup_name(packet: &[u8], fields: Ipv4Fields) -> Option<String> {
    if fields.protocol != 17 || fields.destination_port != 53 {
        return None;
    }
    let header = usize::from(packet[0] & 0x0f) * 4;
    gamepath_engine::dns::question_name(packet.get(header + 8..)?)
}

/// Hands a packet that is not ours to the reinjector, or puts it back inline
/// if that queue is full.
///
/// Falling back inline costs this loop a syscall, which is the thing being
/// avoided - but dropping the packet would break some other application's
/// connection, and that is worse than the latency.
fn reinject(
    handle: &Handle,
    bypass: &mpsc::SyncSender<Bypass>,
    registry: &Registry,
    packet: &[u8],
    address: Address,
) {
    // Reserved before the packet is copied, so the byte bound holds even with
    // every capture thread queueing at once. A failed reservation reinjects
    // inline, which costs this loop a syscall but never loses the packet.
    let reserved =
        registry
            .bypass_queued_bytes
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |queued| {
                (queued + packet.len() <= BYPASS_QUEUE_BYTES).then(|| queued + packet.len())
            });
    if reserved.is_ok() {
        let length = packet.len();
        match bypass.try_send(Bypass {
            packet: packet.to_vec(),
            address,
        }) {
            Ok(()) => return,
            Err(mpsc::TrySendError::Full(held) | mpsc::TrySendError::Disconnected(held)) => {
                // The depth bound rejected it, so give the reservation back
                // before falling through to the inline path.
                registry
                    .bypass_queued_bytes
                    .fetch_sub(length, Ordering::AcqRel);
                registry.bypass_queue_full.fetch_add(1, Ordering::Relaxed);
                send_bypass(handle, registry, &held.packet, &held.address);
                return;
            }
        }
    }
    registry.bypass_queue_full.fetch_add(1, Ordering::Relaxed);
    send_bypass(handle, registry, packet, &address);
}

/// Puts packets that were not selected back on the network stack.
///
/// One thread, so the traffic it carries keeps its order: these are other
/// applications' packets and reordering them is a cost with no upside.
fn send_bypass(handle: &Handle, registry: &Registry, packet: &[u8], address: &Address) {
    if let Err(error) = handle.send(packet, address) {
        registry.packet_diagnostics.record_error(
            gamepath_engine::packet_diagnostics::Reason::BypassInject,
            packet,
            &error,
        );
    }
}

fn run_bypass_injector(
    handle: Arc<Handle>,
    stop: Arc<AtomicBool>,
    registry: Arc<Registry>,
    bypass: mpsc::Receiver<Bypass>,
) {
    let send = |item: &Bypass| {
        send_bypass(&handle, &registry, &item.packet, &item.address);
        registry
            .bypass_queued_bytes
            .fetch_sub(item.packet.len(), Ordering::AcqRel);
    };
    loop {
        match bypass.recv_timeout(Duration::from_millis(50)) {
            Ok(item) => send(&item),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if stop.load(Ordering::Acquire) {
                    return;
                }
            }
            // Every capture thread has gone; drain what is left so nothing is
            // taken out of the network stack and never put back.
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                while let Ok(item) = bypass.try_recv() {
                    send(&item);
                }
                return;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn route_selected_packet(
    handle: &Handle,
    sender: &mut SenderCache,
    return_paths: &Mutex<HashMap<ReturnKey, ReturnPath>>,
    registry: &Registry,
    packet: &[u8],
    address: Address,
    fields: Ipv4Fields,
    application: Option<&str>,
    process_id: Option<u32>,
    node: u8,
    tunnel_buffer: &mut Vec<u8>,
    hold_on_failure: bool,
    // The LAN resolver a redirected lookup was sent to.
    redirect: Option<Ipv4Addr>,
) -> Option<u8> {
    let fields = match redirect {
        Some(_) => Ipv4Fields {
            destination: TUNNEL_RESOLVER,
            ..fields
        },
        None => fields,
    };
    let connection_key = ReturnKey::outbound(fields);
    let now = Instant::now();
    let mut paths = return_paths.lock().unwrap();
    if !paths.contains_key(&connection_key) && paths.len() >= RETURN_PATH_TARGET {
        if let Some(oldest) = paths
            .iter()
            .filter(|(_, path)| {
                path.process_id.is_none()
                    && now.saturating_duration_since(path.last_seen) > ACTIVE_CONNECTION_WINDOW
            })
            .min_by_key(|(_, path)| path.last_seen)
            .map(|(key, _)| *key)
        {
            paths.remove(&oldest);
            registry.handled_connections.lock().unwrap().remove(&oldest);
        }
    }
    let carried = paths
        .get(&connection_key)
        .filter(|path| path.process_id == process_id);
    // A flow stays on the node it started on.
    let node = carried.map_or(node, |path| path.node);
    let usage = carried
        .map(|path| Arc::clone(&path.usage))
        .unwrap_or_else(|| {
            let label = destination_label(registry, fields.destination);
            let name = application.or(label.as_deref()).unwrap_or("Unattributed");
            let mut all = registry.app_usage.lock().unwrap();
            Arc::clone(
                all.entry(name.to_owned())
                    .or_insert_with(|| Arc::new(AppUsage::default())),
            )
        });
    let previous = paths.insert(
        connection_key,
        ReturnPath {
            local_ip: fields.source,
            interface_index: address.network_data().interface_index,
            subinterface_index: address.network_data().subinterface_index,
            process_id,
            usage: Arc::clone(&usage),
            last_seen: now,
            resolver: redirect,
            node,
        },
    );
    drop(paths);
    let is_new_connection = previous.is_none_or(|path| path.process_id != process_id);
    if is_new_connection {
        record_handled_connection(
            registry,
            connection_key,
            fields,
            application,
            process_id,
            node,
        );
    }
    registry.captured_packets.fetch_add(1, Ordering::Relaxed);
    registry
        .captured_bytes
        .fetch_add(packet.len() as u64, Ordering::Relaxed);
    let limits = registry.limits(node);
    // Without a relay, nothing rebuilds a split Don't Fragment packet before
    // it reaches the far end, so its sender is told the size instead.
    if !registry.relay_reassembles {
        if let Some(reply) = crate::icmp::fragmentation_needed(packet, limits.tunnel_mtu) {
            if signal_fragmentation_needed(handle, registry, reply, address) {
                return Some(node);
            }
        }
    }
    tunnel_buffer.clear();
    tunnel_buffer.extend_from_slice(packet);
    let tunneled = &mut tunnel_buffer[..];
    tunneled[12..16].copy_from_slice(&registry.nodes.address(node).octets());
    if redirect.is_some() {
        tunneled[16..20].copy_from_slice(&TUNNEL_RESOLVER.octets());
    }
    let mut checksum_address = address;
    let checksummed = if gamepath_engine::ipv4_fragments::is_first_fragment(packet) {
        // A handshake is never fragmented, so there is no MSS to clamp here.
        if gamepath_engine::ipv4_fragments::readdress_transport_checksum(tunneled, packet) {
            handle.ip_checksum(tunneled, &mut checksum_address)
        } else {
            Err("the first fragment is too short to hold its checksum".to_owned())
        }
    } else {
        gamepath_engine::tcp_mss::clamp(tunneled, limits.tcp_mss);
        handle.checksums(tunneled, &mut checksum_address)
    };
    if let Err(error) = &checksummed {
        registry.packet_diagnostics.record_error(
            gamepath_engine::packet_diagnostics::Reason::Checksum,
            packet,
            error,
        );
    }
    let forwarded = if checksummed.is_err() {
        Err("could not update packet checksums".to_owned())
    } else {
        send_within(
            sender,
            tunneled,
            node,
            limits.tunnel_mtu,
            registry.relay_reassembles,
        )
    };
    if forwarded.is_err() && hold_on_failure {
        registry.held_packets.fetch_add(1, Ordering::Relaxed);
    } else if forwarded.is_err() {
        // Fail open for the selected connection when the relay is unavailable.
        registry.bypassed_packets.fetch_add(1, Ordering::Relaxed);
        send_bypass(handle, registry, packet, &address);
    } else {
        registry.relayed_packets.fetch_add(1, Ordering::Relaxed);
        if forwarded == Ok(true) {
            usage.sent.fetch_add(packet.len() as u64, Ordering::Relaxed);
        }
    }
    forwarded.is_ok().then_some(node)
}

#[allow(clippy::too_many_arguments)]
fn run_pending_syns(
    handle: Arc<Handle>,
    stop: Arc<AtomicBool>,
    sessions: Arc<Mutex<WireGuardSessionManager>>,
    return_paths: Arc<Mutex<HashMap<ReturnKey, ReturnPath>>>,
    registry: Arc<Registry>,
    pending: mpsc::Receiver<PendingSyn>,
) {
    let mut tunnel_buffer = Vec::with_capacity(65_535);
    let mut sender = SenderCache::new(sessions);
    loop {
        let item = match pending.recv_timeout(Duration::from_millis(10)) {
            Ok(item) => item,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        registry.pending_syn_depth.fetch_sub(1, Ordering::Relaxed);
        if stop.load(Ordering::Acquire) {
            // The capture handle is shutting down. Reinject every packet that
            // was already removed from the network stack before exiting.
            send_bypass(&handle, &registry, &item.packet, &item.address);
            continue;
        }
        if let Some(wait) = item.deadline.checked_duration_since(Instant::now()) {
            thread::sleep(wait);
        }
        let table = selector_table(&registry);
        if let Some(found) = table.lookup(item.fields) {
            if registry.is_proxy_upstream(found.node, item.fields) {
                send_bypass(&handle, &registry, &item.packet, &item.address);
                continue;
            }
            route_selected_packet(
                &handle,
                &mut sender,
                &return_paths,
                &registry,
                &item.packet,
                item.address,
                item.fields,
                found.application,
                found.process_id,
                found.node,
                &mut tunnel_buffer,
                registry.kill_switch,
                None,
            );
        } else {
            send_bypass(&handle, &registry, &item.packet, &item.address);
        }
    }
}

fn spawn_process_tracker(
    plan: &InterceptionPlan,
    registry: Arc<Registry>,
    return_paths: Arc<Mutex<HashMap<ReturnKey, ReturnPath>>>,
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    // SOCKET events are observation-only. SNIFF|RECV_ONLY copies events while
    // allowing Windows to create every socket normally.
    let handle = Arc::new(Handle::open(
        &registry.dll,
        "true",
        3,
        Role::current().capture_priority(),
        0x0005,
    )?);
    registry.handles.lock().unwrap().push(Arc::clone(&handle));
    let applications = plan.application_paths.clone();
    let folders = plan.folder_prefixes.clone();
    let worker_registry = Arc::clone(&registry);
    let worker_stop = Arc::clone(&stop);
    let worker_returns = Arc::clone(&return_paths);
    let worker = thread::Builder::new()
        .name("gamepath-windivert-processes".into())
        .spawn(move || {
            // WinDivert reports only future socket events. Seed UDP filters for game
            // sockets that already existed when the user pressed Start session.
            // Existing TCP connections cannot move to a different public IP safely.
            for socket in existing_ipv4_udp_sockets().unwrap_or_default() {
                if let Some(path) = process_path(socket.process_id)
                    .filter(|path| path_matches(path, &applications, &folders))
                {
                    worker_registry
                        .matched_sockets
                        .fetch_add(1, Ordering::Relaxed);
                    add_process_selector(
                        &worker_registry,
                        socket.selector(),
                        path,
                        socket.process_id,
                        None,
                    );
                }
            }
            while !worker_stop.load(Ordering::Acquire) {
                let Ok((_, address)) = handle.recv(0) else {
                    break;
                };
                let event_kind = address.event();
                let event = address.socket_data();
                if event.protocol == 17 {
                    worker_registry
                        .udp_classifier
                        .lock()
                        .unwrap()
                        .socket_changed(event.local_port);
                }
                if event_kind == 7 {
                    remove_closed_socket(&worker_registry, &worker_returns, event);
                    continue;
                }
                if !matches!(event_kind, 3 | 4) {
                    continue;
                }
                // WinDivert SOCKET-layer ports are already in host byte order.
                let port = event.local_port;
                let Some(path) = process_path(event.process_id).filter(|path| {
                    path_matches(path, &applications, &folders)
                        || carries_certificate_check(path, event.protocol, event.remote_port)
                }) else {
                    continue;
                };
                if port == 0 {
                    continue;
                }
                let protocol = match event.protocol {
                    6 | 17 => event.protocol,
                    _ => continue,
                };
                let remote_port = event.remote_port;
                worker_registry
                    .matched_sockets
                    .fetch_add(1, Ordering::Relaxed);
                add_process_selector(
                    &worker_registry,
                    process_socket_selector(protocol, port, remote_port),
                    path,
                    event.process_id,
                    (event.endpoint_id != 0).then_some(event.endpoint_id),
                );
            }
        })
        .map_err(|error| format!("could not start process tracker: {error}"))?;
    registry.workers.lock().unwrap().push(worker);

    let reaper_registry = Arc::clone(&registry);
    let reaper_returns = Arc::clone(&return_paths);
    let reaper_stop = Arc::clone(&stop);
    let reaper = thread::Builder::new()
        .name("gamepath-flow-reaper".into())
        .spawn(move || {
            while !reaper_stop.load(Ordering::Acquire) {
                thread::sleep(PROCESS_REAP_INTERVAL);
                reap_stale_flows(&reaper_registry, &reaper_returns);
            }
        })
        .map_err(|error| format!("could not start process reaper: {error}"))?;
    registry.workers.lock().unwrap().push(reaper);
    Ok(())
}

fn remove_closed_socket(
    registry: &Registry,
    return_paths: &Mutex<HashMap<ReturnKey, ReturnPath>>,
    event: SocketData,
) {
    let mut state = registry.selector_state.lock().unwrap();
    let mut emptied = Vec::new();
    let mut relabeled = Vec::new();
    let mut removed_owners = HashSet::new();
    for (selector, owners) in &mut state.flow_owners {
        let before = owners.len();
        owners.retain(|owner| {
            let exact_endpoint =
                event.endpoint_id != 0 && owner.endpoint_id == Some(event.endpoint_id);
            if exact_endpoint {
                removed_owners.insert((owner.process_id, *selector));
            }
            !exact_endpoint
        });
        if owners.is_empty() {
            emptied.push(*selector);
        } else if owners.len() != before {
            relabeled.push((*selector, process_name(&owners.last().unwrap().path)));
        }
    }
    for (selector, application) in relabeled {
        state.selectors.insert(selector, Some(application));
    }
    for selector in &emptied {
        state.flow_owners.remove(selector);
        state.selectors.remove(selector);
    }
    if !removed_owners.is_empty() {
        publish_selectors(registry, &state);
    }
    // Different endpoints can share the selector's reduced port tuple. Keep
    // their common reply state while any owner from the same process survives.
    removed_owners.retain(|(process_id, selector)| {
        !state
            .flow_owners
            .get(selector)
            .is_some_and(|owners| owners.iter().any(|owner| owner.process_id == *process_id))
    });
    drop(state);
    remove_owned_routes(registry, return_paths, &removed_owners);
}

fn reap_stale_flows(registry: &Registry, return_paths: &Mutex<HashMap<ReturnKey, ReturnPath>>) {
    // Missing inventory is uncertainty, not evidence that every socket died.
    let Some(active_sockets) = existing_ipv4_process_sockets() else {
        return;
    };
    let observed_at = Instant::now();
    let recently_routed = {
        let paths = return_paths.lock().unwrap();
        paths
            .iter()
            .filter_map(|(key, path)| {
                let process_id = path.process_id?;
                (observed_at.saturating_duration_since(path.last_seen) <= ACTIVE_CONNECTION_WINDOW)
                    .then_some((
                        process_id,
                        TrafficSelector::Flow {
                            protocol: key.protocol,
                            local_port: key.local_port,
                            remote_port: Some(key.remote_port),
                        },
                    ))
            })
            .flat_map(|(process_id, selector)| {
                let TrafficSelector::Flow {
                    protocol,
                    local_port,
                    ..
                } = selector
                else {
                    unreachable!();
                };
                [
                    (process_id, selector),
                    (
                        process_id,
                        TrafficSelector::Flow {
                            protocol,
                            local_port,
                            remote_port: None,
                        },
                    ),
                ]
            })
            .collect::<HashSet<_>>()
    };
    let process_ids = {
        let state = registry.selector_state.lock().unwrap();
        state
            .flow_owners
            .values()
            .flatten()
            .map(|owner| owner.process_id)
            .collect::<HashSet<_>>()
    };
    let process_paths = process_ids
        .into_iter()
        .map(|process_id| (process_id, process_path(process_id)))
        .collect::<HashMap<_, _>>();

    let mut state = registry.selector_state.lock().unwrap();
    let mut emptied = Vec::new();
    let mut relabeled = Vec::new();
    let mut stale_owners = HashSet::new();
    let mut reaped = 0_u64;
    for (selector, owners) in &mut state.flow_owners {
        let before = owners.len();
        owners.retain_mut(|owner| {
            let socket_missing = !socket_is_active(*selector, owner.process_id, &active_sockets);
            let identity_changed = process_paths
                .get(&owner.process_id)
                .and_then(|current| current.as_deref())
                .is_some_and(|current| !current.eq_ignore_ascii_case(&owner.path));
            let recent_traffic = recently_routed.contains(&(owner.process_id, *selector));
            if identity_changed || (socket_missing && !recent_traffic) {
                owner.stale_observations = owner.stale_observations.saturating_add(1);
            } else {
                // A present socket or recent routed packet is enough to keep a
                // protected process whose executable path cannot be queried.
                owner.stale_observations = 0;
            }
            let stale = owner.stale_observations >= STALE_FLOW_CONFIRMATIONS;
            if stale {
                stale_owners.insert((owner.process_id, *selector));
            }
            !stale
        });
        reaped += (before - owners.len()) as u64;
        if owners.is_empty() {
            emptied.push(*selector);
        } else if owners.len() != before {
            relabeled.push((*selector, process_name(&owners.last().unwrap().path)));
        }
    }
    for (selector, application) in relabeled {
        state.selectors.insert(selector, Some(application));
    }
    for selector in &emptied {
        state.flow_owners.remove(selector);
        state.selectors.remove(selector);
    }
    if reaped != 0 {
        publish_selectors(registry, &state);
    }
    stale_owners.retain(|(process_id, selector)| {
        !state
            .flow_owners
            .get(selector)
            .is_some_and(|owners| owners.iter().any(|owner| owner.process_id == *process_id))
    });
    drop(state);

    if stale_owners.is_empty() {
        return;
    }

    remove_owned_routes(registry, return_paths, &stale_owners);
}

fn remove_owned_routes(
    registry: &Registry,
    return_paths: &Mutex<HashMap<ReturnKey, ReturnPath>>,
    removed_owners: &HashSet<(u32, TrafficSelector)>,
) {
    if removed_owners.is_empty() {
        return;
    }
    let mut paths = return_paths.lock().unwrap();
    paths.retain(|key, path| {
        path.process_id.is_none_or(|process_id| {
            !stale_owner_matches_return_key(removed_owners, process_id, key)
        })
    });
    drop(paths);
    registry
        .handled_connections
        .lock()
        .unwrap()
        .retain(|key, connection| {
            connection.process_id.is_none_or(|process_id| {
                !stale_owner_matches_return_key(removed_owners, process_id, key)
            })
        });
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct ExistingSocket {
    process_id: u32,
    protocol: u8,
    local_port: u16,
    remote_port: u16,
}

impl ExistingSocket {
    fn selector(self) -> TrafficSelector {
        process_socket_selector(self.protocol, self.local_port, self.remote_port)
    }
}

fn process_socket_selector(protocol: u8, local_port: u16, remote_port: u16) -> TrafficSelector {
    TrafficSelector::Flow {
        protocol,
        local_port,
        remote_port: (protocol == 6 && remote_port != 0).then_some(remote_port),
    }
}

#[cfg(test)]
#[test]
fn udp_bind_and_connect_events_keep_the_same_socket_selector() {
    assert_eq!(
        process_socket_selector(17, 50_000, 0),
        process_socket_selector(17, 50_000, 19_330)
    );
    assert_ne!(
        process_socket_selector(6, 50_000, 0),
        process_socket_selector(6, 50_000, 443)
    );
}

fn tcp_socket_process(
    fields: Ipv4Fields,
    applications: &[String],
    folders: &[String],
) -> Option<(u32, String)> {
    crate::socket_table::tcp_rows(TCP_TABLE_OWNER_PID_ALL)?
        .into_iter()
        .find_map(|row| {
            if port_from_dword(row.dwLocalPort) != fields.source_port
                || port_from_dword(row.dwRemotePort) != fields.destination_port
                || Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()) != fields.destination
            {
                return None;
            }
            process_path(row.dwOwningPid)
                .filter(|path| {
                    path_matches(path, applications, folders)
                        || carries_certificate_check(path, 6, fields.destination_port)
                })
                .map(|path| (row.dwOwningPid, path))
        })
}

fn socket_is_active(
    selector: TrafficSelector,
    process_id: u32,
    sockets: &HashSet<ExistingSocket>,
) -> bool {
    let TrafficSelector::Flow {
        protocol,
        local_port,
        remote_port,
    } = selector
    else {
        return true;
    };
    if protocol == 17 || remote_port.is_some() {
        return sockets.contains(&ExistingSocket {
            process_id,
            protocol,
            local_port,
            remote_port: remote_port.unwrap_or(0),
        });
    }
    sockets.iter().any(|socket| {
        socket.process_id == process_id
            && socket.protocol == protocol
            && socket.local_port == local_port
    })
}

fn stale_owner_matches_return_key(
    stale: &HashSet<(u32, TrafficSelector)>,
    process_id: u32,
    key: &ReturnKey,
) -> bool {
    stale.contains(&(
        process_id,
        TrafficSelector::Flow {
            protocol: key.protocol,
            local_port: key.local_port,
            remote_port: Some(key.remote_port),
        },
    )) || stale.contains(&(
        process_id,
        TrafficSelector::Flow {
            protocol: key.protocol,
            local_port: key.local_port,
            remote_port: None,
        },
    ))
}

fn existing_ipv4_udp_sockets() -> Option<Vec<ExistingSocket>> {
    let mut sockets = Vec::new();
    for row in crate::socket_table::udp_rows()? {
        let local_port = port_from_dword(row.dwLocalPort);
        if local_port != 0 {
            sockets.push(ExistingSocket {
                process_id: row.dwOwningPid,
                protocol: 17,
                local_port,
                remote_port: 0,
            });
        }
    }
    Some(sockets)
}

fn existing_ipv4_process_sockets() -> Option<HashSet<ExistingSocket>> {
    let mut sockets = existing_ipv4_udp_sockets()?
        .into_iter()
        .collect::<HashSet<_>>();
    // Closed/TIME_WAIT rows owned by PID zero do not keep a process flow alive.
    for row in crate::socket_table::tcp_rows(TCP_TABLE_OWNER_PID_ALL)? {
        let local_port = port_from_dword(row.dwLocalPort);
        let remote_port = port_from_dword(row.dwRemotePort);
        let process_id = row.dwOwningPid;
        if process_id != 0 && local_port != 0 {
            sockets.insert(ExistingSocket {
                process_id,
                protocol: 6,
                local_port,
                remote_port,
            });
        }
    }
    Some(sockets)
}

pub(crate) fn port_from_dword(value: u32) -> u16 {
    u16::from_be(value as u16)
}

fn spawn_dns_tracker(
    hostnames: Vec<String>,
    registry: Arc<Registry>,
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    // SNIFF|RECV_ONLY copies DNS replies; it never diverts them from Windows.
    let handle = Arc::new(Handle::open(
        &registry.dll,
        "inbound and ip and udp.SrcPort == 53",
        0,
        Role::current().capture_priority(),
        0x0005,
    )?);
    registry.handles.lock().unwrap().push(Arc::clone(&handle));
    let worker_registry = Arc::clone(&registry);
    let worker_stop = Arc::clone(&stop);
    let worker = thread::Builder::new()
        .name("gamepath-windivert-dns".into())
        .spawn(move || {
            while !worker_stop.load(Ordering::Acquire) {
                let Ok((packet, _)) = handle.recv(65_535) else {
                    break;
                };
                for (address, hostname) in dns_addresses(&packet, &hostnames) {
                    add_hostname_address(&worker_registry, address, hostname);
                }
                worker_registry.learn_direct(&packet);
            }
        })
        .map_err(|error| format!("could not start hostname tracker: {error}"))?;
    registry.workers.lock().unwrap().push(worker);
    Ok(())
}

fn run_reply_injector(
    handle: Arc<Handle>,
    stop: Arc<AtomicBool>,
    data_receiver: Arc<DataReceiver>,
    return_paths: Arc<Mutex<HashMap<ReturnKey, ReturnPath>>>,
    registry: Arc<Registry>,
) {
    let mut fragments = gamepath_engine::ipv4_fragments::Reassembler::default();
    while !stop.load(Ordering::Acquire) {
        deliver_rescued(&handle, &registry);
        let received = data_receiver.receive(Duration::from_millis(20));
        let mut packet = match received {
            Ok(Some(packet)) => {
                registry
                    .relay_return_packets
                    .fetch_add(1, Ordering::Relaxed);
                packet
            }
            Ok(None) => continue,
            Err(_) => {
                thread::sleep(Duration::from_millis(1));
                continue;
            }
        };
        if gamepath_engine::ipv4_fragments::is_fragment(&packet) {
            let rebuilt = fragments.push(&packet, Instant::now());
            registry
                .fragments_discarded
                .fetch_add(fragments.take_discarded(), Ordering::Relaxed);
            let Some(datagram) = rebuilt else {
                continue;
            };
            registry
                .reassembled_return_packets
                .fetch_add(1, Ordering::Relaxed);
            packet = datagram;
        }
        // Before the reply is delivered, so the application's first
        // connection to the address already leaves directly.
        registry.learn_direct(&packet);
        let Some(fields) = ipv4_fields(&packet) else {
            registry.return_not_ipv4.fetch_add(1, Ordering::Relaxed);
            registry
                .unmatched_return_packets
                .fetch_add(1, Ordering::Relaxed);
            continue;
        };
        if !registry.nodes.owns(fields.destination) {
            registry
                .return_wrong_destination
                .fetch_add(1, Ordering::Relaxed);
            registry
                .unmatched_return_packets
                .fetch_add(1, Ordering::Relaxed);
            continue;
        }
        if deliver_icmp_error(&handle, &return_paths, &registry, &mut packet) {
            continue;
        }
        let path = {
            let mut paths = return_paths.lock().unwrap();
            let Some(path) = paths.get_mut(&ReturnKey::inbound(fields)) else {
                registry.return_without_flow.fetch_add(1, Ordering::Relaxed);
                let mut samples = registry.no_flow_samples.lock().unwrap();
                if samples.len() < NO_FLOW_SAMPLES {
                    samples.push(describe_reply(&packet, fields));
                }
                drop(samples);
                registry
                    .unmatched_return_packets
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            };
            path.last_seen = Instant::now();
            path.clone()
        };
        packet[16..20].copy_from_slice(&path.local_ip.octets());
        if let Some(resolver) = path.resolver {
            packet[12..16].copy_from_slice(&resolver.octets());
        }
        if !settle_with_cache(&registry, &mut packet) {
            continue;
        }
        gamepath_engine::tcp_mss::clamp(&mut packet, registry.limits(path.node).tcp_mss);
        let mut address = Address::inbound(path.interface_index, path.subinterface_index);
        let injected = handle
            .checksums(&mut packet, &mut address)
            .and_then(|()| handle.send(&packet, &address));
        if let Err(error) = &injected {
            registry.packet_diagnostics.record_error(
                gamepath_engine::packet_diagnostics::Reason::ReturnInject,
                &packet,
                error,
            );
        }
        if injected.is_ok() {
            registry
                .injected_return_packets
                .fetch_add(1, Ordering::Relaxed);
            path.usage
                .received
                .fetch_add(packet.len() as u64, Ordering::Relaxed);
        } else {
            registry
                .return_injection_errors
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// An ICMP error names the packet it is about in the header it quotes, not in
/// its own: a router's "unreachable", "time exceeded" or "fragmentation
/// needed" for a tunnelled packet is addressed to the virtual address and
/// quotes that packet. Matched by the quote, rewritten back to the local
/// address and delivered, the sender learns of an unreachable port or a
/// narrower path beyond the relay. Matched by its own header, as an echo
/// reply is, it fits no flow and is dropped. True when `packet` was one.
fn deliver_icmp_error(
    handle: &Handle,
    return_paths: &Mutex<HashMap<ReturnKey, ReturnPath>>,
    registry: &Registry,
    packet: &mut [u8],
) -> bool {
    let Some(quoted) = icmp_error_quote(packet) else {
        return false;
    };
    let Some(flow) = quoted.filter(|flow| registry.nodes.owns(flow.source)) else {
        return true;
    };
    let Some(path) = return_paths
        .lock()
        .unwrap()
        .get(&ReturnKey::outbound(flow))
        .cloned()
    else {
        return true;
    };
    readdress_icmp_error(packet, path.local_ip, path.resolver);
    let mut address = Address::inbound(path.interface_index, path.subinterface_index);
    let injected = handle
        .checksums(packet, &mut address)
        .and_then(|()| handle.send(packet, &address));
    if let Err(error) = &injected {
        registry
            .return_injection_errors
            .fetch_add(1, Ordering::Relaxed);
        registry.packet_diagnostics.record_error(
            gamepath_engine::packet_diagnostics::Reason::ReturnInject,
            packet,
            error,
        );
    }
    if injected.is_ok() {
        registry
            .icmp_errors_delivered
            .fetch_add(1, Ordering::Relaxed);
    }
    true
}

/// `Some` for an ICMP unreachable, time exceeded or parameter problem, with
/// the flow of the packet it quotes when that quote is readable.
fn icmp_error_quote(packet: &[u8]) -> Option<Option<Ipv4Fields>> {
    let header = usize::from(packet[0] & 0x0f) * 4;
    if packet[9] != 1 || !matches!(packet.get(header), Some(3 | 11 | 12)) {
        return None;
    }
    Some(packet.get(header + 8..).and_then(ipv4_fields))
}

/// Points an ICMP error, and the packet it quotes, back at the local sender.
fn readdress_icmp_error(packet: &mut [u8], local_ip: Ipv4Addr, resolver: Option<Ipv4Addr>) {
    let quote = usize::from(packet[0] & 0x0f) * 4 + 8;
    let original = packet[quote..].to_vec();
    packet[16..20].copy_from_slice(&local_ip.octets());
    let quoted = &mut packet[quote..];
    quoted[12..16].copy_from_slice(&local_ip.octets());
    if let Some(resolver) = resolver {
        quoted[16..20].copy_from_slice(&resolver.octets());
    }
    let quoted_header = usize::from(quoted[0] & 0x0f) * 4;
    if quoted.len() >= quoted_header {
        quoted[10..12].fill(0);
        let checksum = crate::icmp::internet_checksum(&quoted[..quoted_header]);
        quoted[10..12].copy_from_slice(&checksum.to_be_bytes());
    }
    // Only a UDP checksum fits in the eight quoted bytes; nothing checks it,
    // but it is kept consistent with the rewritten addresses.
    gamepath_engine::ipv4_fragments::readdress_transport_checksum(quoted, &original);
}

/// Watches counters outside the packet path and writes one combined incident
/// record. Keeping formatting and logging here ensures a burst never makes a
/// capture thread do disk I/O or emit one warning per packet.
fn run_capture_diagnostics(stop: Arc<AtomicBool>, registry: Arc<Registry>) {
    let read = || {
        [
            registry.bypassed_packets.load(Ordering::Relaxed),
            registry.bypass_queue_full.load(Ordering::Relaxed),
            registry.capture_receive_errors.load(Ordering::Relaxed),
            registry.pending_syn_overflow.load(Ordering::Relaxed),
            registry.slow_capture_loops.load(Ordering::Relaxed),
            // The three causes rather than their sum. They want different
            // answers, and a return packet discarded because the flow table
            // lost a connection the far end still believes in -- a game losing
            // its inbound stream while every tunnel probe stays healthy --
            // cannot be told apart from ordinary socket teardown once they are
            // added together.
            registry.return_not_ipv4.load(Ordering::Relaxed),
            registry.return_wrong_destination.load(Ordering::Relaxed),
            registry.return_without_flow.load(Ordering::Relaxed),
            registry.return_injection_errors.load(Ordering::Relaxed),
            registry.held_packets.load(Ordering::Relaxed),
            registry.fragments_discarded.load(Ordering::Relaxed),
            registry.fragmentation_needed_failed.load(Ordering::Relaxed),
        ]
    };
    let mut packet_reporter = gamepath_engine::packet_diagnostics::Reporter::default();
    let packet_context = format!("split capture {}", registry.capture_id);
    let mut reported = [0; 12];
    let mut last_log: Option<Instant> = None;
    loop {
        thread::sleep(Duration::from_millis(250));
        let observed_at = Instant::now();
        packet_reporter.poll(&registry.packet_diagnostics, &packet_context, false);
        let current = read();
        let stopping = stop.load(Ordering::Acquire);
        let changed = current
            .iter()
            .zip(&reported)
            .any(|(value, previous)| value > previous);
        if !changed
            || (!stopping
                && last_log.is_some_and(|logged| {
                    observed_at.duration_since(logged) < CAPTURE_ANOMALY_LOG_INTERVAL
                }))
        {
            if stopping {
                break;
            }
            continue;
        }
        let delta =
            std::array::from_fn::<_, 12, _>(|index| current[index].saturating_sub(reported[index]));
        gamepath_engine::log_warn!(
            "split capture anomaly: selected-fail-open=+{} bypass-queue-full=+{} \
             receive-errors=+{} pending-syn-overflow=+{} slow-loops=+{} \
             returns-dropped=+{}/{}/{} (not-ipv4/wrong-dest/no-flow) \
             return-injection-errors=+{} kill-switch-held=+{} fragments-discarded=+{} pmtu-feedback-failed=+{} peak-loop={}us",
            delta[0],
            delta[1],
            delta[2],
            delta[3],
            delta[4],
            delta[5],
            delta[6],
            delta[7],
            delta[8],
            delta[9],
            delta[10],
            delta[11],
            registry.capture_loop_peak_us.load(Ordering::Relaxed),
        );
        let samples = std::mem::take(&mut *registry.no_flow_samples.lock().unwrap());
        if !samples.is_empty() {
            gamepath_engine::log_info!("replies with no flow, for example: {}", samples.join(", "));
        }
        reported = current;
        last_log = Some(observed_at);
        if stopping {
            break;
        }
    }
    packet_reporter.poll(&registry.packet_diagnostics, &packet_context, true);
}

const NO_FLOW_SAMPLES: usize = 4;

/// `TCP 162.159.1.2:443 -> :51234 [RST]`: enough to tell a connection's
/// teardown from data it is still waiting for.
fn describe_reply(packet: &[u8], fields: Ipv4Fields) -> String {
    let protocol = match fields.protocol {
        6 => "TCP",
        17 => "UDP",
        1 => "ICMP",
        _ => "IP",
    };
    let mut description = format!(
        "{protocol} {}:{} -> :{}",
        fields.source, fields.source_port, fields.destination_port
    );
    let header = usize::from(packet[0] & 0x0f) * 4;
    if let Some(flags) = (fields.protocol == 6)
        .then(|| packet.get(header + 13))
        .flatten()
    {
        let names = [(0x04, "RST"), (0x01, "FIN"), (0x02, "SYN"), (0x10, "ACK")]
            .iter()
            .filter(|(bit, _)| flags & bit != 0)
            .map(|(_, name)| *name)
            .collect::<Vec<_>>()
            .join("+");
        description.push_str(&format!(" [{names}]"));
    }
    description
}

#[derive(Clone, Copy, Debug)]
struct Ipv4Fields {
    source: Ipv4Addr,
    destination: Ipv4Addr,
    protocol: u8,
    source_port: u16,
    destination_port: u16,
}

/// Whether this is a name lookup the tunnel can actually carry.
///
/// Port 53 is not enough on its own. A home machine's resolver is usually its
/// own router, and `192.168.1.1` means the relay's LAN — or nothing — once the
/// packet arrives there, so tunnelling such a query does not redirect it, it
/// drops it. Observed live: a split session selected `UDP 192.168.1.1:53` and
/// sent it to a relay that could never answer it.
///
/// So only a query already addressed to a public resolver is taken. That is
/// the case this can improve — the same public resolver, reached from the
/// relay instead of through a filter that rewrites the answer on the way. A
/// A resolver address that has no useful meaning at the tunnel exit. Remote
/// DNS redirects it even for local names; the setting must never leak a query.
fn is_outside_name_resolution(fields: Ipv4Fields) -> bool {
    matches!(fields.protocol, 6 | 17)
        && fields.destination_port == 53
        && !crate::netutil::is_globally_routable_ipv4(fields.destination)
}

#[cfg(test)]
fn is_name_resolution(fields: Ipv4Fields) -> bool {
    matches!(fields.protocol, 6 | 17)
        && fields.destination_port == 53
        && crate::netutil::is_globally_routable_ipv4(fields.destination)
}

impl ReturnKey {
    fn outbound(fields: Ipv4Fields) -> Self {
        Self {
            protocol: fields.protocol,
            remote_ip: fields.destination,
            local_port: fields.source_port,
            remote_port: fields.destination_port,
        }
    }

    fn inbound(fields: Ipv4Fields) -> Self {
        Self {
            protocol: fields.protocol,
            remote_ip: fields.source,
            local_port: fields.destination_port,
            remote_port: fields.source_port,
        }
    }
}

fn ipv4_fields(packet: &[u8]) -> Option<Ipv4Fields> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let header = usize::from(packet[0] & 0x0f) * 4;
    if header < 20 || packet.len() < header + 4 {
        return None;
    }
    let protocol = packet[9];
    let (source_port, destination_port) = if matches!(protocol, 6 | 17) {
        (
            u16::from_be_bytes([packet[header], packet[header + 1]]),
            u16::from_be_bytes([packet[header + 2], packet[header + 3]]),
        )
    } else if protocol == 1 && packet.len() >= header + 8 {
        let id = u16::from_be_bytes([packet[header + 4], packet[header + 5]]);
        (id, id)
    } else {
        (0, 0)
    };
    Some(Ipv4Fields {
        source: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        destination: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
        protocol,
        source_port,
        destination_port,
    })
}

fn destination_selectors(plan: &InterceptionPlan) -> Result<Vec<(TrafficSelector, u8)>, String> {
    let mut selectors = Vec::new();
    for network in &plan.ip_networks {
        let (address, prefix) = network.split_once('/').unwrap();
        let address: IpAddr = address
            .parse()
            .map_err(|_| format!("invalid IP target: {network}"))?;
        let IpAddr::V4(address) = address else {
            continue;
        };
        let prefix: u32 = prefix
            .parse()
            .map_err(|_| format!("invalid CIDR target: {network}"))?;
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        let first = Ipv4Addr::from(u32::from(address) & mask);
        let last = Ipv4Addr::from(u32::from(first) | !mask);
        selectors.push((
            TrafficSelector::Destination {
                first: u32::from(first),
                last: u32::from(last),
            },
            plan.node_of(network),
        ));
    }
    Ok(selectors)
}

fn is_tcp_syn(packet: &[u8]) -> bool {
    if packet.len() < 20 || packet[0] >> 4 != 4 || packet[9] != 6 {
        return false;
    }
    let header = usize::from(packet[0] & 0x0f) * 4;
    packet
        .get(header + 13)
        .is_some_and(|flags| flags & 0x02 != 0)
}

fn retained_hostname_addresses(
    labels: HashMap<Ipv4Addr, Arc<str>>,
    hostnames: &[String],
) -> HashMap<Ipv4Addr, Arc<str>> {
    labels
        .into_iter()
        .filter(|(_, label)| hostnames.iter().any(|target| target == label.as_ref()))
        .collect()
}

fn spawn_hostname_seed(
    hostnames: Vec<String>,
    registry: &Arc<Registry>,
    stop: &Arc<AtomicBool>,
) -> Result<(), String> {
    if hostnames.is_empty() {
        return Ok(());
    }
    let registry = Arc::downgrade(registry);
    let stop = Arc::clone(stop);
    thread::Builder::new()
        .name("gamepath-hostname-seed".into())
        .spawn(move || {
            seed_hostname_rules(
                &hostnames,
                &stop,
                |host| {
                    (host, 0)
                        .to_socket_addrs()
                        .map(|addresses| {
                            addresses
                                .filter_map(|address| match address.ip() {
                                    IpAddr::V4(ip) => Some(ip),
                                    _ => None,
                                })
                                .collect()
                        })
                        .unwrap_or_default()
                },
                |ip, hostname| {
                    if let Some(registry) = registry.upgrade() {
                        add_hostname_address(&registry, ip, hostname);
                    }
                },
            );
        })
        .map_err(|error| format!("could not start hostname resolution: {error}"))?;
    // The resolver owns only a weak registry reference. Windows may keep a
    // lookup pending; it must not keep capture handles alive or delay shutdown.
    Ok(())
}

fn seed_hostname_rules(
    hostnames: &[String],
    stop: &AtomicBool,
    mut resolve: impl FnMut(&str) -> Vec<Ipv4Addr>,
    mut publish: impl FnMut(Ipv4Addr, &str),
) {
    for hostname in hostnames {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let host = hostname.strip_prefix("*.").unwrap_or(hostname);
        let addresses = resolve(host);
        if stop.load(Ordering::Acquire) {
            break;
        }
        for address in addresses {
            publish(address, hostname);
        }
    }
}

/// Most addresses a capture remembers a hostname for. They come only from
/// answers for the user's own hostname rules, so this is never reached in
/// practice; it bounds the map against a resolver that churns addresses.
const MAX_DESTINATION_LABELS: usize = 4096;

fn add_hostname_address(registry: &Registry, address: Ipv4Addr, hostname: &str) {
    {
        let mut labels = registry.destination_labels.write().unwrap();
        if labels.len() < MAX_DESTINATION_LABELS || labels.contains_key(&address) {
            labels.insert(address, Arc::from(hostname));
        }
    }
    add_selector(
        registry,
        TrafficSelector::Destination {
            first: u32::from(address),
            last: u32::from(address),
        },
        registry.targets.for_rule(hostname).unwrap_or(0),
    );
}

/// The hostname rule `address` was learned for, if any.
fn destination_label(registry: &Registry, address: Ipv4Addr) -> Option<Arc<str>> {
    registry
        .destination_labels
        .read()
        .unwrap()
        .get(&address)
        .cloned()
}

/// See [`gamepath_engine::tun2socks::is_exit_socket`].
#[cfg(feature = "socks-server")]
fn is_exit_socket(fields: Ipv4Fields) -> bool {
    if fields.protocol == 1 {
        return gamepath_engine::tun2socks::is_exit_echo(fields.source, fields.destination);
    }
    matches!(fields.protocol, 6 | 17)
        && gamepath_engine::tun2socks::is_exit_socket(
            fields.protocol,
            std::net::SocketAddrV4::new(fields.source, fields.source_port),
        )
}

#[cfg(not(feature = "socks-server"))]
fn is_exit_socket(_fields: Ipv4Fields) -> bool {
    false
}

fn bypass_clause(addresses: &[Ipv4Addr]) -> String {
    let parts = addresses
        .iter()
        .map(|ip| format!("ip.DstAddr != {ip}"))
        .collect::<Vec<_>>();
    if parts.is_empty() {
        "true".into()
    } else {
        parts.join(" and ")
    }
}

pub(crate) fn dll_path() -> Result<PathBuf, String> {
    let executable = std::env::current_exe().map_err(|error| error.to_string())?;
    let installed = executable
        .parent()
        .ok_or("engine executable has no parent directory")?
        .join("WinDivert.dll");
    if installed.is_file() {
        return Ok(installed);
    }
    let project = std::env::current_dir()
        .unwrap_or_default()
        .join("vendor")
        .join("windivert")
        .join("WinDivert.dll");
    project
        .is_file()
        .then_some(project)
        .ok_or_else(|| "WinDivert.dll was not found".into())
}

fn path_matches(path: &str, applications: &[String], folders: &[String]) -> bool {
    applications.iter().any(|target| target == path)
        || folders.iter().any(|folder| folder_contains(folder, path))
}

/// Windows checks a server certificate's revocation for an application's TLS
/// connection itself, in lsass.exe, over plain HTTP (OCSP, CRLs and issuer
/// certificates, RFC 5280 and RFC 6960). Left on the open network that check
/// fails wherever the CA's responder is filtered. Measured live: BattlEye's
/// updater, its download carried by the tunnel, failed with
/// CRYPT_E_REVOCATION_OFFLINE because ocsp.sectigo.com never answered lsass
/// from an Iranian uplink. Like shared DNS, the check is carried for the
/// session, whichever application it is for.
fn carries_certificate_check(path: &str, protocol: u8, remote_port: u16) -> bool {
    static LSASS: OnceLock<String> = OnceLock::new();
    let lsass = LSASS.get_or_init(|| {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        format!(r"{}\System32\lsass.exe", root.trim_end_matches('\\'))
    });
    protocol == 6 && remote_port == 80 && path.eq_ignore_ascii_case(lsass)
}

fn folder_contains(folder: &str, path: &str) -> bool {
    path == folder
        || path
            .strip_prefix(folder)
            .is_some_and(|suffix| suffix.starts_with('\\'))
}

fn process_name(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(path)
        .to_owned()
}

fn record_handled_connection(
    registry: &Registry,
    key: ReturnKey,
    fields: Ipv4Fields,
    application: Option<&str>,
    process_id: Option<u32>,
    node: u8,
) {
    let protocol = match fields.protocol {
        6 => "TCP",
        17 => "UDP",
        1 => "ICMP",
        _ => "IP",
    };
    let label = destination_label(registry, fields.destination);
    let application = application
        .or(label.as_deref())
        .unwrap_or("Matched destination");
    let first_seen = registry.logged_destinations.lock().unwrap().first_seen(
        (fields.protocol, fields.destination, fields.destination_port),
        Instant::now(),
    );
    if first_seen {
        gamepath_engine::log_info!(
            "split capture selected {application}: {protocol} {}:{}",
            fields.destination,
            fields.destination_port
        );
    }
    let mut connections = registry.handled_connections.lock().unwrap();
    // Keep metadata for the reply path's lifetime. A separate size cap can
    // evict an active game flow that never opens again to restore its row.
    connections.insert(
        key,
        HandledConnection {
            application: application.to_owned(),
            destination_ip: fields.destination,
            destination_port: fields.destination_port,
            protocol: protocol.into(),
            started_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            path: None,
            process_id,
            node,
        },
    );
}

pub(crate) fn process_path(process_id: u32) -> Option<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id);
        if handle == 0 {
            return None;
        }
        let mut buffer = vec![0_u16; 32_768];
        let mut length = buffer.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut length);
        CloseHandle(handle);
        if ok == 0 {
            return None;
        }
        Some(
            OsString::from_wide(&buffer[..length as usize])
                .to_string_lossy()
                .replace('/', "\\")
                .to_lowercase(),
        )
    }
}

/// Addresses in a DNS answer for one of `hostnames`, each with the rule it
/// answers.
fn dns_addresses<'a>(packet: &[u8], hostnames: &'a [String]) -> Vec<(Ipv4Addr, &'a str)> {
    let Some(fields) = ipv4_fields(packet) else {
        return Vec::new();
    };
    if fields.protocol != 17 || fields.source_port != 53 {
        return Vec::new();
    }
    let header = usize::from(packet[0] & 0x0f) * 4;
    let Some(dns) = packet.get(header + 8..) else {
        return Vec::new();
    };
    if dns.len() < 12 || dns[2] & 0x80 == 0 {
        return Vec::new();
    }
    let questions = u16::from_be_bytes([dns[4], dns[5]]) as usize;
    let answers = u16::from_be_bytes([dns[6], dns[7]]) as usize;
    let mut offset = 12;
    let mut matched = None;
    for _ in 0..questions {
        let Some((name, next)) = dns_name(dns, offset) else {
            return Vec::new();
        };
        matched = matched.or_else(|| most_specific_rule(&name, hostnames.iter()));
        offset = next + 4;
        if offset > dns.len() {
            return Vec::new();
        }
    }
    let Some(rule) = matched else {
        return Vec::new();
    };
    let mut result = Vec::new();
    for _ in 0..answers {
        let Some((_, next)) = dns_name(dns, offset) else {
            break;
        };
        offset = next;
        if offset + 10 > dns.len() {
            break;
        }
        let kind = u16::from_be_bytes([dns[offset], dns[offset + 1]]);
        let length = u16::from_be_bytes([dns[offset + 8], dns[offset + 9]]) as usize;
        offset += 10;
        if offset + length > dns.len() {
            break;
        }
        if kind == 1 && length == 4 {
            result.push((
                Ipv4Addr::new(
                    dns[offset],
                    dns[offset + 1],
                    dns[offset + 2],
                    dns[offset + 3],
                ),
                rule,
            ));
        }
        offset += length;
    }
    result
}

fn dns_name(packet: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut next = None;
    let mut jumps = 0;
    loop {
        let length = *packet.get(offset)?;
        if length & 0xc0 == 0xc0 {
            let low = *packet.get(offset + 1)?;
            next.get_or_insert(offset + 2);
            offset = (usize::from(length & 0x3f) << 8) | usize::from(low);
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            continue;
        }
        offset += 1;
        if length == 0 {
            break;
        }
        let end = offset + usize::from(length);
        labels.push(std::str::from_utf8(packet.get(offset..end)?).ok()?);
        offset = end;
    }
    Some((labels.join(".").to_lowercase(), next.unwrap_or(offset)))
}

/// The hostname rule `name` falls under: an exact rule before a wildcard, and
/// a longer wildcard before a shorter one.
fn most_specific_rule<'a>(name: &str, rules: impl Iterator<Item = &'a String>) -> Option<&'a str> {
    rules
        .filter(|rule| hostname_matches(name, rule))
        .max_by_key(|rule| (!rule.starts_with("*."), rule.len()))
        .map(String::as_str)
}

fn hostname_matches(name: &str, target: &str) -> bool {
    target.strip_prefix("*.").map_or(name == target, |suffix| {
        name == suffix || name.ends_with(&format!(".{suffix}"))
    })
}

#[cfg(test)]
mod tests {

    #[test]
    fn proxy_upstream_bypasses_only_its_own_node() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy =
            crate::proxy_identity::ProxyIdentity::for_endpoint(listener.local_addr().unwrap())
                .unwrap();
        let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_peer, _) = listener.accept().unwrap();
        let fields = Ipv4Fields {
            source: Ipv4Addr::LOCALHOST,
            destination: Ipv4Addr::LOCALHOST,
            protocol: 6,
            source_port: stream.local_addr().unwrap().port(),
            destination_port: listener.local_addr().unwrap().port(),
        };
        let proxies = [(1, proxy)];
        assert!(is_proxy_upstream(&proxies, 1, fields));
        assert!(!is_proxy_upstream(&proxies, 0, fields));
        let other = Ipv4Fields {
            destination_port: fields.destination_port.wrapping_add(1),
            ..fields
        };
        assert!(!is_proxy_upstream(&proxies, 1, other));
    }

    #[test]
    fn only_lsass_certificate_checks_over_http_are_carried() {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let lsass = format!(r"{root}\System32\lsass.exe");
        assert!(carries_certificate_check(&lsass, 6, 80));
        assert!(carries_certificate_check(&lsass.to_uppercase(), 6, 80));
        assert!(
            !carries_certificate_check(&lsass, 6, 443),
            "only revocation HTTP"
        );
        assert!(!carries_certificate_check(&lsass, 6, 88), "never Kerberos");
        assert!(!carries_certificate_check(&lsass, 17, 80));
        let svchost = format!(r"{root}\System32\svchost.exe");
        assert!(!carries_certificate_check(&svchost, 6, 80));
        assert!(!carries_certificate_check(r"D:\fake\lsass.exe", 6, 80));
    }

    #[test]
    fn a_ping_burst_does_not_spend_the_destination_log_for_the_whole_session() {
        let mut log = DestinationLog::new();
        let started = log.window_started;
        let relay = |last: u8| (17, Ipv4Addr::new(155, 133, 230, last), 27015);
        for last in 0..DESTINATION_LOG_LIMIT as u8 {
            assert!(log.first_seen(relay(last), started));
        }
        assert!(!log.first_seen(relay(0), started), "already logged");
        let server = (17, Ipv4Addr::new(54, 115, 107, 161), 4192);
        assert!(!log.first_seen(server, started), "over the limit");
        assert!(
            log.first_seen(server, started + DESTINATION_LOG_WINDOW),
            "the next window logs the match server"
        );
    }

    #[test]
    fn disconnect_matches_only_tracked_tcp_endpoints_and_keeps_the_owner() {
        let local = Ipv4Addr::new(192, 168, 1, 20);
        let remote = Ipv4Addr::new(203, 0, 113, 7);
        let key = ReturnKey {
            protocol: 6,
            remote_ip: remote,
            local_port: 51000,
            remote_port: 443,
        };
        let path = ReturnPath {
            local_ip: local,
            interface_index: 1,
            subinterface_index: 0,
            process_id: Some(42),
            usage: Arc::new(AppUsage::default()),
            last_seen: Instant::now(),
            resolver: None,
            node: 0,
        };
        let mut paths = HashMap::from([(key, path.clone())]);
        paths.insert(
            ReturnKey {
                protocol: 17,
                ..key
            },
            path.clone(),
        );
        let flows = tcp_flow_owners(&paths);
        let endpoints = (
            SocketAddrV4::new(local, 51000),
            SocketAddrV4::new(remote, 443),
        );
        assert_eq!(flows.len(), 1, "UDP sockets must be left open");
        assert_eq!(flows.get(&endpoints), Some(&Some(42)));
        for other in [
            (SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51000), endpoints.1),
            (SocketAddrV4::new(local, 51001), endpoints.1),
            (endpoints.0, SocketAddrV4::new(remote, 80)),
            (endpoints.0, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 443)),
        ] {
            assert!(
                !flows.contains_key(&other),
                "an unrelated socket must survive"
            );
        }
        let resolver = Ipv4Addr::new(192, 168, 1, 1);
        paths.insert(
            ReturnKey {
                remote_ip: TUNNEL_RESOLVER,
                local_port: 51002,
                remote_port: 53,
                ..key
            },
            ReturnPath {
                resolver: Some(resolver),
                ..path
            },
        );
        let flows = tcp_flow_owners(&paths);
        assert_eq!(
            flows.get(&(
                SocketAddrV4::new(local, 51002),
                SocketAddrV4::new(resolver, 53)
            )),
            Some(&Some(42)),
            "Windows owns the connection to the original resolver"
        );
        assert!(!flows.contains_key(&(
            SocketAddrV4::new(local, 51002),
            SocketAddrV4::new(TUNNEL_RESOLVER, 53),
        )));
    }

    /// An ICMP error carries no ports, so it keys as port 0 in both directions
    /// and can never match a TCP or UDP flow. Whatever else is behind the
    /// unmatched count, this part of it is structural.
    #[test]
    fn an_icmp_error_from_beyond_the_relay_reaches_the_flow_it_quotes() {
        let virtual_ipv4 = Ipv4Addr::new(10, 203, 0, 5);
        let local = Ipv4Addr::new(192, 168, 1, 20);
        let server = Ipv4Addr::new(79, 137, 98, 19);
        // The tunnelled packet as the relay sent it on, Don't Fragment set.
        let mut sent = vec![0_u8; 1400];
        sent[0] = 0x45;
        sent[2..4].copy_from_slice(&1400_u16.to_be_bytes());
        sent[6..8].copy_from_slice(&0x4000_u16.to_be_bytes());
        sent[9] = 17;
        sent[12..16].copy_from_slice(&virtual_ipv4.octets());
        sent[16..20].copy_from_slice(&server.octets());
        sent[20..24].copy_from_slice(&[0xc3, 0x50, 0x6d, 0x60]);
        // A router past the relay answers it as GamePath itself would.
        let mut error = crate::icmp::fragmentation_needed(&sent, 1300).unwrap();
        let flow = icmp_error_quote(&error).unwrap().unwrap();
        assert_eq!(flow.source, virtual_ipv4);
        assert_eq!(
            ReturnKey::outbound(flow),
            ReturnKey::outbound(ipv4_fields(&sent).unwrap())
        );
        readdress_icmp_error(&mut error, local, None);
        assert_eq!(&error[16..20], &local.octets());
        assert_eq!(&error[28 + 12..28 + 16], &local.octets(), "the quote too");
        assert_eq!(crate::icmp::internet_checksum(&error[28..48]), 0);
        // An echo reply is not an error and keeps its own matching.
        let echo = crate::icmp::icmp_echo_packet(server, virtual_ipv4, 7, 1, true);
        assert!(icmp_error_quote(&echo).is_none());
    }

    #[test]
    fn an_icmp_return_cannot_key_to_a_tcp_or_udp_flow() {
        let game = Ipv4Fields {
            source: Ipv4Addr::new(169, 150, 202, 130),
            destination: Ipv4Addr::new(10, 203, 0, 5),
            protocol: 17,
            source_port: 17000,
            destination_port: 51000,
        };
        let icmp = Ipv4Fields {
            protocol: 1,
            source_port: 0,
            destination_port: 0,
            ..game
        };
        assert_ne!(ReturnKey::inbound(game), ReturnKey::inbound(icmp));
    }
    use super::*;

    fn fields(
        destination: Ipv4Addr,
        protocol: u8,
        source_port: u16,
        destination_port: u16,
    ) -> Ipv4Fields {
        Ipv4Fields {
            source: Ipv4Addr::new(192, 168, 1, 20),
            destination,
            protocol,
            source_port,
            destination_port,
        }
    }

    fn table_of(entries: &[(TrafficSelector, Option<String>)]) -> SelectorTable {
        SelectorTable::build(&entries.iter().cloned().collect())
    }

    fn plan_for(rules: &[(&str, &str)]) -> InterceptionPlan {
        let rules = rules
            .iter()
            .map(|(kind, value)| RuleSpec {
                kind: (*kind).into(),
                value: (*value).into(),
                node: 0,
            })
            .collect::<Vec<_>>();
        compile("split", &rules).unwrap()
    }

    /// The byte reservation is what actually bounds bypass memory, and every
    /// capture thread contends on it at once. It must never exceed the budget
    /// and must never leak a reservation.
    #[test]
    fn concurrent_bypass_reservations_stay_inside_the_byte_budget() {
        use std::sync::Barrier;

        let queued = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let granted = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(8));
        let packet = 60_000_usize;
        let mut threads = Vec::new();
        for _ in 0..8 {
            let (queued, peak, granted, barrier) = (
                Arc::clone(&queued),
                Arc::clone(&peak),
                Arc::clone(&granted),
                Arc::clone(&barrier),
            );
            threads.push(thread::spawn(move || {
                barrier.wait();
                for _ in 0..500 {
                    let reserved =
                        queued.fetch_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                            (held + packet <= BYPASS_QUEUE_BYTES).then(|| held + packet)
                        });
                    if let Ok(previous) = reserved {
                        granted.fetch_add(1, Ordering::Relaxed);
                        peak.fetch_max(previous + packet, Ordering::Relaxed);
                        // The injector releases it again.
                        queued.fetch_sub(packet, Ordering::AcqRel);
                    }
                }
            }));
        }
        for thread in threads {
            thread.join().unwrap();
        }
        assert!(
            granted.load(Ordering::Relaxed) > 0,
            "nothing was ever queued"
        );
        assert!(
            peak.load(Ordering::Relaxed) <= BYPASS_QUEUE_BYTES,
            "the byte budget was exceeded: {} > {BYPASS_QUEUE_BYTES}",
            peak.load(Ordering::Relaxed)
        );
        // Every reservation was released, so nothing leaked.
        assert_eq!(queued.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_packet_larger_than_the_whole_budget_is_never_queued() {
        let queued = AtomicUsize::new(0);
        let oversized = BYPASS_QUEUE_BYTES + 1;
        let reserved = queued.fetch_update(Ordering::AcqRel, Ordering::Acquire, |held| {
            (held + oversized <= BYPASS_QUEUE_BYTES).then(|| held + oversized)
        });
        assert!(reserved.is_err(), "it would have to be reinjected inline");
        assert_eq!(queued.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn the_capture_thread_count_stays_within_its_bounds() {
        let threads = capture_thread_count();
        assert!(
            (1..=4).contains(&threads),
            "{threads} capture threads is outside the intended range"
        );
        assert!(
            threads
                <= std::thread::available_parallelism()
                    .map(|count| count.get())
                    .unwrap_or(1),
            "more capture threads than cores"
        );
    }

    /// A bypassed packet belongs to some other application. Losing one breaks
    /// that application's connection, so a full queue has to hand the packet
    /// back for the caller to reinject inline rather than swallow it.
    #[test]
    fn a_full_bypass_queue_hands_the_packet_back_instead_of_dropping_it() {
        let (sender, _receiver) = mpsc::sync_channel::<Bypass>(1);
        let address = Address::default();
        assert!(
            sender
                .try_send(Bypass {
                    packet: vec![1, 2, 3],
                    address
                })
                .is_ok()
        );
        let overflow = sender.try_send(Bypass {
            packet: vec![4, 5, 6],
            address,
        });
        let held = match &overflow {
            Err(mpsc::TrySendError::Full(held) | mpsc::TrySendError::Disconnected(held)) => held,
            Ok(()) => panic!("the queue should have been full"),
        };
        // The exact bytes come back, which is what makes the inline fallback in
        // `reinject` able to put this packet on the wire unchanged.
        assert_eq!(held.packet, vec![4, 5, 6]);
    }

    /// A disconnected queue must also hand the packet back, so a capture thread
    /// outliving the injector still puts traffic back on the network stack.
    #[test]
    fn a_disconnected_bypass_queue_also_hands_the_packet_back() {
        let (sender, receiver) = mpsc::sync_channel::<Bypass>(4);
        drop(receiver);
        let result = sender.try_send(Bypass {
            packet: vec![7, 8],
            address: Address::default(),
        });
        match &result {
            Err(mpsc::TrySendError::Disconnected(held)) => assert_eq!(held.packet, vec![7, 8]),
            other => panic!("expected the packet back, got {:?}", other.is_ok()),
        }
    }

    #[test]
    fn the_lookup_table_agrees_with_the_selector_definition() {
        let entries = [
            (
                TrafficSelector::Destination {
                    first: u32::from(Ipv4Addr::new(203, 0, 113, 0)),
                    last: u32::from(Ipv4Addr::new(203, 0, 113, 255)),
                },
                None,
            ),
            (
                TrafficSelector::Destination {
                    first: u32::from(Ipv4Addr::new(198, 51, 100, 7)),
                    last: u32::from(Ipv4Addr::new(198, 51, 100, 7)),
                },
                None,
            ),
            (
                TrafficSelector::Flow {
                    protocol: 6,
                    local_port: 51_000,
                    remote_port: Some(443),
                },
                Some("game.exe".to_owned()),
            ),
            (
                TrafficSelector::Flow {
                    protocol: 17,
                    local_port: 51_001,
                    remote_port: None,
                },
                Some("voice.exe".to_owned()),
            ),
        ];
        let table = table_of(&entries);
        let probes = [
            fields(Ipv4Addr::new(203, 0, 113, 9), 17, 40_000, 7777),
            fields(Ipv4Addr::new(203, 0, 114, 9), 17, 40_000, 7777),
            fields(Ipv4Addr::new(198, 51, 100, 7), 6, 40_000, 80),
            fields(Ipv4Addr::new(198, 51, 100, 8), 6, 40_000, 80),
            fields(Ipv4Addr::new(8, 8, 8, 8), 6, 51_000, 443),
            fields(Ipv4Addr::new(8, 8, 8, 8), 6, 51_000, 444),
            fields(Ipv4Addr::new(8, 8, 8, 8), 17, 51_001, 1234),
            fields(Ipv4Addr::new(8, 8, 8, 8), 17, 51_002, 1234),
            fields(Ipv4Addr::new(0, 0, 0, 0), 6, 1, 1),
            fields(Ipv4Addr::new(255, 255, 255, 255), 6, 1, 1),
        ];
        for probe in probes {
            let expected = entries.iter().any(|(selector, _)| selector.matches(probe));
            assert_eq!(
                table.lookup(probe).is_some(),
                expected,
                "disagreement on {probe:?}"
            );
        }
    }

    #[test]
    fn a_flow_match_carries_the_application_and_a_destination_match_does_not() {
        let table = table_of(&[
            (
                TrafficSelector::Flow {
                    protocol: 6,
                    local_port: 51_000,
                    remote_port: Some(443),
                },
                Some("game.exe".to_owned()),
            ),
            (
                TrafficSelector::Destination {
                    first: u32::from(Ipv4Addr::new(203, 0, 113, 0)),
                    last: u32::from(Ipv4Addr::new(203, 0, 113, 255)),
                },
                None,
            ),
        ]);
        assert_eq!(
            table.lookup(fields(Ipv4Addr::new(8, 8, 8, 8), 6, 51_000, 443)),
            Some(Match {
                application: Some("game.exe"),
                process_id: None,
                node: 0,
            })
        );
        assert_eq!(
            table.lookup(fields(Ipv4Addr::new(203, 0, 113, 5), 17, 1, 1)),
            Some(Match {
                application: None,
                process_id: None,
                node: 0,
            })
        );
    }

    #[test]
    fn an_owned_flow_carries_the_process_id_into_the_read_table() {
        let selector = TrafficSelector::Flow {
            protocol: 17,
            local_port: 51_001,
            remote_port: None,
        };
        let mut state = SelectorState::default();
        state
            .selectors
            .insert(selector, Some("game.exe".to_owned()));
        state.flow_owners.insert(
            selector,
            vec![FlowOwner {
                endpoint_id: Some(99),
                process_id: 1234,
                path: r"C:\Games\game.exe".to_owned(),
                stale_observations: 0,
            }],
        );
        let table = SelectorTable::build_state(&state, &TargetNodes::default());
        assert_eq!(
            table.lookup(fields(Ipv4Addr::new(8, 8, 8, 8), 17, 51_001, 9999)),
            Some(Match {
                application: Some("game.exe"),
                process_id: Some(1234),
                node: 0,
            })
        );
    }

    fn chat_and_browser_on_their_own_nodes() -> TargetNodes {
        TargetNodes::of(
            &compile(
                "split",
                &[
                    RuleSpec {
                        kind: "application".into(),
                        value: r"C:\Apps\chat.exe".into(),
                        node: 1,
                    },
                    RuleSpec {
                        kind: "folder".into(),
                        value: r"C:\Apps".into(),
                        node: 2,
                    },
                    RuleSpec {
                        kind: "hostname".into(),
                        value: "*.example.com".into(),
                        node: 3,
                    },
                    RuleSpec {
                        kind: "hostname".into(),
                        value: "api.example.com".into(),
                        node: 0,
                    },
                ],
            )
            .unwrap(),
        )
    }

    #[test]
    fn an_application_rule_outranks_the_folder_it_sits_in() {
        let targets = chat_and_browser_on_their_own_nodes();
        assert_eq!(targets.for_path(r"c:\apps\chat.exe"), 1);
        assert_eq!(targets.for_path(r"c:\apps\browser\browser.exe"), 2);
        assert_eq!(targets.for_path(r"c:\games\game.exe"), 0);
    }

    #[test]
    fn a_lookup_resolves_through_the_most_specific_website_rule() {
        let targets = chat_and_browser_on_their_own_nodes();
        assert_eq!(targets.for_name("cdn.example.com"), Some(3));
        // An exact rule on the default node still claims its own name.
        assert_eq!(targets.for_name("api.example.com"), Some(0));
        assert_eq!(targets.for_name("example.org"), None);
    }

    #[test]
    fn a_flow_takes_its_application_node_unless_a_website_rule_names_another() {
        let selector = TrafficSelector::Flow {
            protocol: 6,
            local_port: 52_000,
            remote_port: Some(443),
        };
        let site = TrafficSelector::Destination {
            first: u32::from(Ipv4Addr::new(203, 0, 113, 9)),
            last: u32::from(Ipv4Addr::new(203, 0, 113, 9)),
        };
        let mut state = SelectorState::default();
        state
            .selectors
            .insert(selector, Some("chat.exe".to_owned()));
        state.selectors.insert(site, None);
        state.destination_nodes.insert(site, 3);
        state.flow_owners.insert(
            selector,
            vec![FlowOwner {
                endpoint_id: Some(1),
                process_id: 77,
                path: r"c:\apps\chat.exe".to_owned(),
                stale_observations: 0,
            }],
        );
        let table = SelectorTable::build_state(&state, &chat_and_browser_on_their_own_nodes());
        let node_for = |destination| {
            table
                .lookup(fields(destination, 6, 52_000, 443))
                .map(|found| found.node)
        };
        assert_eq!(node_for(Ipv4Addr::new(198, 51, 100, 1)), Some(1));
        assert_eq!(node_for(Ipv4Addr::new(203, 0, 113, 9)), Some(3));
    }

    #[test]
    fn a_narrower_range_keeps_its_own_node_inside_a_wider_one() {
        let address = |last| u32::from(Ipv4Addr::new(203, 0, 113, last));
        let layered = layer_destinations(vec![
            (address(0), address(255), 1),
            (address(40), address(40), 2),
            (address(100), address(199), 1),
        ]);
        assert_eq!(
            layered,
            [
                (address(0), address(39), 1),
                (address(40), address(40), 2),
                (address(41), address(255), 1),
            ]
        );
    }

    #[test]
    fn ranges_on_one_node_merge_as_they_always_did() {
        let address = |last| u32::from(Ipv4Addr::new(203, 0, 113, last));
        assert_eq!(
            layer_destinations(vec![
                (address(10), address(20), 0),
                (address(0), address(15), 0),
                (address(21), address(30), 0),
            ]),
            [(address(0), address(30), 0)]
        );
    }

    #[test]
    fn overlapping_destination_rules_merge_into_one_range() {
        let table = table_of(&[
            (
                TrafficSelector::Destination {
                    first: u32::from(Ipv4Addr::new(203, 0, 113, 0)),
                    last: u32::from(Ipv4Addr::new(203, 0, 113, 255)),
                },
                None,
            ),
            (
                TrafficSelector::Destination {
                    first: u32::from(Ipv4Addr::new(203, 0, 113, 40)),
                    last: u32::from(Ipv4Addr::new(203, 0, 113, 40)),
                },
                None,
            ),
        ]);
        assert_eq!(table.destinations.len(), 1);
        assert!(
            table
                .lookup(fields(Ipv4Addr::new(203, 0, 113, 40), 6, 1, 1))
                .is_some()
        );
        assert!(
            table
                .lookup(fields(Ipv4Addr::new(203, 0, 114, 0), 6, 1, 1))
                .is_none()
        );
    }

    #[test]
    fn shared_capture_keeps_echoes_without_selecting_every_connection() {
        let scope = capture_scope(&plan_for(&[]), &[]);
        assert!(!scope.broad);
        assert!(scope.clause.contains(echo::CLAUSE));
        assert!(scope.clause.contains(DNS_CLAUSE));
        assert!(scope.clause.contains("fragment"));
    }

    #[test]
    fn destination_only_rules_are_matched_in_the_kernel() {
        let plan = plan_for(&[("ip", "203.0.113.0/24"), ("ip", "198.51.100.7/32")]);
        let table = SelectorTable::build(
            &destination_selectors(&plan)
                .unwrap()
                .into_iter()
                .map(|(selector, _)| (selector, None))
                .collect(),
        );
        let destinations = table
            .destinations
            .iter()
            .map(|(first, last, _)| (*first, *last))
            .collect::<Vec<_>>();
        let scope = capture_scope(&plan, &destinations);
        assert!(!scope.broad);
        assert!(scope.clause.contains("ip.DstAddr >= 203.0.113.0"));
        assert!(scope.clause.contains("ip.DstAddr <= 203.0.113.255"));
        assert!(scope.clause.contains("ip.DstAddr == 198.51.100.7"));
        assert!(scope.clause.contains(echo::CLAUSE));
        // A narrow filter still has to hand up name lookups, or the classifier
        // behind it never gets the chance to select them.
        assert!(
            scope.clause.contains("udp.DstPort == 53"),
            "a narrow filter would never see DNS: {}",
            scope.clause
        );
    }

    #[test]
    fn application_rules_still_need_the_broad_filter() {
        let plan = plan_for(&[
            ("ip", "203.0.113.0/24"),
            ("application", "C:\\Games\\game.exe"),
        ]);
        let scope = capture_scope(&plan, &[(0, u32::MAX)]);
        assert!(scope.broad);
        assert_eq!(scope.clause, "true");
    }

    #[test]
    fn too_many_ranges_fall_back_to_the_broad_filter() {
        let plan = plan_for(&[("ip", "203.0.113.0/24")]);
        let ranges = (0..=MAX_FILTER_RANGES as u32)
            .map(|index| (index * 4, index * 4 + 1))
            .collect::<Vec<_>>();
        assert!(capture_scope(&plan, &ranges).broad);
    }

    #[test]
    fn destination_range_is_compiled() {
        let plan = compile(
            "split",
            &[RuleSpec {
                kind: "ip".into(),
                value: "203.0.113.0/24".into(),
                node: 0,
            }],
        )
        .unwrap();
        assert_eq!(
            destination_selectors(&plan).unwrap(),
            [(
                TrafficSelector::Destination {
                    first: u32::from(Ipv4Addr::new(203, 0, 113, 0)),
                    last: u32::from(Ipv4Addr::new(203, 0, 113, 255)),
                },
                0
            )]
        );
    }

    #[test]
    fn wildcard_hostname_matches_subdomains() {
        assert!(hostname_matches("eu.game.example", "*.game.example"));
        assert!(hostname_matches("game.example", "*.game.example"));
        assert!(!hostname_matches("other.example", "*.game.example"));
    }

    #[test]
    fn capture_replacement_retains_only_addresses_for_unchanged_hostname_rules() {
        let kept = Ipv4Addr::new(203, 0, 113, 1);
        let removed = Ipv4Addr::new(203, 0, 113, 2);
        let labels = HashMap::from([
            (kept, Arc::<str>::from("*.game.example")),
            (removed, Arc::<str>::from("old.example")),
        ]);
        let carried = retained_hostname_addresses(labels, &["*.game.example".into()]);
        assert_eq!(carried.len(), 1);
        assert_eq!(carried[&kept].as_ref(), "*.game.example");
    }

    #[test]
    fn a_stalled_hostname_lookup_cannot_publish_after_capture_stops() {
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            seed_hostname_rules(
                &["blocked.example".into(), "next.example".into()],
                &worker_stop,
                |host| {
                    assert_eq!(host, "blocked.example");
                    entered_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    vec![Ipv4Addr::new(203, 0, 113, 1)]
                },
                |_, _| panic!("stopped capture received a late hostname result"),
            );
        });
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        stop.store(true, Ordering::Release);
        release_tx.send(()).unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn hostname_seeding_preserves_wildcards_and_survives_an_unanswered_rule() {
        let stop = AtomicBool::new(false);
        let address = Ipv4Addr::new(203, 0, 113, 1);
        let mut queries = Vec::new();
        let mut published = Vec::new();
        seed_hostname_rules(
            &["unanswered.example".into(), "*.game.example".into()],
            &stop,
            |host| {
                queries.push(host.to_owned());
                if host == "game.example" {
                    vec![address]
                } else {
                    Vec::new()
                }
            },
            |ip, rule| published.push((ip, rule.to_owned())),
        );
        assert_eq!(queries, ["unanswered.example", "game.example"]);
        assert_eq!(published, [(address, "*.game.example".into())]);
    }

    #[test]
    fn the_derived_mss_and_its_headers_fit_inside_the_derived_mtu() {
        for kinds in [
            vec!["wireguard"],
            vec!["socks5"],
            vec!["wireguard", "socks5"],
        ] {
            for mode in [
                gamepath_engine::relay_path::SessionMode::Relay,
                gamepath_engine::relay_path::SessionMode::Direct,
            ] {
                let mtu = EffectiveMtu::for_session(mode, kinds.clone(), 1500);
                let segment = u32::from(mtu.tcp_mss()) + 20 + 20;
                assert!(
                    segment <= u32::from(mtu.mtu),
                    "{kinds:?} {mode:?}: a full segment overruns the tunnel MTU"
                );
                assert!(
                    segment + u32::from(mtu.overhead) <= 1500,
                    "{kinds:?} {mode:?}: a full segment overruns the physical link"
                );
            }
        }
    }

    /// A query to a public resolver, which is the case split mode carries.
    fn dns_fields(protocol: u8, destination_port: u16) -> Ipv4Fields {
        Ipv4Fields {
            source: Ipv4Addr::new(192, 168, 1, 10),
            destination: Ipv4Addr::new(8, 8, 8, 8),
            protocol,
            source_port: 51_000,
            destination_port,
        }
    }

    /// Both transports, because a truncated answer is retried over TCP and
    /// selecting only UDP would leak the largest replies.
    #[test]
    fn name_resolution_is_selected_on_either_transport() {
        assert!(is_name_resolution(dns_fields(17, 53)), "UDP/53");
        assert!(is_name_resolution(dns_fields(6, 53)), "TCP/53");
    }

    /// It must not swallow ordinary traffic. A game talking to port 53 of
    /// something that is not a resolver is not what this is for, but the cost
    /// of that is one tunnelled flow; the cost of matching on source port
    /// would be capturing every reply a local resolver sends.
    #[test]
    fn ordinary_traffic_is_not_mistaken_for_name_resolution() {
        assert!(!is_name_resolution(dns_fields(17, 443)));
        assert!(!is_name_resolution(dns_fields(6, 80)));
        // ICMP has no ports; the field is meaningless rather than zero.
        assert!(!is_name_resolution(dns_fields(1, 53)));
    }

    /// The live regression. A home machine resolves through its own router, and
    /// that address means the relay's own LAN once the packet gets there, so
    /// tunnelling the query destroys it instead of redirecting it.
    #[test]
    fn a_lan_resolver_is_left_on_the_local_network() {
        for resolver in [
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(169, 254, 1, 1),
            // Carrier-grade NAT: the ISP's interior, no more reachable from
            // the relay than a home LAN is.
            Ipv4Addr::new(100, 100, 0, 1),
        ] {
            let mut fields = dns_fields(17, 53);
            fields.destination = resolver;
            assert!(
                !is_name_resolution(fields),
                "{resolver} would have been sent to a relay that cannot reach it"
            );
        }
    }

    /// And a public resolver is still taken, which is the case this improves.
    #[test]
    fn a_public_resolver_is_still_carried() {
        for resolver in [
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(9, 9, 9, 9),
        ] {
            let mut fields = dns_fields(17, 53);
            fields.destination = resolver;
            assert!(is_name_resolution(fields), "{resolver} should be carried");
        }
    }

    /// The kernel clause and the user-space predicate have to agree, or a
    /// narrow filter would drop exactly what the classifier wants to select.
    #[test]
    fn the_kernel_clause_and_the_classifier_agree() {
        assert!(DNS_CLAUSE.contains("udp.DstPort == 53"));
        assert!(DNS_CLAUSE.contains("tcp.DstPort == 53"));
    }

    /// The router is the leak; a public resolver is carried instead, and one
    /// on this machine is the user's own choice.
    #[test]
    fn only_a_lan_resolver_counts_as_outside_name_resolution() {
        for (resolver, outside) in [
            (Ipv4Addr::new(192, 168, 1, 1), true),
            (Ipv4Addr::new(10, 0, 0, 1), true),
            (Ipv4Addr::new(100, 64, 0, 1), true),
            (Ipv4Addr::new(8, 8, 8, 8), false),
            (Ipv4Addr::new(127, 0, 0, 1), true),
        ] {
            for protocol in [6, 17] {
                let mut fields = dns_fields(protocol, 53);
                fields.destination = resolver;
                assert_eq!(is_outside_name_resolution(fields), outside, "{resolver}");
            }
        }
        let mut web = dns_fields(6, 443);
        web.destination = Ipv4Addr::new(192, 168, 1, 1);
        assert!(!is_outside_name_resolution(web));
    }

    /// A DNS answer for a hostname rule yields its address together with the
    /// rule, so the connection is shown as that site.
    #[test]
    fn a_dns_answer_names_the_rule_it_answers() {
        let mut dns = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        dns.extend_from_slice(b"\x03api\x09anthropic\x03com\x00\x00\x01\x00\x01");
        // Answer: a pointer to the question name, A, IN, TTL, 4 bytes.
        dns.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 160, 79, 104, 10]);
        let mut packet = vec![
            0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 8, 8, 8, 8, 10, 0, 0, 2,
        ];
        packet.extend_from_slice(&[0, 53, 0xc3, 0x50, 0, 0, 0, 0]);
        packet.extend_from_slice(&dns);
        let rules = vec!["anthropic.com".to_owned(), "api.anthropic.com".to_owned()];
        assert_eq!(
            dns_addresses(&packet, &rules),
            [(Ipv4Addr::new(160, 79, 104, 10), "api.anthropic.com")]
        );
        assert!(dns_addresses(&packet, &["claude.com".to_owned()]).is_empty());
    }

    /// Windows' resolver and other system processes stay with the game;
    /// applications installed anywhere else can be left to the VPN.
    #[test]
    fn only_processes_outside_windows_count_as_applications() {
        let windows = std::env::var("SystemRoot")
            .unwrap_or_else(|_| r"C:\Windows".to_owned())
            .to_ascii_lowercase();
        assert!(!is_application_path(&format!(
            r"{windows}\system32\svchost.exe"
        )));
        assert!(is_application_path(
            r"c:\users\me\appdata\local\discord\app-1.0\discord.exe"
        ));
        assert!(is_application_path(
            r"c:\program files\google\chrome\application\chrome.exe"
        ));
        assert!(is_application_path(&format!("{windows}.old\\app.exe")));
    }

    #[test]
    fn the_fake_ip_range_matches_the_routability_check() {
        let (first, last) = FAKE_IP_RANGE;
        for address in [first, last] {
            assert!(crate::netutil::is_fake_ip(Ipv4Addr::from(address)));
        }
        assert!(!crate::netutil::is_fake_ip(Ipv4Addr::from(first - 1)));
        assert!(!crate::netutil::is_fake_ip(Ipv4Addr::from(last + 1)));
    }
}
