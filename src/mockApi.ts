import { createMockVpn, mockAdapter, mockAdapterProbe, seedVpn } from './mockVpn'
import type { AppState, GamePathApi, LanProxyStatus, RelayClientAccess } from './types'

let previewRelayClients: RelayClientAccess[] = []

const mockLanProxyStartedAt = Date.now() - 600_000

/** A proxy with two consoles on it, for exploring the sharing screen. */
function mockLanProxy(): LanProxyStatus {
  if (!state.lanProxy.enabled) return { state: 'stopped' }
  const now = Date.now()
  const device = (address: string, tcp: number, udp: number, sent: number, received: number) => ({
    address,
    activeTcp: tcp,
    activeUdp: udp,
    totalConnections: tcp + 12,
    failedConnections: 0,
    bytesSent: sent,
    bytesReceived: received,
    firstSeenAt: now - 600_000,
    lastActiveAt: now,
    connected: true,
  })
  return {
    state: 'listening',
    port: state.lanProxy.port,
    requestedPort: state.lanProxy.port,
    authRequired: Boolean(state.lanProxy.username),
    egress: 'tunnel',
    startedAt: mockLanProxyStartedAt,
    addresses: [
      {
        address: '192.168.1.20',
        prefixLength: 24,
        interfaceIndex: 12,
        interfaceName: 'Ethernet',
        wireless: false,
        hardware: true,
        hasGateway: true,
      },
    ],
    activeConnections: 9,
    udpAssociations: 2,
    totalConnections: 33,
    failedConnections: 0,
    rejectedConnections: 0,
    clients: [
      device('192.168.1.41', 7, 1, 1_800_000 + mockTelemetryTick * 9000, 42_000_000 + mockTelemetryTick * 310_000),
      device('192.168.1.57', 2, 1, 240_000 + mockTelemetryTick * 4000, 900_000 + mockTelemetryTick * 12_000),
    ],
  }
}

let state: AppState = {
  clientVersion: '0.1.14',
  startWithWindows: { available: true, enabled: false },
  tunnels: [
    {
      id: 'demo-1',
      kind: 'wireguard',
      name: 'Istanbul Falcon',
      endpoint: 'tr-01.example:51820',
      address: '10.44.0.2/32',
      dns: '1.1.1.1',
      enabled: true,
      groupId: 'node-group-istanbul',
      importedAt: new Date().toISOString(),
      hasPrivateKey: true,
    },
    {
      id: 'demo-2',
      kind: 'wireguard',
      name: 'Istanbul Nova',
      endpoint: 'tr-02.example:51820',
      address: '10.71.0.8/32',
      dns: 'System default',
      enabled: true,
      groupId: 'node-group-istanbul',
      importedAt: new Date().toISOString(),
      hasPrivateKey: true,
    },
  ],
  nodeGroups: [{ id: 'node-group-istanbul', name: 'Istanbul fleet', enabled: true }],
  rules: [
    {
      id: 'rule-1',
      kind: 'application',
      value: 'C:\\Games\\VALORANT\\VALORANT.exe',
      label: 'VALORANT.exe',
      enabled: true,
      groupId: 'group-competitive',
    },
    {
      id: 'rule-2',
      kind: 'hostname',
      value: '*.riotgames.com',
      label: 'Riot game services',
      enabled: true,
      groupId: 'group-competitive',
    },
  ],
  ruleGroups: [{ id: 'group-competitive', name: 'Competitive games', enabled: true }],
  trafficMode: 'split',
  remoteDns: true,
  optimisticDns: true,
  automaticIcmp: true,
  relayFailover: { enabled: false, standbyRelayId: null },
  connectionMode: 'relay',
  routingStrategy: 'smart',
  lanProxy: { enabled: true, port: 1080, username: '', hasPassword: false },
  relays: [
    {
      id: 'tr-istanbul-01',
      city: 'Istanbul',
      country: 'Turkey',
      code: 'TR',
      address: 'tr-relay.example',
      port: 51821,
      status: 'ready',
      hasEnrollmentToken: true,
      latency: 38,
    },
  ],
  activeRelayId: 'tr-istanbul-01',
  session: { status: 'idle' },
  engine: {
    status: 'ready',
    version: '0.1.0',
    message: 'Native engine ready',
    capabilities: {
      platform: 'windows',
      architecture: 'x86_64',
      wireGuardInstalled: true,
      activeWireGuardInterfaces: [],
      packetAdapterInstalled: false,
      packetAdapter: { libraryAvailable: true, libraryLoaded: true, message: 'Signed Wintun library is ready' },
      interception: {
        backend: 'windivert-2.2.2',
        libraryAvailable: true,
        libraryLoaded: true,
        driverAvailable: true,
        administratorRequired: true,
        message: 'Signed WFP capture runtime is ready',
      },
    },
  },
  service: { status: 'not-installed', version: '', message: 'Network service is not installed', elevated: false },
  vpn: seedVpn(),
}

const snapshot = () => structuredClone(state)
let mockTelemetryTick = 0

export const mockApi: GamePathApi = {
  bootstrap: async () => snapshot(),
  queryUsage: async (from, to) => ({ from, to, totals: [], days: [], vpnDays: [] }),
  resetUsage: async () => true,
  lookupIpCountry: async () => null,
  getFileIcon: async () => null,
  importWireGuard: async () => ({ canceled: true }),
  chooseOpenVpnFiles: async () => {
    // The mock stands in when no preload bridge is present, which happens when
    // the window is opened outside Electron. Saying so beats appearing to do
    // nothing at all.
    throw new Error('Choosing files needs the desktop app: this window has no file picker.')
  },
  addOpenVpnNodes: async () => {
    throw new Error('Adding a node needs the desktop app.')
  },
  addSocks5Node: async (input) => {
    const [host, port] = input.address
      .replace(/^socks5h?:\/\//, '')
      .split('@')
      .pop()!
      .split(':')
    const node = {
      id: crypto.randomUUID(),
      kind: 'socks5' as const,
      name: input.label?.trim() || `${host}:${port ?? 1080}`,
      endpoint: `${host}:${port ?? 1080}`,
      host,
      port: Number(port ?? 1080),
      address: 'SOCKS5 proxy',
      dns: 'System default',
      enabled: true,
      groupId: null,
      importedAt: new Date().toISOString(),
      hasPrivateKey: false,
      hasCredentials: Boolean(input.username),
    }
    state.tunnels.push(node)
    return { state: snapshot(), nodeId: node.id }
  },
  testSocks5Node: async (input) => ({
    reachable: true,
    udpAssociate: true,
    proxy: input.address,
    setupLatencyMs: 12,
    latencyMs: 41,
  }),
  testSavedSocks5Node: async (id) => {
    const tunnel = state.tunnels.find((item) => item.id === id)
    return {
      reachable: true,
      udpAssociate: true,
      proxy: tunnel?.endpoint ?? '',
      setupLatencyMs: 12,
      latencyMs: 41,
    }
  },
  listNetworkAdapters: async () => [mockAdapter],
  addAdapterNode: async (input) => {
    const node = {
      id: crypto.randomUUID(),
      kind: 'adapter' as const,
      name: input.label?.trim() || input.adapter,
      endpoint: input.adapter,
      adapter: input.adapter,
      address: 'Network adapter',
      dns: 'System default',
      enabled: true,
      groupId: null,
      importedAt: new Date().toISOString(),
      hasPrivateKey: false,
      hasCredentials: false,
    }
    state.tunnels.push(node)
    return { state: snapshot(), nodeId: node.id }
  },
  testAdapterNode: async (input) => mockAdapterProbe(input.adapter),
  addL2tpNode: async (input) => {
    const node = {
      id: crypto.randomUUID(),
      kind: 'l2tp' as const,
      name: input.label?.trim() || input.server,
      endpoint: input.server,
      host: input.server,
      address: 'Assigned when connected',
      dns: 'Provider assigned',
      enabled: true,
      groupId: null,
      importedAt: new Date().toISOString(),
      hasPrivateKey: true,
      hasCredentials: true,
    }
    state.tunnels.push(node)
    return { state: snapshot(), nodeId: node.id }
  },
  testL2tpNode: async (input) => ({
    reachable: true,
    server: input.server,
    assignedIpv4: '10.10.10.2',
    interfaceIndex: 42,
    setupLatencyMs: 240,
    dataLatencyMs: 48,
  }),
  testSavedL2tpNode: async (id) => ({
    reachable: true,
    server: state.tunnels.find((item) => item.id === id)?.endpoint ?? '',
    assignedIpv4: '10.10.10.2',
    interfaceIndex: 42,
    setupLatencyMs: 240,
    dataLatencyMs: 48,
  }),
  setTunnelEnabled: async (id, enabled) => {
    // Direct mode picks one node rather than pooling several.
    const exclusive = state.connectionMode === 'direct' && enabled
    state.tunnels = state.tunnels.map((item) =>
      item.id === id ? { ...item, enabled } : exclusive ? { ...item, enabled: false } : item,
    )
    return snapshot()
  },
  setTunnelGroup: async (id, groupId) => {
    state.tunnels = state.tunnels.map((item) => (item.id === id ? { ...item, groupId } : item))
    return snapshot()
  },
  removeTunnel: async (id) => {
    state.tunnels = state.tunnels.filter((item) => item.id !== id)
    return snapshot()
  },
  addNodeGroup: async (name) => {
    const group = { id: crypto.randomUUID(), name: name.trim(), enabled: true }
    state.nodeGroups.push(group)
    return { state: snapshot(), groupId: group.id }
  },
  renameNodeGroup: async (id, name) => {
    state.nodeGroups = state.nodeGroups.map((group) => (group.id === id ? { ...group, name: name.trim() } : group))
    return snapshot()
  },
  setNodeGroupEnabled: async (id, enabled) => {
    state.nodeGroups = state.nodeGroups.map((group) => (group.id === id ? { ...group, enabled } : group))
    return snapshot()
  },
  removeNodeGroup: async (id) => {
    state.nodeGroups = state.nodeGroups.filter((group) => group.id !== id)
    state.tunnels = state.tunnels.map((item) => (item.groupId === id ? { ...item, groupId: null } : item))
    return snapshot()
  },
  browseRuleTarget: async () => ({ canceled: true }),
  addRule: async (input) => {
    state.rules.push({ ...input, id: crypto.randomUUID(), enabled: true })
    return snapshot()
  },
  setRuleEnabled: async (id, enabled) => {
    state.rules = state.rules.map((item) => (item.id === id ? { ...item, enabled } : item))
    return snapshot()
  },
  setRuleGroup: async (id, groupId) => {
    state.rules = state.rules.map((item) => (item.id === id ? { ...item, groupId } : item))
    return snapshot()
  },
  removeRule: async (id) => {
    state.rules = state.rules.filter((item) => item.id !== id)
    return snapshot()
  },
  addRuleGroup: async (name) => {
    state.ruleGroups.push({ id: crypto.randomUUID(), name: name.trim(), enabled: true })
    return snapshot()
  },
  renameRuleGroup: async (id, name) => {
    state.ruleGroups = state.ruleGroups.map((group) => (group.id === id ? { ...group, name: name.trim() } : group))
    return snapshot()
  },
  setRuleGroupEnabled: async (id, enabled) => {
    state.ruleGroups = state.ruleGroups.map((group) => (group.id === id ? { ...group, enabled } : group))
    return snapshot()
  },
  removeRuleGroup: async (id) => {
    state.ruleGroups = state.ruleGroups.filter((group) => group.id !== id)
    state.rules = state.rules.map((rule) => (rule.groupId === id ? { ...rule, groupId: null } : rule))
    return snapshot()
  },
  setTrafficMode: async (mode) => {
    state.trafficMode = mode
    return snapshot()
  },
  configureRelayFailover: async (input) => {
    state.relayFailover = { enabled: input.enabled, standbyRelayId: input.standbyRelayId }
    return snapshot()
  },
  setRemoteDns: async (enabled) => {
    state.remoteDns = enabled
    return snapshot()
  },
  setAutomaticIcmp: async (enabled) => {
    state.automaticIcmp = enabled
    return snapshot()
  },
  setOptimisticDns: async (enabled) => {
    state.optimisticDns = enabled
    return snapshot()
  },
  setStartWithWindows: async (enabled) => {
    state.startWithWindows = { available: true, enabled }
    return snapshot()
  },
  configureLanProxy: async (input) => {
    const username = input.username ?? state.lanProxy.username
    state.lanProxy = {
      enabled: input.enabled ?? state.lanProxy.enabled,
      port: input.port ?? state.lanProxy.port,
      username,
      hasPassword: Boolean(username && (input.password || state.lanProxy.hasPassword)),
    }
    if (state.session.status === 'connected') state.session.lanProxy = mockLanProxy()
    return snapshot()
  },
  setConnectionMode: async (mode) => {
    state.connectionMode = mode
    if (mode === 'direct') {
      const chosen =
        state.tunnels.find((item) => item.enabled && item.kind !== 'socks5') ??
        state.tunnels.find((item) => item.kind !== 'socks5')
      state.tunnels = state.tunnels.map((item) => ({ ...item, enabled: item.id === chosen?.id }))
    }
    return snapshot()
  },
  setRoutingStrategy: async (strategy) => {
    state.routingStrategy = strategy
    return snapshot()
  },
  setRelay: async (id) => {
    state.activeRelayId = state.activeRelayId === id ? null : id
    return snapshot()
  },
  addRelay: async (input) => {
    const relay = {
      id: crypto.randomUUID(),
      city: input.city || 'Custom relay',
      country: input.country || 'Custom',
      code: 'VP',
      address: '',
      port: 51821,
      status: 'setup-required' as const,
      hasEnrollmentToken: false,
    }
    state.relays.push(relay)
    state.activeRelayId = relay.id
    return { state: snapshot(), relayId: relay.id }
  },
  removeRelayLocal: async (id) => {
    state.relays = state.relays.filter((relay) => relay.id !== id)
    if (state.activeRelayId === id) state.activeRelayId = null
    return snapshot()
  },
  configureRelay: async (id, input) => {
    state.relays = state.relays.map((relay) =>
      relay.id === id
        ? {
            ...relay,
            address: input.address,
            port: input.port,
            hasEnrollmentToken: relay.hasEnrollmentToken || Boolean(input.enrollmentToken),
            status: relay.hasEnrollmentToken || input.enrollmentToken ? 'ready' : 'setup-required',
          }
        : relay,
    )
    return snapshot()
  },
  importRelayEnrollment: async (id) => {
    state.relays = state.relays.map((relay) =>
      relay.id === id
        ? { ...relay, hasEnrollmentToken: true, status: relay.address ? 'ready' : 'setup-required' }
        : relay,
    )
    return { canceled: false, state: snapshot() }
  },
  testRelay: async (id) => {
    state.relays = state.relays.map((relay) => (relay.id === id ? { ...relay, latency: 31, status: 'ready' } : relay))
    return { state: snapshot(), result: { reachable: true, latencyMs: 31, virtualIpv4: '10.203.0.2' } }
  },
  createRelayShare: async (_id, input) => ({
    state: snapshot(),
    shareId: 'preview-share',
    recipientName: input.recipientName,
  }),
  copyRelayShare: async () => {
    throw new Error('Copying a real invitation is available in the Windows app.')
  },
  saveRelayShare: async () => {
    throw new Error('Saving a real invitation is available in the Windows app.')
  },
  previewRelayInvite: async () => ({
    canceled: false,
    invitationId: 'preview-invite',
    details: {
      city: 'Friend’s relay',
      country: 'Germany',
      address: 'relay.example.com',
      port: 51821,
      recipientName: 'My PC',
    },
  }),
  acceptRelayInvite: async () => {
    const relay = {
      id: crypto.randomUUID(),
      city: 'Friend’s relay',
      country: 'Germany',
      code: 'DE',
      address: 'relay.example.com',
      port: 51821,
      hasEnrollmentToken: true,
      status: 'ready' as const,
    }
    state.relays.push(relay)
    if (!state.activeRelayId) state.activeRelayId = relay.id
    return snapshot()
  },
  provisionRelayVps: async (id, input) => {
    state.relays = state.relays.map((relay) =>
      relay.id === id
        ? {
            ...relay,
            address: input.host,
            port: input.relayPort,
            hasEnrollmentToken: true,
            status: 'ready',
            sshFingerprint: 'preview-fingerprint',
          }
        : relay,
    )
    state.activeRelayId = id
    return snapshot()
  },
  openRelayAccess: async () => {
    previewRelayClients = [
      { clientId: 'preview-owner', name: 'My gaming PC', virtualIpv4: '10.203.0.2', isCurrentClient: true },
      { clientId: 'preview-friend', name: 'Ali', virtualIpv4: '10.203.0.3', isCurrentClient: false },
      { clientId: 'preview-friend-2', name: 'Sara', virtualIpv4: '10.203.0.4', isCurrentClient: false },
    ]
    return { state: snapshot(), accessId: 'preview-access', clients: structuredClone(previewRelayClients) }
  },
  listRelayAccess: async () => structuredClone(previewRelayClients),
  revokeRelayAccess: async (_id, clientId) => {
    if (previewRelayClients.some((client) => client.clientId === clientId && client.isCurrentClient))
      throw new Error('You cannot revoke this PC from this dialog')
    previewRelayClients = previewRelayClients.filter((client) => client.clientId !== clientId)
    return structuredClone(previewRelayClients)
  },
  closeRelayAccess: async () => undefined,
  enrollRelayVps: async (id, input) => mockApi.provisionRelayVps(id, input),
  removeRelayVps: async (id) => {
    state.relays = state.relays.map((relay) =>
      relay.id === id ? { ...relay, hasEnrollmentToken: false, status: 'setup-required', latency: undefined } : relay,
    )
    if (state.activeRelayId === id) state.activeRelayId = null
    return snapshot()
  },
  onRelayVpsProgress: () => () => undefined,
  onSessionChanged: () => () => undefined,
  refreshService: async () => snapshot(),
  installService: async () => {
    state.service = { status: 'ready', version: '0.1.0', message: 'Privileged network service ready', elevated: true }
    return snapshot()
  },
  startSession: async () => {
    const relay = state.relays.find((item) => item.id === state.activeRelayId)
    state.session =
      relay?.status === 'ready'
        ? {
            status: 'connected',
            message: 'Two encrypted paths are connected to the relay.',
            routeLatencies: [34, 39],
            strategy: 'adaptive',
            selectedRoutes: [2],
            lossRepair: {
              state: 'active',
              uplinkGroup: 4,
              downlinkGroup: 4,
              repairsSent: 41,
              repairsReceived: 58,
              recovered: 3,
              unrecoverable: 0,
            },
            pathMetrics: [
              {
                route: 1,
                pathKind: 'wireguard',
                label: 'Istanbul Falcon',
                endpoint: 'tr-01.example:51820',
                reachable: true,
                latencyMs: 39,
                handshakeMs: 22,
                handshakeRoundTrips: 1,
                packetsSent: 128,
                packetsReceived: 127,
                bytesSent: 148320,
                bytesReceived: 232410,
                probesSent: 12,
                probesReceived: 12,
                probesLost: 0,
                lossPercent: 0,
                lastError: null,
              },
              {
                route: 2,
                pathKind: 'wireguard',
                label: 'Istanbul Nova',
                endpoint: 'tr-02.example:51820',
                reachable: true,
                latencyMs: 34,
                handshakeMs: 340,
                handshakeRoundTrips: null,
                packetsSent: 128,
                packetsReceived: 126,
                bytesSent: 148320,
                bytesReceived: 232410,
                probesSent: 12,
                probesReceived: 11,
                probesLost: 1,
                lossPercent: 1.8,
                lastError: null,
              },
            ],
            capture: {
              state: 'active',
              backend: 'windivert',
              trafficMode: 'split',
              targetCount: 3,
              effectiveMtu: 1356,
              tcpMss: 1316,
              transportOverhead: 144,
              ipv6: { carried: false, systemHasRoute: false },
              dnsCache: { entries: 86, answered: 214, staleAnswered: 37, refreshed: 41, forwarded: 92 },
              diagnostics: {
                matchedSockets: 3,
                captureFilterCount: 3,
                captureScope: 'destinations',
                captureScopeReason: 'destination rules are matched in the kernel',
                tcpMss: 1316,
                capturedPackets: 256,
                capturedBytes: 296640,
                relayedPackets: 256,
                bypassedPackets: 0,
                handledConnections: [
                  {
                    application: 'EscapeFromTarkov.exe',
                    destinationIp: '92.223.76.12',
                    destinationPort: 17001,
                    protocol: 'UDP',
                    startedAt: Math.floor(Date.now() / 1000) - 42,
                  },
                  {
                    application: 'EscapeFromTarkov.exe',
                    destinationIp: '92.223.76.18',
                    destinationPort: 17002,
                    protocol: 'UDP',
                    startedAt: Math.floor(Date.now() / 1000) - 25,
                  },
                  {
                    application: 'BEService.exe',
                    destinationIp: '51.195.60.87',
                    destinationPort: 443,
                    protocol: 'TCP',
                    startedAt: Math.floor(Date.now() / 1000) - 18,
                  },
                ],
              },
            },
            metrics: {
              userToNodeMs: 22,
              nodeToRelayMs: 17,
              relayToServerMs: 9,
              endToEndMs: 48,
              benchmarkServer: '8.8.8.8',
              bytesSent: 296640,
              bytesReceived: 464820,
              packetsSent: 256,
              packetsReceived: 253,
              packetLossPercent: 0,
            },
          }
        : { status: 'error', message: 'The Istanbul relay needs its server component and address.' }
    return snapshot()
  },
  stopSession: async () => {
    state.session = { status: 'idle' }
    return snapshot()
  },
  vpn: createMockVpn(() => state, snapshot),
  refreshSession: async () => {
    if (state.session.status === 'connected' && state.session.pathMetrics) {
      mockTelemetryTick += 1
      state.session.pathMetrics = state.session.pathMetrics.map((path, index) => ({
        ...path,
        latencyMs: 34 + index * 5 + ((mockTelemetryTick + index * 2) % 5),
        packetsSent: path.packetsSent + 24 + index * 3,
        packetsReceived: path.packetsReceived + 23 + index * 3,
        bytesSent: path.bytesSent + 18400 + index * 2100,
        bytesReceived: path.bytesReceived + 42600 + index * 3700,
        probesSent: (path.probesSent ?? 0) + 1,
        probesReceived: (path.probesReceived ?? 0) + 1,
      }))
      state.session.lanProxy = mockLanProxy()
    }
    return snapshot()
  },
}
