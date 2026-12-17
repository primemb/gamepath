const {
  app,
  BrowserWindow,
  clipboard,
  dialog,
  ipcMain,
  Menu,
  nativeImage,
  powerMonitor,
  safeStorage,
  shell,
  Tray,
  net,
} = require('electron')
const { spawn } = require('node:child_process')
const fs = require('node:fs')
const path = require('node:path')
const crypto = require('node:crypto')
const { parseWireGuardConfig } = require('./wireguard.cjs')
const { parseOpenVpnConfig } = require('./openvpn.cjs')
const { parseSocks5Node } = require('./socks5.cjs')
const { parseL2tpNode } = require('./l2tp.cjs')
const { parseAdapterNode } = require('./adapter.cjs')
const {
  activeTunnels,
  enforceDirectSelection,
  directNodeSelection,
  directSelectionAfterSwitch,
} = require('./connection.cjs')
const { EngineBridge } = require('./engine.cjs')
const { ServiceBridge } = require('./service.cjs')
const { enrollExistingRelay, provisionRelay, removeRelay } = require('./vps.cjs')
const { registerRelaySharing } = require('./relay-sharing.cjs')
const { registerRelayAccess } = require('./relay-access.cjs')
const { connectRelayAccess } = require('./relay-access-ssh.cjs')
const { validateEnrollmentToken } = require('./relay-invite.cjs')
const { createIpCountryLookup } = require('./ip-country.cjs')
const { createFileIconLookup } = require('./file-icon.cjs')
const { UsageStore } = require('./usage.cjs')
const { withoutSecrets } = require('./public-state.cjs')
const { nodeSpec } = require('./node-spec.cjs')
const { ownHostnames } = require('./own-hostnames.cjs')
const { startWithWindows, refreshStartWithWindows, setStartWithWindows, launchedAtLogin } = require('./startup.cjs')
const { defaultVpn, selectedVpnNode, migrateVpnState } = require('./vpn-state.cjs')
const { createVpnFeature } = require('./vpn-ipc.cjs')
const { DirectListStore } = require('./direct-lists.cjs')
const { desktopStatus, createDesktopIcons } = require('./desktop-status.cjs')
const { RelayFailoverController, normalizeRelayFailover, standbyRelayFor } = require('./relay-failover.cjs')
const {
  defaultLanProxy,
  normalizeLanProxy,
  parseLanProxySettings,
  lanProxySessionPayload,
  publicLanProxy,
} = require('./lan-proxy.cjs')

const lookupIpCountry = createIpCountryLookup()
const desktopIcons = createDesktopIcons({ nativeImage })
const fileIconDataUrl = createFileIconLookup((filePath) => engineBridge.request('file-icon', { path: filePath }))

const defaultState = () => ({
  tunnels: [],
  nodeGroups: [],
  encryptedConfigs: {},
  encryptedRelayTokens: {},
  rules: [],
  ruleGroups: [],
  trafficMode: 'split',
  // Name resolution follows the tunnel unless the user turns it off. On a
  // filtered connection the local resolver hands back poisoned answers while
  // the tunnel beside it is healthy, which reads as the tunnel failing.
  remoteDns: true,
  // Repeated lookups answered at once and refreshed through the tunnel. Shared
  // by the game and the VPN; each session reads it when it connects.
  optimisticDns: true,
  automaticIcmp: true,
  connectionMode: 'relay',
  routingStrategy: 'smart',
  lanProxy: defaultLanProxy(),
  relays: [],
  activeRelayId: null,
  // Off unless the user asks: moving a session changes its public address.
  relayFailover: normalizeRelayFailover(null),
  session: { status: 'idle' },
  vpn: defaultVpn(),
})

let state
let engineBridge
let serviceBridge
let ruleChangeQueue = Promise.resolve()
let mainWindow = null
let tray = null
let isQuitting = false
let closePromptOpen = false
let usageStore = null
let usageError = null
let usageFlushTimer = null
// The VPN section; created once the bridges exist. See vpn-ipc.cjs.
let vpnFeature = null
// This PC's LAN addresses, as the engine sees them. Node's own interface list
// cannot tell a VPN adapter from a network card, so it is not used for this.
let lanAddresses = []

async function refreshLanAddresses() {
  if (engineBridge?.status.status !== 'ready') return
  try {
    const addresses = await engineBridge.request('lan-addresses')
    lanAddresses = addresses.map((entry) => entry.address)
  } catch (error) {
    logger.warn(`could not list LAN addresses: ${error.message}`)
  }
}

function recordUsage(runtime) {
  if (!usageStore) return
  try {
    usageStore.record(runtime)
  } catch (error) {
    usageError = error.message
    logger.warn(`usage accounting failed: ${error.message}`)
  }
}

function statePath() {
  return path.join(app.getPath('userData'), 'gamepath-state.json')
}

function publicState() {
  return structuredClone({
    ...withoutSecrets(state),
    lanProxy: publicLanProxy(state.lanProxy, Boolean(state.encryptedLanProxyPassword)),
    lanAddresses,
    vpn: vpnFeature?.publicVpn() ?? { ...state.vpn, session: { status: 'idle' } },
    clientVersion: app.getVersion(),
    startWithWindows: startWithWindows(),
    engine: engineBridge?.status ?? {
      status: 'offline',
      version: '',
      message: 'Native engine is starting',
      capabilities: null,
    },
    service: serviceBridge?.status ?? {
      status: 'offline',
      version: '',
      message: 'Network service is starting',
      elevated: false,
    },
  })
}

function loadState() {
  try {
    const loaded = JSON.parse(fs.readFileSync(statePath(), 'utf8'))
    state = { ...defaultState(), ...loaded, session: { status: 'idle' } }
    state.encryptedRelayTokens ??= {}
    state.ruleGroups = Array.isArray(state.ruleGroups) ? state.ruleGroups : []
    const groupIds = new Set(state.ruleGroups.map((group) => group.id))
    state.rules = state.rules.map((rule) => ({
      ...rule,
      groupId: groupIds.has(rule.groupId) ? rule.groupId : null,
    }))
    // Sessions saved before direct mode existed all went through a relay.
    if (state.connectionMode !== 'direct') state.connectionMode = 'relay'
    if (state.routingStrategy !== 'manual') state.routingStrategy = 'smart'
    state.lanProxy = normalizeLanProxy(state.lanProxy)
    state.relayFailover = normalizeRelayFailover(state.relayFailover)
    migrateVpnState(state)
    state.nodeGroups = Array.isArray(state.nodeGroups) ? state.nodeGroups : []
    const nodeGroupIds = new Set(state.nodeGroups.map((group) => group.id))
    // Nodes imported before SOCKS5 support existed are all WireGuard routes,
    // and nodes saved before grouping existed belong to no group.
    state.tunnels = state.tunnels.map((tunnel) => ({
      kind: 'wireguard',
      ...tunnel,
      groupId: nodeGroupIds.has(tunnel.groupId) ? tunnel.groupId : null,
    }))
    state.relays = state.relays.map((relay) => {
      const hasEnrollmentToken = Boolean(state.encryptedRelayTokens[relay.id])
      const normalized = { port: 51821, ...relay, hasEnrollmentToken }
      normalized.status = normalized.address && hasEnrollmentToken ? 'ready' : 'setup-required'
      return normalized
    })
  } catch (error) {
    state = defaultState()
    if (error.code === 'ENOENT') return
    // The next saveState() would overwrite the user's nodes and encrypted
    // configs with defaults, so keep the unreadable file for recovery.
    const preserved = `${statePath()}.corrupt-${Date.now()}`
    try {
      fs.renameSync(statePath(), preserved)
      logger.error(`saved state could not be loaded (${error.message}); kept it as ${path.basename(preserved)}`)
    } catch (renameError) {
      logger.error(`saved state could not be loaded (${error.message}) or preserved: ${renameError.message}`)
    }
  }
}

function saveState() {
  const destination = statePath()
  const temporary = `${destination}.tmp`
  fs.mkdirSync(path.dirname(destination), { recursive: true })
  fs.writeFileSync(temporary, JSON.stringify(state, null, 2), { encoding: 'utf8', mode: 0o600 })
  fs.renameSync(temporary, destination)
  refreshDesktopStatus()
}

function enabledRuleSpecs() {
  const enabledGroupIds = new Set(state.ruleGroups.filter((group) => group.enabled).map((group) => group.id))
  return state.rules
    .filter((rule) => rule.enabled && (!rule.groupId || enabledGroupIds.has(rule.groupId)))
    .map((rule) => ({ kind: rule.kind, value: rule.value }))
}

/**
 * Replaces only the split-capture policy. The relay paths and their session
 * keys remain alive, so editing a target does not disconnect the session.
 */
async function refreshActiveSplitCapture() {
  if (state.session.status !== 'connected' || state.trafficMode !== 'split') return
  const rules = enabledRuleSpecs()
  const capture = await serviceBridge.request('update-session-rules', { rules })
  state.session.capture = capture
  logger.info(`live split targets updated: count=${capture.targetCount ?? rules.length}`)
}

/**
 * A live capture update can fail (for example if the new path is invalid).
 * Keep both the saved settings and active capture on the previous policy in
 * that case instead of showing a rule that is not actually being enforced.
 */
function commitRuleChange(change) {
  const operation = ruleChangeQueue.then(async () => {
    const previousRules = structuredClone(state.rules)
    const previousGroups = structuredClone(state.ruleGroups)
    change()
    try {
      await refreshActiveSplitCapture()
      saveState()
      return publicState()
    } catch (error) {
      state.rules = previousRules
      state.ruleGroups = previousGroups
      // The service already restores a capture update that it rejected. This
      // second pass also covers a local save failure after a successful update.
      try {
        await refreshActiveSplitCapture()
      } catch (rollbackError) {
        logger.error(`could not restore live split targets: ${rollbackError.message}`)
      }
      throw error
    }
  })
  // Keep later edits ordered even when this one is rejected.
  ruleChangeQueue = operation.catch(() => {})
  return operation
}

/**
 * The `.ovpn` files the picker last offered.
 *
 * A retry sends paths back rather than making the user choose the same files
 * again, and this is what makes that safe: nothing outside the set the user
 * themselves selected is ever read.
 */
let offeredOpenVpnFiles = new Set()

function encryptConfig(source) {
  if (!safeStorage.isEncryptionAvailable()) {
    throw new Error('Windows secure storage is unavailable')
  }
  return safeStorage.encryptString(source).toString('base64')
}

function relaySessionMessage(plan, paths, dataPlane) {
  // A skipped route is one that is enabled but not in the session: it either
  // duplicates another node's endpoint, or it could not be dialled. Saying so
  // matters — the session runs without it, and nothing else would mention it.
  const skipped = paths.skippedRoutes ?? []
  const note = skipped.length
    ? ` ${skipped.length} node${skipped.length === 1 ? '' : 's'} did not join: ${skipped
        .map((route) => `${route.label} (${route.reason})`)
        .join('; ')}.`
    : ''
  // The session starts on the first route that opens; the slower ones join it.
  const joining = paths.paths.filter((path) => path.joining).length
  const joiningNote = joining
    ? ` ${joining} more node${joining === 1 ? ' is' : 's are'} still connecting and will join without a restart.`
    : ''
  return `Session ${plan.planId} is keeping ${paths.paths.length - joining} encrypted paths connected; benchmark packet loop verified in ${Math.round(dataPlane.latencyMs)} ms.${joiningNote}${note}`
}

function directSessionMessage(plan, node, dataPlane) {
  // A node that filters the test ping is still a working node, so say what was
  // and was not measured instead of implying something went wrong.
  const measured = dataPlane.reachable
    ? `benchmark packet loop verified in ${Math.round(dataPlane.latencyMs)} ms`
    : 'the node does not answer test pings, so only its own traffic is measured'
  return `Session ${plan.planId} is routing selected traffic through ${node.name}; ${measured}.`
}

/**
 * How often the main process renews the service's session lease. Well inside
 * the service's SESSION_LEASE so a slow request or two cannot expire it.
 */
const SESSION_POLL_MS = 3000

const logger = require('./logger.cjs')
const { deriveJourney } = require('./journey.cjs')
const { SessionLease } = require('./session-lease.cjs')
const { SessionRecovery } = require('./session-recovery.cjs')

let sessionKeepAlive = null
let sessionPollInFlight = false
// Only a change in the relay's view is worth a line; the poll runs every few
// seconds and logging each one would bury everything else.
let lastRuntimeState = null
// When repeated status failures mean the session is really gone; see
// session-lease.cjs for why an unanswered request is not enough.
const sessionLease = new SessionLease()
const sessionRecovery = new SessionRecovery()
let recoveryTimer = null

/**
 * Loss the session is experiencing right now, from the engine's smoothed
 * per-path estimate rather than from counters accumulated since it started.
 *
 * The dispatcher sends each packet down every selected route at once, so a
 * packet survives as long as the best of them delivers it. Taking the minimum
 * rather than multiplying the routes' loss together states that without also
 * assuming the routes fail independently, which they do not when they share a
 * last mile.
 */
function sessionLossPercent(paths, selectedRoutes) {
  const live = (path) => (typeof path.lossPercent === 'number' ? path.lossPercent : null)
  const carrying = paths.filter((path) => selectedRoutes.includes(path.route))
  // Before the first probe resolves nothing is selected yet; the reachable
  // routes are still the honest basis for an answer.
  const considered = (carrying.length ? carrying : paths.filter((path) => path.reachable))
    .map(live)
    .filter((value) => value !== null)
  return considered.length ? Math.min(...considered) : 0
}

function updateSessionMetrics(runtime, dataPlane) {
  const paths = runtime.paths ?? []
  const fastest = paths
    .filter((path) => path.reachable)
    .sort((left, right) => (left.latencyMs ?? Infinity) - (right.latencyMs ?? Infinity))[0]
  const sent = paths.reduce((total, path) => total + path.packetsSent, 0)
  const received = paths.reduce((total, path) => total + path.packetsReceived, 0)
  const journey = deriveJourney({
    paths,
    selectedRoutes: runtime.selectedRoutes ?? [],
  })
  state.session.mode = runtime.mode ?? state.session.mode ?? 'relay'
  state.session.pathMetrics = paths
  state.session.selectedRoutes = runtime.selectedRoutes ?? []
  // Routes the session is running without. A multipath session starts on the
  // routes that answered, so these have to be named rather than implied by a
  // route missing from the selection.
  state.session.degradedRoutes = runtime.degradedRoutes ?? []
  state.session.skippedRoutes = runtime.skippedRoutes ?? []
  state.session.strategy = runtime.strategy ?? 'adaptive'
  if (runtime.effectiveMtu) {
    state.session.transport = {
      effectiveMtu: runtime.effectiveMtu,
      overheadBytes: runtime.transportOverhead ?? null,
      queueCapacity: runtime.queueCapacity ?? null,
      queueDepth: runtime.queueDepth ?? [],
      droppedPackets: runtime.droppedPackets ?? [],
    }
  }
  state.session.lossRepair = runtime.lossRepair ?? null
  if (runtime.capture) state.session.capture = runtime.capture
  if (runtime.lanProxy) state.session.lanProxy = runtime.lanProxy
  state.session.routeLatencies = paths
    .filter((path) => path.latencyMs != null)
    .map((path) => Math.max(1, Math.round(path.latencyMs)))
  state.session.journey = journey
  state.session.metrics = {
    // No client-side measurement can split an encrypted tunnel RTT at a
    // third-party VPN node. Keep the legacy fields explicitly unavailable.
    userToNodeMs: null,
    nodeToRelayMs: null,
    relayToServerMs: dataPlane?.relayToServerMs ?? state.session.metrics?.relayToServerMs ?? null,
    endToEndMs: dataPlane?.latencyMs ?? state.session.metrics?.endToEndMs ?? null,
    benchmarkServer: dataPlane?.benchmarkServer ?? state.session.metrics?.benchmarkServer ?? '',
    bytesSent: paths.reduce((total, path) => total + path.bytesSent, 0),
    bytesReceived: paths.reduce((total, path) => total + path.bytesReceived, 0),
    packetsSent: sent,
    packetsReceived: received,
    packetLossPercent: sessionLossPercent(paths, runtime.selectedRoutes ?? []),
  }
}

/** Decrypts each enabled node into the tagged list the engine expects. */
function sessionNodes(enabledTunnels) {
  return enabledTunnels.map((tunnel) => {
    const stored = state.encryptedConfigs[tunnel.id]
    if (!stored) {
      throw new Error(`${tunnel.name} is missing its stored secret. Remove the node and add it again.`)
    }
    return nodeSpec(tunnel, safeStorage.decryptString(Buffer.from(stored, 'base64')))
  })
}

/**
 * Asks the relay to answer through the proxy.
 *
 * Accepting a UDP association proves nothing about whether the relay is
 * reachable through it, so the check that matters is an authenticated frame
 * making the round trip. That is what a session waits for, and what this
 * reports.
 */
function probeSocks5Node(host, port, credentials) {
  if (engineBridge?.status.status !== 'ready') throw new Error('The native routing engine is unavailable')
  const { relay, enrollmentToken } = activeRelayWithToken()
  return engineBridge.request(
    'probe-socks5-node',
    {
      relayHost: relay.address,
      relayPort: relay.port,
      enrollmentToken,
      host,
      port,
      username: credentials.username || null,
      password: credentials.password || null,
    },
    20000,
  )
}

/** The proxy settings a session is started with, password decrypted. */
function lanProxyPayload() {
  const stored = state.encryptedLanProxyPassword
  const password = stored ? safeStorage.decryptString(Buffer.from(stored, 'base64')) : null
  return lanProxySessionPayload(state.lanProxy, password)
}

function activeRelayWithToken() {
  const relay = state.relays.find((item) => item.id === state.activeRelayId)
  const encryptedToken = relay && state.encryptedRelayTokens[relay.id]
  if (!relay?.address || !encryptedToken) {
    // Only a relay can answer a proxy's authenticated probe, so this is also
    // what a direct-mode user sees when testing a SOCKS5 node.
    throw new Error('Testing a SOCKS5 node needs a relay. Configure its address and enrollment token first.')
  }
  return { relay, enrollmentToken: safeStorage.decryptString(Buffer.from(encryptedToken, 'base64')) }
}

/** Every node starts ungrouped; groups are something the user arranges later. */
function registerTunnel(tunnel) {
  state.tunnels.push({ groupId: null, ...tunnel })
}

function registerIpc() {
  ipcMain.handle('app:bootstrap', async () => {
    await refreshLanAddresses()
    return publicState()
  })
  ipcMain.handle('usage:query', (_event, from, to) => {
    if (!usageStore) throw new Error(usageError || 'Usage storage is unavailable')
    return usageStore.query(from, to)
  })
  ipcMain.handle('usage:reset', () => {
    if (!usageStore) throw new Error(usageError || 'Usage storage is unavailable')
    usageStore.reset()
    return true
  })
  ipcMain.handle('ip-country:lookup', (_event, target) => lookupIpCountry(String(target ?? '').slice(0, 300)))

  ipcMain.handle('file-icon:get', (_event, target) => fileIconDataUrl(target))

  ipcMain.handle('node:add-socks5', (_event, input) => {
    const { node, credentials } = parseSocks5Node(input ?? {}, crypto.randomUUID())
    if (state.tunnels.some((item) => item.kind === 'socks5' && item.endpoint === node.endpoint)) {
      throw new Error(`${node.endpoint} is already added. Two associations on one proxy carry no extra path.`)
    }
    registerTunnel(node)
    state.encryptedConfigs[node.id] = encryptConfig(JSON.stringify(credentials))
    saveState()
    return { state: publicState(), nodeId: node.id }
  })

  // Accepting UDP ASSOCIATE is not proof a proxy can carry GamePath traffic,
  // so this asks the relay for an authenticated reply through the proxy.
  ipcMain.handle('node:test-socks5', async (_event, input) => {
    const { node, credentials } = parseSocks5Node(input ?? {}, 'probe')
    return probeSocks5Node(node.host, node.port, credentials)
  })

  // Testing a node that is already saved reads its credentials back out of
  // secure storage, so nobody has to retype a password to re-run a check.
  ipcMain.handle('node:test-saved-socks5', async (_event, id) => {
    const tunnel = state.tunnels.find((item) => item.id === id)
    if (tunnel?.kind !== 'socks5') throw new Error('That node is not a SOCKS5 proxy')
    const stored = state.encryptedConfigs[tunnel.id]
    if (!stored) {
      throw new Error(`${tunnel.name} is missing its stored secret. Remove the node and add it again.`)
    }
    return probeSocks5Node(
      tunnel.host,
      tunnel.port,
      JSON.parse(safeStorage.decryptString(Buffer.from(stored, 'base64'))),
    )
  })

  ipcMain.handle('adapters:list', () => {
    if (engineBridge?.status.status !== 'ready') throw new Error('The native routing engine is unavailable')
    return engineBridge.request('network-adapters', {}, 10000)
  })

  ipcMain.handle('node:add-adapter', (_event, input) => {
    const { node, secret } = parseAdapterNode(input ?? {}, crypto.randomUUID())
    const taken = state.tunnels.find(
      (item) => item.kind === 'adapter' && item.adapter.toLowerCase() === node.adapter.toLowerCase(),
    )
    if (taken)
      throw new Error(`${taken.name} already uses ${node.adapter}. Two routes through one VPN carry no extra path.`)
    registerTunnel(node)
    state.encryptedConfigs[node.id] = encryptConfig(secret)
    saveState()
    return { state: publicState(), nodeId: node.id }
  })

  // The adapter is tested directly, with no relay: a connection out through
  // it, and a STUN exchange that only real UDP forwarding answers.
  ipcMain.handle('node:test-adapter', async (_event, input) => {
    if (engineBridge?.status.status !== 'ready') throw new Error('The native routing engine is unavailable')
    const { node } = parseAdapterNode(input ?? {}, 'probe')
    return engineBridge.request('probe-adapter', { adapter: node.adapter }, 20000)
  })

  const probeL2tp = (credentials) => {
    if (serviceBridge?.status.status !== 'ready')
      throw new Error('Install and start the GamePath Network Service first')
    return serviceBridge.request('probe-l2tp-node', credentials, 60000)
  }

  ipcMain.handle('node:add-l2tp', (_event, input) => {
    const { node, credentials } = parseL2tpNode(input ?? {}, crypto.randomUUID())
    if (state.tunnels.some((item) => item.kind === 'l2tp' && item.endpoint === node.endpoint)) {
      throw new Error(`${node.endpoint} is already added as an L2TP/IPsec node.`)
    }
    registerTunnel(node)
    state.encryptedConfigs[node.id] = encryptConfig(JSON.stringify(credentials))
    saveState()
    return { state: publicState(), nodeId: node.id }
  })

  ipcMain.handle('node:test-l2tp', async (_event, input) => {
    const { credentials } = parseL2tpNode(input ?? {}, 'probe')
    return probeL2tp(credentials)
  })

  ipcMain.handle('node:test-saved-l2tp', async (_event, id) => {
    const tunnel = state.tunnels.find((item) => item.id === id)
    if (tunnel?.kind !== 'l2tp') throw new Error('That node is not an L2TP/IPsec node')
    const stored = state.encryptedConfigs[tunnel.id]
    if (!stored) throw new Error(`${tunnel.name} is missing its stored secret. Remove the node and add it again.`)
    return probeL2tp(JSON.parse(safeStorage.decryptString(Buffer.from(stored, 'base64'))))
  })

  // Choosing the files comes first, because only the files can say whether a
  // login is even wanted. Nothing is stored here: this reads each file, reports
  // what it is, and leaves the decision to the window.
  //
  // Only metadata goes back. The file body stays in this process, since it can
  // carry a private key.
  ipcMain.handle('openvpn:choose', async () => {
    const result = await dialog.showOpenDialog({
      title: 'Choose OpenVPN configurations',
      buttonLabel: 'Choose files',
      properties: ['openFile', 'multiSelections'],
      filters: [{ name: 'OpenVPN configuration', extensions: ['ovpn'] }],
    })
    if (result.canceled) return { canceled: true }
    offeredOpenVpnFiles = new Set(result.filePaths)

    const files = []
    const failures = []
    for (const filePath of result.filePaths) {
      try {
        const source = fs.readFileSync(filePath, 'utf8')
        const node = parseOpenVpnConfig(source, filePath, 'preview')
        files.push({
          path: filePath,
          name: node.name,
          endpoint: node.endpoint,
          protocol: node.protocol,
          wantsCredentials: node.wantsCredentials,
        })
      } catch (error) {
        failures.push({ file: path.basename(filePath), path: filePath, message: error.message })
      }
    }
    return { canceled: false, files, failures }
  })

  // Adds the files already chosen, with the login if they asked for one. Only
  // paths the picker itself offered are read, so the window cannot use this to
  // ask for the contents of an arbitrary file.
  ipcMain.handle('openvpn:add', (_event, input) => {
    const requested = Array.isArray(input?.filePaths) ? input.filePaths : []
    if (!requested.length) throw new Error('No files were chosen.')
    const unknown = requested.find((filePath) => !offeredOpenVpnFiles.has(filePath))
    if (unknown) throw new Error('Those files are no longer the ones you chose. Choose them again.')

    const username = String(input?.username ?? '').trim()
    const credentials = { username: username || null, password: input?.password || null }

    const failures = []
    let added = 0
    for (const filePath of requested) {
      try {
        const source = fs.readFileSync(filePath, 'utf8')
        const node = parseOpenVpnConfig(source, filePath, crypto.randomUUID())
        if (node.wantsCredentials && !credentials.username) {
          throw new Error('This file needs a username and password, and none were entered.')
        }
        registerTunnel({ ...node, hasCredentials: Boolean(credentials.username) })
        // The file itself can carry a private key, so it is stored the same way
        // a WireGuard configuration is and never leaves the main process.
        state.encryptedConfigs[node.id] = encryptConfig(JSON.stringify({ config: source, ...credentials }))
        added += 1
      } catch (error) {
        failures.push({ file: path.basename(filePath), path: filePath, message: error.message })
      }
    }
    saveState()
    return { state: publicState(), added, failures }
  })

  ipcMain.handle('tunnel:import', async () => {
    const result = await dialog.showOpenDialog({
      title: 'Import WireGuard configurations',
      buttonLabel: 'Import routes',
      properties: ['openFile', 'multiSelections'],
      filters: [{ name: 'WireGuard configuration', extensions: ['conf'] }],
    })
    if (result.canceled) return { canceled: true }

    const errors = []
    for (const filePath of result.filePaths) {
      try {
        const source = fs.readFileSync(filePath, 'utf8')
        const tunnel = parseWireGuardConfig(source, filePath, crypto.randomUUID())
        registerTunnel(tunnel)
        state.encryptedConfigs[tunnel.id] = encryptConfig(source)
      } catch (error) {
        errors.push(`${path.basename(filePath)}: ${error.message}`)
      }
    }
    saveState()
    return { canceled: false, state: publicState(), errors }
  })

  ipcMain.handle('tunnel:set-enabled', (_event, id, enabled) => {
    const tunnel = state.tunnels.find((item) => item.id === id)
    if (!tunnel) return publicState()
    tunnel.enabled = Boolean(enabled)
    // Direct mode carries traffic through one node, so selecting a node here
    // means choosing it rather than adding it to a pool.
    if (state.connectionMode === 'direct' && tunnel.enabled) {
      for (const other of state.tunnels) if (other.id !== id) other.enabled = false
    }
    saveState()
    return publicState()
  })

  ipcMain.handle('tunnel:set-group', (_event, id, groupId) => {
    const tunnel = state.tunnels.find((item) => item.id === id)
    if (!tunnel) return publicState()
    tunnel.groupId = state.nodeGroups.some((group) => group.id === groupId) ? groupId : null
    // Moving a node into a switched-on group can wake it, which direct mode
    // has no room for alongside the node already carrying traffic.
    if (state.connectionMode === 'direct') enforceDirectSelection(state.tunnels, state.nodeGroups, id)
    saveState()
    return publicState()
  })

  ipcMain.handle('node-group:add', (_event, rawName) => {
    const name = String(rawName ?? '').trim()
    if (!name) throw new Error('A group name is required')
    if (state.nodeGroups.some((group) => group.name.toLocaleLowerCase() === name.toLocaleLowerCase())) {
      throw new Error('A group with that name already exists')
    }
    const group = { id: crypto.randomUUID(), name, enabled: true }
    state.nodeGroups.push(group)
    saveState()
    return { state: publicState(), groupId: group.id }
  })

  ipcMain.handle('node-group:rename', (_event, id, rawName) => {
    const name = String(rawName ?? '').trim()
    if (!name) throw new Error('A group name is required')
    if (
      state.nodeGroups.some((group) => group.id !== id && group.name.toLocaleLowerCase() === name.toLocaleLowerCase())
    ) {
      throw new Error('A group with that name already exists')
    }
    const group = state.nodeGroups.find((item) => item.id === id)
    if (group) group.name = name
    saveState()
    return publicState()
  })

  ipcMain.handle('node-group:set-enabled', (_event, id, enabled) => {
    const group = state.nodeGroups.find((item) => item.id === id)
    if (!group) return publicState()
    group.enabled = Boolean(enabled)
    // One switch waking every node inside is the point of a group, but direct
    // mode can still only carry one, so the rest are switched back off.
    if (state.connectionMode === 'direct' && group.enabled) {
      enforceDirectSelection(state.tunnels, state.nodeGroups)
    }
    saveState()
    return publicState()
  })

  ipcMain.handle('node-group:remove', (_event, id) => {
    state.nodeGroups = state.nodeGroups.filter((group) => group.id !== id)
    // Removing the group keeps its nodes; they simply become ungrouped, which
    // also means they answer to their own switch again.
    for (const tunnel of state.tunnels) if (tunnel.groupId === id) tunnel.groupId = null
    if (state.connectionMode === 'direct') enforceDirectSelection(state.tunnels, state.nodeGroups)
    saveState()
    return publicState()
  })

  // Switching modes changes what a selected node means, so the selection is
  // carried across rather than left in a shape the new mode cannot start with.
  ipcMain.handle('connection:set-mode', (_event, mode) => {
    if (mode !== 'relay' && mode !== 'direct') throw new Error('Unknown connection mode')
    state.connectionMode = mode
    if (mode === 'direct') {
      const chosen = directSelectionAfterSwitch(state.tunnels, state.nodeGroups)
      for (const tunnel of state.tunnels) tunnel.enabled = tunnel.id === chosen
      // Only reached when nothing outside a switched-off group could carry a
      // direct session. Leaving that group off would hand the user a selection
      // that cannot start, so the group comes back on with the node.
      const selected = state.tunnels.find((tunnel) => tunnel.id === chosen)
      const group = state.nodeGroups.find((item) => item.id === selected?.groupId)
      if (group) group.enabled = true
    }
    saveState()
    return publicState()
  })

  ipcMain.handle('routing:set-strategy', (_event, strategy) => {
    if (strategy !== 'smart' && strategy !== 'manual') throw new Error('Unknown routing strategy')
    state.routingStrategy = strategy
    saveState()
    return publicState()
  })

  ipcMain.handle('tunnel:remove', (_event, id) => {
    state.tunnels = state.tunnels.filter((item) => item.id !== id)
    delete state.encryptedConfigs[id]
    saveState()
    return publicState()
  })

  ipcMain.handle('rule:browse', async (_event, kind) => {
    if (kind !== 'application' && kind !== 'folder') return { canceled: true }
    const result = await dialog.showOpenDialog({
      title: kind === 'application' ? 'Choose a game executable' : 'Choose a game folder',
      buttonLabel: 'Use this target',
      properties: kind === 'application' ? ['openFile'] : ['openDirectory'],
      filters: kind === 'application' ? [{ name: 'Windows applications', extensions: ['exe'] }] : undefined,
    })
    if (result.canceled) return { canceled: true }
    const value = result.filePaths[0]
    return { canceled: false, value, label: path.basename(value) }
  })

  ipcMain.handle('rule:add', (_event, input) => {
    const value = String(input.value ?? '').trim()
    if (!value) throw new Error('A target is required')
    return commitRuleChange(() => {
      state.rules.push({
        id: crypto.randomUUID(),
        kind: input.kind,
        value,
        label: String(input.label || path.basename(value) || value),
        enabled: true,
        groupId: state.ruleGroups.some((group) => group.id === input.groupId) ? input.groupId : null,
      })
    })
  })

  ipcMain.handle('rule:set-enabled', (_event, id, enabled) => {
    return commitRuleChange(() => {
      const rule = state.rules.find((item) => item.id === id)
      if (rule) rule.enabled = Boolean(enabled)
    })
  })

  ipcMain.handle('rule:set-group', (_event, id, groupId) => {
    return commitRuleChange(() => {
      const rule = state.rules.find((item) => item.id === id)
      if (rule) rule.groupId = state.ruleGroups.some((group) => group.id === groupId) ? groupId : null
    })
  })

  ipcMain.handle('rule:remove', (_event, id) => {
    return commitRuleChange(() => {
      state.rules = state.rules.filter((item) => item.id !== id)
    })
  })

  ipcMain.handle('rule-group:add', (_event, rawName) => {
    const name = String(rawName ?? '').trim()
    if (!name) throw new Error('A group name is required')
    if (state.ruleGroups.some((group) => group.name.toLocaleLowerCase() === name.toLocaleLowerCase())) {
      throw new Error('A group with that name already exists')
    }
    state.ruleGroups.push({ id: crypto.randomUUID(), name, enabled: true })
    saveState()
    return publicState()
  })

  ipcMain.handle('rule-group:rename', (_event, id, rawName) => {
    const name = String(rawName ?? '').trim()
    if (!name) throw new Error('A group name is required')
    if (
      state.ruleGroups.some((group) => group.id !== id && group.name.toLocaleLowerCase() === name.toLocaleLowerCase())
    ) {
      throw new Error('A group with that name already exists')
    }
    const group = state.ruleGroups.find((item) => item.id === id)
    if (group) group.name = name
    saveState()
    return publicState()
  })

  ipcMain.handle('rule-group:set-enabled', (_event, id, enabled) => {
    return commitRuleChange(() => {
      const group = state.ruleGroups.find((item) => item.id === id)
      if (group) group.enabled = Boolean(enabled)
    })
  })

  ipcMain.handle('rule-group:remove', (_event, id) => {
    return commitRuleChange(() => {
      state.ruleGroups = state.ruleGroups.filter((group) => group.id !== id)
      for (const rule of state.rules) if (rule.groupId === id) rule.groupId = null
    })
  })

  ipcMain.handle('traffic:set-mode', (_event, mode) => {
    if (mode === 'all' || mode === 'split') state.trafficMode = mode
    saveState()
    return publicState()
  })

  // Applied to a running session straight away. Only the proxy restarts; the
  // session, its paths and every game connection stay up.
  ipcMain.handle('lan-proxy:configure', async (_event, input) => {
    const { settings, password } = parseLanProxySettings(
      input ?? {},
      state.lanProxy,
      Boolean(state.encryptedLanProxyPassword),
    )
    const previous = { settings: state.lanProxy, password: state.encryptedLanProxyPassword }
    state.lanProxy = settings
    if (password === null) delete state.encryptedLanProxyPassword
    else if (password !== undefined) state.encryptedLanProxyPassword = encryptConfig(password)
    if (state.session.status === 'connected' && serviceBridge?.status.status === 'ready') {
      try {
        state.session.lanProxy = await serviceBridge.request('update-lan-proxy', { lanProxy: lanProxyPayload() })
      } catch (error) {
        state.lanProxy = previous.settings
        if (previous.password) state.encryptedLanProxyPassword = previous.password
        else delete state.encryptedLanProxyPassword
        throw error
      }
    }
    logger.info(
      `LAN proxy ${settings.enabled ? `on, port ${settings.port}` : 'off'}` +
        (settings.enabled ? `, ${settings.username ? 'login required' : 'no login'}` : ''),
    )
    saveState()
    return publicState()
  })

  ipcMain.handle('app:set-start-with-windows', async (_event, enabled) => {
    const result = await setStartWithWindows(app, enabled)
    logger.info(`start with Windows ${result.enabled ? 'on' : 'off'}`)
    return publicState()
  })

  ipcMain.handle('traffic:set-remote-dns', (_event, enabled) => {
    state.remoteDns = Boolean(enabled)
    saveState()
    return publicState()
  })

  ipcMain.handle('traffic:set-automatic-icmp', (_event, enabled) => {
    const previous = state.automaticIcmp
    state.automaticIcmp = Boolean(enabled)
    try {
      saveState()
    } catch (error) {
      state.automaticIcmp = previous
      throw error
    }
    return publicState()
  })

  ipcMain.handle('dns:set-optimistic', (_event, enabled) => {
    state.optimisticDns = Boolean(enabled)
    logger.info(`optimistic DNS ${state.optimisticDns ? 'on' : 'off'}`)
    saveState()
    return publicState()
  })

  ipcMain.handle('relay:set', (_event, id) => {
    if (state.relays.some((relay) => relay.id === id)) state.activeRelayId = state.activeRelayId === id ? null : id
    saveState()
    return publicState()
  })

  ipcMain.handle('relay-failover:configure', (_event, input) => {
    const next = normalizeRelayFailover(input)
    if (next.standbyRelayId && !state.relays.some((relay) => relay.id === next.standbyRelayId)) {
      throw new Error('That standby relay no longer exists')
    }
    // Takes effect from the next session: a running one keeps what it started with.
    state.relayFailover = next
    saveState()
    return publicState()
  })

  ipcMain.handle('relay:add', (_event, input) => {
    const city = String(input?.city ?? '').trim() || 'Custom relay'
    const country = String(input?.country ?? '').trim() || 'Custom'
    const relay = {
      id: crypto.randomUUID(),
      city,
      country,
      code: country.slice(0, 2).toUpperCase(),
      address: '',
      port: 51821,
      status: 'setup-required',
      hasEnrollmentToken: false,
    }
    state.relays.push(relay)
    state.activeRelayId = relay.id
    saveState()
    return { state: publicState(), relayId: relay.id }
  })

  ipcMain.handle('relay:remove-local', (_event, id) => {
    state.relays = state.relays.filter((relay) => relay.id !== id)
    delete state.encryptedRelayTokens[id]
    if (state.activeRelayId === id) state.activeRelayId = null
    if (state.relayFailover.standbyRelayId === id) state.relayFailover.standbyRelayId = null
    saveState()
    return publicState()
  })

  ipcMain.handle('relay:configure', (_event, id, input) => {
    const relay = state.relays.find((item) => item.id === id)
    if (!relay) throw new Error('Relay not found')
    const address = String(input.address ?? '').trim()
    const port = Number(input.port)
    if (!address || /\s|:\/\//.test(address)) throw new Error('Enter a hostname or IP address without http://')
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Port must be between 1 and 65535')
    const enrollmentToken = String(input.enrollmentToken ?? '').trim()
    if (enrollmentToken && (!enrollmentToken.startsWith('gpe1_') || enrollmentToken.length < 80)) {
      throw new Error('The enrollment token is not a valid GamePath token')
    }
    if (enrollmentToken) state.encryptedRelayTokens[id] = encryptConfig(enrollmentToken)
    if (!state.encryptedRelayTokens[id]) throw new Error('Import or paste the relay enrollment token')
    relay.address = address
    relay.port = port
    relay.status = 'ready'
    relay.hasEnrollmentToken = true
    saveState()
    return publicState()
  })

  ipcMain.handle('relay:import-enrollment', async (_event, id) => {
    const relay = state.relays.find((item) => item.id === id)
    if (!relay) throw new Error('Relay not found')
    const result = await dialog.showOpenDialog({
      title: 'Import GamePath enrollment token',
      buttonLabel: 'Import token',
      properties: ['openFile'],
      filters: [{ name: 'GamePath enrollment', extensions: ['enroll'] }],
    })
    if (result.canceled) return { canceled: true }
    const token = fs.readFileSync(result.filePaths[0], 'utf8').trim()
    if (!token.startsWith('gpe1_') || token.length < 80)
      throw new Error('The selected file is not a valid GamePath enrollment token')
    state.encryptedRelayTokens[id] = encryptConfig(token)
    relay.hasEnrollmentToken = true
    relay.status = relay.address ? 'ready' : 'setup-required'
    saveState()
    return { canceled: false, state: publicState() }
  })

  ipcMain.handle('relay:test', async (_event, id) => {
    const relay = state.relays.find((item) => item.id === id)
    const encryptedToken = state.encryptedRelayTokens[id]
    if (!relay?.address || !encryptedToken) throw new Error('Configure the relay address and enrollment token first')
    const result = await engineBridge.request('probe-relay', {
      relayHost: relay.address,
      relayPort: relay.port,
      enrollmentToken: safeStorage.decryptString(Buffer.from(encryptedToken, 'base64')),
    })
    relay.latency = Math.max(1, Math.round(result.latencyMs))
    relay.status = 'ready'
    saveState()
    return { state: publicState(), result }
  })

  const vpsSetupInput = (id, input) => {
    const relay = state.relays.find((item) => item.id === id)
    if (!relay) throw new Error('Relay not found')
    const host = String(input.host ?? '').trim()
    const username = String(input.username ?? '').trim()
    const password = String(input.password ?? '')
    const sshPort = Number(input.sshPort ?? 22)
    const relayPort = Number(input.relayPort ?? 51821)
    if (!host || /\s|:\/\//.test(host)) throw new Error('Enter a valid VPS hostname or IP address')
    if (!username || !password) throw new Error('Enter the SSH username and password')
    if (![sshPort, relayPort].every((port) => Number.isInteger(port) && port >= 1 && port <= 65535))
      throw new Error('Ports must be between 1 and 65535')
    return { relay, host, username, password, sshPort, relayPort, expectedFingerprint: relay.sshFingerprint }
  }

  const saveVpsEnrollment = (relay, host, port, result) => {
    state.encryptedRelayTokens[relay.id] = encryptConfig(result.token)
    Object.assign(relay, {
      address: host,
      port,
      status: 'ready',
      hasEnrollmentToken: true,
      sshFingerprint: result.fingerprint,
    })
    state.activeRelayId = relay.id
    saveState()
    return publicState()
  }

  registerRelaySharing({
    ipcMain,
    dialog,
    clipboard,
    getState: () => state,
    publicState,
    saveState,
    encryptConfig,
    vpsSetupInput,
    enrollExistingRelay,
  })

  registerRelayAccess({
    ipcMain,
    vpsSetupInput,
    connectRelayAccess,
    getState: () => state,
    saveState,
    publicState,
    currentClientId: (id) => {
      const encrypted = state.encryptedRelayTokens[id]
      if (!encrypted) return null
      try {
        const token = safeStorage.decryptString(Buffer.from(encrypted, 'base64'))
        validateEnrollmentToken(token)
        return JSON.parse(Buffer.from(token.slice(5), 'base64url').toString('utf8')).clientId
      } catch {
        return null
      }
    },
  })

  ipcMain.handle('relay:vps-provision', async (_event, id, input) => {
    const { relay, ...ssh } = vpsSetupInput(id, input)
    if (relay.address === ssh.host && state.encryptedRelayTokens[id]) {
      ssh.existingEnrollmentToken = safeStorage.decryptString(Buffer.from(state.encryptedRelayTokens[id], 'base64'))
    }
    const projectRoot = app.isPackaged ? process.resourcesPath : path.join(__dirname, '..')
    const progress = (update) => _event.sender.send('relay:vps-progress', { relayId: id, ...update })
    const result = await provisionRelay(projectRoot, ssh, progress)
    return saveVpsEnrollment(relay, ssh.host, ssh.relayPort, result)
  })

  ipcMain.handle('relay:vps-enroll', async (_event, id, input) => {
    const { relay, ...ssh } = vpsSetupInput(id, input)
    const progress = (update) => _event.sender.send('relay:vps-progress', { relayId: id, ...update })
    const result = await enrollExistingRelay(ssh, progress)
    return saveVpsEnrollment(relay, ssh.host, result.port, result)
  })

  ipcMain.handle('relay:vps-remove', async (_event, id, input) => {
    const relay = state.relays.find((item) => item.id === id)
    if (!relay) throw new Error('Relay not found')
    const host = String(input.host ?? relay.address ?? '').trim()
    const username = String(input.username ?? '').trim()
    const password = String(input.password ?? '')
    const sshPort = Number(input.sshPort ?? 22)
    if (!host || !username || !password) throw new Error('Enter the VPS hostname, SSH username, and password')
    const projectRoot = app.isPackaged ? process.resourcesPath : path.join(__dirname, '..')
    const progress = (update) => _event.sender.send('relay:vps-progress', { relayId: id, ...update })
    await removeRelay(
      projectRoot,
      { host, username, password, sshPort, expectedFingerprint: relay.sshFingerprint },
      progress,
    )
    delete state.encryptedRelayTokens[id]
    Object.assign(relay, { status: 'setup-required', hasEnrollmentToken: false, latency: undefined })
    if (state.activeRelayId === id) state.activeRelayId = null
    saveState()
    return publicState()
  })

  ipcMain.handle('service:refresh', async () => {
    await serviceBridge.inspect()
    return publicState()
  })

  ipcMain.handle('service:install', async () => {
    const projectRoot = app.isPackaged ? process.resourcesPath : path.join(__dirname, '..')
    const installer = path.join(projectRoot, 'deploy', 'install-windows-service.ps1')
    await new Promise((resolve, reject) => {
      const child = spawn(
        'powershell.exe',
        ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', installer, '-ProjectRoot', projectRoot, '-SkipBuild'],
        {
          windowsHide: true,
          stdio: ['ignore', 'pipe', 'pipe'],
        },
      )
      let output = ''
      child.stdout.on('data', (chunk) => {
        output += chunk.toString()
      })
      child.stderr.on('data', (chunk) => {
        output += chunk.toString()
      })
      child.once('error', reject)
      child.once('exit', (code) => {
        if (code === 0) resolve()
        else reject(new Error(output.trim() || `Service installer exited with code ${code}`))
      })
    })
    await serviceBridge.inspect()
    if (serviceBridge.status.status !== 'ready') throw new Error(serviceBridge.status.message)
    return publicState()
  })

  ipcMain.handle('engine:start', () =>
    sessionExclusive(async () => {
      cancelSessionRecovery()
      sessionRecovery.reset()
      await startSession()
      return publicState()
    }),
  )

  ipcMain.handle('engine:stop', () =>
    sessionExclusive(async () => {
      logger.info('session stop requested')
      cancelSessionRecovery()
      sessionRecovery.reset()
      relayFailover.end()
      try {
        await stopRunningSession()
        state.session = { status: 'idle' }
      } catch (error) {
        state.session = { status: 'error', message: error.message }
      }
      saveState()
      return publicState()
    }),
  )

  ipcMain.handle('engine:session-status', async () => {
    // The keep-alive below already refreshes this every SESSION_POLL_MS, so the
    // renderer reads what it last saw rather than issuing a second request.
    // Only poll inline if the keep-alive somehow is not running.
    if (!sessionKeepAlive) await pollSessionStatus()
    return publicState()
  })
}

/**
 * Runs session transitions one at a time. A failover restarts the session from
 * the status poll, and must not interleave with the user pressing Start or
 * Stop while it does.
 */
let sessionQueue = Promise.resolve()
function sessionExclusive(work) {
  const run = sessionQueue.then(work, work)
  sessionQueue = run.catch(() => {})
  run.then(notifyVpnOfGame, notifyVpnOfGame)
  return run
}

/** The game session moved; the VPN steps aside for it or comes back. */
function notifyVpnOfGame() {
  refreshDesktopStatus()
  vpnFeature?.gameChanged().catch((error) => logger.warn(`VPN could not follow the game session: ${error.message}`))
}

async function stopRunningSession() {
  stopSessionKeepAlive()
  if (engineBridge?.status.status === 'ready') await engineBridge.request('stop-wireguard-session')
  if (serviceBridge?.status.status === 'ready') await serviceBridge.request('stop-session')
}

/** Whether `relay` answers an authenticated probe sent straight to it, outside every node. */
async function probeRelayDirect(relay) {
  const encryptedToken = relay && state.encryptedRelayTokens[relay.id]
  if (!relay?.address || !encryptedToken || engineBridge?.status.status !== 'ready') return false
  try {
    const result = await engineBridge.request(
      'probe-relay',
      {
        relayHost: relay.address,
        relayPort: relay.port,
        enrollmentToken: safeStorage.decryptString(Buffer.from(encryptedToken, 'base64')),
      },
      5000,
    )
    return result?.reachable !== false
  } catch {
    return false
  }
}

/**
 * Moves the running session to its standby relay, once `RelayFailoverWatch`
 * is sure the relay it is on has gone.
 */
async function moveToStandby({ silentMs, directWitness }) {
  const main = state.relays.find((relay) => relay.id === state.session.relayId)
  const standby = standbyRelayFor(
    state.relays,
    (id) => Boolean(state.encryptedRelayTokens[id]),
    main?.id,
    state.relayFailover.standbyRelayId,
  )
  const silent = Math.round(silentMs / 1000)
  if (!main || !standby) {
    logger.warn(`relay failover: ${main?.city ?? 'the relay'} silent for ${silent} s, but no standby relay is set up`)
    return 'no-standby'
  }
  // Only the active relay is routed around the tunnel, so in all-traffic mode a
  // probe to the standby would go into the dead session and prove nothing.
  // There the start itself is the check, with the way back below.
  if (directWitness && state.trafficMode === 'split' && !(await probeRelayDirect(standby))) {
    logger.warn(`relay failover: ${main.city} is gone but standby ${standby.city} does not answer either; staying`)
    return 'standby-down'
  }
  logger.warn(
    `relay failover: ${main.city} silent on every path for ${silent} s with the uplink up` +
      `${directWitness ? ' and direct probes unanswered' : ''}; moving this session to ${standby.city}`,
  )
  await sessionExclusive(async () => {
    if (state.session.status !== 'connected' || state.session.relayId !== main.id) return
    await stopRunningSession().catch(() => {})
    state.session = { status: 'starting', mode: 'relay', message: `Moving to ${standby.city}…` }
    await startSession({ relay: standby, movedFrom: main })
    if (state.session.status === 'connected') return
    // The standby failed to start. Paths on the old relay recover by
    // themselves if it comes back, which beats no session at all.
    logger.error(`relay failover: ${standby.city} did not start (${state.session.message}); returning to ${main.city}`)
    await startSession({ relay: main, watchForFailover: false })
  })
  return 'moved'
}

const relayFailover = new RelayFailoverController({
  probeMainRelay: () => probeRelayDirect(state.relays.find((relay) => relay.id === state.session.relayId)),
  moveToStandby,
  logger,
})

/**
 * Starts a session on the active relay, or on `relay` when a failover moves an
 * existing session there. `movedFrom` names the relay it moved away from.
 */
async function startSession({ relay: relayOverride = null, movedFrom = null, watchForFailover = true } = {}) {
  relayFailover.end()
  // A game about to carry all traffic needs the VPN out of the way first.
  await vpnFeature?.beforeGameStart()
  const mode = state.connectionMode === 'direct' ? 'direct' : 'relay'
  const strategy = state.routingStrategy === 'manual' ? 'all-paths' : 'adaptive'
  // A node only joins the session when its own switch and its group's are
  // both on, so a switched-off group takes every node inside it out.
  const enabledTunnels = activeTunnels(state.tunnels, state.nodeGroups)
  const enabledRules = enabledRuleSpecs()
  const relay = relayOverride ?? state.relays.find((item) => item.id === state.activeRelayId)
  const encryptedRelayToken = relay && state.encryptedRelayTokens[relay.id]
  const direct = mode === 'direct'
  const selection = direct ? directNodeSelection(enabledTunnels) : { node: null, error: null }
  // Nodes switched on but held back by their group: without naming this, the
  // user sees switches that are on and a message saying to switch one on.
  const heldByGroup = state.tunnels.some((tunnel) => tunnel.enabled) && enabledTunnels.length < 1
  const groupBlocker =
    'Every node you enabled is in a switched-off group. Switch its group back on, or enable an ungrouped node.'
  const blocker = direct
    ? heldByGroup
      ? groupBlocker
      : selection.error
    : enabledTunnels.length < 1
      ? heldByGroup
        ? groupBlocker
        : 'Enable at least one WireGuard, OpenVPN, L2TP/IPsec or SOCKS5 node.'
      : !relay || relay.status !== 'ready' || !encryptedRelayToken
        ? `The ${relay?.city ?? 'selected'} relay needs its address and enrollment token.`
        : null
  if (blocker) {
    state.session = { status: 'error', message: blocker }
  } else if (state.trafficMode === 'split' && !enabledRules.length) {
    state.session = { status: 'error', message: 'Add at least one split-tunnel target.' }
  } else if (engineBridge?.status.status !== 'ready') {
    state.session = { status: 'error', message: 'The native routing engine is unavailable.' }
  } else if (serviceBridge?.status.status !== 'ready') {
    state.session = { status: 'error', message: 'Install and start the GamePath Network Service in Settings.' }
  } else {
    try {
      state.session = { status: 'starting', mode }
      refreshDesktopStatus()
      const rules = enabledRules
      const nodes = sessionNodes(enabledTunnels)
      // A relay session addresses and authenticates itself to the relay; a
      // direct session has neither, so it sends neither.
      const relayCredentials = direct
        ? {}
        : {
            relayHost: relay.address,
            relayPort: relay.port,
            enrollmentToken: safeStorage.decryptString(Buffer.from(encryptedRelayToken, 'base64')),
          }
      const plan = await engineBridge.request('prepare-session', {
        mode,
        routeIds: enabledTunnels.map((tunnel) => tunnel.id),
        trafficMode: state.trafficMode,
        rules,
        ...relayCredentials,
      })
      let relayIp
      if (!direct) {
        const relayAddresses = await require('node:dns').promises.lookup(relay.address, { all: true })
        relayIp = relayAddresses.find((entry) => entry.family === 4)?.address ?? relayAddresses[0]?.address
        if (!relayIp) throw new Error('The relay hostname did not resolve')
      }
      await serviceBridge.request('validate-runtime', {
        mode,
        relayIp,
        trafficMode: state.trafficMode,
        nodes,
      })
      const serviceSession = await serviceBridge.request(
        'start-session',
        {
          mode,
          strategy,
          ...relayCredentials,
          nodes,
          trafficMode: state.trafficMode,
          remoteDns: state.remoteDns !== false,
          dnsCache: state.optimisticDns !== false,
          automaticIcmp: state.automaticIcmp !== false,
          ownHostnames: ownHostnames(state),
          rules,
          lanProxy: lanProxyPayload(),
        },
        nodes.some((node) => node.kind === 'l2tp') ? 60000 : 30000,
      )
      const paths = serviceSession.paths
      const dataPlane = serviceSession.dataPlane
      state.session = {
        status: 'connected',
        mode,
        relayId: direct ? null : relay.id,
        message: direct
          ? directSessionMessage(plan, selection.node, dataPlane)
          : relaySessionMessage(plan, paths, dataPlane),
      }
      if (movedFrom) {
        state.session.failover = {
          fromRelayId: movedFrom.id,
          fromCity: movedFrom.city,
          toCity: relay.city,
          at: Date.now(),
        }
        state.session.message = `${movedFrom.city} stopped answering, so this session moved to ${relay.city}. It stays there until you start a new session.`
      }
      state.session.capture = serviceSession.capture
      state.session.lanProxy = serviceSession.lanProxy ?? { state: 'stopped' }
      if (usageStore) {
        try {
          usageStore.start(
            paths.sessionId ?? crypto.randomUUID(),
            enabledTunnels.map(({ id, name }) => ({ id, name })),
          )
          recordUsage({ ...paths, capture: serviceSession.capture, lanProxy: serviceSession.lanProxy })
        } catch (error) {
          usageError = error.message
          logger.warn(`usage accounting failed: ${error.message}`)
        }
      }
      updateSessionMetrics(paths, dataPlane)
      startSessionKeepAlive()
      // A session that is already the move, or one returning from a move that
      // failed, never moves again: one switch per session, and never back.
      relayFailover.begin(!direct && state.relayFailover.enabled && !movedFrom && watchForFailover)
      logger.info(
        `session started: mode=${mode} traffic=${state.trafficMode} ` +
          `dns=${state.remoteDns !== false ? 'remote' : 'local'} ` +
          `routes=${paths.paths.length} skipped=${(paths.skippedRoutes ?? []).length} ` +
          `mtu=${serviceSession.capture?.effectiveMtu ?? 'unknown'} ` +
          `lanProxy=${serviceSession.lanProxy?.state === 'listening' ? serviceSession.lanProxy.port : (serviceSession.lanProxy?.state ?? 'off')}`,
      )
      if (serviceSession.lanProxy?.state === 'error') {
        logger.warn(`LAN proxy did not start: ${serviceSession.lanProxy.error}`)
      }
      for (const route of paths.skippedRoutes ?? []) {
        logger.warn(`route ${route.route} (${route.label}) did not join: ${route.reason}`)
      }
    } catch (error) {
      try {
        await serviceBridge.request('stop-session')
      } catch {}
      state.session = { status: 'error', message: error.message }
      stopSessionKeepAlive()
      logger.error(`session failed to start: ${error.message}`)
    }
  }
  saveState()
}

/**
 * Asks the service for session state and mirrors it into `state.session`.
 *
 * This also renews the service's session lease, which is the reason it runs on
 * a main-process timer rather than only when the renderer asks. See
 * `startSessionKeepAlive`.
 */
async function pollSessionStatus() {
  if (state.session.status !== 'connected' || serviceBridge?.status.status !== 'ready') return
  if (sessionPollInFlight) return
  sessionPollInFlight = true
  const polled = state.session
  const isCurrent = () => state.session === polled && polled.status === 'connected'
  try {
    const runtime = await serviceBridge.request('session-status', { automaticIcmp: state.automaticIcmp !== false })
    if (!isCurrent()) return
    updateSessionMetrics(runtime)
    recordUsage(runtime)
    if (runtime.mode !== 'direct') relayFailover.observe(runtime)
    // Selected traffic keeps going into the tunnel while the workers are
    // alive, so it is not quietly falling back to the normal connection:
    // it is not getting through, and stopping the session is what fixes it.
    if (runtime.state !== 'connected' && lastRuntimeState === 'connected') {
      logger.warn(`session degraded: relay state is ${runtime.state}`)
    } else if (runtime.state === 'connected' && lastRuntimeState && lastRuntimeState !== 'connected') {
      logger.info('session recovered')
    }
    lastRuntimeState = runtime.state
    const ended = sessionLease.renewed()
    if (ended) logger.info(`session status answered again after ${ended} failed request(s)`)
    if (runtime.state !== 'connected') {
      state.session.message =
        runtime.mode === 'direct'
          ? 'The node has stopped answering. Selected traffic is not getting through — stop the session to use your normal connection.'
          : 'Relay paths are unavailable. Selected traffic is not getting through — stop the session to use your normal connection.'
    }
  } catch (error) {
    if (!isCurrent()) return
    if (!sessionLease.failed(error)) {
      // The paths are almost certainly still carrying traffic; only the status
      // request failed. Say so and let the next poll decide.
      logger.warn(`session status failed (${sessionLease.describe()}); keeping the session: ${error.message}`)
      return
    }
    const lost = sessionLease.describe()
    await sessionExclusive(async () => {
      // Start/Stop may have replaced this session while cleanup was queued.
      if (!isCurrent()) return
      try {
        await serviceBridge.request('stop-session')
      } catch {}
      state.session = { status: 'error', message: error.message }
      stopSessionKeepAlive()
      relayFailover.end()
      logger.error(`session lost (${lost}): ${error.message}`)
      scheduleSessionRecovery(polled, error.message)
    })
  } finally {
    sessionPollInFlight = false
    refreshDesktopStatus()
  }
}

/**
 * Starts a lost session again on the relay it was on, unless it keeps being
 * lost. Start or Stop from the user replaces `state.session`, which is what
 * cancels a restart still waiting.
 */
function scheduleSessionRecovery(lost, reason) {
  cancelSessionRecovery()
  const delay = sessionRecovery.nextDelay()
  if (delay === null) {
    logger.error('session lost again; it stays stopped until it is started')
    return
  }
  const recovering = {
    status: 'starting',
    mode: lost.mode,
    message: `The connection dropped (${reason}). Reconnecting…`,
  }
  state.session = recovering
  logger.warn(`restarting the lost session in ${delay} ms`)
  recoveryTimer = setTimeout(() => {
    recoveryTimer = null
    sessionExclusive(async () => {
      if (state.session !== recovering) return
      const relay = state.relays.find((item) => item.id === lost.relayId) ?? null
      await startSession({ relay })
      if (state.session.status === 'connected') {
        logger.info('lost session restarted')
      } else {
        logger.error(`lost session did not restart: ${state.session.message}`)
        scheduleSessionRecovery(lost, state.session.message)
      }
    }).catch((error) => logger.error(`lost session did not restart: ${error.message}`))
  }, delay)
}

function cancelSessionRecovery() {
  if (recoveryTimer) clearTimeout(recoveryTimer)
  recoveryTimer = null
}

/**
 * Keeps the service's session lease alive for as long as a session is up.
 *
 * The lease exists so the service tears down routes if the client dies. Only
 * `session-status` renews it, and that used to be driven solely by a renderer
 * `setInterval`. Chromium throttles timers in a window that is hidden, occluded
 * or minimized — which is exactly what a fullscreen game does to this one — so
 * the poll would stall, the lease would expire, and the service would stop the
 * capture a few minutes into play. This timer lives in the main process, which
 * is plain Node and is never throttled.
 */
function startSessionKeepAlive() {
  stopSessionKeepAlive()
  lastRuntimeState = null
  sessionLease.reset()
  sessionKeepAlive = setInterval(pollSessionStatus, SESSION_POLL_MS)
  // Nothing should be kept alive by this timer alone at quit time.
  sessionKeepAlive.unref?.()
}

function stopSessionKeepAlive() {
  if (sessionKeepAlive) clearInterval(sessionKeepAlive)
  sessionKeepAlive = null
}

function currentDesktopStatus() {
  return desktopStatus(state?.session, vpnFeature?.controller.snapshot(), lastRuntimeState)
}

function appIconPath() {
  return app.isPackaged ? path.join(process.resourcesPath, 'icon.png') : path.join(__dirname, '..', 'build', 'icon.png')
}

function refreshDesktopStatus(forceWindow = false) {
  try {
    const status = currentDesktopStatus()
    desktopIcons.update(status, tray, mainWindow, forceWindow)
    refreshTrayMenu(status)
    sessionChanged()
  } catch (error) {
    logger.warn(`Could not update desktop status: ${error.message}`)
  }
}

let sessionSentToWindow = null

/**
 * Pushes a session the main process replaced on its own (a lost session being
 * restarted, a relay failover, a restart giving up) to the window. The window
 * polls only while connected, so without this it stayed on "Starting…" after
 * a restart had already reconnected.
 */
function sessionChanged() {
  if (!state || state.session === sessionSentToWindow) return
  sessionSentToWindow = state.session
  if (mainWindow && !mainWindow.isDestroyed())
    mainWindow.webContents.send('session:changed', structuredClone(state.session))
}

function showMainWindow() {
  if (!mainWindow || mainWindow.isDestroyed()) {
    createWindow()
    return
  }
  if (mainWindow.isMinimized()) mainWindow.restore()
  mainWindow.show()
  mainWindow.focus()
}

let trayMenuKey = null

function trayVpnItem() {
  const status = vpnFeature?.controller.snapshot().status ?? 'idle'
  const on = state?.vpn.wantConnected && status !== 'idle'
  return {
    label: on ? 'Disconnect VPN' : 'Connect VPN',
    enabled: Boolean(state && selectedVpnNode(state.vpn)),
    click: () => {
      void vpnFeature.setWanted(!on).catch((error) => logger.warn(`VPN tray action failed: ${error.message}`))
    },
  }
}

function refreshTrayMenu(status = currentDesktopStatus()) {
  if (!tray || tray.isDestroyed()) return
  const vpnItem = trayVpnItem()
  const menuKey = JSON.stringify([vpnItem.label, vpnItem.enabled, status.tooltip])
  if (menuKey === trayMenuKey) return
  tray.setContextMenu(
    Menu.buildFromTemplate([
      { label: 'Open GamePath', click: showMainWindow },
      { type: 'separator' },
      { label: status.gameLabel, enabled: false },
      { label: status.vpnLabel, enabled: false },
      { type: 'separator' },
      vpnItem,
      { type: 'separator' },
      {
        label: 'Quit GamePath',
        click: () => {
          isQuitting = true
          app.quit()
        },
      },
    ]),
  )
  trayMenuKey = menuKey
}

function createTray() {
  if (tray) return
  tray = new Tray(desktopIcons.iconPath(currentDesktopStatus().key))
  refreshDesktopStatus()
  tray.on('click', showMainWindow)
}

/** Pushes VPN changes to the window, which has no timer of its own for them. */
function vpnChanged() {
  refreshDesktopStatus()
  if (mainWindow && !mainWindow.isDestroyed()) mainWindow.webContents.send('vpn:changed', vpnFeature.publicVpn())
}

/** Started by the Run entry at sign-in: the first window waits in the tray. */
let startInBackground = launchedAtLogin(process.argv)

function createWindow() {
  const icon = appIconPath()
  const window = new BrowserWindow({
    show: !startInBackground,
    width: 1360,
    height: 860,
    minWidth: 1050,
    minHeight: 700,
    backgroundColor: '#080b12',
    icon,
    title: 'GamePath',
    titleBarStyle: 'hidden',
    titleBarOverlay: { color: '#080b12', symbolColor: '#8b95a9', height: 42 },
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      // Throttled on purpose: a fullscreen game hides this window, and a hidden
      // window that keeps animating and re-rendering takes CPU from the game.
      // Nothing that matters runs here: session leases, usage and the VPN are
      // all driven from main-process timers, and the window catches up on its
      // next refresh when it is shown again.
      backgroundThrottling: true,
    },
  })
  mainWindow = window
  refreshDesktopStatus(true)
  // Windows recreates the taskbar button when a hidden window is shown again.
  for (const event of ['ready-to-show', 'show', 'restore']) {
    window.on(event, () => refreshDesktopStatus(true))
  }
  startInBackground = false

  window.on('close', async (event) => {
    if (isQuitting) return
    event.preventDefault()
    if (closePromptOpen) return
    closePromptOpen = true
    try {
      const { response } = await dialog.showMessageBox(window, {
        type: 'question',
        title: 'Close GamePath',
        message: 'Keep GamePath running in the notification area?',
        detail:
          'Minimizing keeps your active session and network monitoring running. Use the GamePath tray icon to reopen or quit the app.',
        buttons: ['Minimize to tray', 'Quit GamePath'],
        defaultId: 0,
        cancelId: 0,
        noLink: true,
      })
      if (response === 1) {
        isQuitting = true
        app.quit()
      } else if (!window.isDestroyed()) {
        window.hide()
      }
    } finally {
      closePromptOpen = false
    }
  })

  window.on('closed', () => {
    if (mainWindow === window) mainWindow = null
  })

  window.webContents.setWindowOpenHandler(({ url }) => {
    if (url === 'https://github.com/primemb/gamepath') {
      void shell.openExternal(url).catch((error) => logger.warn(`Could not open project link: ${error.message}`))
    }
    return { action: 'deny' }
  })

  if (app.isPackaged) {
    window.loadFile(path.join(__dirname, '..', 'dist', 'index.html'))
  } else {
    window.loadURL('http://127.0.0.1:5173')
  }
}

// One client per user. A second copy would drive the same sessions as the first,
// which is what opening GamePath while it already ran from sign-in used to do.
const singleInstance = app.requestSingleInstanceLock()
if (!singleInstance) app.quit()
else app.on('second-instance', () => showMainWindow())

app.whenReady().then(async () => {
  if (!singleInstance) return
  logger.init()
  logger.info(
    `gamepath-client ${app.getVersion()} starting on ${process.platform}` +
      (startInBackground ? ' at sign-in, in the background' : ''),
  )
  app.on('will-quit', () => {
    logger.info('client shutting down')
    logger.flush()
  })
  loadState()
  refreshStartWithWindows(app).catch((error) => logger.warn(`start with Windows could not be read: ${error.message}`))
  try {
    fs.mkdirSync(app.getPath('userData'), { recursive: true })
    usageStore = new UsageStore(app.getPath('userData'))
    usageFlushTimer = setInterval(() => {
      try {
        usageStore.flush()
      } catch (error) {
        usageError = error.message
        logger.warn(`usage storage failed: ${error.message}`)
      }
    }, 15000)
    usageFlushTimer.unref?.()
  } catch (error) {
    usageError = error.message
    logger.warn(`usage storage unavailable: ${error.message}`)
  }
  const projectRoot = app.isPackaged ? process.resourcesPath : path.join(__dirname, '..')
  engineBridge = new EngineBridge(projectRoot, app.isPackaged)
  serviceBridge = new ServiceBridge()
  await engineBridge.start()
  await refreshLanAddresses()
  // Cable unplugged, Wi-Fi changed: the address to show changes with it.
  setInterval(refreshLanAddresses, 15000).unref?.()
  await serviceBridge.inspect()
  registerIpc()
  vpnFeature = createVpnFeature({
    ipcMain,
    dialog,
    getState: () => state,
    saveState,
    publicState,
    encrypt: encryptConfig,
    decrypt: (stored) => safeStorage.decryptString(Buffer.from(stored, 'base64')),
    service: {
      ready: () => serviceBridge?.status.status === 'ready',
      request: (command, payload, timeout) => serviceBridge.request(command, payload, timeout),
    },
    engine: {
      ready: () => engineBridge?.status.status === 'ready',
      request: (command, payload, timeout) => engineBridge.request(command, payload, timeout),
    },
    logger,
    usage: usageStore?.session('vpn-') ?? null,
    onChange: vpnChanged,
    // Chromium's stack, so a system proxy the user relies on is honoured.
    directLists: new DirectListStore({
      directory: path.join(app.getPath('userData'), 'direct-lists'),
      fetch: (url, init) => net.fetch(url, init),
      logger,
    }),
  })
  vpnFeature.register()
  createWindow()
  createTray()
  // Sleep drops every tunnel; the VPN retries at once rather than on backoff.
  powerMonitor.on('resume', () => {
    logger.info('system resumed from sleep')
    void vpnFeature.onPowerResume()
  })
  void vpnFeature.resume()
  app.on('activate', () => {
    showMainWindow()
  })
})

/**
 * The service lease would tear a session down 30 s after the client is gone,
 * but until then selected traffic keeps flowing through a tunnel nobody is
 * watching. Quitting stops it now; the cap keeps a hung service from holding
 * the quit, and the lease stays the safety net.
 */
const QUIT_STOP_TIMEOUT_MS = 3000
let quitSessionsStopped = false

function stopSessionsForQuit() {
  const stopVpn = vpnFeature?.shutdown() ?? Promise.resolve()
  const stopGame = sessionExclusive(async () => {
    if (state.session.status !== 'connected' && state.session.status !== 'starting') return
    logger.info('stopping the session because the app is quitting')
    relayFailover.end()
    await stopRunningSession()
    state.session = { status: 'idle' }
    saveState()
  })
  const timeout = new Promise((resolve) => setTimeout(resolve, QUIT_STOP_TIMEOUT_MS))
  return Promise.race([Promise.all([stopGame, stopVpn]), timeout]).catch((error) => {
    logger.warn(`session stop at quit failed: ${error.message}`)
  })
}

app.on('before-quit', (event) => {
  isQuitting = true
  if (!quitSessionsStopped && state) {
    quitSessionsStopped = true
    event.preventDefault()
    void stopSessionsForQuit().finally(() => app.quit())
    return
  }
  if (usageFlushTimer) clearInterval(usageFlushTimer)
  try {
    usageStore?.close()
  } catch (error) {
    logger.warn(`usage storage close failed: ${error.message}`)
  }
  engineBridge?.stop()
  tray?.destroy()
  tray = null
})
