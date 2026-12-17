const assert = require('node:assert/strict')
const test = require('node:test')
const { createVpnFeature } = require('./vpn-ipc.cjs')
const { defaultVpn } = require('./vpn-state.cjs')

/** Lists as if already downloaded; `downloads` records what was fetched. */
function listStore(lists = {}) {
  const downloads = []
  const present = new Set(Object.keys(lists))
  return {
    downloads,
    describe: () => [],
    has: (id) => present.has(id),
    isStale: () => false,
    entries: (id) => lists[id] ?? [],
    download: async (id) => {
      downloads.push(id)
      present.add(id)
      lists[id] ??= id === 'ir-ip' ? ['2.144.0.0/14'] : ['*.ir']
    },
  }
}

function harness({
  service: script = {},
  game = { status: 'idle' },
  gameMode = 'split',
  saved = {},
  lists = listStore(),
} = {}) {
  const handlers = new Map()
  const state = {
    session: game,
    trafficMode: gameMode,
    rules: [{ id: 'g', kind: 'application', value: 'C:\\Games\\game.exe', enabled: true, groupId: null }],
    ruleGroups: [],
    vpn: defaultVpn(),
    ...saved,
  }
  const calls = []
  const service = {
    ready: () => true,
    request: async (command, payload) => {
      calls.push({ command, payload })
      const answer = script[command]
      if (answer instanceof Error) throw answer
      return answer ?? { paths: { paths: [] }, capture: { dnsServers: ['8.8.8.8', '8.8.4.4'] } }
    },
  }
  const quiet = { info() {}, warn() {}, error() {}, debug() {} }
  let saves = 0
  const feature = createVpnFeature({
    ipcMain: { handle: (channel, handler) => handlers.set(channel, handler) },
    dialog: {},
    getState: () => state,
    saveState: () => (saves += 1),
    publicState: () => ({ vpn: feature.publicVpn() }),
    encrypt: (secret) => `sealed:${secret}`,
    decrypt: (stored) => stored.replace(/^sealed:/, ''),
    service,
    engine: {
      ready: () => true,
      request: async (command, payload) => {
        calls.push({ command, payload })
        return { reachable: true, proxy: `${payload.host}:${payload.port}`, setupLatencyMs: 12, latencyMs: 40 }
      },
    },
    logger: { ...quiet, scope: () => quiet },
    usage: null,
    onChange: () => {},
    directLists: lists,
  })
  feature.register()
  // Electron turns a handler that throws into a rejected invoke, so this does too.
  const invoke = async (channel, ...args) => handlers.get(channel)({}, ...args)
  return { feature, state, calls, invoke, lists, saves: () => saves }
}

const socks5 = { address: 'proxy.example:1080', label: 'Proxy' }
const l2tp = { server: 'office.example', preSharedKey: 'psk', username: 'me', password: 'pw' }

test('a node is stored sealed and never appears in what the window sees', async () => {
  const { state, invoke } = harness()
  const result = await invoke('vpn:add-socks5', { ...socks5, username: 'user', password: 'secret' })
  assert.equal(result.vpn.node.kind, 'socks5')
  assert.match(state.encryptedVpnConfigs[result.vpn.node.id], /^sealed:/)
  assert.doesNotMatch(JSON.stringify(result), /secret/)
})

test('connecting sends the node, rules and settings to the vpn slot', async () => {
  const { state, invoke, calls } = harness()
  await invoke('vpn:add-socks5', socks5)
  await invoke('vpn:add-rule', { kind: 'application', value: 'C:\\Apps\\chat.exe' })
  await invoke('vpn:set-kill-switch', true)
  const result = await invoke('vpn:connect')
  const start = calls.find((call) => call.command === 'start-session').payload
  assert.equal(start.slot, 'vpn')
  assert.equal(start.mode, 'direct')
  assert.equal(start.killSwitch, true)
  assert.deepEqual(start.rules, [{ kind: 'application', value: 'C:\\Apps\\chat.exe', node: 0 }])
  assert.equal(start.nodes[0].kind, 'socks5')
  // Its own proxy's name is never answered through the tunnel it carries.
  assert.ok(start.ownHostnames.includes('proxy.example'))
  assert.equal(state.vpn.wantConnected, true)
  assert.equal(result.vpn.session.status, 'connected')
  // Optimistic DNS is on unless the shared setting turns it off.
  assert.equal(start.dnsCache, true)
  assert.equal(start.automaticIcmp, true)
})

test('the VPN uses the saved ICMP preference and picks up changes without a restart', async () => {
  const { feature, invoke, state, calls } = harness({ saved: { automaticIcmp: false } })
  await invoke('vpn:add-socks5', socks5)
  await invoke('vpn:add-rule', { kind: 'application', value: 'C:\\Apps\\chat.exe' })
  await invoke('vpn:connect')
  assert.equal(calls.find((call) => call.command === 'start-session').payload.automaticIcmp, false)
  const before = calls.length
  for (const enabled of [true, false]) {
    state.automaticIcmp = enabled
    await feature.controller.poll()
    assert.deepEqual(calls.at(-1), { command: 'session-status', payload: { slot: 'vpn', automaticIcmp: enabled } })
  }
  assert.equal(calls.length, before + 2)
  await feature.controller.shutdown()
})

test('the VPN follows the shared optimistic DNS setting', async () => {
  const { state, invoke, calls } = harness()
  state.optimisticDns = false
  await invoke('vpn:add-socks5', socks5)
  await invoke('vpn:add-rule', { kind: 'application', value: 'C:\\Apps\\chat.exe' })
  await invoke('vpn:connect')
  assert.equal(calls.find((call) => call.command === 'start-session').payload.dnsCache, false)
})

test('a split VPN with nothing selected says what to do instead of connecting', async () => {
  const { invoke, calls, state } = harness()
  await invoke('vpn:add-socks5', socks5)
  const result = await invoke('vpn:connect')
  assert.equal(result.vpn.session.status, 'error')
  assert.match(result.vpn.session.message, /Add at least one app or website/)
  assert.equal(calls.length, 0)
  // Retrying at the next launch would only fail the same way.
  assert.equal(state.vpn.wantConnected, false)
})

test('an L2TP split VPN refuses an application rule when it is added', async () => {
  const { invoke } = harness()
  await invoke('vpn:add-l2tp', l2tp)
  await assert.rejects(
    invoke('vpn:add-rule', { kind: 'application', value: 'C:\\a.exe' }),
    /cannot select applications/,
  )
  const result = await invoke('vpn:add-rule', { kind: 'hostname', value: 'intranet.example' })
  assert.equal(result.vpn.rules.length, 1)
  assert.equal(result.vpn.canSelectApps, false)
})

test('a rule the running session rejects is not kept', async () => {
  const { invoke, state } = harness({ service: { 'update-session-rules': new Error('invalid target') } })
  await invoke('vpn:add-socks5', socks5)
  await invoke('vpn:add-rule', { kind: 'hostname', value: 'news.example' })
  await invoke('vpn:connect')
  await assert.rejects(invoke('vpn:add-rule', { kind: 'hostname', value: 'bad.example' }), /invalid target/)
  assert.deepEqual(
    state.vpn.rules.map((rule) => rule.value),
    ['news.example'],
  )
})

test('a VPN rule the game also selects is flagged for the window', async () => {
  const { invoke } = harness()
  await invoke('vpn:add-socks5', socks5)
  const result = await invoke('vpn:add-rule', { kind: 'application', value: 'c:\\games\\GAME.exe' })
  assert.deepEqual(result.vpn.conflicts, [result.vpn.rules[0].id])
})

test('the game about to take all traffic pauses the VPN before it starts', async () => {
  const { feature, state, invoke } = harness()
  await invoke('vpn:add-socks5', socks5)
  await invoke('vpn:add-rule', { kind: 'hostname', value: 'news.example' })
  await invoke('vpn:connect')
  state.trafficMode = 'all'
  await feature.beforeGameStart()
  assert.equal(feature.publicVpn().session.status, 'paused')
  // The game failed to start: the VPN comes straight back.
  state.session = { status: 'error' }
  await feature.gameChanged()
  assert.equal(feature.publicVpn().session.status, 'connected')
})

test('a running split game is judged by its own mode, not a setting saved since', async () => {
  const { feature, invoke } = harness({
    game: { status: 'connected', capture: { trafficMode: 'split' } },
    gameMode: 'all',
  })
  await invoke('vpn:add-socks5', socks5)
  await invoke('vpn:add-rule', { kind: 'hostname', value: 'news.example' })
  await invoke('vpn:connect')
  await feature.gameChanged()
  assert.equal(feature.publicVpn().session.status, 'connected')
})

test('removing the node turns the VPN off and forgets its secret', async () => {
  const { state, invoke } = harness()
  await invoke('vpn:add-socks5', socks5)
  await invoke('vpn:add-rule', { kind: 'hostname', value: 'news.example' })
  await invoke('vpn:connect')
  await invoke('vpn:remove-node')
  assert.deepEqual(state.vpn.nodes, [])
  assert.equal(state.vpn.selectedNodeId, null)
  assert.deepEqual(state.encryptedVpnConfigs, {})
  assert.equal(state.vpn.wantConnected, false)
})

test('adding and removing an unused node keeps the running VPN untouched', async () => {
  const { feature, invoke, calls, state } = harness()
  const first = (await invoke('vpn:add-socks5', socks5)).vpn.node
  await invoke('vpn:add-rule', { kind: 'hostname', value: 'news.example' })
  await invoke('vpn:connect')
  const sessionId = feature.publicVpn().session.sessionId
  const before = calls.length
  const added = await invoke('vpn:add-socks5', {
    address: 'second.example:1081',
    username: 'other',
    password: 'second-secret',
  })
  const other = added.vpn.nodes.find((node) => node.id !== first.id)
  assert.equal(added.vpn.nodes.length, 2)
  assert.equal(added.vpn.node.id, first.id)
  assert.equal(added.vpn.session.sessionId, sessionId)
  assert.equal(calls.length, before)
  assert.doesNotMatch(JSON.stringify(added), /second-secret/)
  await invoke('vpn:test-socks5', undefined, other.id)
  assert.equal(calls.at(-1).payload.host, 'second.example')
  assert.equal(calls.at(-1).payload.username, 'other')
  const afterTest = calls.length
  const removed = await invoke('vpn:remove-node', other.id)
  assert.equal(removed.vpn.node.id, first.id)
  assert.equal(removed.vpn.session.sessionId, sessionId)
  assert.equal(calls.length, afterTest)
  assert.equal(state.encryptedVpnConfigs[other.id], undefined)
  assert.ok(state.encryptedVpnConfigs[first.id])
})

test('switching saved nodes stops the old path before starting only the selected path', async () => {
  const { invoke, calls, feature } = harness()
  const first = (await invoke('vpn:add-socks5', socks5)).vpn.node
  const second = (
    await invoke('vpn:add-socks5', { address: 'second.example:1081', username: 'second', password: 'pw' })
  ).vpn.nodes.find((node) => node.id !== first.id)
  await invoke('vpn:add-rule', { kind: 'hostname', value: 'news.example' })
  await invoke('vpn:connect')
  const before = calls.length
  const selected = await invoke('vpn:select-node', second.id)
  assert.deepEqual(
    calls.slice(before).map((call) => call.command),
    ['stop-session', 'validate-runtime', 'start-session'],
  )
  const start = calls.at(-1).payload
  assert.equal(start.slot, 'vpn')
  assert.equal(start.nodes.length, 1)
  assert.equal(start.nodes[0].host, 'second.example')
  assert.equal(start.nodes[0].username, 'second')
  assert.equal(selected.vpn.session.node.id, second.id)
  assert.equal(selected.vpn.session.status, 'connected')
  assert.equal(selected.vpn.nodes.filter((node) => node.enabled).length, 1)
  const after = calls.length
  await invoke('vpn:select-node', second.id)
  assert.equal(calls.length, after)
  await invoke('vpn:disconnect')
  const off = calls.length
  await invoke('vpn:select-node', first.id)
  assert.equal(calls.length, off)
  assert.equal(feature.publicVpn().session.status, 'idle')
})

test('an incompatible selection does not disturb the current node or connection', async () => {
  const { invoke, calls } = harness()
  const first = (await invoke('vpn:add-socks5', socks5)).vpn.node
  const saved = await invoke('vpn:add-l2tp', l2tp)
  const second = saved.vpn.nodes.find((node) => node.id !== first.id)
  await invoke('vpn:add-rule', { kind: 'application', value: 'C:\\Apps\\chat.exe' })
  const connected = await invoke('vpn:connect')
  const before = calls.length
  await assert.rejects(invoke('vpn:select-node', second.id), /cannot select applications/)
  await assert.rejects(invoke('vpn:select-node', 'missing'), /no longer exists/)
  const current = await invoke('vpn:status')
  assert.equal(current.vpn.node.id, first.id)
  assert.equal(current.vpn.session.sessionId, connected.vpn.session.sessionId)
  assert.equal(calls.length, before)
})

test('removing the selected node stops the VPN and keeps the remaining node and secret', async () => {
  const { state, invoke, calls } = harness()
  const first = (await invoke('vpn:add-socks5', socks5)).vpn.node
  const second = (await invoke('vpn:add-socks5', { address: 'second.example:1081' })).vpn.nodes.find(
    (node) => node.id !== first.id,
  )
  await invoke('vpn:add-rule', { kind: 'hostname', value: 'news.example' })
  await invoke('vpn:connect')
  const before = calls.length
  const removed = await invoke('vpn:remove-node', first.id)
  assert.equal(calls.length, before + 1)
  assert.equal(calls.at(-1).command, 'stop-session')
  assert.equal(removed.vpn.node.id, second.id)
  assert.equal(removed.vpn.session.status, 'idle')
  assert.equal(removed.vpn.wantConnected, false)
  assert.equal(state.encryptedVpnConfigs[first.id], undefined)
  assert.ok(state.encryptedVpnConfigs[second.id])
})

test('a SOCKS5 proxy is tested through the engine, not the relay', async () => {
  const { invoke, calls } = harness()
  const fresh = await invoke('vpn:test-socks5', { address: 'proxy.example:1080', username: 'u', password: 'p' })
  assert.equal(fresh.reachable, true)
  assert.deepEqual(calls.at(-1), {
    command: 'probe-socks5-proxy',
    payload: { host: 'proxy.example', port: 1080, username: 'u', password: 'p' },
  })
  // A saved node is tested with its stored login.
  await invoke('vpn:add-socks5', { address: 'saved.example:1080', username: 'saved', password: 'secret' })
  await invoke('vpn:test-socks5')
  assert.equal(calls.at(-1).payload.username, 'saved')
})

test('a restored legacy VPN reconnects with its original encrypted configuration', async () => {
  const saved = {
    vpn: {
      node: { id: 'legacy', name: 'Legacy proxy', kind: 'socks5', host: 'legacy.example', port: 1080 },
      rules: [{ id: 'target', kind: 'hostname', value: 'news.example', enabled: true }],
      wantConnected: true,
    },
    encryptedVpnConfig: 'sealed:{"username":"original","password":"secret"}',
  }
  const { feature, calls } = harness({ saved })
  await feature.resume()
  assert.equal(feature.publicVpn().selectedNodeId, 'legacy')
  assert.equal(feature.publicVpn().session.status, 'connected')
  assert.equal(calls.at(-1).payload.nodes[0].host, 'legacy.example')
  assert.equal(calls.at(-1).payload.nodes[0].username, 'original')
  assert.doesNotMatch(JSON.stringify(feature.publicVpn()), /secret/)
})

test('rapid selections are serialized and each start carries exactly one node', async () => {
  const { invoke, calls } = harness()
  const first = (await invoke('vpn:add-socks5', socks5)).vpn.node
  const second = (await invoke('vpn:add-socks5', { address: 'second.example:1081' })).vpn.nodes.find(
    (node) => node.id !== first.id,
  )
  await invoke('vpn:add-rule', { kind: 'hostname', value: 'news.example' })
  await invoke('vpn:connect')
  await Promise.all([invoke('vpn:select-node', second.id), invoke('vpn:select-node', first.id)])
  const starts = calls.filter((call) => call.command === 'start-session')
  assert.deepEqual(
    starts.map((call) => call.payload.nodes.map((node) => node.host)),
    [['proxy.example'], ['second.example'], ['proxy.example']],
  )
  const result = await invoke('vpn:status')
  assert.equal(result.vpn.node.id, first.id)
  assert.equal(result.vpn.session.node.id, first.id)
})

test('switching while paused keeps the VPN out of the games way and resumes the new node', async () => {
  const { invoke, calls, state, feature } = harness({ game: { status: 'connected' }, gameMode: 'all' })
  const first = (await invoke('vpn:add-socks5', socks5)).vpn.node
  const second = (await invoke('vpn:add-socks5', { address: 'second.example:1081' })).vpn.nodes.find(
    (node) => node.id !== first.id,
  )
  await invoke('vpn:add-rule', { kind: 'hostname', value: 'news.example' })
  await invoke('vpn:connect')
  const result = await invoke('vpn:select-node', second.id)
  assert.equal(result.vpn.session.status, 'paused')
  assert.equal(result.vpn.wantConnected, true)
  assert.equal(calls.length, 0)
  state.session = { status: 'idle' }
  await feature.gameChanged()
  assert.equal(calls.at(-1).payload.nodes[0].host, 'second.example')
  assert.ok(calls.every((call) => call.payload.slot === 'vpn'))
})

test('turning direct sites on downloads the Iran lists and sends them with the next start', async () => {
  const { invoke, calls, lists } = harness()
  await invoke('vpn:add-socks5', socks5)
  await invoke('vpn:set-traffic-mode', 'all')
  const result = await invoke('vpn:set-direct-enabled', true)
  assert.deepEqual(lists.downloads, ['ir-ip', 'ir-sites'])
  assert.deepEqual(result.vpn.direct.lists, ['ir-ip', 'ir-sites'])
  await invoke('vpn:add-direct-entry', 'https://www.digikala.com/cart')
  await invoke('vpn:connect')
  const start = calls.find((call) => call.command === 'start-session').payload
  assert.deepEqual(start.direct, { networks: ['2.144.0.0/14'], domains: ['*.ir', '*.digikala.com'] })
})

test('a direct list edit reaches the running VPN live, and a rejected one is not kept', async () => {
  const script = {}
  const { invoke, calls, state } = harness({ service: script })
  await invoke('vpn:add-socks5', socks5)
  await invoke('vpn:set-traffic-mode', 'all')
  await invoke('vpn:connect')
  await invoke('vpn:set-direct-enabled', true)
  const live = calls.filter((call) => call.command === 'update-session-direct')
  assert.equal(live.length, 1)
  assert.equal(live[0].payload.slot, 'vpn')
  assert.deepEqual(live[0].payload.direct.networks, ['2.144.0.0/14'])
  // Never by reconnecting.
  assert.equal(calls.filter((call) => call.command === 'start-session').length, 1)
  script['update-session-direct'] = new Error('engine refused')
  await assert.rejects(invoke('vpn:add-direct-entry', 'aparat.com'), /engine refused/)
  assert.deepEqual(state.vpn.direct.entries, [])
  await assert.rejects(invoke('vpn:add-direct-entry', 'not a site'), /Enter a website/)
})

test('the same direct site cannot be added twice', async () => {
  const { invoke } = harness()
  await invoke('vpn:add-socks5', socks5)
  await invoke('vpn:add-direct-entry', 'digikala.com')
  await assert.rejects(invoke('vpn:add-direct-entry', 'https://digikala.com/'), /already on the direct list/)
})

test('an L2TP VPN is told it cannot leave sites out, and sends no direct list', async () => {
  const { invoke, calls } = harness()
  await invoke('vpn:add-l2tp', l2tp)
  await invoke('vpn:set-traffic-mode', 'all')
  const result = await invoke('vpn:set-direct-enabled', true)
  assert.match(result.vpn.direct.limitation, /routed by Windows/)
  await invoke('vpn:connect')
  assert.equal(calls.find((call) => call.command === 'start-session').payload.direct, null)
})

/** A default SOCKS5 node, a second one, and the second's id. */
async function twoProxies(invoke) {
  const first = (await invoke('vpn:add-socks5', socks5)).vpn.node
  const saved = await invoke('vpn:add-socks5', { address: 'second.example:1081', label: 'Second' })
  return { first, second: saved.vpn.nodes.find((node) => node.id !== first.id) }
}

test('each target goes through its own node, and the default node carries the rest', async () => {
  const { invoke, calls } = harness()
  const { first, second } = await twoProxies(invoke)
  await invoke('vpn:add-rule', { kind: 'application', value: 'C:\\Apps\\chat.exe', nodeId: second.id })
  await invoke('vpn:add-rule', { kind: 'hostname', value: 'news.example' })
  const result = await invoke('vpn:connect')
  const start = calls.find((call) => call.command === 'start-session').payload
  assert.deepEqual(
    start.nodes.map((node) => node.host),
    ['proxy.example', 'second.example'],
  )
  assert.deepEqual(
    start.rules.map((rule) => [rule.value, rule.node]),
    [
      ['C:\\Apps\\chat.exe', 1],
      ['news.example', 0],
    ],
  )
  assert.deepEqual(result.vpn.session.nodeIds, [first.id, second.id])
  assert.match(result.vpn.session.message, /Proxy, Second/)
})

test('moving a target between running nodes is live; bringing in another node reconnects', async () => {
  const { invoke, calls } = harness({ service: { 'update-session-rules': { targetCount: 2 } } })
  const { second } = await twoProxies(invoke)
  const chat = (await invoke('vpn:add-rule', { kind: 'application', value: 'C:\\Apps\\chat.exe' })).vpn.rules[0]
  await invoke('vpn:add-rule', { kind: 'hostname', value: 'news.example', nodeId: second.id })
  await invoke('vpn:connect')

  let before = calls.length
  await invoke('vpn:set-rule-node', chat.id, second.id)
  assert.deepEqual(
    calls.slice(before).map((call) => call.command),
    ['update-session-rules'],
  )
  assert.equal(calls.at(-1).payload.rules[0].node, 1)

  // The second node keeps carrying chat, so the first move is live; moving
  // chat off it too takes the node out of the session, which reconnects.
  before = calls.length
  const news = (await invoke('vpn:status')).vpn.rules[1]
  await invoke('vpn:set-rule-node', news.id, null)
  await invoke('vpn:set-rule-node', chat.id, null)
  assert.deepEqual(
    calls.slice(before).map((call) => call.command),
    ['update-session-rules', 'stop-session', 'validate-runtime', 'start-session'],
  )
  assert.equal(calls.at(-1).payload.nodes.length, 1)
})

test('an L2TP node cannot share the VPN with another node', async () => {
  const { invoke, state } = harness()
  await invoke('vpn:add-socks5', socks5)
  const office = (await invoke('vpn:add-l2tp', l2tp)).vpn.nodes.find((node) => node.kind === 'l2tp')
  await assert.rejects(
    invoke('vpn:add-rule', { kind: 'hostname', value: 'intranet.example', nodeId: office.id }),
    /cannot share the VPN/,
  )
  assert.deepEqual(state.vpn.rules, [])
  const rule = (await invoke('vpn:add-rule', { kind: 'hostname', value: 'intranet.example' })).vpn.rules[0]
  await assert.rejects(invoke('vpn:set-rule-node', rule.id, office.id), /cannot share the VPN/)
  assert.equal(state.vpn.rules[0].nodeId, null)
})

test('removing a node in use moves its targets to the default node and reconnects', async () => {
  const { invoke, calls, state } = harness()
  const { second } = await twoProxies(invoke)
  await invoke('vpn:add-rule', { kind: 'hostname', value: 'news.example', nodeId: second.id })
  await invoke('vpn:connect')
  const before = calls.length
  const result = await invoke('vpn:remove-node', second.id)
  assert.deepEqual(
    calls.slice(before).map((call) => call.command),
    ['stop-session', 'validate-runtime', 'start-session'],
  )
  assert.equal(state.vpn.rules[0].nodeId, null)
  assert.equal(calls.at(-1).payload.nodes.length, 1)
  assert.equal(result.vpn.session.status, 'connected')
})

test('a target already in the list is not added twice', async () => {
  const { invoke } = harness()
  await invoke('vpn:add-socks5', socks5)
  await invoke('vpn:add-rule', { kind: 'hostname', value: 'news.example' })
  await assert.rejects(invoke('vpn:add-rule', { kind: 'hostname', value: 'NEWS.example' }), /already in the list/)
})
