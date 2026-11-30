const assert = require('node:assert/strict')
const test = require('node:test')
const { SessionRecovery, RECOVERY_WINDOW_MS, RECOVERY_DELAYS_MS } = require('./session-recovery.cjs')

test('the first restart is immediate and later ones back off', () => {
  const recovery = new SessionRecovery(() => 0)
  assert.deepEqual(
    RECOVERY_DELAYS_MS.map(() => recovery.nextDelay()),
    RECOVERY_DELAYS_MS,
  )
  assert.equal(RECOVERY_DELAYS_MS[0], 0)
})

test('a session that keeps being lost is left stopped', () => {
  const recovery = new SessionRecovery(() => 0)
  for (const _ of RECOVERY_DELAYS_MS) recovery.nextDelay()
  assert.equal(recovery.nextDelay(), null)
})

test('losses older than the window no longer count', () => {
  const clock = { now: 0 }
  const recovery = new SessionRecovery(() => clock.now)
  for (const _ of RECOVERY_DELAYS_MS) recovery.nextDelay()
  clock.now += RECOVERY_WINDOW_MS
  assert.equal(recovery.nextDelay(), 0)
})

test('a session the user starts again gets a fresh budget', () => {
  const recovery = new SessionRecovery(() => 0)
  for (const _ of RECOVERY_DELAYS_MS) recovery.nextDelay()
  recovery.reset()
  assert.equal(recovery.nextDelay(), 0)
})
