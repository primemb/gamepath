'use strict'

/** How far back restarts count against the budget. */
const RECOVERY_WINDOW_MS = 10 * 60_000

/**
 * Delays before each restart inside the window. The first is immediate: a
 * game rides out a few seconds of silence, and every second more is a second
 * closer to its own disconnect. The budget ends there, so an engine that dies
 * on every start leaves the session stopped and the error shown.
 */
const RECOVERY_DELAYS_MS = [0, 2000, 5000]

/**
 * Decides whether a game session the client lost is started again.
 *
 * Observed live: the engine crashed mid-match, the session was given up as
 * lost, and nothing brought it back, so Overwatch disconnected even though
 * every node and the relay were healthy.
 */
class SessionRecovery {
  constructor(now = () => Date.now()) {
    this.now = now
    this.restarts = []
  }

  /** Milliseconds to wait before restarting, or null when the budget is spent. */
  nextDelay() {
    const now = this.now()
    this.restarts = this.restarts.filter((at) => now - at < RECOVERY_WINDOW_MS)
    const delay = RECOVERY_DELAYS_MS[this.restarts.length]
    if (delay === undefined) return null
    this.restarts.push(now)
    return delay
  }

  /** The user started or stopped a session, so earlier losses no longer count. */
  reset() {
    this.restarts = []
  }
}

module.exports = { SessionRecovery, RECOVERY_WINDOW_MS, RECOVERY_DELAYS_MS }
