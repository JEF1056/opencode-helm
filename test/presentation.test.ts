import test from "node:test"
import assert from "node:assert/strict"
import {
  getContextualActions,
  getPillLabel,
  getPillTone,
  isHardStopped,
  shouldNotifyTransition,
  summarizeStatus,
} from "../src/presentation.js"
import type { SessionGuardState } from "../src/rpc.js"

function makeState(overrides: Partial<SessionGuardState> = {}): SessionGuardState {
  return {
    sessionID: "s1",
    hasActivity: true,
    goal: "Fix auth bug",
    focus: "Debugging",
    steps: [],
    plan: { milestones: [], check: null, updatedAt: null },
    reached: [],
    disproven: [],
    attemptsSinceProgress: 0,
    totalAttempts: 0,
    checkpointAttempts: 8,
    alertAttempts: 16,
    stopAttempts: 24,
    lastCheck: null,
    gatedTargets: [],
    compactionCount: 0,
    baselineDelta: null,
    evolution: [],
    ...overrides,
  }
}

test("presentation: optional fields default safely and healthy state stays success", () => {
  const s = makeState()
  assert.equal(isHardStopped(s), false)
  assert.equal(getPillTone(s), "success")
})

test("presentation: hard stop with empty gatedTargets shows Stopped · awaiting reply, danger tone, and transition alert", () => {
  const prev = makeState({ gateCount: 3, maxGates: 4, gatedTargets: [] })
  const next = makeState({ gateCount: 4, maxGates: 4, gatedTargets: [] })
  assert.equal(isHardStopped(next), true)
  assert.equal(getPillTone(next), "danger")
  assert.equal(getPillLabel(next), "Stopped · awaiting reply")
  const sum = summarizeStatus(next)
  assert.equal(sum.badge, "Hard stop")
  assert.equal(sum.headline, "Stopped · awaiting reply")
  const actions = getContextualActions(next)
  assert.ok(actions.some((a) => a.id === "escalation-handoff"))
  const alert = shouldNotifyTransition(prev, next)
  assert.equal(alert?.title, "Stopped · awaiting reply")
})

test("presentation: cleanRoomRequired, activeCriticCount, and lastCriticVerdict render danger/active states", () => {
  const activeCritic = makeState({ activeCriticCount: 1, gatedTargets: ["/repo/a.ts"] })
  assert.equal(getPillLabel(activeCritic), "Critic reviewing…")
  assert.equal(summarizeStatus(activeCritic).badge, "Critic active")

  const cleanRoom = makeState({
    gateCount: 2,
    maxGates: 4,
    cleanRoomRequired: true,
    cleanRoomVerifiedSinceArm: false,
    gatedTargets: ["/repo/a.ts"],
  })
  assert.equal(getPillTone(cleanRoom), "danger")
  assert.equal(getPillLabel(cleanRoom), "Clean-Room · a.ts")
  assert.equal(summarizeStatus(cleanRoom).badge, "Clean-Room")

  const refuted = makeState({
    gatedTargets: ["/repo/a.ts"],
    lastCriticVerdict: "REFUTED",
    lastCriticNextCheck: "npm test",
  })
  assert.equal(getPillTone(refuted), "danger")
  assert.equal(getPillLabel(refuted), "Critic REFUTED · a.ts")
  assert.match(summarizeStatus(refuted).explanation, /Next check: npm test/)

  assert.equal(getPillTone(makeState({ consecutiveFailedChecks: 5 })), "success")
  assert.equal(getPillTone(makeState({ consecutiveFailedChecks: 6 })), "warning")
})
