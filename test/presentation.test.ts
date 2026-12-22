import assert from "node:assert/strict"
import test from "node:test"
import {
  deriveActivityFocus,
  filterTimelineItems,
  formatEvolutionTimeline,
  formatPill,
  formatRelativeTime,
  getDisplaySteps,
  getLiveFocus,
  isChecklistStale,
  parseEvidenceLink,
  shouldNotifyTransition,
  summarizeChecks,
  summarizeStatus,
} from "../src/presentation.js"
import type { SessionGuardState } from "../src/rpc.js"

function makeState(overrides: Partial<SessionGuardState> = {}): SessionGuardState {
  return {
    sessionID: "ses_test",
    hasActivity: true,
    goal: null,
    focus: null,
    steps: [],
    plan: {
      milestones: [],
      check: null,
      updatedAt: "2026-12-16T00:00:00.000Z",
    },
    reached: [],
    disproven: [],
    attemptsSinceProgress: 0,
    totalAttempts: 0,
    checkpointAttempts: 8,
    alertAttempts: 16,
    stopAttempts: null,
    lastCheck: null,
    gatedTargets: [],
    compactionCount: 0,
    baselineDelta: null,
    evolution: [],
    ...overrides,
  }
}

test("G3 inertness: formatPill returns undefined when !hasActivity, undefined state, or incompatible", () => {
  assert.equal(formatPill(undefined, true), undefined)
  assert.equal(formatPill(makeState({ hasActivity: false }), true), undefined)
  assert.equal(formatPill(makeState({ hasActivity: true }), false), undefined)
})

test("formatPill shows narrative steps, live focus, zero-try activity, and warning/paused states", () => {
  const withSteps = formatPill(
    makeState({
      goal: "Add theme switcher",
      focus: "Updating theme hook",
      steps: [
        { title: "Read theme provider", status: "done", note: "src/theme.ts:12" },
        { title: "Create toggle state", status: "done" },
        { title: "Wire theme hook", status: "in_progress" },
        { title: "Verify dark mode", status: "pending" },
        { title: "Run tests", status: "pending" },
      ],
    }),
    true,
  )
  assert.equal(withSteps?.label, "2/5 · Updating theme hook")
  assert.equal(withSteps?.tone, "success")
  assert.equal(withSteps?.title, "Session Progress")

  const allDone = formatPill(
    makeState({
      steps: [
        { title: "Step 1", status: "done" },
        { title: "Step 2", status: "done" },
        { title: "Step 3", status: "done" },
      ],
      lastCheck: { command: "npm test", passed: true, exitCode: 0, ts: "2026-12-16T00:02:00.000Z" },
    }),
    true,
  )
  assert.equal(allDone?.label, "Done · 3/3 steps")
  assert.equal(allDone?.tone, "success")

  const focusOnly = formatPill(
    makeState({
      focus: "Scanning config references",
      attemptsSinceProgress: 0,
    }),
    true,
  )
  assert.equal(focusOnly?.label, "Scanning config references")
  assert.equal(focusOnly?.tone, "success")

  const zeroTryEdit = formatPill(
    makeState({
      attemptsSinceProgress: 0,
      evolution: [{ ts: "2026-12-16T00:01:00.000Z", kind: "edit", summary: "Edited /repo/farm.py" }],
    }),
    true,
  )
  assert.equal(zeroTryEdit?.label, "Edited farm.py")

  const iterating = formatPill(makeState({ attemptsSinceProgress: 1 }), true)
  assert.equal(iterating?.label, "1 try · iterating")
  assert.equal(iterating?.tone, "success")

  const noMilestone = formatPill(makeState({ attemptsSinceProgress: 8 }), true)
  assert.equal(noMilestone?.label, "8 tries · no milestone")
  assert.equal(noMilestone?.tone, "warning")

  const stuck = formatPill(makeState({ attemptsSinceProgress: 16 }), true)
  assert.equal(stuck?.label, "16 tries · likely stuck")
  assert.equal(stuck?.tone, "danger")

  const gated = formatPill(makeState({ gatedTargets: ["/repo/src/farm.py"], attemptsSinceProgress: 5 }), true)
  assert.equal(gated?.label, "Edits gated · farm.py")
  assert.equal(gated?.tone, "danger")

  const gatedSession = formatPill(makeState({ gatedTargets: ["__session__"], attemptsSinceProgress: 4 }), true)
  assert.equal(gatedSession?.label, "Edits gated")
  assert.equal(gatedSession?.tone, "danger")

  const gatedTmp = formatPill(makeState({ gatedTargets: ["__tmp_helper__"], attemptsSinceProgress: 3 }), true)
  assert.equal(gatedTmp?.label, "Edits gated · tmp")
  assert.equal(gatedTmp?.tone, "danger")
})

test("getDisplaySteps uses native steps or synthesizes checklist from legacy plan/reached", () => {
  const native = getDisplaySteps(
    makeState({
      steps: [{ title: "Custom step", status: "in_progress" }],
      plan: { milestones: ["Legacy"], check: null, updatedAt: null },
    }),
  )
  assert.deepEqual(native, [{ title: "Custom step", status: "in_progress" }])

  const legacy = getDisplaySteps(
    makeState({
      plan: { milestones: ["Repro bug", "Fix bug", "Verify"], check: null, updatedAt: null },
      reached: [{ milestone: "Repro bug", evidence: "test.ts:5", ts: "2026-12-16T00:01:00.000Z", snapshotSha: null, diffStat: null }],
    }),
  )
  assert.equal(legacy.length, 3)
  assert.equal(legacy[0].status, "done")
  assert.equal(legacy[0].note, "test.ts:5")
  assert.equal(legacy[1].status, "in_progress")
  assert.equal(legacy[2].status, "pending")
})

test("summarizeStatus returns plain-English narratives, pace ratios, and next milestones", () => {
  const onTrack = summarizeStatus(
    makeState({
      goal: "Stabilize websocket reconnect",
      focus: "Testing backoff timer",
      steps: [
        { title: "Repro disconnect", status: "done" },
        { title: "Add jitter backoff", status: "in_progress" },
      ],
      attemptsSinceProgress: 2,
    }),
  )
  assert.equal(onTrack.badge, "On track")
  assert.equal(onTrack.headline, "Stabilize websocket reconnect")
  assert.equal(onTrack.explanation, "Now: Testing backoff timer")
  assert.equal(onTrack.milestoneRatio, 0.5)
  assert.equal(onTrack.paceRatio, 0.25)

  const failing = summarizeStatus(
    makeState({
      attemptsSinceProgress: 1,
      lastCheck: { command: "npm test", passed: false, exitCode: 1, ts: "2026-12-16T00:00:00.000Z" },
    }),
  )
  assert.equal(failing.tone, "warning")
  assert.equal(failing.badge, "Check failing")
  assert.match(failing.headline, /exit 1/)
})

test("formatEvolutionTimeline returns newest-first items and collapses consecutive identical edits", () => {
  const now = Date.parse("2026-12-16T12:05:00.000Z")
  const items = formatEvolutionTimeline(
    [
      { ts: "2026-12-16T12:00:00.000Z", kind: "edit", summary: "Edited farm.py" },
      { ts: "2026-12-16T12:01:00.000Z", kind: "edit", summary: "Edited farm.py" },
      { ts: "2026-12-16T12:02:00.000Z", kind: "edit", summary: "Edited farm.py" },
      { ts: "2026-12-16T12:03:00.000Z", kind: "attempt", summary: "Attempt #1: python farm.py" },
      { ts: "2026-12-16T12:04:40.000Z", kind: "check_fail", summary: "Check failed: python farm.py", detail: "exit=1" },
    ],
    now,
  )
  assert.equal(items.length, 3)
  assert.equal(items[0].kind, "check_fail")
  assert.equal(items[0].relativeTime, "20s ago")
  assert.equal(items[1].title, "Ran try #1")
  assert.equal(items[2].title, "Edited farm.py")
  assert.equal(items[2].subtitle, undefined)
  assert.equal(items[2].count, 3)

  assert.equal(filterTimelineItems(items, "all").length, 3)
  assert.equal(filterTimelineItems(items, "checks").length, 2)
  assert.equal(filterTimelineItems(items, "edits").length, 1)
  assert.equal(filterTimelineItems(items, "milestones").length, 0)
})

test("summarizeChecks counts pass/fail runs and returns capped chronological recent slice", () => {
  const summary = summarizeChecks(
    [
      { ts: "2026-12-16T12:00:00.000Z", kind: "edit", summary: "Edited a.ts" },
      { ts: "2026-12-16T12:01:00.000Z", kind: "check_fail", summary: "Check failed: npm test" },
      { ts: "2026-12-16T12:02:00.000Z", kind: "check_fail", summary: "Check failed: npm test" },
      { ts: "2026-12-16T12:03:00.000Z", kind: "check_pass", summary: "Check passed: npm test" },
    ],
    2,
  )
  assert.equal(summary.passed, 1)
  assert.equal(summary.failed, 2)
  assert.deepEqual(summary.recent, [
    { passed: false, command: "npm test", ts: "2026-12-16T12:02:00.000Z" },
    { passed: true, command: "npm test", ts: "2026-12-16T12:03:00.000Z" },
  ])
})

test("parseEvidenceLink, formatRelativeTime, and shouldNotifyTransition", () => {
  assert.deepEqual(parseEvidenceLink("src/guard.ts:42"), { path: "src/guard.ts", line: 42 })
  assert.deepEqual(parseEvidenceLink("Seen in farm.py:128:5 during run"), { path: "farm.py", line: 128 })
  assert.deepEqual(parseEvidenceLink("See index.mjs#L19"), { path: "index.mjs", line: 19 })
  assert.deepEqual(parseEvidenceLink("README.md"), { path: "README.md" })
  assert.equal(parseEvidenceLink("https://example.com/foo.ts:10"), undefined)
  assert.equal(parseEvidenceLink("   "), undefined)

  const baseNow = Date.parse("2026-12-16T12:00:00.000Z")
  assert.equal(formatRelativeTime("2026-12-16T11:59:55.000Z", baseNow), "just now")
  assert.equal(formatRelativeTime("2026-12-16T11:59:30.000Z", baseNow), "30s ago")
  assert.equal(formatRelativeTime("2026-12-16T11:55:00.000Z", baseNow), "5m ago")
  assert.equal(formatRelativeTime("2026-12-16T10:00:00.000Z", baseNow), "2h ago")

  const base = makeState({ attemptsSinceProgress: 15 })
  const crossed = makeState({ attemptsSinceProgress: 16 })
  assert.equal(shouldNotifyTransition(base, crossed)?.kind, "alert")
  assert.equal(shouldNotifyTransition(crossed, makeState({ attemptsSinceProgress: 17 })), undefined)

  const gated = makeState({ gatedTargets: ["farm.py"] })
  const gatedAlert = shouldNotifyTransition(base, gated)
  assert.equal(gatedAlert?.kind, "gate")
  assert.equal(gatedAlert?.title, "Edits gated on farm.py")
  assert.equal(shouldNotifyTransition(gated, makeState({ gatedTargets: ["farm.py"] })), undefined)

  const sessionAlert = shouldNotifyTransition(base, makeState({ gatedTargets: ["__session__"] }))
  assert.equal(sessionAlert?.kind, "gate")
  assert.equal(sessionAlert?.title, "Edits gated (session)")
  assert.match(sessionAlert?.description ?? "", /reads and checks keep running/i)

  const sessionSummary = summarizeStatus(makeState({ gatedTargets: ["__session__"], attemptsSinceProgress: 4 }))
  assert.equal(sessionSummary.badge, "Edits gated")
  assert.equal(sessionSummary.headline, "Edits gated after repeated check failures")
  assert.match(sessionSummary.explanation, /reads and checks keep running/i)

  const gateTimeline = formatEvolutionTimeline([
    { ts: "2026-12-16T12:00:00.000Z", kind: "gate", summary: "Gated edits after 4 consecutive check failures" },
    { ts: "2026-12-16T12:01:00.000Z", kind: "gate", summary: "Gated tmp probe scripts after 3 zero-progress attempts" },
    { ts: "2026-12-16T12:02:00.000Z", kind: "gate", summary: "Gated /repo/src/worker.rs (3 trips)" },
  ])
  assert.equal(gateTimeline[0]?.title, "Edits gated on worker.rs")
  assert.equal(gateTimeline[1]?.title, "Edits gated (tmp scripts)")
  assert.equal(gateTimeline[2]?.title, "Edits gated (session)")
})

test("isChecklistStale, getLiveFocus, formatPill fallback, and refresh-checklist action", () => {
  const staleByTools = makeState({
    goal: "Client-side auto farm",
    focus: "Read prior run log",
    steps: [
      { title: "Read run log", status: "in_progress", updatedAt: "2026-12-16T00:00:00.000Z" },
      { title: "Implement loop", status: "pending", updatedAt: "2026-12-16T00:00:00.000Z" },
    ],
    toolsSinceProgress: 10,
    evolution: [
      { ts: "2026-12-16T00:01:00.000Z", kind: "milestone", summary: "Active step: Read run log" },
      { ts: "2026-12-16T00:02:00.000Z", kind: "edit", summary: "Edited /repo/infinite-damage-userscript.user.js" },
    ],
  })
  assert.equal(isChecklistStale(staleByTools), true)
  assert.equal(deriveActivityFocus(staleByTools), "Editing infinite-damage-userscript.user.js")
  assert.equal(getLiveFocus(staleByTools), "Editing infinite-damage-userscript.user.js")
  assert.equal(formatPill(staleByTools, true)?.label, "0/2 · Editing infinite-damage-users…")
  assert.equal(summarizeStatus(staleByTools).explanation, "Now: Editing infinite-damage-userscript.user.js")

  const staleByTime = makeState({
    steps: [{ title: "Step 1", status: "in_progress", updatedAt: "2026-12-16T00:00:00.000Z" }],
    evolution: [{ ts: "2026-12-16T00:06:00.000Z", kind: "check_pass", summary: "Check passed: cd /repo && node spec/selfcheck.js" }],
  })
  assert.equal(isChecklistStale(staleByTime), true)
  assert.equal(getLiveFocus(staleByTime), "Passed: node spec/selfcheck.js")

  const fresh = makeState({
    focus: "Writing test",
    steps: [{ title: "Step 1", status: "in_progress", updatedAt: "2026-12-16T00:05:00.000Z" }],
    toolsSinceProgress: 2,
    evolution: [{ ts: "2026-12-16T00:06:00.000Z", kind: "edit", summary: "Edited /repo/a.ts" }],
  })
  assert.equal(isChecklistStale(fresh), false)
  assert.equal(getLiveFocus(fresh), "Writing test")

  const legacySentinels = makeState({
    evolution: [
      { ts: "2026-12-16T00:01:00.000Z", kind: "edit", summary: "Edited __tmp_helper__" },
      { ts: "2026-12-16T00:02:00.000Z", kind: "edit", summary: "Edited __tmp_helper__" },
      { ts: "2026-12-16T00:03:00.000Z", kind: "edit", summary: "Edited __system__" },
    ],
  })
  assert.equal(deriveActivityFocus(legacySentinels), "Running shell command")
  const legacyItems = formatEvolutionTimeline(legacySentinels.evolution)
  assert.equal(legacyItems[0]?.title, "Updated via shell")
  assert.equal(legacyItems[1]?.title, "Edited temporary script")
  assert.equal(legacyItems[1]?.count, 2)
})

test("advisor evolution events format cleanly in pill, live focus, and timeline", () => {
  const consulted = makeState({
    attemptsSinceProgress: 0,
    evolution: [{ ts: "2026-12-16T00:05:00.000Z", kind: "advisor", summary: "Consulted Antigravity advisor" }],
  })
  assert.equal(formatPill(consulted, true)?.label, "Consulted Antigravity")
  assert.equal(deriveActivityFocus(consulted), "Consulted Antigravity")
  const items = formatEvolutionTimeline(consulted.evolution)
  assert.equal(items[0]?.title, "Consulted Antigravity advisor")
  assert.equal(items[0]?.subtitle, "External second opinion")
  assert.equal(filterTimelineItems(items, "milestones").length, 1)
})
