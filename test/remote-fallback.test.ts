import assert from "node:assert/strict"
import test from "node:test"
import {
  deriveSessionStateFromMessages,
  extractRpcEventSessionId,
  isRpcNotFoundResponse,
  sessionStateKey,
} from "../src/remote-fallback.js"

test("sessionStateKey scopes keys by serverId and sessionID", () => {
  assert.equal(sessionStateKey("local", "ses_1"), "local\0ses_1")
  assert.equal(sessionStateKey(undefined, "ses_1"), "local\0ses_1")
  assert.equal(sessionStateKey("ssh:ml-3", "ses_1"), "ssh:ml-3\0ses_1")
  assert.notEqual(sessionStateKey("local", "ses_1"), sessionStateKey("ssh:ml-3", "ses_1"))
})

test("extractRpcEventSessionId handles direct and nested payloads", () => {
  assert.equal(extractRpcEventSessionId({ data: { sessionID: "ses_a" } }), "ses_a")
  assert.equal(extractRpcEventSessionId({ data: { data: { sessionID: "ses_b" } } }), "ses_b")
  assert.equal(extractRpcEventSessionId({ data: {} }), null)
  assert.equal(extractRpcEventSessionId(null), null)
})

test("isRpcNotFoundResponse detects 404 and matching 400 responses only", () => {
  assert.equal(isRpcNotFoundResponse({ ok: false, status: 404 }), true)
  assert.equal(isRpcNotFoundResponse({ ok: false, status: 400, error: "RPC not found" }), true)
  assert.equal(isRpcNotFoundResponse({ ok: false, status: 400, text: "unknown rpc method" }), true)
  assert.equal(isRpcNotFoundResponse({ ok: false, status: 400, error: "invalid sessionID" }), false)
  assert.equal(isRpcNotFoundResponse({ ok: false, status: 500, error: "boom" }), false)
  assert.equal(isRpcNotFoundResponse({ ok: true, status: 200 }), false)
})

test("deriveSessionStateFromMessages returns inert state when empty", () => {
  const state = deriveSessionStateFromMessages("ses_empty", [])
  assert.equal(state.sessionID, "ses_empty")
  assert.equal(state.hasActivity, false)
  assert.deepEqual(state.steps, [])
  assert.deepEqual(state.evolution, [])
  assert.equal(state.totalAttempts, 0)
  assert.equal(state.attemptsSinceProgress, 0)
})

test("deriveSessionStateFromMessages maps todowrite and reverses order=desc messages", () => {
  const descMessages = [
    {
      type: "assistant",
      time: { created: 2000, completed: 2500 },
      content: [
        {
          type: "tool",
          name: "todowrite",
          state: {
            status: "completed",
            input: {
              todos: [
                { content: "Read config", status: "completed" },
                { content: "Skip optional step", status: "cancelled" },
                { content: "Patch handler", status: "in_progress" },
                { content: "Verify fix", status: "pending" },
              ],
            },
          },
        },
      ],
    },
    {
      type: "assistant",
      time: { created: 1000, completed: 1500 },
      content: [
        {
          type: "tool",
          name: "todowrite",
          state: {
            status: "completed",
            input: {
              todos: [{ content: "Read config", status: "in_progress" }],
            },
          },
        },
      ],
    },
  ]

  const state = deriveSessionStateFromMessages("ses_todo", { data: descMessages })
  assert.equal(state.hasActivity, true)
  assert.equal(state.steps?.length, 4)
  assert.deepEqual(
    state.steps?.map((s) => [s.title, s.status]),
    [
      ["Read config", "done"],
      ["Skip optional step", "skipped"],
      ["Patch handler", "in_progress"],
      ["Verify fix", "pending"],
    ],
  )
  assert.equal(state.focus, "Patch handler")
})

test("deriveSessionStateFromMessages tracks edits and failing/passing shell checks", () => {
  const messages = [
    {
      type: "assistant",
      time: { created: 1000, completed: 1100 },
      content: [
        {
          type: "tool",
          name: "edit",
          state: {
            status: "completed",
            input: { path: "src/app.ts" },
            metadata: { files: [{ file: "src/app.ts" }] },
          },
        },
      ],
    },
    {
      type: "assistant",
      time: { created: 2000, completed: 2100 },
      content: [
        {
          type: "tool",
          name: "shell",
          state: {
            status: "completed",
            input: { command: "echo checking" },
            metadata: { exit: 0 },
          },
        },
      ],
    },
    {
      type: "assistant",
      time: { created: 3000, completed: 3100 },
      content: [
        {
          type: "tool",
          name: "shell",
          state: {
            status: "completed",
            input: { command: "npm test" },
            metadata: { exit: 1 },
          },
        },
      ],
    },
    {
      type: "assistant",
      time: { created: 4000, completed: 4100 },
      content: [
        {
          type: "tool",
          name: "shell",
          state: {
            status: "completed",
            input: { command: "npm test" },
            metadata: { exit: 0 },
          },
        },
      ],
    },
  ]

  const state = deriveSessionStateFromMessages("ses_chk", messages)
  assert.equal(state.hasActivity, true)
  assert.equal(state.totalAttempts, 3)
  assert.equal(state.attemptsSinceProgress, 0)
  assert.equal(state.lastCheck?.command, "npm test")
  assert.equal(state.lastCheck?.passed, true)
  assert.equal(state.lastCheck?.exitCode, 0)
  assert.deepEqual(
    state.evolution.map((e) => e.kind),
    ["edit", "attempt", "check_fail", "check_pass"],
  )
})

test("deriveSessionStateFromMessages reconstructs progress tool state", () => {
  const messages = [
    {
      type: "assistant",
      time: { created: 1000, completed: 1200 },
      content: [
        {
          type: "tool",
          name: "progress",
          state: {
            status: "completed",
            input: {
              goal: "Fix remote progress UI",
              focus: "Writing fallback parser",
              milestones: ["Add helper", "Wire UI"],
              check: "npm run test:ui",
              steps: [
                { title: "Add helper", status: "done", note: "src/remote-fallback.ts" },
                { title: "Wire UI", status: "in_progress" },
              ],
            },
          },
        },
      ],
    },
    {
      type: "assistant",
      time: { created: 2000, completed: 2200 },
      content: [
        {
          type: "tool",
          name: "progress",
          state: {
            status: "completed",
            input: {
              action: "disproven",
              hypothesis: "SSE broken",
              evidence: "Events fire on active server",
            },
          },
        },
      ],
    },
    {
      type: "assistant",
      time: { created: 3000, completed: 3200 },
      content: [
        {
          type: "tool",
          name: "progress",
          state: {
            status: "completed",
            input: {
              action: "reached",
              milestone: "Add helper",
              evidence: "tests pass",
            },
          },
        },
      ],
    },
  ]

  const state = deriveSessionStateFromMessages("ses_prog", messages)
  assert.equal(state.hasActivity, true)
  assert.equal(state.goal, "Fix remote progress UI")
  assert.equal(state.focus, "Writing fallback parser")
  assert.deepEqual(state.plan.milestones, ["Add helper", "Wire UI"])
  assert.equal(state.plan.check, "npm run test:ui")
  assert.equal(state.steps?.length, 2)
  assert.equal(state.steps?.[0]?.note, "src/remote-fallback.ts")
  assert.equal(state.disproven.length, 1)
  assert.equal(state.reached.length, 1)
  assert.equal(state.attemptsSinceProgress, 0)
  assert.deepEqual(
    state.evolution.map((e) => e.kind),
    ["disproven", "milestone"],
  )
})
