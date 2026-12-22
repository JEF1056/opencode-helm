import type {
  CheckRecord,
  DisprovenRecord,
  EvolutionEvent,
  MilestoneRecord,
  ProgressStep,
  SessionGuardState,
  StepStatus,
} from "./rpc.js"

const VALID_STEP_STATUSES = new Set<StepStatus>([
  "pending",
  "in_progress",
  "done",
  "skipped",
  "failed",
])

const EDIT_TOOLS = new Set(["edit", "write", "apply_patch", "multiedit", "notebook_edit"])
const SHELL_TOOLS = new Set(["shell", "bash"])
const CHECK_CMD_RE =
  /\b(test|pytest|vitest|jest|mocha|cargo\s+test|go\s+test|npm\s+run\s+(test|build|check|lint|typecheck)|tsc|eslint|ruff|mypy|make)\b/i

export function sessionStateKey(serverId: string | undefined, sessionID: string): string {
  return `${serverId || "local"}\0${sessionID}`
}

export function extractRpcEventSessionId(ev: any): string | null {
  const direct = ev?.data?.sessionID
  if (typeof direct === "string" && direct) return direct
  const nested = ev?.data?.data?.sessionID
  if (typeof nested === "string" && nested) return nested
  return null
}

export function isRpcNotFoundResponse(
  res: { ok?: boolean; status?: number; error?: string; text?: string } | null | undefined,
): boolean {
  if (!res || res.ok) return false
  if (res.status === 404) return true
  if (res.status === 400) {
    return /not found|unknown rpc|no rpc/i.test(String(res.error ?? res.text ?? ""))
  }
  return false
}

function normalizeTodoStatus(raw: unknown): StepStatus {
  switch (String(raw ?? "").toLowerCase()) {
    case "completed":
    case "done":
      return "done"
    case "cancelled":
    case "canceled":
    case "skipped":
      return "skipped"
    case "in_progress":
    case "in-progress":
    case "active":
      return "in_progress"
    case "failed":
      return "failed"
    default:
      return "pending"
  }
}

export function deriveSessionStateFromMessages(
  sessionID: string,
  rawMessages: unknown,
): SessionGuardState {
  const list: any[] = Array.isArray(rawMessages)
    ? rawMessages
    : rawMessages && typeof rawMessages === "object" && Array.isArray((rawMessages as any).data)
      ? (rawMessages as any).data
      : []

  const firstCreated = Number(list[0]?.time?.created ?? 0)
  const lastCreated = Number(list[list.length - 1]?.time?.created ?? 0)
  const ordered = list.length >= 2 && firstCreated > lastCreated ? [...list].reverse() : [...list]

  let goal: string | null = null
  let focus: string | null = null
  let explicitFocus = false
  let steps: ProgressStep[] = []
  let milestones: string[] = []
  let check: string | null = null
  let planUpdatedAt: string | null = null
  let progressUpdatedAt: string | null = null
  const reached: MilestoneRecord[] = []
  const disproven: DisprovenRecord[] = []
  const evolution: EvolutionEvent[] = []
  let lastCheck: CheckRecord | null = null
  let hasEdits = false
  let attemptsSinceProgress = 0
  let totalAttempts = 0

  for (const msg of ordered) {
    if (!msg || msg.type !== "assistant" || !Array.isArray(msg.content)) continue
    const rawTs = msg.time?.completed ?? msg.time?.streamed ?? msg.time?.created
    const ts = new Date(typeof rawTs === "number" && Number.isFinite(rawTs) ? rawTs : Date.now()).toISOString()

    for (const part of msg.content) {
      if (!part || part.type !== "tool" || !part.state || typeof part.state !== "object") continue
      const name = String(part.name ?? part.tool ?? "").toLowerCase()
      const input = part.state.input && typeof part.state.input === "object" ? part.state.input : null

      if (name === "progress" && input) {
        if (typeof input.goal === "string") {
          goal = input.goal.trim() || null
        }
        if (typeof input.focus === "string") {
          focus = input.focus.trim() || null
          explicitFocus = true
        }
        if (Array.isArray(input.steps)) {
          steps = input.steps
            .filter((st: any) => st && typeof st.title === "string" && st.title.trim())
            .map((st: any) => {
              const status: StepStatus = VALID_STEP_STATUSES.has(st.status) ? st.status : "pending"
              const out: ProgressStep = { title: st.title.trim(), status, updatedAt: ts }
              if (typeof st.note === "string" && st.note.trim()) out.note = st.note.trim()
              return out
            })
        }
        if (Array.isArray(input.milestones)) {
          milestones = input.milestones.filter((m: any) => typeof m === "string" && m.trim()).map((m: string) => m.trim())
          planUpdatedAt = ts
        }
        if (typeof input.check === "string" && input.check.trim()) {
          check = input.check.trim()
          planUpdatedAt = ts
        }
        if (input.action === "reached" || (typeof input.milestone === "string" && input.milestone.trim())) {
          const milestone = typeof input.milestone === "string" ? input.milestone.trim() : ""
          if (milestone) {
            const evidence = typeof input.evidence === "string" ? input.evidence.trim() : ""
            reached.push({ milestone, evidence, ts, snapshotSha: null, diffStat: null })
            evolution.push({
              ts,
              kind: "milestone",
              summary: `Reached: ${milestone}`,
              ...(evidence ? { detail: evidence } : {}),
            })
            attemptsSinceProgress = 0
          }
        }
        if (input.action === "disproven" || (typeof input.hypothesis === "string" && input.hypothesis.trim())) {
          const hypothesis = typeof input.hypothesis === "string" ? input.hypothesis.trim() : ""
          if (hypothesis) {
            const evidence = typeof input.evidence === "string" ? input.evidence.trim() : ""
            disproven.push({ hypothesis, evidence, ts })
            evolution.push({
              ts,
              kind: "disproven",
              summary: `Ruled out: ${hypothesis}`,
              ...(evidence ? { detail: evidence } : {}),
            })
          }
        }
        progressUpdatedAt = ts
        continue
      }

      if ((name === "todowrite" || name === "todo_write") && input && Array.isArray(input.todos)) {
        steps = input.todos
          .filter((t: any) => t && typeof t.content === "string" && t.content.trim())
          .map((t: any) => ({
            title: t.content.trim(),
            status: normalizeTodoStatus(t.status),
            updatedAt: ts,
          }))
        progressUpdatedAt = ts
        if (!explicitFocus) {
          const active = steps.find((s) => s.status === "in_progress")
          focus = active ? active.title : null
        }
        continue
      }

      if (EDIT_TOOLS.has(name)) {
        const metaFile = part.state.metadata?.files?.[0]?.file
        const file =
          typeof metaFile === "string" && metaFile.trim()
            ? metaFile.trim()
            : typeof input?.path === "string" && input.path.trim()
              ? input.path.trim()
              : typeof input?.filePath === "string" && input.filePath.trim()
                ? input.filePath.trim()
                : typeof input?.file === "string" && input.file.trim()
                  ? input.file.trim()
                  : null
        evolution.push({ ts, kind: "edit", summary: file ? `Edited ${file}` : "Edited file" })
        hasEdits = true
        continue
      }

      if (SHELL_TOOLS.has(name)) {
        if (part.state.status === "completed" || part.state.status === "error") {
          const cmd = typeof input?.command === "string" ? input.command.trim() : ""
          const exitCode =
            typeof part.state.metadata?.exit === "number"
              ? part.state.metadata.exit
              : typeof part.state.metadata?.exitCode === "number"
                ? part.state.metadata.exitCode
                : null
          const passed = part.state.status !== "error" && (exitCode === null || exitCode === 0)
          if (cmd && CHECK_CMD_RE.test(cmd)) {
            lastCheck = { command: cmd, passed, exitCode, ts }
            evolution.push({
              ts,
              kind: passed ? "check_pass" : "check_fail",
              summary: passed ? `Check passed: ${cmd}` : `Check failed: ${cmd}`,
            })
            totalAttempts += 1
            attemptsSinceProgress = passed ? 0 : attemptsSinceProgress + 1
          } else if (hasEdits && cmd) {
            evolution.push({ ts, kind: "attempt", summary: `Ran: ${cmd}` })
            totalAttempts += 1
            attemptsSinceProgress += 1
          }
        }
        continue
      }

      if (name === "antigravity") {
        evolution.push({ ts, kind: "advisor", summary: "Consulted Antigravity advisor" })
      }
    }
  }

  const cappedEvolution = evolution.length > 60 ? evolution.slice(-60) : evolution
  const hasActivity =
    steps.length > 0 ||
    reached.length > 0 ||
    disproven.length > 0 ||
    cappedEvolution.length > 0 ||
    Boolean(goal || focus)

  return {
    sessionID,
    hasActivity,
    goal,
    focus,
    steps,
    progressUpdatedAt,
    plan: {
      milestones,
      check,
      updatedAt: planUpdatedAt,
    },
    reached,
    disproven,
    attemptsSinceProgress,
    totalAttempts,
    checkpointAttempts: 8,
    alertAttempts: 16,
    stopAttempts: null,
    lastCheck,
    gatedTargets: [],
    compactionCount: 0,
    baselineDelta: null,
    evolution: cappedEvolution,
  }
}
