import type { MountedSession } from "@opencode/plugin/gui"

export const DEBUG_GUARD_RPC = {
  id: "debug-guard",
  methods: {
    getSessionState: {
      input: {
        type: "object",
        properties: { sessionID: { type: "string" } },
        required: ["sessionID"],
      },
      output: {
        type: "object",
        additionalProperties: true,
      },
    },
  },
  events: {
    updated: {
      schema: {
        type: "object",
        properties: { sessionID: { type: "string" } },
        required: ["sessionID"],
      },
    },
  },
} as const

export type EvolutionKind =
  | "edit"
  | "attempt"
  | "check_pass"
  | "check_fail"
  | "milestone"
  | "disproven"
  | "gate"
  | "critic"
  | "analyst"
  | "compaction"

export interface MilestoneRecord {
  milestone: string
  evidence: string
  ts: string
  snapshotSha: string | null
  diffStat: string | null
}

export interface DisprovenRecord {
  hypothesis: string
  evidence: string
  source?: string
  ts: string
}

export interface CheckRecord {
  command: string
  passed: boolean
  exitCode: number | null
  ts: string
}

export interface BaselineDelta {
  milestone: string
  snapshotSha: string | null
  attemptsSince: number
  diffStat: string | null
}

export interface EvolutionEvent {
  ts: string
  kind: EvolutionKind
  summary: string
  detail?: string
}

export type StepStatus = "pending" | "in_progress" | "done" | "skipped" | "failed"

export interface ProgressStep {
  title: string
  status: StepStatus
  note?: string
  updatedAt?: string
}

export interface SessionGuardState {
  sessionID: string
  hasActivity: boolean
  goal?: string | null
  focus?: string | null
  steps?: ProgressStep[]
  checklistStale?: boolean
  toolsSinceProgress?: number
  progressUpdatedAt?: string | null
  plan: {
    milestones: string[]
    check: string | null
    updatedAt: string | null
  }
  reached: MilestoneRecord[]
  disproven: DisprovenRecord[]
  attemptsSinceProgress: number
  consecutiveFailedChecks?: number
  totalAttempts: number
  checkpointAttempts: number
  alertAttempts: number
  stopAttempts: number | null
  lastCheck: CheckRecord | null
  gatedTargets: string[]
  gateCount?: number
  maxGates?: number
  cleanRoomRequired?: boolean
  cleanRoomVerifiedSinceArm?: boolean
  activeCriticCount?: number
  lastCriticVerdict?: "PASS" | "INCOMPLETE" | "REFUTED" | null
  lastCriticNextCheck?: string | null
  compactionCount: number
  baselineDelta: BaselineDelta | null
  evolution: EvolutionEvent[]
}

export function isSessionGuardState(value: unknown): value is SessionGuardState {
  if (!value || typeof value !== "object") return false
  const record = value as Record<string, unknown>
  return typeof record.sessionID === "string" && typeof record.hasActivity === "boolean"
}

export async function fetchSessionState(session: MountedSession): Promise<SessionGuardState | undefined> {
  try {
    const rpc = session.server.client.rpc(DEBUG_GUARD_RPC)
    const raw = await rpc.getSessionState(
      { sessionID: session.id },
      session.location ? { location: session.location } : undefined,
    )
    return isSessionGuardState(raw) ? raw : undefined
  } catch {
    return undefined
  }
}

type DataWithOn = {
  on?: (event: string, handler: (event: { data?: { sessionID?: string } }) => void) => () => void
}

export function subscribeSessionUpdates(
  session: MountedSession,
  onUpdated: (sessionID: string) => void,
  signal?: AbortSignal,
): () => void {
  const cleanups: Array<() => void> = []

  try {
    const rpc = session.server.client.rpc(DEBUG_GUARD_RPC)
    if (rpc?.events?.on) {
      const off = rpc.events.on(
        "updated",
        (event) => {
          const id = typeof event?.data?.sessionID === "string" ? event.data.sessionID : undefined
          if (id) onUpdated(id)
        },
        signal ? { signal } : undefined,
      )
      if (typeof off === "function") cleanups.push(off)
    }
  } catch {
    // Fail-open when RPC event subscription is unavailable.
  }

  try {
    const data = session.server.data as unknown as DataWithOn
    if (typeof data?.on === "function") {
      const off = data.on("rpc.debug-guard.updated", (event) => {
        const id = typeof event?.data?.sessionID === "string" ? event.data.sessionID : undefined
        if (id) onUpdated(id)
      })
      if (typeof off === "function") cleanups.push(off)
    }
  } catch {
    // Fail-open if data.on is not exposed.
  }

  return () => {
    for (const cleanup of cleanups) {
      try {
        cleanup()
      } catch {
        // Ignore cleanup errors.
      }
    }
  }
}
