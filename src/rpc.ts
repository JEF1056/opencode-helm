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
  | "advisor"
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
  totalAttempts: number
  checkpointAttempts: number
  alertAttempts: number
  stopAttempts: number | null
  lastCheck: CheckRecord | null
  gatedTargets: string[]
  compactionCount: number
  baselineDelta: BaselineDelta | null
  evolution: EvolutionEvent[]
}

export function isSessionGuardState(value: unknown): value is SessionGuardState {
  if (!value || typeof value !== "object") return false
  const record = value as Record<string, unknown>
  return typeof record.sessionID === "string" && typeof record.hasActivity === "boolean"
}
