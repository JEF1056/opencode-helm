import type { ComposerPillTone, ComposerPillView, IconName } from "@opencode/plugin/gui"
import type { BaselineDelta, EvolutionEvent, EvolutionKind, ProgressStep, SessionGuardState } from "./rpc.js"

export const MIN_OPENCODE_VERSION = "2.2.1"

function parseVersion(version: string | undefined): number[] {
  const text = String(version ?? "").trim().replace(/^v/i, "")
  if (!text) return [0, 0, 0]
  const core = text.split(/[+-]/)[0]
  const parts = core.split(".").map((part) => {
    const parsed = Number.parseInt(part, 10)
    return Number.isFinite(parsed) ? parsed : 0
  })
  while (parts.length < 3) parts.push(0)
  return parts.slice(0, 3)
}

export function isCompatibleVersion(version: string | undefined, minimumVersion = MIN_OPENCODE_VERSION): boolean {
  if (!version || !String(version).trim()) return false
  const current = parseVersion(version)
  const minimum = parseVersion(minimumVersion)
  for (let index = 0; index < 3; index += 1) {
    if (current[index] !== minimum[index]) return current[index] > minimum[index]
  }
  return true
}

function fileBasename(target: string): string {
  const normalized = target.replace(/\\/g, "/").trim()
  const parts = normalized.split("/").filter(Boolean)
  return parts.length > 0 ? parts[parts.length - 1] : target
}

function plural(count: number, singular: string, pluralForm: string): string {
  return count === 1 ? singular : pluralForm
}

function truncate(text: string, maxLen: number): string {
  const clean = text.trim()
  if (clean.length <= maxLen) return clean
  return `${clean.slice(0, Math.max(1, maxLen - 1))}…`
}

export function isHardStopped(state: SessionGuardState): boolean {
  const gateCount = state.gateCount ?? 0
  const maxGates = state.maxGates ?? 0
  const hitGates = maxGates > 0 && gateCount >= maxGates
  const hitAttempts = state.stopAttempts !== null && state.attemptsSinceProgress >= state.stopAttempts
  return hitGates || hitAttempts
}

export function getPillTone(state: SessionGuardState): ComposerPillTone {
  if (
    state.gatedTargets.length > 0 ||
    state.attemptsSinceProgress >= state.alertAttempts ||
    isHardStopped(state) ||
    state.cleanRoomRequired === true ||
    state.lastCriticVerdict === "REFUTED" ||
    state.lastCriticVerdict === "INCOMPLETE"
  ) {
    return "danger"
  }
  if (
    state.attemptsSinceProgress >= state.checkpointAttempts ||
    state.lastCheck?.passed === false ||
    (state.consecutiveFailedChecks ?? 0) >= 6
  ) {
    return "warning"
  }
  return "success"
}

function zeroAttemptLabel(state: SessionGuardState): string {
  const latest = state.evolution.length > 0 ? state.evolution[state.evolution.length - 1] : undefined
  if (!latest) return "Active"

  switch (latest.kind) {
    case "edit": {
      const target = latest.summary.replace(/^Edited\s+/i, "").trim()
      return target ? `Edited ${fileBasename(target)}` : "Editing"
    }
    case "critic":
      return "Reviewed by Critic"
    case "analyst":
      return "Investigated"
    case "compaction":
      return "Compacted context"
    case "milestone":
      return /^Plan updated/i.test(latest.summary) ? "Plan ready" : "Milestone reached"
    case "disproven":
      return "Ruled out idea"
    case "check_pass":
      return "Checks passing"
    case "check_fail":
      return "Check failing"
    default:
      return "Active"
  }
}

export function getDisplaySteps(state: SessionGuardState): ProgressStep[] {
  if (Array.isArray(state.steps) && state.steps.length > 0) {
    return state.steps
  }
  const reachedMap = new Map<string, { evidence: string; ts: string }>()
  for (const r of state.reached) {
    reachedMap.set(r.milestone.trim().toLowerCase(), { evidence: r.evidence, ts: r.ts })
  }
  if (state.plan.milestones.length > 0) {
    let assignedActive = false
    return state.plan.milestones.map((title) => {
      const hit = reachedMap.get(title.trim().toLowerCase())
      if (hit) {
        return {
          title,
          status: "done",
          ...(hit.evidence ? { note: hit.evidence } : {}),
          updatedAt: hit.ts,
        }
      }
      if (!assignedActive) {
        assignedActive = true
        return { title, status: "in_progress" }
      }
      return { title, status: "pending" }
    })
  }
  if (state.reached.length > 0) {
    return state.reached.map((r) => ({
      title: r.milestone,
      status: "done",
      ...(r.evidence ? { note: r.evidence } : {}),
      updatedAt: r.ts,
    }))
  }
  return []
}

function getStepCounts(steps: readonly ProgressStep[]): {
  doneCount: number
  totalCount: number
  activeStep: ProgressStep | undefined
  failedStep: ProgressStep | undefined
} {
  const actionable = steps.filter((st) => st.status !== "skipped")
  const totalCount = actionable.length > 0 ? actionable.length : steps.length
  const doneCount = actionable.filter((st) => st.status === "done").length
  const activeStep = steps.find((st) => st.status === "in_progress")
  const failedStep = steps.find((st) => st.status === "failed")
  return { doneCount, totalCount, activeStep, failedStep }
}

function latestStepUpdatedAtMs(state: SessionGuardState): number | undefined {
  const candidates: Array<string | null | undefined> = [
    state.progressUpdatedAt,
    state.plan.updatedAt,
    ...(state.steps ?? []).map((st) => st.updatedAt),
  ]
  let best: number | undefined
  for (const ts of candidates) {
    if (!ts) continue
    const ms = Date.parse(ts)
    if (Number.isFinite(ms) && (best === undefined || ms > best)) {
      best = ms
    }
  }
  return best
}

export function isChecklistStale(state: SessionGuardState): boolean {
  const steps = getDisplaySteps(state)
  const hasOpenStep = steps.some((st) => st.status === "in_progress" || st.status === "pending")
  if (!hasOpenStep) return false

  if (state.checklistStale === true || (state.toolsSinceProgress ?? 0) >= 10) {
    return true
  }

  const refMs = latestStepUpdatedAtMs(state)
  const lastEvTs = state.evolution.length > 0 ? state.evolution[state.evolution.length - 1]?.ts : undefined
  const evMs = lastEvTs ? Date.parse(lastEvTs) : Number.NaN
  if (refMs !== undefined && Number.isFinite(evMs) && evMs - refMs >= 5 * 60 * 1000) {
    return true
  }
  return false
}

function shortCommandLabel(raw: string): string {
  const clean = raw.replace(/^cd\s+[^\s;&|]+(?:\s*&&\s*|\s*;\s*)/, "").trim()
  return truncate(clean || raw.trim(), 34)
}

export function deriveActivityFocus(state: SessionGuardState): string {
  let latest: EvolutionEvent | undefined
  for (let i = state.evolution.length - 1; i >= 0; i -= 1) {
    if (state.evolution[i].kind !== "milestone") {
      latest = state.evolution[i]
      break
    }
  }
  if (!latest && state.evolution.length > 0) {
    latest = state.evolution[state.evolution.length - 1]
  }
  if (!latest) return ""

  switch (latest.kind) {
    case "edit": {
      const target = latest.summary.replace(/^Edited\s+/i, "").trim()
      return target ? `Editing ${fileBasename(target)}` : "Editing files"
    }
    case "check_pass": {
      const cmd = latest.summary.replace(/^Check passed:\s*/i, "").trim()
      return cmd ? `Passed: ${shortCommandLabel(cmd)}` : "Checks passing"
    }
    case "check_fail": {
      const cmd = latest.summary.replace(/^Check failed:\s*/i, "").trim()
      return cmd ? `Check failed: ${shortCommandLabel(cmd)}` : "Check failing"
    }
    case "attempt": {
      const cmd = latest.summary.replace(/^Attempt #\d+:\s*/i, "").trim()
      return cmd ? `Running ${shortCommandLabel(cmd)}` : "Running command"
    }
    case "critic":
      return "Reviewed by Critic"
    case "analyst":
      return "Investigated by Analyst"
    case "compaction":
      return "Resuming after compaction"
    case "gate":
      return "Paused repeated edits"
    case "disproven":
      return "Ruled out a hypothesis"
    default:
      return ""
  }
}

export function getLiveFocus(state: SessionGuardState): string {
  const steps = getDisplaySteps(state)
  const { activeStep } = getStepCounts(steps)
  if (isChecklistStale(state)) {
    return deriveActivityFocus(state) || state.focus?.trim() || activeStep?.title || ""
  }
  return state.focus?.trim() || activeStep?.title || ""
}

export function getPillLabel(state: SessionGuardState): string {
  if ((state.activeCriticCount ?? 0) > 0) {
    return "Critic reviewing…"
  }
  if (isHardStopped(state)) {
    return "Stopped · awaiting reply"
  }
  if (state.gatedTargets.length > 0) {
    const file = fileBasename(state.gatedTargets[0])
    if (state.cleanRoomRequired && !state.cleanRoomVerifiedSinceArm) {
      return `Clean-Room · ${file}`
    }
    if (state.lastCriticVerdict === "REFUTED" || state.lastCriticVerdict === "INCOMPLETE") {
      return `Critic ${state.lastCriticVerdict} · ${file}`
    }
    return `Paused · ${file}`
  }

  const steps = getDisplaySteps(state)
  const focus = state.focus?.trim() || ""

  if (steps.length > 0) {
    const { doneCount, totalCount } = getStepCounts(steps)
    if (doneCount >= totalCount && totalCount > 0) {
      return `Done · ${doneCount}/${totalCount} steps`
    }
    if (state.lastCheck?.passed === false) {
      return `${doneCount}/${totalCount} · check failing`
    }
    if (state.attemptsSinceProgress >= state.alertAttempts) {
      return `${doneCount}/${totalCount} · ${state.attemptsSinceProgress} tries`
    }
    const liveText = getLiveFocus(state)
    if (liveText) {
      return `${doneCount}/${totalCount} · ${truncate(liveText, 30)}`
    }
    return `${doneCount}/${totalCount} ${plural(totalCount, "step", "steps")}`
  }

  if (focus) {
    if (state.lastCheck?.passed === false) {
      return `${truncate(focus, 24)} · check failing`
    }
    if (state.attemptsSinceProgress >= state.checkpointAttempts) {
      return `${truncate(focus, 22)} · ${state.attemptsSinceProgress} tries`
    }
    return truncate(focus, 36)
  }

  if (state.lastCheck?.passed && state.attemptsSinceProgress === 0) {
    return "Checks passing"
  }

  if (state.attemptsSinceProgress === 0) {
    return zeroAttemptLabel(state)
  }

  const tries = state.attemptsSinceProgress
  const tryWord = plural(tries, "try", "tries")

  if (tries >= state.alertAttempts) {
    return `${tries} ${tryWord} · likely stuck`
  }
  if (tries >= state.checkpointAttempts) {
    return `${tries} ${tryWord} · no milestone`
  }
  if (state.lastCheck?.passed === false) {
    return `${tries} ${tryWord} · check failing`
  }
  return `${tries} ${tryWord} · iterating`
}

export function getPillIcon(tone: ComposerPillTone): IconName {
  if (tone === "danger") return "warning"
  if (tone === "warning") return "circle-exclamation"
  return "circle-check"
}

export function formatPill(
  state: SessionGuardState | undefined,
  compatible: boolean,
): ComposerPillView | undefined {
  if (!compatible || !state || !state.hasActivity) return undefined
  const tone = getPillTone(state)
  const label = getPillLabel(state)
  return {
    label,
    icon: getPillIcon(tone),
    tone,
    title: "Session Progress",
  }
}

export interface StatusSummary {
  tone: ComposerPillTone
  badge: string
  headline: string
  explanation: string
  nextMilestone?: string
  paceRatio: number
  paceLabel: string
  milestoneRatio?: number
}

function clamp01(value: number): number {
  if (!Number.isFinite(value)) return 0
  return Math.max(0, Math.min(1, value))
}

export function summarizeStatus(state: SessionGuardState): StatusSummary {
  const tone = getPillTone(state)
  const steps = getDisplaySteps(state)
  const { doneCount, totalCount, activeStep, failedStep } = getStepCounts(steps)
  const goal = state.goal?.trim() || ""
  const focus = state.focus?.trim() || ""
  const nextMilestone = activeStep?.title ?? steps.find((st) => st.status === "pending")?.title
  const milestoneRatio = totalCount > 0 ? clamp01(doneCount / totalCount) : undefined

  const tries = state.attemptsSinceProgress
  const checkpoint = Math.max(1, state.checkpointAttempts)
  const alert = Math.max(checkpoint + 1, state.alertAttempts)

  const paceRatio =
    tries <= checkpoint
      ? clamp01(tries / checkpoint)
      : clamp01(tries / alert)

  const paceLabel =
    tries < checkpoint
      ? `${tries} of ${checkpoint} ${plural(checkpoint, "try", "tries")} before check-in`
      : tries < alert
        ? `${tries} ${plural(tries, "try", "tries")} (check-in sent · alert at ${alert})`
        : `${tries} ${plural(tries, "try", "tries")} since last progress (alert at ${alert})`

  if ((state.activeCriticCount ?? 0) > 0) {
    return {
      tone,
      badge: "Critic active",
      headline: "Critic review in progress",
      explanation: "Workspace edits are paused until the active critic finishes and returns a verdict.",
      nextMilestone,
      paceRatio,
      paceLabel,
      milestoneRatio,
    }
  }

  if (isHardStopped(state)) {
    const gateCount = state.gateCount ?? 0
    const maxGates = state.maxGates ?? 0
    const gateNote = maxGates > 0 ? ` (${gateCount}/${maxGates} gates)` : ""
    return {
      tone,
      badge: "Hard stop",
      headline: "Stopped · awaiting reply",
      explanation: `Workspace edits are stopped${gateNote} until you reply with guidance or missing facts.`,
      nextMilestone,
      paceRatio,
      paceLabel,
      milestoneRatio,
    }
  }

  if (state.gatedTargets.length > 0) {
    const file = fileBasename(state.gatedTargets[0])
    const cleanRoomNote =
      state.cleanRoomRequired && !state.cleanRoomVerifiedSinceArm
        ? " Clean-Room Reset is active: run a fresh Critic or Analyst before unlocking."
        : ""
    const verdictNote =
      state.lastCriticVerdict && state.lastCriticVerdict !== "PASS"
        ? ` Critic returned ${state.lastCriticVerdict}${state.lastCriticNextCheck ? ` (Next check: ${state.lastCriticNextCheck})` : ""}.`
        : ""
    return {
      tone,
      badge: state.cleanRoomRequired ? "Clean-Room" : "Edits paused",
      headline: `Paused repeated edits to ${file}`,
      explanation: `After multiple failed edit-and-run tries in a row on ${file}, edits are paused so the agent diagnoses why instead of patching blindly.${cleanRoomNote}${verdictNote}`,
      nextMilestone,
      paceRatio,
      paceLabel,
      milestoneRatio,
    }
  }

  if (tries >= alert) {
    return {
      tone,
      badge: "Likely stuck",
      headline: `${tries} tries without completing a step`,
      explanation: nextMilestone
        ? `The agent has tried ${tries} times without finishing "${truncate(nextMilestone, 42)}" or passing the check. Review ruled-out ideas below or steer a different approach.`
        : `The agent has tried ${tries} times without marking progress or passing a check. Review recent attempts below or ask it to pause and summarize raw evidence.`,
      nextMilestone,
      paceRatio,
      paceLabel,
      milestoneRatio,
    }
  }

  if (tries >= checkpoint) {
    return {
      tone,
      badge: "Slow progress",
      headline: `${tries} tries since last step`,
      explanation: nextMilestone
        ? `A check-in reminder was sent to re-read your constraints before trying again toward "${truncate(nextMilestone, 42)}".`
        : "A check-in reminder was sent so the agent re-reads your constraints and tests a fresh hypothesis instead of repeating the same edits.",
      nextMilestone,
      paceRatio,
      paceLabel,
      milestoneRatio,
    }
  }

  if (state.lastCheck?.passed === false) {
    const code = state.lastCheck.exitCode !== null ? ` (exit ${state.lastCheck.exitCode})` : ""
    return {
      tone,
      badge: "Check failing",
      headline: `Latest check failed${code}`,
      explanation: `Running \`${truncate(state.lastCheck.command, 48)}\` exited non-zero. ${focus ? `Current focus: ${focus}.` : "The agent is inspecting the failure and iterating toward a fix."}`,
      nextMilestone,
      paceRatio,
      paceLabel,
      milestoneRatio,
    }
  }

  if (failedStep) {
    return {
      tone: "warning",
      badge: "Step blocked",
      headline: `Failed step: ${truncate(failedStep.title, 44)}`,
      explanation: failedStep.note || (focus ? `Now: ${focus}` : "Working on recovering or choosing an alternate path."),
      nextMilestone,
      paceRatio,
      paceLabel,
      milestoneRatio,
    }
  }

  if (totalCount > 0 && doneCount >= totalCount) {
    return {
      tone,
      badge: state.lastCheck?.passed ? "Verified" : "Completed",
      headline: goal || "All planned steps completed",
      explanation: state.lastCheck?.passed
        ? `All ${totalCount} ${plural(totalCount, "step", "steps")} finished and \`${truncate(state.lastCheck.command, 40)}\` passed.`
        : `All ${totalCount} ${plural(totalCount, "step", "steps")} finished.`,
      paceRatio,
      paceLabel,
      milestoneRatio,
    }
  }

  if (totalCount > 0) {
    const live = getLiveFocus(state)
    return {
      tone,
      badge: "On track",
      headline: goal || (activeStep ? `Working on: ${truncate(activeStep.title, 48)}` : `${doneCount} of ${totalCount} steps done`),
      explanation: live
        ? `Now: ${live}`
        : activeStep
          ? `Currently working on "${truncate(activeStep.title, 48)}" (${doneCount} of ${totalCount} done).`
          : `${doneCount} of ${totalCount} steps completed.`,
      nextMilestone,
      paceRatio,
      paceLabel,
      milestoneRatio,
    }
  }

  if (focus || goal) {
    return {
      tone,
      badge: "Working",
      headline: goal || focus,
      explanation: focus && goal ? `Now: ${focus}` : "Tracking live progress for this task.",
      nextMilestone,
      paceRatio,
      paceLabel,
      milestoneRatio,
    }
  }

  if (state.lastCheck?.passed) {
    return {
      tone,
      badge: "Passing",
      headline: "Latest check passed",
      explanation: `\`${truncate(state.lastCheck.command, 48)}\` passed cleanly.`,
      nextMilestone,
      paceRatio,
      paceLabel,
      milestoneRatio,
    }
  }

  if (tries === 0) {
    const latest = state.evolution.length > 0 ? state.evolution[state.evolution.length - 1] : undefined
    const latestDetail = latest?.kind === "edit"
      ? `${latest.summary} — waiting for a check run to verify the change.`
      : "Tracking edits, checks, and findings in this session."
    return {
      tone,
      badge: "Active",
      headline: latest?.kind === "edit" ? latest.summary : "Session activity tracked",
      explanation: latestDetail,
      nextMilestone,
      paceRatio,
      paceLabel,
      milestoneRatio,
    }
  }

  return {
    tone,
    badge: "Iterating",
    headline: `${tries} ${plural(tries, "try", "tries")} in progress`,
    explanation: "The agent is editing files and running checks to validate the fix.",
    nextMilestone,
    paceRatio,
    paceLabel,
    milestoneRatio,
  }
}

export interface EvidenceLink {
  path: string
  line?: number
}

export function parseEvidenceLink(evidence: string): EvidenceLink | undefined {
  const trimmed = evidence.trim()
  if (!trimmed) return undefined

  // Ignore web URLs.
  if (/^https?:\/\//i.test(trimmed)) return undefined

  // Match `path/to/file.ext:123` or `path/to/file.ext:123:45` or `path/to/file.ext#L123`
  const tokenMatch = trimmed.match(/([A-Za-z0-9_./\\-]+\.[A-Za-z0-9_-]+)(?::(\d+)(?::\d+)?|#L(\d+))?/)
  if (!tokenMatch) return undefined

  const path = tokenMatch[1]
  const rawLine = tokenMatch[2] ?? tokenMatch[3]
  const line = rawLine ? Number.parseInt(rawLine, 10) : undefined
  return line && Number.isFinite(line) && line > 0 ? { path, line } : { path }
}

export function formatDelta(delta: BaselineDelta | null): string | undefined {
  if (!delta) return undefined
  const parts: string[] = [
    `Since "${truncate(delta.milestone, 28)}": ${delta.attemptsSince} ${plural(delta.attemptsSince, "try", "tries")}`,
  ]
  if (delta.diffStat) parts.push(delta.diffStat)
  return parts.join(" · ")
}

export function formatRelativeTime(ts: string | null | undefined, nowMs = Date.now()): string {
  if (!ts) return ""
  const date = new Date(ts)
  const ms = date.getTime()
  if (Number.isNaN(ms)) return ts

  const diffSec = Math.max(0, Math.floor((nowMs - ms) / 1000))
  if (diffSec < 10) return "just now"
  if (diffSec < 60) return `${diffSec}s ago`
  const diffMin = Math.floor(diffSec / 60)
  if (diffMin < 60) return `${diffMin}m ago`
  const diffHr = Math.floor(diffMin / 60)
  if (diffHr < 24) return `${diffHr}h ago`
  return date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
}

export function formatExactTime(ts: string | null | undefined): string {
  if (!ts) return ""
  const date = new Date(ts)
  if (Number.isNaN(date.getTime())) return ts
  return date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })
}

export type TimelineTone = "success" | "warning" | "danger" | "neutral"

export interface TimelineItem {
  id: string
  kind: EvolutionKind
  tone: TimelineTone
  title: string
  subtitle?: string
  ts: string
  relativeTime: string
  exactTime: string
  count: number
  evidence?: string
}

function humanizeEvolutionEvent(ev: EvolutionEvent, nowMs: number): Omit<TimelineItem, "id" | "count"> {
  const relativeTime = formatRelativeTime(ev.ts, nowMs)
  const exactTime = formatExactTime(ev.ts)
  const summary = ev.summary.trim()
  const detail = ev.detail?.trim()

  switch (ev.kind) {
    case "edit":
      return {
        kind: ev.kind,
        tone: "neutral",
        title: summary,
        subtitle: "Modified file; waiting for a check run",
        ts: ev.ts,
        relativeTime,
        exactTime,
      }
    case "attempt": {
      const match = summary.match(/^Attempt #(\d+):\s*(.+)$/i)
      const num = match?.[1]
      const cmd = match?.[2] ?? detail ?? summary
      return {
        kind: ev.kind,
        tone: "neutral",
        title: num ? `Ran try #${num}` : "Ran verification command",
        subtitle: cmd,
        ts: ev.ts,
        relativeTime,
        exactTime,
      }
    }
    case "check_pass": {
      const cmd = summary.replace(/^Check passed:\s*/i, "").trim()
      return {
        kind: ev.kind,
        tone: "success",
        title: "Check passed",
        subtitle: cmd || detail || "Exit 0",
        ts: ev.ts,
        relativeTime,
        exactTime,
      }
    }
    case "check_fail": {
      const cmd = summary.replace(/^Check failed:\s*/i, "").trim()
      const exitInfo = detail ? ` (${detail})` : ""
      return {
        kind: ev.kind,
        tone: "warning",
        title: `Check failed${exitInfo}`,
        subtitle: cmd || summary,
        ts: ev.ts,
        relativeTime,
        exactTime,
      }
    }
    case "milestone": {
      if (/^Plan updated/i.test(summary)) {
        const countMatch = summary.match(/\((\d+)/)
        const n = countMatch ? Number.parseInt(countMatch[1], 10) : undefined
        return {
          kind: ev.kind,
          tone: "success",
          title: n !== undefined ? `Updated plan (${n} ${plural(n, "milestone", "milestones")})` : "Updated plan",
          subtitle: detail ? `Check: ${detail}` : undefined,
          ts: ev.ts,
          relativeTime,
          exactTime,
        }
      }
      const milestone = summary.replace(/^Reached:\s*/i, "").trim()
      return {
        kind: ev.kind,
        tone: "success",
        title: `Reached: ${milestone}`,
        subtitle: detail,
        ts: ev.ts,
        relativeTime,
        exactTime,
        evidence: detail,
      }
    }
    case "disproven": {
      const hyp = summary.replace(/^Disproven:\s*/i, "").trim()
      return {
        kind: ev.kind,
        tone: "warning",
        title: `Ruled out: ${hyp}`,
        subtitle: detail,
        ts: ev.ts,
        relativeTime,
        exactTime,
        evidence: detail,
      }
    }
    case "critic":
      return {
        kind: ev.kind,
        tone: "neutral",
        title: "Asked Critic for review",
        subtitle: "Independent check of diagnosis or diff",
        ts: ev.ts,
        relativeTime,
        exactTime,
      }
    case "analyst":
      return {
        kind: ev.kind,
        tone: "neutral",
        title: "Asked Analyst to investigate",
        subtitle: "Deep read-only investigation",
        ts: ev.ts,
        relativeTime,
        exactTime,
      }
    case "gate": {
      const match = summary.match(/^Gated\s+([^\s(]+)/i)
      const file = match?.[1] ? fileBasename(match[1]) : undefined
      return {
        kind: ev.kind,
        tone: "danger",
        title: file ? `Paused edits on ${file}` : "Paused edits on repeated failures",
        subtitle: "Consecutive failed edit-run tries; unlocks on next diagnosis",
        ts: ev.ts,
        relativeTime,
        exactTime,
      }
    }
    case "compaction":
      return {
        kind: ev.kind,
        tone: "neutral",
        title: summary.replace(/^Compaction/i, "Compacted conversation"),
        subtitle: "Summarized earlier turns to preserve context",
        ts: ev.ts,
        relativeTime,
        exactTime,
      }
  }
}

export function formatEvolutionTimeline(events: readonly EvolutionEvent[], nowMs = Date.now()): TimelineItem[] {
  const grouped: TimelineItem[] = []
  for (let i = events.length - 1; i >= 0; i -= 1) {
    const ev = events[i]
    const prev = grouped[grouped.length - 1]
    if (ev.kind === "edit" && prev && prev.kind === "edit" && prev.title === ev.summary.trim()) {
      prev.count += 1
      continue
    }
    const item = humanizeEvolutionEvent(ev, nowMs)
    grouped.push({
      id: `${ev.ts}-${i}`,
      count: 1,
      ...item,
    })
  }
  return grouped
}

export interface SteerAction {
  id: string
  label: string
  prompt: string
}

export function getContextualActions(state: SessionGuardState): SteerAction[] {
  const actions: SteerAction[] = []

  if (isHardStopped(state)) {
    actions.push({
      id: "escalation-handoff",
      label: "Ask for Escalation Handoff",
      prompt: "Provide the Escalation Handoff: current goal, disproven hypotheses, raw failing output, and the 1-2 missing facts you need from me.",
    })
  }

  if (state.gatedTargets.length > 0) {
    const file = fileBasename(state.gatedTargets[0])
    actions.push({
      id: "unpause-new-angle",
      label: "Unpause & try a new angle",
      prompt: `Pause patching ${file} blindly. Record what failed so far with \`progress\`, test a hypothesis in a different layer (or consult critic/analyst), and continue.`,
    })
    actions.push({
      id: "explain-gate",
      label: "Summarize why edits failed",
      prompt: `Summarize the exact raw errors from the last few failed tries on ${file} before making any more edits.`,
    })
  }

  if (state.baselineDelta && state.baselineDelta.attemptsSince >= 2) {
    actions.push({
      id: "compare-baseline",
      label: `Compare diff since "${truncate(state.baselineDelta.milestone, 20)}"`,
      prompt: `Inspect \`git diff\` since milestone "${state.baselineDelta.milestone}" and check whether recent edits actually move us closer to the goal.`,
    })
  }

  if (state.attemptsSinceProgress >= state.checkpointAttempts) {
    actions.push({
      id: "pause-evidence",
      label: "Pause & summarize raw evidence",
      prompt: "Pause editing and summarize the raw observed evidence (exact logs, exit codes, and file:line pointers) before proposing the next change.",
    })
  }

  if (isChecklistStale(state)) {
    actions.push({
      id: "refresh-checklist",
      label: "Ask agent to update checklist",
      prompt: "Update your Progress checklist via progress({ focus, steps }) to reflect what is done and what you are working on now.",
    })
  }

  actions.push({
    id: "plain-status",
    label: "Ask for plain status",
    prompt: "Give me a short plain-English status update: what works now, what is still failing, and what you are testing next.",
  })

  if (actions.length < 3) {
    actions.push({
      id: "review-diff",
      label: "Review git diff",
      prompt: "Run `git diff --stat` and double-check that all current changes match the goal with no leftover speculative edits.",
    })
  }

  return actions.slice(0, 4)
}

export interface TransitionAlert {
  kind: "gate" | "alert"
  title: string
  description: string
}

export function shouldNotifyTransition(
  prev: SessionGuardState | undefined,
  next: SessionGuardState,
): TransitionAlert | undefined {
  if (!next.hasActivity) return undefined

  const wasHardStopped = prev ? isHardStopped(prev) : false
  if (isHardStopped(next) && !wasHardStopped) {
    return {
      kind: "gate",
      title: "Stopped · awaiting reply",
      description: "Escalation limit reached. Open Progress to review disproven ideas and reply to continue.",
    }
  }

  const wasGated = (prev?.gatedTargets.length ?? 0) > 0
  if (next.gatedTargets.length > 0 && !wasGated) {
    return {
      kind: "gate",
      title: `Paused edits on ${fileBasename(next.gatedTargets[0])}`,
      description: "Too many failed edit-run tries in a row. Open Progress to see what failed or steer the next step.",
    }
  }

  const prevAttempts = prev?.attemptsSinceProgress ?? 0
  if (next.attemptsSinceProgress >= next.alertAttempts && prevAttempts < next.alertAttempts) {
    return {
      kind: "alert",
      title: `${next.attemptsSinceProgress} tries without a new milestone`,
      description: "The agent may be spinning. Open Progress to review recent attempts and ruled-out ideas.",
    }
  }

  return undefined
}
