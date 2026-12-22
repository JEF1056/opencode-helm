import type { EvolutionEvent, EvolutionKind, ProgressStep, SessionGuardState } from "./rpc.js"

export type ComposerPillTone = "success" | "warning" | "danger"
export type IconName = string

export interface ComposerPillView {
  label: string
  icon: IconName
  tone: ComposerPillTone
  title?: string
}

function fileBasename(target: string): string {
  const normalized = target.replace(/\\/g, "/").trim()
  const parts = normalized.split("/").filter(Boolean)
  return parts.length > 0 ? parts[parts.length - 1] : target
}

function formatGateTarget(target: string): { short: string; phrase: string } {
  const clean = target.trim()
  if (clean === "__session__") return { short: "", phrase: "session edits" }
  if (clean === "__tmp_helper__") return { short: "tmp", phrase: "tmp scripts" }
  const base = fileBasename(clean)
  return { short: base, phrase: base }
}

function plural(count: number, singular: string, pluralForm: string): string {
  return count === 1 ? singular : pluralForm
}

function truncate(text: string, maxLen: number): string {
  const clean = text.trim()
  if (clean.length <= maxLen) return clean
  return `${clean.slice(0, Math.max(1, maxLen - 1))}…`
}

export function getPillTone(state: SessionGuardState): ComposerPillTone {
  if (
    state.gatedTargets.length > 0 ||
    state.attemptsSinceProgress >= state.alertAttempts ||
    (state.stopAttempts !== null && state.attemptsSinceProgress >= state.stopAttempts)
  ) {
    return "danger"
  }
  if (state.attemptsSinceProgress >= state.checkpointAttempts || state.lastCheck?.passed === false) {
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
    case "advisor":
      return "Consulted Antigravity"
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
      if (target === "__system__") return "Running shell command"
      if (target === "__tmp_helper__") return "Editing temporary script"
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
    case "advisor":
      return "Consulted Antigravity"
    case "compaction":
      return "Resuming after compaction"
    case "gate":
      return "Edits gated (reads & checks still active)"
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
  if (state.gatedTargets.length > 0) {
    const { short } = formatGateTarget(state.gatedTargets[0])
    return short ? `Edits gated · ${short}` : "Edits gated"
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

  if (state.gatedTargets.length > 0) {
    const raw = state.gatedTargets[0]
    const { phrase } = formatGateTarget(raw)
    const isSession = raw.trim() === "__session__"
    return {
      tone,
      badge: "Edits gated",
      headline: isSession
        ? "Edits gated after repeated check failures"
        : `Edits gated on ${phrase}`,
      explanation: `Only edit/write tools are gated${isSession ? "" : ` for ${phrase}`}; reads and checks keep running. Unlocks on a passing check, Critic, Analyst, or a recorded disproven finding.`,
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

export type TimelineTone = "success" | "warning" | "danger" | "neutral"

export interface TimelineItem {
  id: string
  kind: EvolutionKind
  tone: TimelineTone
  title: string
  subtitle?: string
  ts: string
  relativeTime: string
  count: number
  evidence?: string
}

function humanizeEvolutionEvent(ev: EvolutionEvent, nowMs: number): Omit<TimelineItem, "id" | "count"> {
  const relativeTime = formatRelativeTime(ev.ts, nowMs)
  const summary = ev.summary.trim()
  const detail = ev.detail?.trim()

  switch (ev.kind) {
    case "edit": {
      const target = summary.replace(/^Edited\s+/i, "").trim()
      const title =
        target === "__tmp_helper__"
          ? "Edited temporary script"
          : target === "__system__"
            ? "Updated via shell"
            : summary
      return {
        kind: ev.kind,
        tone: "neutral",
        title,
        ts: ev.ts,
        relativeTime,
      }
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
        evidence: detail,
      }
    }
    case "critic":
      return {
        kind: ev.kind,
        tone: "neutral",
        title: "Asked Critic for review",
        subtitle: "Adversarial review",
        ts: ev.ts,
        relativeTime,
      }
    case "analyst":
      return {
        kind: ev.kind,
        tone: "neutral",
        title: "Asked Analyst to investigate",
        subtitle: "Read-only deep dive",
        ts: ev.ts,
        relativeTime,
      }
    case "advisor":
      return {
        kind: ev.kind,
        tone: "neutral",
        title: "Consulted Antigravity advisor",
        subtitle: "External second opinion",
        ts: ev.ts,
        relativeTime,
      }
    case "gate": {
      let title = "Edits gated (session)"
      if (/^Gated\s+tmp\b/i.test(summary) || summary.includes("__tmp_helper__")) {
        title = "Edits gated (tmp scripts)"
      } else if (/^Gated\s+edits\b/i.test(summary) || summary.includes("__session__")) {
        title = "Edits gated (session)"
      } else {
        const match = summary.match(/^Gated\s+([^\s(]+)/i)
        if (match?.[1]) {
          const { phrase } = formatGateTarget(match[1])
          title = phrase === "session edits" ? "Edits gated (session)" : `Edits gated on ${phrase}`
        }
      }
      return {
        kind: ev.kind,
        tone: "danger",
        title,
        subtitle: "Only edit/write gated; unlocks on passing check or diagnosis",
        ts: ev.ts,
        relativeTime,
      }
    }
    case "compaction":
      return {
        kind: ev.kind,
        tone: "neutral",
        title: summary.replace(/^Compaction/i, "Compacted conversation"),
        subtitle: "Context summarized",
        ts: ev.ts,
        relativeTime,
      }
  }
}

export function formatEvolutionTimeline(events: readonly EvolutionEvent[], nowMs = Date.now()): TimelineItem[] {
  const grouped: TimelineItem[] = []
  for (let i = events.length - 1; i >= 0; i -= 1) {
    const ev = events[i]
    const prev = grouped[grouped.length - 1]
    const item = humanizeEvolutionEvent(ev, nowMs)
    if (ev.kind === "edit" && prev && prev.kind === "edit" && prev.title === item.title) {
      prev.count += 1
      continue
    }
    grouped.push({
      id: `${ev.ts}-${i}`,
      count: 1,
      ...item,
    })
  }
  return grouped
}

export type TimelineFilter = "all" | "milestones" | "checks" | "edits"

const TIMELINE_MILESTONE_KINDS = new Set<EvolutionKind>([
  "milestone",
  "disproven",
  "gate",
  "critic",
  "analyst",
  "advisor",
  "compaction",
])
const TIMELINE_CHECK_KINDS = new Set<EvolutionKind>(["check_pass", "check_fail", "attempt"])

export function filterTimelineItems(items: readonly TimelineItem[], filter: TimelineFilter): TimelineItem[] {
  if (filter === "all") return [...items]
  if (filter === "milestones") return items.filter((item) => TIMELINE_MILESTONE_KINDS.has(item.kind))
  if (filter === "checks") return items.filter((item) => TIMELINE_CHECK_KINDS.has(item.kind))
  return items.filter((item) => item.kind === "edit")
}

export interface CheckHistorySummary {
  passed: number
  failed: number
  recent: Array<{ passed: boolean; command: string; ts: string }>
}

export function summarizeChecks(events: readonly EvolutionEvent[], limit = 8): CheckHistorySummary {
  let passed = 0
  let failed = 0
  const runs: Array<{ passed: boolean; command: string; ts: string }> = []
  for (const ev of events) {
    if (ev.kind !== "check_pass" && ev.kind !== "check_fail") continue
    const isPass = ev.kind === "check_pass"
    if (isPass) passed += 1
    else failed += 1
    const command = ev.summary.replace(/^Check (?:passed|failed):\s*/i, "").trim() || ev.summary.trim()
    runs.push({ passed: isPass, command, ts: ev.ts })
  }
  const cap = limit > 0 ? limit : 0
  return {
    passed,
    failed,
    recent: cap > 0 ? runs.slice(-cap) : [],
  }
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

  const wasGated = (prev?.gatedTargets.length ?? 0) > 0
  if (next.gatedTargets.length > 0 && !wasGated) {
    const raw = next.gatedTargets[0]
    const { phrase } = formatGateTarget(raw)
    const isSession = raw.trim() === "__session__"
    return {
      kind: "gate",
      title: isSession ? "Edits gated (session)" : `Edits gated on ${phrase}`,
      description: "Only edit/write tools are gated; reads and checks keep running. Unlocks on a passing check or diagnosis.",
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
