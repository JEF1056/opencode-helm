import { For, Show, createMemo, createSignal, onCleanup } from "solid-js"
import type { Context, IconName, MountedSession, SessionScreen } from "@opencode/plugin/gui"
import {
  formatDelta,
  formatEvolutionTimeline,
  formatRelativeTime,
  getContextualActions,
  getDisplaySteps,
  getLiveFocus,
  isChecklistStale,
  parseEvidenceLink,
  summarizeStatus,
  type TimelineTone,
} from "./presentation.js"
import type { MilestoneRecord, ProgressStep, SessionGuardState, StepStatus } from "./rpc.js"
import type { GuardStore } from "./store.js"

function createNow(intervalMs = 15_000) {
  const [now, setNow] = createSignal(Date.now())
  const timer = setInterval(() => setNow(Date.now()), intervalMs)
  onCleanup(() => clearInterval(timer))
  return now
}

function openEvidence(ctx: Context, session: MountedSession, evidence: string) {
  const parsed = parseEvidenceLink(evidence)
  if (!parsed) return
  const href = parsed.line ? `${parsed.path}:${parsed.line}` : parsed.path
  try {
    ctx.links.open({ href, session, exact: true })
  } catch {
    // Fail-open if link handler is unavailable.
  }
}

function EvidenceChip(props: { ctx: Context; session: MountedSession; evidence: string }) {
  const link = createMemo(() => parseEvidenceLink(props.evidence))
  return (
    <Show
      when={link()}
      fallback={<span class="dg-timeline-sub">{props.evidence}</span>}
    >
      {(parsed) => (
        <button
          type="button"
          class="dg-evidence-btn"
          onClick={() => openEvidence(props.ctx, props.session, props.evidence)}
        >
          <props.ctx.ui.Icon name="open-file" size="small" />
          <span>
            {parsed().path}
            {parsed().line ? `:${parsed().line}` : ""}
          </span>
        </button>
      )}
    </Show>
  )
}

function stepIcon(status: StepStatus): IconName {
  switch (status) {
    case "done":
      return "circle-check"
    case "in_progress":
      return "refresh"
    case "failed":
      return "circle-x"
    case "skipped":
      return "minus"
    case "pending":
    default:
      return "dash"
  }
}

function stepBadge(status: StepStatus): { text: string; cls: string } | undefined {
  switch (status) {
    case "in_progress":
      return { text: "In progress", cls: "dg-badge dg-badge--neutral" }
    case "failed":
      return { text: "Failed", cls: "dg-badge dg-badge--danger" }
    case "skipped":
      return { text: "Skipped", cls: "dg-badge dg-badge--neutral" }
    default:
      return undefined
  }
}

function dotClass(tone: TimelineTone): string {
  return `dg-timeline-dot dg-timeline-dot--${tone}`
}

export function ProgressPopover(props: {
  ctx: Context
  store: GuardStore
  session: MountedSession
  close: () => void
}) {
  const now = createNow()
  const state = createMemo(() => props.store.getState(props.session))
  const summary = createMemo(() => {
    const s = state()
    return s ? summarizeStatus(s) : undefined
  })
  const steps = createMemo<ProgressStep[]>(() => {
    const s = state()
    return s ? getDisplaySteps(s) : []
  })
  const visibleSteps = createMemo(() => steps().slice(0, 7))
  const hiddenCount = createMemo(() => Math.max(0, steps().length - 7))
  const panelKeys = createMemo(() => {
    try {
      return props.ctx.keybinds.keybind(`${props.ctx.id}.progress`)
    } catch {
      return [] as readonly string[]
    }
  })

  return (
    <div class="dg-popover">
      <Show
        when={state() && summary()}
        fallback={<div class="dg-empty">No edits or verification runs recorded in this session yet.</div>}
      >
        <Show when={state()}>
          {(s) => {
            const sum = () => summary()!
            const doneCount = () => steps().filter((st) => st.status === "done").length
            const totalCount = () => {
              const actionable = steps().filter((st) => st.status !== "skipped").length
              return actionable > 0 ? actionable : steps().length
            }
            const liveFocus = () => getLiveFocus(s())
            const stale = () => isChecklistStale(s())

            return (
              <>
                <Show
                  when={steps().length > 0 && sum().tone === "success"}
                  fallback={
                    <div class={`dg-hero dg-hero--${sum().tone}`}>
                      <div class="dg-hero-top">
                        <span class={`dg-badge dg-badge--${sum().tone}`}>{sum().badge}</span>
                        <Show when={s().evolution.length > 0}>
                          <span class="dg-time dg-num">
                            {formatRelativeTime(s().evolution[s().evolution.length - 1]?.ts, now())}
                          </span>
                        </Show>
                      </div>
                      <div class="dg-headline">{sum().headline}</div>
                      <div class="dg-explanation">{sum().explanation}</div>
                    </div>
                  }
                >
                  <div class="dg-section" style={{ gap: "6px" }}>
                    <div class="dg-row">
                      <div class="dg-headline dg-ellipsis">{s().goal?.trim() || "Task Progress"}</div>
                      <div class="dg-row-left">
                        <Show when={stale()}>
                          <span class="dg-badge dg-badge--warning">Checklist stale</span>
                        </Show>
                        <span class="dg-badge dg-badge--success dg-num">
                          {doneCount()}/{totalCount()}
                        </span>
                      </div>
                    </div>
                    <div class="dg-meter-track">
                      <div
                        class="dg-meter-fill dg-meter-fill--success"
                        style={{ width: `${Math.round((sum().milestoneRatio ?? 0) * 100)}%` }}
                      />
                    </div>
                    <Show when={liveFocus()}>
                      <div class="dg-focus-row">
                        <span class="dg-live-dot" />
                        <span class="dg-ellipsis">{liveFocus()}</span>
                      </div>
                    </Show>
                  </div>
                </Show>

                <Show when={steps().length > 0}>
                  <div class="dg-milestone-list">
                    <For each={visibleSteps()}>
                      {(st) => {
                        const badge = () => stepBadge(st.status)
                        return (
                          <div
                            class={`dg-milestone-compact ${st.status === "in_progress" ? "dg-milestone-compact--active" : ""}`}
                          >
                            <div class="dg-row-left" style={{ flex: 1 }}>
                              <props.ctx.ui.Icon name={stepIcon(st.status)} size="small" />
                              <div style={{ display: "flex", "flex-direction": "column", "min-width": 0, flex: 1 }}>
                                <span
                                  class={`dg-ellipsis ${st.status === "skipped" ? "dg-step-skipped-title" : ""}`}
                                  style={{ "font-weight": st.status === "in_progress" ? 600 : 400 }}
                                >
                                  {st.title}
                                </span>
                                <Show when={st.note}>
                                  {(note) => <span class="dg-time dg-ellipsis">{note()}</span>}
                                </Show>
                              </div>
                            </div>
                            <Show
                              when={badge()}
                              fallback={
                                <Show when={st.updatedAt && st.status === "done"}>
                                  <span class="dg-time dg-num">{formatRelativeTime(st.updatedAt, now())}</span>
                                </Show>
                              }
                            >
                              {(b) => <span class={b().cls}>{b().text}</span>}
                            </Show>
                          </div>
                        )
                      }}
                    </For>
                    <Show when={hiddenCount() > 0}>
                      <div class="dg-time">+{hiddenCount()} more in Details</div>
                    </Show>
                  </div>
                </Show>

                <div class="dg-footer">
                  <span class="dg-time dg-num">
                    {s().disproven.length > 0 ? `${s().disproven.length} ruled out` : ""}
                  </span>
                  <div class="dg-footer-right">
                    <Show when={panelKeys().length > 0}>
                      <props.ctx.ui.Keybind keys={panelKeys()} />
                    </Show>
                    <props.ctx.ui.Button
                      size="small"
                      variant="neutral"
                      icon="sidebar"
                      onClick={() => {
                        try {
                          props.ctx.layout.open(`${props.ctx.id}:progress`, props.session)
                        } catch {
                          // Fail-open.
                        }
                        props.close()
                      }}
                    >
                      Details
                    </props.ctx.ui.Button>
                  </div>
                </div>
              </>
            )
          }}
        </Show>
      </Show>
    </div>
  )
}

export function ProgressPanel(props: {
  ctx: Context
  store: GuardStore
  session: MountedSession
  screen: SessionScreen
}) {
  const now = createNow()
  const state = createMemo<SessionGuardState | undefined>(() => props.store.getState(props.session))
  const summary = createMemo(() => {
    const s = state()
    return s ? summarizeStatus(s) : undefined
  })
  const steps = createMemo<ProgressStep[]>(() => {
    const s = state()
    return s ? getDisplaySteps(s) : []
  })
  const reachedByTitle = createMemo(() => {
    const map = new Map<string, MilestoneRecord>()
    for (const item of state()?.reached ?? []) {
      map.set(item.milestone.trim().toLowerCase(), item)
    }
    return map
  })
  const timeline = createMemo(() => {
    const s = state()
    if (!s) return []
    return formatEvolutionTimeline(s.evolution, now())
  })
  const actions = createMemo(() => {
    const s = state()
    return s ? getContextualActions(s) : []
  })

  function prefillSteer(text: string) {
    try {
      props.screen.composer.setText(text)
      props.screen.composer.focus()
      props.ctx.toast.show({
        title: "Drafted in composer",
        description: "Review or press Enter to send.",
        variant: "default",
      })
    } catch {
      // Fail-open if composer is unavailable (e.g. subagent session).
    }
  }

  return (
    <div class="dg-panel">
      <Show
        when={state() && state()!.hasActivity && summary()}
        fallback={
          <div class="dg-hero">
            <div class="dg-headline">Session Progress</div>
            <div class="dg-explanation">
              When the agent starts a multi-step task, its checklist, current focus, and progress will appear here live.
            </div>
          </div>
        }
      >
        <Show when={state()}>
          {(s) => {
            const sum = () => summary()!
            const latestTs = () => s().evolution[s().evolution.length - 1]?.ts
            const doneCount = () => steps().filter((st) => st.status === "done").length
            const totalCount = () => {
              const actionable = steps().filter((st) => st.status !== "skipped").length
              return actionable > 0 ? actionable : steps().length
            }
            const liveFocus = () => getLiveFocus(s())
            const stale = () => isChecklistStale(s())

            return (
              <>
                {/* 1. Task Narrative Card */}
                <div class={`dg-hero dg-hero--${sum().tone}`}>
                  <div class="dg-hero-top">
                    <div class="dg-row-left">
                      <span class={`dg-badge dg-badge--${sum().tone}`}>{sum().badge}</span>
                      <Show when={(s().maxGates ?? 0) > 0 && (s().gateCount ?? 0) > 0}>
                        <span class="dg-badge dg-badge--danger dg-num">
                          Gates {s().gateCount ?? 0}/{s().maxGates ?? 0}
                        </span>
                      </Show>
                      <Show when={s().cleanRoomRequired}>
                        <span class="dg-badge dg-badge--danger">Clean-Room</span>
                      </Show>
                      <Show when={(s().activeCriticCount ?? 0) > 0}>
                        <span class="dg-badge dg-badge--warning">Critic active</span>
                      </Show>
                      <Show when={s().lastCriticVerdict && s().lastCriticVerdict !== "PASS"}>
                        <span class="dg-badge dg-badge--danger">Critic: {s().lastCriticVerdict}</span>
                      </Show>
                    </div>
                    <Show when={latestTs()}>
                      {(ts) => <span class="dg-time dg-num">Updated {formatRelativeTime(ts(), now())}</span>}
                    </Show>
                  </div>
                  <div class="dg-headline">{s().goal?.trim() || sum().headline}</div>
                  <Show when={sum().tone !== "success" || (!liveFocus() && !s().goal)}>
                    <div class="dg-explanation">{sum().explanation}</div>
                  </Show>
                  <Show when={s().lastCriticNextCheck}>
                    {(nextCheck) => (
                      <div class="dg-explanation">
                        <strong>Required Next Check:</strong> {nextCheck()}
                      </div>
                    )}
                  </Show>
                  <Show when={steps().length > 0}>
                    <div class="dg-meter" style={{ "margin-top": "2px" }}>
                      <div class="dg-meter-head">
                        <span>Checklist progress</span>
                        <span class="dg-num">
                          {doneCount()} of {totalCount()} steps done
                        </span>
                      </div>
                      <div class="dg-meter-track">
                        <div
                          class={`dg-meter-fill dg-meter-fill--${sum().tone === "danger" ? "danger" : "success"}`}
                          style={{ width: `${Math.round((sum().milestoneRatio ?? 0) * 100)}%` }}
                        />
                      </div>
                    </div>
                  </Show>
                  <Show when={liveFocus()}>
                    <div class="dg-focus-row">
                      <span class="dg-live-dot" />
                      <span>
                        <strong>Right now:</strong> {liveFocus()}
                      </span>
                    </div>
                  </Show>
                </div>

                {/* 2. Primary Task Checklist */}
                <div class="dg-section">
                  <div class="dg-row">
                    <div class="dg-row-left">
                      <span class="dg-section-title">
                        Task Checklist {steps().length > 0 ? `(${doneCount()}/${totalCount()})` : ""}
                      </span>
                      <Show when={stale()}>
                        <span class="dg-badge dg-badge--warning">Stale</span>
                      </Show>
                    </div>
                    <Show when={formatDelta(s().baselineDelta)}>
                      {(delta) => <span class="dg-chip dg-num">{delta()}</span>}
                    </Show>
                  </div>
                  <Show
                    when={steps().length > 0}
                    fallback={
                      <div class="dg-empty">
                        Steps appear here automatically as the agent tracks a multi-step plan.
                      </div>
                    }
                  >
                    <For each={steps()}>
                      {(st) => {
                        const hit = () => reachedByTitle().get(st.title.trim().toLowerCase())
                        const badge = () => stepBadge(st.status)
                        const noteText = () => st.note || hit()?.evidence || ""
                        const noteHasLink = () => (noteText() ? parseEvidenceLink(noteText()) : undefined)
                        return (
                          <div class={`dg-step-card dg-step-card--${st.status}`}>
                            <div class="dg-row">
                              <div class="dg-row-left">
                                <props.ctx.ui.Icon name={stepIcon(st.status)} size="small" />
                                <span
                                  class={st.status === "skipped" ? "dg-step-skipped-title" : ""}
                                  style={{ "font-size": "13px", "font-weight": st.status === "in_progress" ? 600 : 500 }}
                                >
                                  {st.title}
                                </span>
                              </div>
                              <Show
                                when={badge()}
                                fallback={
                                  <Show when={st.updatedAt || hit()?.ts}>
                                    <span class="dg-time dg-num">
                                      {formatRelativeTime(st.updatedAt ?? hit()?.ts, now())}
                                    </span>
                                  </Show>
                                }
                              >
                                {(b) => <span class={b().cls}>{b().text}</span>}
                              </Show>
                            </div>
                            <Show when={noteText() || (hit()?.snapshotSha || hit()?.diffStat)}>
                              <div class="dg-step-note">
                                <Show when={noteText()}>
                                  <div class="dg-actions" style={{ "align-items": "center" }}>
                                    <span>{noteText()}</span>
                                    <Show when={noteHasLink()}>
                                      <EvidenceChip ctx={props.ctx} session={props.session} evidence={noteText()} />
                                    </Show>
                                  </div>
                                </Show>
                                <Show when={hit()?.snapshotSha || hit()?.diffStat}>
                                  <div style={{ "margin-top": noteText() ? "4px" : "0" }}>
                                    <span class="dg-chip">
                                      Saved snapshot
                                      {hit()?.diffStat ? ` · ${hit()!.diffStat}` : ""}
                                    </span>
                                  </div>
                                </Show>
                              </div>
                            </Show>
                          </div>
                        )
                      }}
                    </For>
                  </Show>
                </div>

                {/* 3. What Didn't Work (only when present) */}
                <Show when={s().disproven.length > 0}>
                  <div class="dg-section">
                    <div class="dg-section-title">What Didn't Work ({s().disproven.length})</div>
                    <For each={s().disproven}>
                      {(item) => (
                        <div class="dg-card">
                          <div class="dg-row">
                            <span style={{ "font-size": "12.5px", "font-weight": 500 }}>{item.hypothesis}</span>
                            <span class="dg-time dg-num">{formatRelativeTime(item.ts, now())}</span>
                          </div>
                          <Show when={item.evidence || item.source}>
                            <div class="dg-actions">
                              <Show when={item.evidence}>
                                <EvidenceChip ctx={props.ctx} session={props.session} evidence={item.evidence} />
                              </Show>
                              <Show when={item.source}>
                                {(src) => <span class="dg-chip">source: {src()}</span>}
                              </Show>
                            </div>
                          </Show>
                        </div>
                      )}
                    </For>
                  </div>
                </Show>

                {/* 4. Collapsible Diagnostics, Activity & Steer */}
                <details class="dg-details" open={sum().tone !== "success"}>
                  <summary class="dg-details-summary">
                    <span>
                      Activity, checks & steer · {s().attemptsSinceProgress}{" "}
                      {s().attemptsSinceProgress === 1 ? "try" : "tries"} · {timeline().length}{" "}
                      {timeline().length === 1 ? "event" : "events"}
                    </span>
                    <props.ctx.ui.Icon name="chevron-down" size="small" />
                  </summary>
                  <div class="dg-details-body">
                    {/* Iteration Pace */}
                    <div class="dg-meter">
                      <div class="dg-meter-head">
                        <span>Iteration pace</span>
                        <span class="dg-num">{sum().paceLabel}</span>
                      </div>
                      <div class="dg-meter-track">
                        <div
                          class={`dg-meter-fill dg-meter-fill--${sum().tone}`}
                          style={{ width: `${Math.round(sum().paceRatio * 100)}%` }}
                        />
                      </div>
                    </div>

                    {/* Verification Check */}
                    <Show when={s().plan.check || s().lastCheck}>
                      <div class="dg-section">
                        <div class="dg-section-title">Verification Check</div>
                        <div class="dg-card">
                          <div class="dg-row">
                            <Show
                              when={s().lastCheck}
                              fallback={<span class="dg-badge dg-badge--neutral">Configured · not run yet</span>}
                            >
                              {(chk) => (
                                <span class={`dg-badge ${chk().passed ? "dg-badge--success" : "dg-badge--danger"}`}>
                                  {chk().passed ? "Passed" : `Failed · exit ${chk().exitCode ?? "?"}`}
                                </span>
                              )}
                            </Show>
                            <Show when={s().lastCheck?.ts}>
                              {(ts) => <span class="dg-time dg-num">{formatRelativeTime(ts(), now())}</span>}
                            </Show>
                          </div>
                          <div class="dg-check-cmd-wrap">{s().lastCheck?.command ?? s().plan.check}</div>
                        </div>
                      </div>
                    </Show>

                    {/* Activity Timeline */}
                    <div class="dg-section">
                      <div class="dg-section-title">Activity Timeline ({timeline().length})</div>
                      <Show
                        when={timeline().length > 0}
                        fallback={<div class="dg-empty">No activity events recorded yet.</div>}
                      >
                        <div class="dg-timeline">
                          <For each={timeline()}>
                            {(ev) => (
                              <div class="dg-timeline-item">
                                <div class="dg-timeline-rail">
                                  <div class={dotClass(ev.tone)} />
                                  <div class="dg-timeline-line" />
                                </div>
                                <div class="dg-timeline-body">
                                  <div class="dg-row">
                                    <div class="dg-row-left">
                                      <span class="dg-timeline-title">{ev.title}</span>
                                      <Show when={ev.count > 1}>
                                        <span class="dg-badge dg-badge--neutral dg-num">{ev.count}×</span>
                                      </Show>
                                    </div>
                                    <props.ctx.ui.Tooltip value={ev.exactTime || ev.ts}>
                                      <span class="dg-time dg-num">{ev.relativeTime}</span>
                                    </props.ctx.ui.Tooltip>
                                  </div>
                                  <Show
                                    when={ev.evidence}
                                    fallback={
                                      <Show when={ev.subtitle}>
                                        {(sub) => <div class="dg-timeline-sub">{sub()}</div>}
                                      </Show>
                                    }
                                  >
                                    {(evidence) => (
                                      <div class="dg-actions" style={{ "margin-top": "2px" }}>
                                        <EvidenceChip ctx={props.ctx} session={props.session} evidence={evidence()} />
                                      </div>
                                    )}
                                  </Show>
                                </div>
                              </div>
                            )}
                          </For>
                        </div>
                      </Show>
                    </div>

                    {/* Steer Next Step */}
                    <Show when={actions().length > 0}>
                      <div class="dg-section">
                        <div class="dg-section-title">Steer Next Step</div>
                        <div class="dg-actions">
                          <For each={actions()}>
                            {(item) => (
                              <props.ctx.ui.Button
                                size="small"
                                variant="neutral"
                                onClick={() => prefillSteer(item.prompt)}
                              >
                                {item.label}
                              </props.ctx.ui.Button>
                            )}
                          </For>
                        </div>
                      </div>
                    </Show>
                  </div>
                </details>
              </>
            )
          }}
        </Show>
      </Show>
    </div>
  )
}
