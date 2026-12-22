import {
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
  type TimelineFilter,
  type TimelineTone,
} from "./presentation.js"
import {
  isSessionGuardState,
  type EvolutionKind,
  type SessionGuardState,
  type StepStatus,
} from "./rpc.js"
import {
  deriveSessionStateFromMessages,
  extractRpcEventSessionId,
  isRpcNotFoundResponse,
  sessionStateKey,
} from "./remote-fallback.js"

declare function require(name: string): any

const plugin = require("@opencode/plugin")
const ui = require("@opencode/ui")

const LINE = Object.freeze({ size: 13, weight: "regular", lineHeight: 16, tracking: -0.04 })
const LINE_MED = Object.freeze({ size: 13, weight: "medium", lineHeight: 16, tracking: -0.04 })
const SUB = Object.freeze({ size: 12, weight: "regular", lineHeight: 16, tracking: -0.02 })
const MICRO = Object.freeze({ size: 11, weight: "regular", lineHeight: 14, tracking: 0.02 })
const DIVIDER = Object.freeze({ w: "full", h: 0.5, fill: "border-weak" })

function stepIcon(status: StepStatus): string {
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

function toneColor(tone: TimelineTone): string {
  switch (tone) {
    case "success":
      return "status-success"
    case "warning":
      return "status-warning"
    case "danger":
      return "status-danger"
    default:
      return "text-weak"
  }
}

function stepColor(status: StepStatus): string {
  switch (status) {
    case "done":
      return "status-success"
    case "in_progress":
      return "accent"
    case "failed":
      return "status-danger"
    default:
      return "icon-weak"
  }
}

module.exports = plugin.defineWindow((ctx: any) => {
  const Sessions = ctx.GetService("Sessions")
  const Server = ctx.GetService("Server")
  const Servers = (() => {
    try {
      return ctx.GetService("Servers")
    } catch {
      return null
    }
  })()
  const Layout = ctx.GetService("Layout")
  const Toast = ctx.GetService("Toast")
  const Links = ctx.GetService("Links")

  const states = new Map<string, SessionGuardState>()
  const inFlight = new Set<string>()
  const pending = new Map<string, { sessionID: string; serverId: string; directory?: string }>()
  const timelineFilterBySession = new Map<string, TimelineFilter>()
  const timelineExpandedBySession = new Map<string, boolean>()
  const ruledOutExpandedBySession = new Map<string, boolean>()
  const expandedRowsBySession = new Map<string, Set<string>>()
  const lastErrorByKey = new Map<string, string>()
  const nextAllowedFetchAt = new Map<string, number>()
  const rpcUnavailableServers = new Set<string>()

  function resolveServerId(sessionID: string, explicitServer?: string): string {
    if (typeof explicitServer === "string" && explicitServer.trim()) {
      return explicitServer.trim()
    }
    try {
      const routed = Sessions.Routed?.()
      if (routed?.id === sessionID && typeof routed.serverId === "string" && routed.serverId) {
        return routed.serverId
      }
      const open = Sessions.Open?.()
      if (Array.isArray(open)) {
        const hit = open.find((s: any) => s?.id === sessionID && typeof s?.serverId === "string" && s.serverId)
        if (hit) return hit.serverId
      }
      const got = Sessions.Get?.(sessionID)
      if (got && typeof got.serverId === "string" && got.serverId) {
        return got.serverId
      }
      const cur = Servers?.Current?.()
      if (typeof cur === "string" && cur) return cur
    } catch {
      // Fail open to local.
    }
    return "local"
  }

  function resolveDirectory(sessionID: string, serverId: string, explicitDir?: string): string | undefined {
    if (typeof explicitDir === "string" && explicitDir.trim()) {
      return explicitDir
    }
    try {
      const got = Sessions.Get?.(sessionID, serverId) ?? Sessions.Get?.(sessionID)
      if (got && typeof got.directory === "string" && got.directory) {
        return got.directory
      }
      const routed = Sessions.Routed?.()
      if (routed?.id === sessionID && typeof routed.directory === "string" && routed.directory) {
        return routed.directory
      }
    } catch {
      // Fail open.
    }
    return undefined
  }

  function isRowExpanded(stateKey: string, rowKey: string): boolean {
    return expandedRowsBySession.get(stateKey)?.has(rowKey) === true
  }

  function toggleRow(stateKey: string, rowKey: string) {
    let set = expandedRowsBySession.get(stateKey)
    if (!set) {
      set = new Set()
      expandedRowsBySession.set(stateKey, set)
    }
    if (set.has(rowKey)) set.delete(rowKey)
    else set.add(rowKey)
    panel?.Refresh?.()
  }

  let pill: any = null
  let panel: any = null

  function refreshUI() {
    pill?.Refresh?.()
    panel?.Refresh?.()
  }

  function notifyIfNeeded(prev: SessionGuardState | undefined, next: SessionGuardState) {
    const alert = shouldNotifyTransition(prev, next)
    if (!alert) return
    try {
      Toast.Show({
        title: alert.title,
        description: alert.description,
        variant: alert.kind === "gate" ? "error" : "default",
        icon: alert.kind === "gate" ? "warning" : "shield",
        actions: [
          {
            label: "Open Panel",
            run: () => {
              try {
                Layout.OpenPanel("progress", { sessionId: next.sessionID })
              } catch {
                // Fail-open.
              }
            },
          },
        ],
      })
    } catch {
      // Fail-open.
    }
  }

  async function refreshSession(
    sessionID: string,
    directory?: string,
    explicitServer?: string,
    opts?: { force?: boolean },
  ) {
    if (!sessionID) return
    const serverId = resolveServerId(sessionID, explicitServer)
    const key = sessionStateKey(serverId, sessionID)
    if (opts?.force) {
      rpcUnavailableServers.delete(serverId)
      nextAllowedFetchAt.delete(key)
    }
    if (inFlight.has(key)) {
      pending.set(key, { sessionID, serverId, directory })
      return
    }
    inFlight.add(key)
    try {
      const dir = resolveDirectory(sessionID, serverId, directory)
      const reqOpts = serverId ? { server: serverId, timeout: 10 } : { timeout: 10 }

      if (!rpcUnavailableServers.has(serverId)) {
        const query = dir ? `?location%5Bdirectory%5D=${Server.EncodeUri(dir)}` : ""
        let res = await Server.RequestAsync(
          "POST",
          `/api/rpc/helm/getSessionState${query}`,
          { input: { sessionID } },
          reqOpts,
        )
        if (isRpcNotFoundResponse(res) && dir) {
          res = await Server.RequestAsync(
            "POST",
            "/api/rpc/helm/getSessionState",
            { input: { sessionID } },
            reqOpts,
          )
        }
        const payload = res?.json?.output ?? res?.json?.data ?? res?.json?.result ?? res?.json
        if (res?.ok && isSessionGuardState(payload)) {
          lastErrorByKey.delete(key)
          nextAllowedFetchAt.delete(key)
          const prev = states.get(key)
          states.set(key, payload)
          notifyIfNeeded(prev, payload)
          refreshUI()
          return
        }
        if (isRpcNotFoundResponse(res)) {
          rpcUnavailableServers.add(serverId)
        } else if (res && !res.ok) {
          const msg = `RPC ${res.status}: ${res.error ?? res.text ?? "error"}`
          lastErrorByKey.set(key, msg)
          nextAllowedFetchAt.set(key, Date.now() + 5000)
          console.warn("[helm]", msg)
          refreshUI()
          return
        } else {
          const msg = `RPC unexpected payload: ${String(res?.text ?? "").slice(0, 120)}`
          lastErrorByKey.set(key, msg)
          nextAllowedFetchAt.set(key, Date.now() + 5000)
          console.warn("[helm]", msg)
          refreshUI()
          return
        }
      }

      const fallbackRes = await Server.RequestAsync(
        "GET",
        `/api/session/${Server.EncodeUri(sessionID)}/message?limit=100&order=desc`,
        undefined,
        reqOpts,
      )
      if (fallbackRes?.ok && fallbackRes.json !== undefined) {
        const derived = deriveSessionStateFromMessages(sessionID, fallbackRes.json)
        lastErrorByKey.delete(key)
        nextAllowedFetchAt.set(key, Date.now() + 1500)
        states.set(key, derived)
        refreshUI()
      } else {
        const msg = fallbackRes
          ? `Fallback ${fallbackRes.status}: ${fallbackRes.error ?? fallbackRes.text ?? "error"}`
          : "Fallback request returned empty response"
        lastErrorByKey.set(key, msg)
        nextAllowedFetchAt.set(key, Date.now() + 5000)
        console.warn("[helm]", msg)
        refreshUI()
      }
    } catch (err) {
      lastErrorByKey.set(key, String(err))
      nextAllowedFetchAt.set(key, Date.now() + 5000)
      console.error("[helm] getSessionState error:", err)
      refreshUI()
    } finally {
      inFlight.delete(key)
      const queued = pending.get(key)
      if (queued) {
        pending.delete(key)
        void refreshSession(queued.sessionID, queued.directory, queued.serverId)
      }
    }
  }

  function getOrFetch(
    sessionID: string,
    directory?: string,
    explicitServer?: string,
  ): SessionGuardState | undefined {
    const serverId = resolveServerId(sessionID, explicitServer)
    const key = sessionStateKey(serverId, sessionID)
    const existing = states.get(key)
    const allowedAt = nextAllowedFetchAt.get(key) ?? 0
    if (!existing && !inFlight.has(key) && Date.now() >= allowedAt) {
      void refreshSession(sessionID, directory, serverId)
    }
    return existing
  }

  function hGap(w: number) {
    return ui.box({ w, h: 1, shrink: false })
  }

  function inlineDot() {
    return ui.box({ w: 2, h: 2, center: true, shrink: false }, [
      ui.box({ w: 2, h: 2, radius: 1, fill: "icon-weak" }),
    ])
  }

  function rText(text: string, w: number, props: Record<string, any>) {
    return ui.row({ w, justify: "end", align: "center", shrink: false }, [ui.text(text, props)])
  }

  function subtleHint(text: string) {
    return ui.text(text, {
      size: 11,
      weight: "regular",
      lineHeight: 16,
      tracking: -0.02,
      tabular: true,
      color: "text-faint",
      opacity: 0.72,
      noWrap: true,
    })
  }

  function modeBtn(key: string, label: string, active: boolean, onPress: () => void) {
    return ui.row(
      {
        key,
        role: "button",
        h: 18,
        px: 4,
        align: "center",
        radius: 3,
        hover: "surface-hover",
        hoverTransition: 0.18,
        onPress,
      },
      [
        ui.text(label, {
          size: 11,
          weight: active ? "medium" : "regular",
          lineHeight: 14,
          color: active ? "text-muted" : "text-faint",
          opacity: active ? 0.92 : 0.48,
          noWrap: true,
        }),
      ],
    )
  }

  function rowCorners(isFirst: boolean, isLast: boolean) {
    if (isFirst && isLast) return [5.5, 5.5, 5.5, 5.5]
    if (isFirst) return [5.5, 5.5, 0, 0]
    if (isLast) return [0, 0, 5.5, 5.5]
    return undefined
  }

  function renderSectionHeader(title: string, right?: any) {
    const rightNode =
      typeof right === "string"
        ? ui.text(right, { ...MICRO, tabular: true, color: "text-faint" })
        : (right ?? null)
    return ui.row({ w: "full", h: 20, align: "center", justify: "between" }, [
      ui.text(title, { ...SUB, color: "text-muted" }),
      rightNode,
    ])
  }

  function renderLedgerCard(rows: any[]) {
    return ui.col(
      { w: "full", radius: 6, fill: "bg-base", border: "border-base", borderWidth: 0.5, pad: 0.5 },
      rows.filter(Boolean),
    )
  }

  function renderLedgerRow(opts: {
    key: string
    isFirst: boolean
    isLast: boolean
    hasTopLine: boolean
    expanded?: boolean
    clickable?: boolean
    onPress?: () => void
    children: any[]
  }) {
    return ui.frame(
      {
        key: opts.key,
        role: opts.clickable ? "button" : undefined,
        w: "full",
        h: 28,
        corners: rowCorners(opts.isFirst, opts.isLast),
        fill: opts.expanded ? "surface-1" : undefined,
        hover: opts.clickable ? "surface-hover" : undefined,
        press: opts.clickable ? "surface-press" : undefined,
        hoverTransition: 0.18,
        onPress: opts.onPress,
      },
      [
        opts.hasTopLine ? ui.box({ pin: { left: 0, right: 0, top: 0 }, h: 0.5, fill: "border-weak" }) : null,
        ui.row(
          { pin: { left: 0, right: 0, top: 0, bottom: 0 }, px: 12, gap: 8, align: "center" },
          opts.children.filter(Boolean),
        ),
      ].filter(Boolean),
    )
  }

  function renderDrilldown(key: string, isLast: boolean, children: any[]) {
    return ui.col(
      {
        key,
        w: "full",
        py: 5,
        pl: 33,
        pr: 12,
        gap: 4,
        fill: "surface-1",
        corners: isLast ? [0, 0, 5.5, 5.5] : undefined,
      },
      children.filter(Boolean),
    )
  }

  function renderInlineLink(rawEvidence: string) {
    const link = parseEvidenceLink(rawEvidence)
    if (!link) return null
    const label = link.line ? `${link.path}:${link.line}` : link.path
    return ui.row(
      {
        role: "button",
        gap: 3,
        px: 4,
        h: 20,
        radius: 3,
        align: "center",
        shrink: true,
        hover: "surface-hover",
        hoverTransition: 0.14,
        onPress: () => {
          try {
            Links.Open({ href: label })
          } catch {
            // Fail open on non-local paths.
          }
        },
      },
      [
        ui.text(label, { ...MICRO, mono: true, color: "text-faint", truncate: true, shrink: true }),
        ui.icon("arrow-up-right", { size: 10, color: "icon-weak" }),
      ],
    )
  }

  function renderExpandFooter(key: string, text: string, onPress: () => void) {
    return [
      ui.box(DIVIDER),
      ui.row(
        {
          key,
          role: "button",
          w: "full",
          h: 24,
          pl: 33,
          pr: 12,
          align: "center",
          corners: [0, 0, 5.5, 5.5],
          hover: "surface-hover",
          press: "surface-press",
          hoverTransition: 0.14,
          onPress,
        },
        [ui.text(text, { ...MICRO, tabular: true, color: "text-faint" })],
      ),
    ]
  }

  function flatTimelineVisual(kind: EvolutionKind, tone: TimelineTone): { icon: string; color: string } {
    switch (kind) {
      case "check_pass":
      case "milestone":
        return { icon: "circle-check", color: "status-success" }
      case "check_fail":
        return { icon: "circle-x", color: "status-danger" }
      case "disproven":
        return { icon: "x", color: "status-warning" }
      case "gate":
        return { icon: "pause", color: "status-danger" }
      case "edit":
        return { icon: "edit", color: "icon-weak" }
      case "attempt":
        return { icon: "terminal", color: "icon-weak" }
      case "critic":
        return { icon: "shield", color: "accent" }
      case "analyst":
        return { icon: "search", color: "status-info" }
      case "advisor":
        return { icon: "shield", color: "status-info" }
      case "compaction":
        return { icon: "history", color: "icon-weak" }
      default:
        return { icon: "circle-check", color: toneColor(tone) }
    }
  }

  function barCell(key: string, h: number, fill: string, opacity: number, help?: string) {
    return ui.box(
      { key, grow: 1, minW: 1, maxW: 28, h, radius: 1, fill: "surface-1", ...(help ? { help } : {}) },
      [ui.box({ w: "full", h: "full", radius: 1, fill, opacity })],
    )
  }

  function eventStripStyle(kind: EvolutionKind): { h: number; fill: string; opacity: number } {
    switch (kind) {
      case "check_pass":
      case "milestone":
        return { h: 36, fill: "status-success", opacity: 0.92 }
      case "check_fail":
      case "gate":
        return { h: 38, fill: "status-danger", opacity: 0.96 }
      case "disproven":
        return { h: 24, fill: "status-warning", opacity: 0.84 }
      case "critic":
      case "analyst":
        return { h: 22, fill: "status-info", opacity: 0.84 }
      case "advisor":
        return { h: 22, fill: "accent", opacity: 0.88 }
      case "edit":
        return { h: 14, fill: "accent", opacity: 0.80 }
      default:
        return { h: 8, fill: "surface-3", opacity: 0.80 }
    }
  }

  pill = ctx.AddComposerPill({
    id: "progress",
    show(props: { sessionId: string; directory: string }) {
      const state = getOrFetch(props.sessionId, props.directory)
      const view = formatPill(state, true)
      if (!view) return null
      return {
        label: view.label,
        icon: view.icon,
        tone: view.tone,
      }
    },
    renderMenu(_view: any, props: { sessionId: string; directory: string }) {
      const serverId = resolveServerId(props.sessionId)
      const stateKey = sessionStateKey(serverId, props.sessionId)
      const state = getOrFetch(props.sessionId, props.directory, serverId)
      const lastError = lastErrorByKey.get(stateKey) ?? null
      if (!state || !state.hasActivity) {
        return ui.col({ pad: 10, w: "full" }, [
          ui.text("No edits or verification runs recorded in this session yet.", {
            size: 12,
            color: "text-weak",
            wrap: true,
          }),
        ])
      }

      const sum = summarizeStatus(state)
      const steps = getDisplaySteps(state)
      const activeIdx = steps.findIndex((st) => st.status === "in_progress")
      const startIdx = activeIdx > 1 ? Math.min(activeIdx - 1, Math.max(0, steps.length - 4)) : 0
      const visibleSteps = steps.slice(startIdx, startIdx + 4)
      const hiddenCount = Math.max(0, steps.length - visibleSteps.length)
      const doneCount = steps.filter((st) => st.status === "done").length
      const actionable = steps.filter((st) => st.status !== "skipped").length
      const totalCount = actionable > 0 ? actionable : steps.length
      const pct = totalCount > 0 ? Math.round((doneCount / totalCount) * 100) : 0
      const liveFocus = getLiveFocus(state)
      const stale = isChecklistStale(state)

      return ui.col({ gap: 8, pad: 10, w: "full" }, [
        ui.row({ w: "full", align: "start", justify: "between", gap: 8 }, [
          ui.text(state.goal?.trim() || sum.headline, {
            size: 13,
            weight: "semibold",
            color: "text-strong",
            grow: 1,
            shrink: true,
            wrap: true,
          }),
          ui.row({ gap: 5, align: "center", shrink: false, pt: 2 }, [
            steps.length > 0
              ? ui.progressCircle({ percentage: pct, size: 14 })
              : null,
            ui.text(
              steps.length > 0 ? `${doneCount}/${totalCount}` : sum.badge,
              { size: 11, tabular: true, color: stale ? "status-warning" : "text-weak", noWrap: true },
            ),
          ]),
        ]),
        steps.length === 0
          ? ui.text(sum.explanation, { size: 12, color: "text-weak", wrap: true })
          : null,
        liveFocus
          ? ui.row({ w: "full", gap: 6, align: "center" }, [
              ui.loader({ size: 11 }),
              ui.text(liveFocus, { size: 11, color: "text-weak", grow: 1, shrink: true, wrap: true }),
            ])
          : null,
        visibleSteps.length > 0
          ? ui.col(
              { gap: 2, w: "full" },
              visibleSteps.map((st, i) => {
                const isActive = st.status === "in_progress"
                return ui.row({ key: `pop-step-${startIdx + i}`, w: "full", gap: 6, align: "center", py: 2 }, [
                  isActive
                    ? ui.loader({ size: 11 })
                    : ui.icon(stepIcon(st.status), { size: 12, color: stepColor(st.status) }),
                  ui.text(st.title, {
                    size: 12,
                    weight: isActive ? "medium" : "regular",
                    color: st.status === "skipped" ? "text-weaker" : isActive ? "text-strong" : "text-base",
                    grow: 1,
                    shrink: true,
                    truncate: true,
                  }),
                ])
              }),
            )
          : null,
        hiddenCount > 0
          ? ui.text(`+${hiddenCount} more in Progress panel`, { size: 11, color: "text-weaker" })
          : null,
        ui.divider(),
        ui.row({ w: "full", gap: 8, justify: "between", align: "center" }, [
          ui.button({
            text: "Open Progress panel",
            icon: "shield",
            variant: "ghost",
            size: "small",
            onPress: () => {
              Layout.OpenPanel("progress", { sessionId: props.sessionId })
            },
          }),
          ui.button({
            text: "Refresh",
            icon: "refresh",
            variant: "ghost-muted",
            size: "small",
            onPress: () => {
              void refreshSession(props.sessionId, props.directory, undefined, { force: true })
            },
          }),
        ]),
      ])
    },
  })

  panel = ctx.AddPanel({
    id: "progress",
    title: "Progress",
    icon: "shield",
    launcher: false,
    render(_view: any, props: { sessionId: string; directory: string }) {
      const wrapContent = (children: any[]) =>
        ui.col({ key: "progress-tab", w: "full", h: "full", pt: 6 }, [
          ui.col({ key: "progress-scroll", w: "full", grow: 1, minH: 0, scrollY: true }, [
            ui.col({ key: "progress-content", w: "full", px: 20, pt: 10, pb: 18, gap: 9 }, children.filter(Boolean)),
          ]),
        ])

      const serverId = resolveServerId(props.sessionId)
      const stateKey = sessionStateKey(serverId, props.sessionId)
      const state = getOrFetch(props.sessionId, props.directory, serverId)
      const lastError = lastErrorByKey.get(stateKey) ?? null
      if (!state || !state.hasActivity) {
        return wrapContent([
          ui.col(
            {
              w: "full",
              py: 32,
              px: 16,
              center: true,
              gap: 4,
              radius: 6,
              fill: "bg-base",
              border: "border-base",
              borderWidth: 0.5,
            },
            [
              ui.text("Session Progress", { ...LINE_MED, color: "text-chrome" }),
              ui.text("No edits, checks, or progress milestones recorded in this session yet.", {
                ...SUB,
                color: "text-muted",
              }),
              lastError
                ? ui.text(lastError, { ...MICRO, mono: true, color: "status-danger", wrap: true })
                : null,
            ].filter(Boolean),
          ),
        ])
      }

      const sum = summarizeStatus(state)
      const steps = getDisplaySteps(state)
      const doneCount = steps.filter((st) => st.status === "done").length
      const actionable = steps.filter((st) => st.status !== "skipped").length
      const totalCount = actionable > 0 ? actionable : steps.length
      const pct = totalCount > 0 ? Math.round((doneCount / totalCount) * 100) : 0
      const liveFocus = getLiveFocus(state)
      const stale = isChecklistStale(state)
      const allTimeline = formatEvolutionTimeline(state.evolution)
      const activeFilter = timelineFilterBySession.get(stateKey) ?? "all"
      const filteredTimeline = filterTimelineItems(allTimeline, activeFilter)
      const timelineExpanded = timelineExpandedBySession.get(stateKey) === true
      const visibleTimeline = filteredTimeline.slice(0, timelineExpanded ? 24 : 6)
      const checkSummary = summarizeChecks(state.evolution, 8)
      const hasCheckSection = Boolean(state.lastCheck || state.plan.check)
      const checkRatioText =
        checkSummary.passed + checkSummary.failed > 0
          ? checkSummary.failed > 0
            ? `${checkSummary.passed} passed · ${checkSummary.failed} failed`
            : `${checkSummary.passed} passed`
          : state.plan.check
            ? "Ready"
            : undefined
      const ruledOutAll = state.disproven.length > 0 ? [...state.disproven].reverse() : []
      const ruledOutExpanded = ruledOutExpandedBySession.get(stateKey) === true
      const visibleRuledOut = ruledOutExpanded ? ruledOutAll : ruledOutAll.slice(0, 3)
      const now = Date.now()
      const lastTs = state.progressUpdatedAt ?? state.evolution[state.evolution.length - 1]?.ts
      const checkInlineSummary =
        checkSummary.passed + checkSummary.failed > 0
          ? checkSummary.failed > 0
            ? `${checkSummary.passed} pass · ${checkSummary.failed} fail`
            : `${checkSummary.passed} pass`
          : null
      const metaParts = [
        steps.length > 0 ? `${doneCount} / ${totalCount}` : null,
        `${state.attemptsSinceProgress} ${state.attemptsSinceProgress === 1 ? "try" : "tries"}`,
        checkInlineSummary,
        lastTs ? formatRelativeTime(lastTs, now) : null,
      ].filter((part): part is string => Boolean(part))
      const stripEvents = state.evolution.slice(-32)
      const stripStart = Math.max(1, state.evolution.length - stripEvents.length + 1)

      const headMetaNodes: any[] = []
      for (let i = 0; i < metaParts.length; i++) {
        headMetaNodes.push(hGap(7), inlineDot(), hGap(7))
        headMetaNodes.push(
          ui.text(metaParts[i], { ...LINE, tabular: true, color: "text-muted", noWrap: true }),
        )
      }
      if (stale) {
        const refMs = state.progressUpdatedAt ? Date.parse(state.progressUpdatedAt) : Number.NaN
        const timeStale = Number.isFinite(refMs) && now - refMs >= 5 * 60 * 1000
        const staleLabel =
          !timeStale && (state.toolsSinceProgress ?? 0) >= 10
            ? `${state.toolsSinceProgress} tools since update`
            : "Stale"
        headMetaNodes.push(hGap(7), ui.text(staleLabel, { ...MICRO, color: "status-warning", noWrap: true }))
      }

      const stepsRows: any[] = []
      for (let idx = 0; idx < steps.length; idx++) {
        const st = steps[idx]
        const rowKey = `step-${idx}-${st.title}`
        const canExpand = Boolean(st.note)
        const expanded = canExpand && isRowExpanded(stateKey, rowKey)
        const isActive = st.status === "in_progress"
        const isFailed = st.status === "failed"
        const isLastStep = idx === steps.length - 1
        stepsRows.push(
          renderLedgerRow({
            key: rowKey,
            isFirst: idx === 0,
            isLast: isLastStep && !expanded,
            hasTopLine: stepsRows.length > 0,
            expanded: isActive || expanded,
            clickable: canExpand,
            onPress: canExpand ? () => toggleRow(stateKey, rowKey) : undefined,
            children: [
              isActive
                ? ui.loader({ size: 12 })
                : ui.icon(stepIcon(st.status), { size: 13, color: stepColor(st.status) }),
              ui.text(st.title, {
                ...(isActive || expanded ? LINE_MED : LINE),
                color: st.status === "skipped" ? "text-faint" : "text-chrome",
                truncate: true,
                shrink: true,
                minW: 0,
                grow: 1,
              }),
              isActive
                ? rText("Active", 56, { ...MICRO, tabular: true, color: "accent", noWrap: true })
                : isFailed
                  ? rText("Failed", 56, { ...MICRO, tabular: true, color: "status-danger", noWrap: true })
                  : st.updatedAt
                    ? rText(formatRelativeTime(st.updatedAt, now), 56, {
                        ...MICRO,
                        tabular: true,
                        color: "text-faint",
                        noWrap: true,
                      })
                    : null,
            ],
          }),
        )
        if (expanded && st.note) {
          stepsRows.push(
            renderDrilldown(`step-x-${idx}`, isLastStep, [
              ui.text(st.note, { ...SUB, color: "text-muted", wrap: true, selectable: true }),
            ]),
          )
        }
      }

      const timelineHasFooter = filteredTimeline.length > 6
      const timelineRows: any[] = []
      if (visibleTimeline.length === 0) {
        timelineRows.push(
          ui.row({ w: "full", h: 36, center: true, corners: [5.5, 5.5, 5.5, 5.5] }, [
            ui.text(`No ${activeFilter} events recorded yet.`, { ...MICRO, color: "text-faint" }),
          ]),
        )
      } else {
        for (let idx = 0; idx < visibleTimeline.length; idx++) {
          const item = visibleTimeline[idx]
          const rowKey = `tl-${item.id}`
          const vis = flatTimelineVisual(item.kind, item.tone)
          const linkSource = item.evidence ?? (item.kind === "edit" ? item.subtitle : undefined)
          const link = linkSource ? parseEvidenceLink(linkSource) : undefined
          const isCommandSub =
            item.kind === "attempt" || item.kind === "check_pass" || item.kind === "check_fail"
          const hasDetails = Boolean(
            (item.subtitle && (!link || item.subtitle !== linkSource)) || (item.evidence && !link),
          )
          const expanded = hasDetails && isRowExpanded(stateKey, rowKey)
          const isLastItem = idx === visibleTimeline.length - 1 && !timelineHasFooter
          const hasRightFill = Boolean(link && linkSource) || Boolean(item.subtitle && !expanded)
          timelineRows.push(
            renderLedgerRow({
              key: item.id,
              isFirst: idx === 0,
              isLast: isLastItem && !expanded,
              hasTopLine: timelineRows.length > 0,
              expanded,
              clickable: hasDetails,
              onPress: hasDetails ? () => toggleRow(stateKey, rowKey) : undefined,
              children: [
                ui.icon(vis.icon, { size: 13, color: vis.color }),
                ui.text(item.title, {
                  ...(item.tone !== "neutral" || expanded ? LINE_MED : LINE),
                  color: item.tone !== "neutral" ? toneColor(item.tone) : "text-chrome",
                  truncate: true,
                  shrink: true,
                  minW: 0,
                  grow: hasRightFill ? undefined : 1,
                }),
                item.count > 1 ? subtleHint(`×${item.count}`) : null,
                link && linkSource
                  ? ui.row({ grow: 1, shrink: true, minW: 0, justify: "end" }, [renderInlineLink(linkSource)])
                  : item.subtitle && !expanded
                    ? ui.text(item.subtitle, {
                        ...MICRO,
                        mono: isCommandSub,
                        color: "text-faint",
                        opacity: 0.72,
                        noWrap: true,
                        fadeOut: true,
                        grow: 1,
                        shrink: true,
                        minW: 0,
                      })
                    : null,
                rText(formatRelativeTime(item.ts, now), 46, {
                  ...MICRO,
                  tabular: true,
                  color: "text-faint",
                  noWrap: true,
                }),
              ],
            }),
          )
          if (expanded) {
            timelineRows.push(
              renderDrilldown(`tl-x-${item.id}`, isLastItem, [
                ui.text(item.subtitle || item.evidence || "", {
                  ...SUB,
                  mono: isCommandSub,
                  color: "text-muted",
                  wrap: true,
                  selectable: true,
                }),
              ]),
            )
          }
        }
        if (timelineHasFooter) {
          timelineRows.push(
            ...renderExpandFooter(
              "tl-more",
              timelineExpanded
                ? "Show fewer"
                : `Show ${Math.min(24, filteredTimeline.length) - 6} more${filteredTimeline.length > 24 ? ` (${filteredTimeline.length} total)` : ""}`,
              () => {
                timelineExpandedBySession.set(stateKey, !timelineExpanded)
                panel?.Refresh?.()
              },
            ),
          )
        }
      }

      const ruledOutHasFooter = ruledOutAll.length > 3
      const ruledOutRows: any[] = []
      for (let idx = 0; idx < visibleRuledOut.length; idx++) {
        const item = visibleRuledOut[idx]
        const rowKey = `disp-${idx}-${item.ts}`
        const evText = item.evidence?.trim() ?? ""
        const parsed = evText ? parseEvidenceLink(evText) : undefined
        const bareToken = parsed ? (parsed.line ? `${parsed.path}:${parsed.line}` : parsed.path) : ""
        const hasExtraText = Boolean(
          evText && (!parsed || (evText !== bareToken && !evText.startsWith(`${bareToken}:`))),
        )
        const canExpand = hasExtraText || item.hypothesis.length > 48
        const expanded = canExpand && isRowExpanded(stateKey, rowKey)
        const isLastItem = idx === visibleRuledOut.length - 1 && !ruledOutHasFooter
        ruledOutRows.push(
          renderLedgerRow({
            key: rowKey,
            isFirst: idx === 0,
            isLast: isLastItem && !expanded,
            hasTopLine: ruledOutRows.length > 0,
            expanded,
            clickable: canExpand,
            onPress: canExpand ? () => toggleRow(stateKey, rowKey) : undefined,
            children: [
              ui.icon("x", { size: 13, color: "status-warning" }),
              ui.text(item.hypothesis, {
                ...(expanded ? LINE_MED : LINE),
                color: "text-chrome",
                truncate: true,
                shrink: true,
                minW: 0,
                grow: 1,
              }),
              parsed ? renderInlineLink(evText) : null,
              rText(formatRelativeTime(item.ts, now), 46, {
                ...MICRO,
                tabular: true,
                color: "text-faint",
                noWrap: true,
              }),
            ],
          }),
        )
        if (expanded) {
          ruledOutRows.push(
            renderDrilldown(`disp-x-${idx}`, isLastItem, [
              item.hypothesis.length > 48
                ? ui.text(item.hypothesis, { ...SUB, color: "text-chrome", wrap: true })
                : null,
              hasExtraText
                ? ui.text(evText, { ...SUB, color: "text-muted", wrap: true, selectable: true })
                : null,
            ]),
          )
        }
      }
      if (ruledOutHasFooter) {
        ruledOutRows.push(
          ...renderExpandFooter(
            "disp-more",
            ruledOutExpanded ? "Show fewer" : `Show ${ruledOutAll.length - 3} earlier`,
            () => {
              ruledOutExpandedBySession.set(stateKey, !ruledOutExpanded)
              panel?.Refresh?.()
            },
          ),
        )
      }

      return wrapContent([
        // 1. Header + 4px ShareBar Rail
        ui.col({ key: "pg-head", w: "full", gap: 8 }, [
          ui.row({ w: "full", align: "center", justify: "between", gap: 8 }, [
            ui.row({ align: "center", gap: 0, shrink: true, minW: 0 }, [
              ui.progressCircle({
                appearance: "indicator",
                size: 16,
                strokeWidth: 2,
                percentage: steps.length > 0 ? pct : 0,
                overlay: "surface-press",
              }),
              hGap(7),
              ui.text(steps.length > 0 ? `${pct}%` : sum.badge, {
                size: 16,
                weight: "medium",
                lineHeight: 20,
                tracking: -0.04,
                tabular: true,
                color: steps.length > 0 ? "text-chrome" : toneColor(sum.tone),
                noWrap: true,
              }),
              ...headMetaNodes,
            ]),
            ui.row({ gap: 2, align: "center", shrink: false }, [
              ui.row(
                {
                  key: "pg-refresh",
                  role: "button",
                  h: 24,
                  w: 24,
                  center: true,
                  radius: 4,
                  hover: "surface-hover",
                  hoverTransition: 0.18,
                  help: "Refresh session progress",
                  onPress: () => {
                    void refreshSession(props.sessionId, props.directory, serverId, { force: true })
                  },
                },
                [ui.icon("refresh", { size: 13, color: "icon-weak" })],
              ),
            ]),
          ]),

          ui.frame(
            { key: "pg-rail", w: "full", h: 8, shrink: false },
            [
              ui.box({ pin: { left: 0, right: 0, top: 2 }, h: 4, radius: 1.5, fill: "surface-2" }),
              steps.length > 0
                ? ui.row(
                    { pin: { left: 0, right: 0, top: 2 }, h: 4, gap: 1, align: "center" },
                    steps.map((st, idx) =>
                      ui.box({
                        key: `rs-${idx}`,
                        grow: 1,
                        h: 4,
                        radius: 1,
                        fill:
                          st.status === "done"
                            ? "status-success"
                            : st.status === "in_progress"
                              ? "accent"
                              : st.status === "failed"
                                ? "status-danger"
                                : "surface-3",
                        opacity: 0.92,
                      }),
                    ),
                  )
                : null,
            ].filter(Boolean),
          ),

          ui.col({ w: "full", gap: 2 }, [
            ui.text(state.goal?.trim() || sum.headline, { ...SUB, color: "text-muted", truncate: true }),
            liveFocus
              ? ui.row({ w: "full", gap: 6, align: "center" }, [
                  ui.loader({ size: 11 }),
                  ui.text(liveFocus, { ...MICRO, color: "text-faint", truncate: true, grow: 1, shrink: true, minW: 0 }),
                ])
              : steps.length === 0
                ? ui.text(sum.explanation, { ...MICRO, color: "text-faint", truncate: true })
                : null,
          ].filter(Boolean)),
        ]),

        // 2. Steps
        steps.length > 0
          ? ui.col({ key: "sec-steps", w: "full", gap: 4 }, [
              renderSectionHeader("Steps", `${doneCount}/${totalCount}`),
              renderLedgerCard(stepsRows),
            ])
          : null,

        // 3. Activity
        allTimeline.length > 0
          ? ui.col({ key: "sec-activity", w: "full", gap: 4 }, [
              renderSectionHeader(
                "Activity",
                allTimeline.length >= 2
                  ? ui.row(
                      { gap: 2 },
                      (
                        [
                          { id: "all", label: "All" },
                          { id: "milestones", label: "Milestones" },
                          { id: "checks", label: "Checks" },
                          { id: "edits", label: "Edits" },
                        ] as const
                      ).map((tab) =>
                        modeBtn(`tl-tab-${tab.id}`, tab.label, activeFilter === tab.id, () => {
                          timelineFilterBySession.set(stateKey, tab.id)
                          timelineExpandedBySession.set(stateKey, false)
                          panel?.Refresh?.()
                        }),
                      ),
                    )
                  : `${allTimeline.length} events`,
              ),

              stripEvents.length >= 2
                ? ui.col(
                    {
                      w: "full",
                      px: 10,
                      pt: 8,
                      pb: 5,
                      gap: 4,
                      radius: 6,
                      fill: "surface-1",
                      border: "border-weak",
                      borderWidth: 0.5,
                    },
                    [
                      ui.frame({ key: "pg-bars", w: "full", h: 44, shrink: false }, [
                        ui.row(
                          { pin: { left: 0, right: 0, top: 3, bottom: 1 }, gap: 2, align: "end" },
                          stripEvents.map((ev, idx) => {
                            const bar = eventStripStyle(ev.kind)
                            return barCell(`pb-${idx}`, bar.h, bar.fill, bar.opacity, `${ev.kind}: ${ev.summary}`)
                          }),
                        ),
                      ]),
                      ui.row({ w: "full", align: "center", justify: "between" }, [
                        ui.text(`#${stripStart}`, { size: 10, tabular: true, color: "text-faint" }),
                        ui.text(
                          filteredTimeline.length === allTimeline.length
                            ? `${allTimeline.length} events`
                            : `${filteredTimeline.length} of ${allTimeline.length}`,
                          { size: 10, tabular: true, color: "text-faint" },
                        ),
                        ui.text(`#${state.evolution.length}`, { size: 10, tabular: true, color: "text-muted" }),
                      ]),
                    ],
                  )
                : null,

              renderLedgerCard(timelineRows),
            ].filter(Boolean))
          : null,

        // 4. Verification
        hasCheckSection
          ? ui.col({ key: "sec-check", w: "full", gap: 4 }, [
              renderSectionHeader("Verification", checkRatioText),
              renderLedgerCard([
                (() => {
                  const lc = state.lastCheck
                  const statusIcon = lc ? (lc.passed ? "circle-check" : "circle-x") : "clock"
                  const statusInk = lc ? (lc.passed ? "status-success" : "status-danger") : "text-muted"
                  const statusLabel = lc ? (lc.passed ? "Passed" : "Failed") : "Ready"
                  return renderLedgerRow({
                    key: "chk-status",
                    isFirst: true,
                    isLast: false,
                    hasTopLine: false,
                    children: [
                      ui.icon(statusIcon, { size: 13, color: statusInk }),
                      ui.text(statusLabel, { ...LINE_MED, color: statusInk }),
                      lc && lc.exitCode !== null && lc.exitCode !== undefined
                        ? subtleHint(`exit ${lc.exitCode}`)
                        : null,
                      ui.spacer({ grow: 1 }),
                      rText(lc ? formatRelativeTime(lc.ts, now) : "Not run yet", 72, {
                        ...MICRO,
                        tabular: true,
                        color: "text-faint",
                        noWrap: true,
                      }),
                    ],
                  })
                })(),
                ui.box(DIVIDER),
                ui.row(
                  {
                    w: "full",
                    px: 12,
                    py: 7,
                    gap: 8,
                    align: "start",
                    corners: [0, 0, 5.5, 5.5],
                  },
                  [
                    ui.box({ pt: 2, shrink: false }, [
                      ui.icon("terminal", { size: 13, color: "icon-weak" }),
                    ]),
                    ui.text(state.lastCheck?.command ?? state.plan.check ?? "", {
                      ...SUB,
                      mono: true,
                      color: "text-muted",
                      wrap: true,
                      selectable: true,
                      grow: 1,
                      shrink: true,
                      minW: 0,
                    }),
                  ],
                ),
              ]),
            ])
          : null,

        // 5. Ruled Out
        ruledOutAll.length > 0
          ? ui.col({ key: "sec-ruled-out", w: "full", gap: 4 }, [
              renderSectionHeader("Ruled out", String(ruledOutAll.length)),
              renderLedgerCard(ruledOutRows),
            ])
          : null,
      ])
    },
  })

  ctx.AddMenuItem({
    menu: "session.panel",
    id: "progress",
    title: "Progress",
    icon: "shield",
    keybind: "helm.progress",
    opened(sessionId: string) {
      return Layout.PanelState("progress", sessionId) !== "closed"
    },
    run(sessionId?: string) {
      Layout.OpenPanel("progress", sessionId ? { sessionId } : undefined)
    },
  })

  ctx.AddCommand({
    id: "progress",
    title: "Toggle Session Progress Panel",
    description: "Show milestones, check results, and activity timeline for this session",
    section: "session",
    bind: "mod+shift+p",
    slash: { name: "progress" },
    requiresSession: true,
    run() {
      Layout.TogglePanel("progress")
    },
  })

  function subscribeServerEvent(prefix: string, handler: (ev: any) => void) {
    try {
      return Server.OnEvent(prefix, { server: "*" }).Connect(handler)
    } catch {
      return Server.OnEvent(prefix).Connect(handler)
    }
  }

  const eventSub = subscribeServerEvent("rpc.helm.updated", (ev: any) => {
    const sid = extractRpcEventSessionId(ev)
    const srv = typeof ev?.serverId === "string" ? ev.serverId : typeof ev?.server === "string" ? ev.server : undefined
    if (srv) rpcUnavailableServers.delete(srv)
    if (sid) {
      void refreshSession(sid, ev?.directory, srv)
    }
  })

  const routedSub = Sessions.RoutedChanged.Connect((session: any) => {
    if (session?.id) {
      void refreshSession(session.id, session.directory, session.serverId)
      refreshUI()
    }
  })

  const sessionSub = subscribeServerEvent("session.step.ended", (ev: any) => {
    const sid = ev?.data?.sessionID
    const srv = typeof ev?.serverId === "string" ? ev.serverId : typeof ev?.server === "string" ? ev.server : undefined
    if (typeof sid === "string" && sid) {
      void refreshSession(sid, ev?.directory, srv)
    }
  })

  const toolSub = subscribeServerEvent("session.tool.", (ev: any) => {
    if (ev?.type !== "session.tool.ended" && ev?.type !== "session.tool.completed") return
    const sid = ev?.data?.sessionID
    const srv = typeof ev?.serverId === "string" ? ev.serverId : typeof ev?.server === "string" ? ev.server : undefined
    if (typeof sid === "string" && sid && srv && rpcUnavailableServers.has(srv)) {
      void refreshSession(sid, ev?.directory, srv)
    }
  })

  const connectedSub =
    Server.Connected && typeof Server.Connected.Connect === "function"
      ? Server.Connected.Connect((up: boolean) => {
          if (!up) return
          rpcUnavailableServers.clear()
          nextAllowedFetchAt.clear()
          const routed = Sessions.Routed()
          if (routed?.id) {
            void refreshSession(routed.id, routed.directory, routed.serverId)
          }
        })
      : null

  const serversChangedSub =
    Servers?.Changed && typeof Servers.Changed.Connect === "function"
      ? Servers.Changed.Connect(() => {
          nextAllowedFetchAt.clear()
          const routed = Sessions.Routed()
          if (routed?.id) {
            void refreshSession(routed.id, routed.directory, routed.serverId)
          }
        })
      : null

  const initial = Sessions.Routed()
  if (initial?.id) {
    void refreshSession(initial.id, initial.directory, initial.serverId)
  }

  ctx.Disposing.Connect(() => {
    eventSub?.Disconnect?.()
    sessionSub?.Disconnect?.()
    toolSub?.Disconnect?.()
    routedSub?.Disconnect?.()
    connectedSub?.Disconnect?.()
    serversChangedSub?.Disconnect?.()
  })
})
