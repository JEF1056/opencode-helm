import { createSignal, onCleanup, type Accessor } from "solid-js"
import type { Context, MountedSession } from "@opencode/plugin/gui"
import { shouldNotifyTransition } from "./presentation.js"
import { fetchSessionState, subscribeSessionUpdates, type SessionGuardState } from "./rpc.js"

interface SessionEntry {
  state: Accessor<SessionGuardState | undefined>
  setState: (next: SessionGuardState | undefined) => void
  session: MountedSession
  fetching: boolean
  pendingRefresh: boolean
  lastLocationKey: string
  unsubscribe?: () => void
}

function locationKey(session: MountedSession): string {
  const dir = session.location?.directory ?? ""
  const ws = session.location?.workspaceID ?? ""
  return `${dir}\n${ws}`
}

export interface GuardStore {
  getState(session: MountedSession): SessionGuardState | undefined
  refresh(session: MountedSession): Promise<void>
}

export function createGuardStore(ctx: Context): GuardStore {
  const entries = new Map<string, SessionEntry>()
  const controller = new AbortController()

  onCleanup(() => {
    controller.abort()
    for (const entry of entries.values()) {
      entry.unsubscribe?.()
    }
    entries.clear()
  })

  function notifyIfNeeded(
    session: MountedSession,
    prev: SessionGuardState | undefined,
    next: SessionGuardState,
  ) {
    const alert = shouldNotifyTransition(prev, next)
    if (!alert) return

    try {
      ctx.toast.show({
        title: alert.title,
        description: alert.description,
        variant: alert.kind === "gate" ? "error" : "default",
        icon: alert.kind === "gate" ? "warning" : "shield",
        actions: [
          {
            label: "Open Panel",
            run: () => {
              try {
                ctx.layout.open(`${ctx.id}:progress`, session)
              } catch {
                // Fail-open.
              }
            },
          },
        ],
      })
    } catch {
      // Fail-open if toast API is unavailable.
    }

    try {
      void ctx.attention.notify({
        title: alert.title,
        message: alert.description,
        variant: alert.kind === "gate" ? "error" : "default",
        session: { server: session.server.id, id: session.id },
        id: `debug-guard:${session.key}:${alert.kind}:${next.attemptsSinceProgress}`,
      })
    } catch {
      // Fail-open if attention API is unavailable.
    }
  }

  async function refresh(session: MountedSession): Promise<void> {
    const entry = ensureEntry(session)
    if (entry.fetching) {
      entry.pendingRefresh = true
      return
    }
    entry.fetching = true
    try {
      const next = await fetchSessionState(session)
      if (next) {
        const prev = entry.state()
        entry.setState(next)
        notifyIfNeeded(session, prev, next)
      }
    } catch {
      // Fail-open.
    } finally {
      entry.fetching = false
      if (entry.pendingRefresh && !controller.signal.aborted) {
        entry.pendingRefresh = false
        void refresh(entry.session)
      }
    }
  }

  function ensureEntry(session: MountedSession): SessionEntry {
    const existing = entries.get(session.key)
    const nextLoc = locationKey(session)
    if (existing) {
      existing.session = session
      if (nextLoc !== existing.lastLocationKey) {
        existing.lastLocationKey = nextLoc
        if (nextLoc !== "\n") {
          void refresh(session)
        }
      }
      return existing
    }

    const [state, setState] = createSignal<SessionGuardState | undefined>(undefined)
    const entry: SessionEntry = {
      state,
      setState,
      session,
      fetching: false,
      pendingRefresh: false,
      lastLocationKey: nextLoc,
    }
    entries.set(session.key, entry)

    entry.unsubscribe = subscribeSessionUpdates(
      session,
      (updatedSessionID) => {
        if (updatedSessionID === entry.session.id) {
          void refresh(entry.session)
        }
      },
      controller.signal,
    )

    void refresh(session)
    return entry
  }

  return {
    getState(session) {
      return ensureEntry(session).state()
    },
    refresh,
  }
}
