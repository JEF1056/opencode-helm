import { Command, ComposerPill, MenuItem, Panel, Plugin, Style, type PanelTab } from "@opencode/plugin/gui"
import { ProgressPanel, ProgressPopover } from "./components.js"
import { formatPill, isCompatibleVersion } from "./presentation.js"
import { createGuardStore } from "./store.js"
import styles from "./styles.css?inline"

const PROGRESS_TAB: PanelTab = {
  id: "progress",
  title: "Progress",
  closable: "hover",
}

export default Plugin.define({
  setup(ctx) {
    const compatible = isCompatibleVersion(ctx.app?.version)
    if (!compatible) return

    try {
      try {
        ctx.add(Style, styles)
      } catch {
        // Fail-open if Style registry is unavailable.
      }

      const store = createGuardStore(ctx)
      const panelKey = `${ctx.id}:progress`

      try {
        ctx.add(ComposerPill, {
          id: "progress",
          show(input) {
            try {
              const state = store.getState(input.session)
              return formatPill(state, compatible)
            } catch {
              return undefined
            }
          },
          menu(input) {
            return (
              <ProgressPopover
                ctx={ctx}
                store={store}
                session={input.session}
                close={input.close}
              />
            )
          },
        })
      } catch {
        // Fail-open if ComposerPill registration fails.
      }

      try {
        ctx.add(Panel, {
          id: "progress",
          region: "side",
          list(input) {
            return input.open.includes("progress") ? [PROGRESS_TAB] : []
          },
          render(props) {
            return (
              <ProgressPanel
                ctx={ctx}
                store={store}
                session={props.session}
                screen={props.screen}
              />
            )
          },
        })
      } catch {
        // Fail-open if Panel registration fails.
      }

      try {
        ctx.add(MenuItem, () => {
          const session = ctx.sessions.current()
          const opened = session ? ctx.layout.stored(session).includes("progress") : false
          return {
            id: "progress",
            menu: "session.panel" as const,
            title: "Progress",
            icon: "shield" as const,
            keybind: `${ctx.id}.progress`,
            opened,
            run() {
              const current = ctx.sessions.current()
              if (current) ctx.layout.open(panelKey, current)
            },
          }
        })
      } catch {
        // Fail-open if MenuItem registration fails.
      }

      try {
        ctx.add(Command, {
          id: "progress",
          title: "Toggle Session Progress Panel",
          description: "Show milestones, check results, and activity timeline for this session",
          section: "session",
          bind: "mod+shift+p",
          slash: { name: "progress" },
          run() {
            const current = ctx.sessions.current()
            if (current) ctx.layout.toggle(panelKey, current)
          },
        })
      } catch {
        // Fail-open if Command registration fails.
      }
    } catch {
      // Fail-open on any unexpected GUI setup error.
    }
  },
})
