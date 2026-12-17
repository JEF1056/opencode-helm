# opencode-helm

Session governance, live progress UI, stuck-loop guardrails, subagent directive sync, and a read-only Antigravity (`agy`) advisor tool for OpenCode v2.6+.

## Features

- **Mode & Safety Locks**: Enforces read-only locks in `/plan` (writable only in `~/.opencode/plan/*`) and `/debug`, with `/go` and `question`-widget auto-unlock. Splits read-only vs. mutating `osascript` calls and guards `CGEventTap`, `tccutil`, `launchctl`, `sqlite3` on live DBs, `sleep >= 15s` polling, and detached `/tmp` probes.
- **Stuck-Loop Guardrails & Recovery**: Tracks edit-run cycles, applies 3-strikes file/session gates, enforces `/tmp` probe budgets, detects alternating/repeating error loops, and unlocks when you invoke `critic`, `analyst`, `antigravity`, `progress`, or pass the declared check.
- **Live Progress Checklist & Desktop UI**: Registers the `progress` tool (`goal`, `focus`, `steps`, `disproven`, `reached`) and renders a Psychoscript `ComposerPill` + `Panel` (`dist/init.js`) with checklist, ruled-out hypotheses, and evolution timeline.
- **Directive Pinning & Compaction Preservation**: Captures user directives across turns (`<private>` and env-secret redacted, `0600`/`0700` state files under `~/.local/state/opencode-helm`), injects them into `subagent`/`task` prompts, and preserves active mode + progress ledger across compaction.
- **Read-Only `antigravity` Advisor Tool**: Wraps `agy -p ... --output-format json` inside an isolated advisor project (`~/antigravity-advisor/cli-project`) with `--agent advisor`, `--disable-slash-commands`, explicit `write_file(*)`/`command(*)` deny rules, native `progress` title, `AbortSignal`/timeout cleanup, and multi-turn `conversation` continuation.
- **Background Shell Check-In Watchdog**: Sends a single non-destructive synthetic steer if a session sits idle on a running background shell past the configured interval (default 5 min).

## Installation

```bash
git clone https://github.com/JEF1056/opencode-helm.git ~/.local/share/opencode-helm
cd ~/.local/share/opencode-helm
npm install && npm run build && npm test
```

Add the path to `"plugins"` in `~/.config/opencode/opencode.json`:

```json
{
  "plugins": [
    "/Users/yourname/.local/share/opencode-helm"
  ]
}
```

### Advisor Project Setup

The `antigravity` tool runs exclusively from `~/antigravity-advisor/cli-project` (never your active workspace):

```bash
mkdir -p ~/antigravity-advisor/cli-project/.agents/agents/advisor
git -C ~/antigravity-advisor/cli-project init
```

Place your read-only `advisor` definition in `~/antigravity-advisor/cli-project/.agents/agents/advisor/agent.md`.

## Environment Variables

| Variable | Effect |
|---|---|
| `OPENCODE_HELM_STATE_DIR` | Override state directory (default `${XDG_STATE_HOME:-~/.local/state}/opencode-helm`) |
| `OPENCODE_HELM_EVENTS_PATH` | Override telemetry JSONL path |
| `OPENCODE_HELM_TELEMETRY=0` | Disable `events.jsonl` telemetry |
| `OPENCODE_HELM_SHELL_CHECKIN_SEC` | Background shell idle check-in interval in seconds (`0` disables) |
| `OPENCODE_HELM_ADVISOR_DIR` | Override isolated advisor project directory |
| `OPENCODE_HELM_AGY_BIN` | Override `agy` binary path |

*(Legacy `OPENCODE_DEBUG_GUARD_*` environment variables are still accepted as fallbacks.)*

## Verification

```bash
npm test
npm run test:ui
npm run typecheck
npm run build
```
