import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  PRUNED_OPENCODE_SKILLS,
  appendNudgeToResult,
  autoBoundReadInput,
  createAutomationChecker,
  createSessionModeTracker,
  createShellWatchdog,
  createStuckTracker,
  enrichSubagentDescription,
  evaluateShellPermission,
  evaluateSubagentRouting,
  evaluateWriteFootgun,
  getSubagentKind,
  injectDirectivesIntoSubagentInput,
  loadCommandTemplates,
  pruneDirectiveFiles,
  pruneLedgerFiles,
  redactValue,
  resolveShellCheckinMs,
  resolveShellRepeatMs,
} from "./guard.mjs";
import { createAntigravityTool } from "./advisor.mjs";
import { HELM_RPC } from "./rpc-contract.mjs";

const TIP_GATE_CHECKPOINT_EVENTS = new Set([
  "budget_tip",
  "active_child_edit_tip",
  "micro_edit_tip",
  "diff_tip",
  "circuit_breaker_gate",
  "checkpoint_checkin",
  "alert_attempts",
  "stop_attempts_reached",
]);

function extractModelName(model) {
  if (typeof model === "string" && model.trim()) return model.trim();
  if (model && typeof model === "object") {
    if (model.providerID && model.modelID) return `${model.providerID}/${model.modelID}`;
    const candidate = model.id ?? model.modelID ?? model.name;
    if (typeof candidate === "string" && candidate.trim()) return candidate.trim();
  }
  return null;
}

function resolveDefaultStateDir() {
  if (process.env.OPENCODE_HELM_STATE_DIR) {
    return process.env.OPENCODE_HELM_STATE_DIR;
  }
  if (process.env.OPENCODE_DEBUG_GUARD_STATE_DIR) {
    return process.env.OPENCODE_DEBUG_GUARD_STATE_DIR;
  }
  const xdgState = process.env.XDG_STATE_HOME || path.join(os.homedir(), ".local", "state");
  return path.join(xdgState, "opencode-helm");
}

function logGuardEvent(event, detail = {}, sessionID = null, lastModelBySession = null) {
  try {
    if (
      process.env.OPENCODE_HELM_TELEMETRY === "0" ||
      process.env.OPENCODE_DEBUG_GUARD_TELEMETRY === "0"
    ) {
      return;
    }
    const target =
      process.env.OPENCODE_HELM_EVENTS_PATH ||
      process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH ||
      path.join(resolveDefaultStateDir(), "events.jsonl");
    fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
    const payload = redactValue(detail && typeof detail === "object" ? detail : {});
    if (TIP_GATE_CHECKPOINT_EVENTS.has(event)) {
      if (payload.model === undefined) {
        payload.model = sessionID && lastModelBySession ? (lastModelBySession.get(sessionID) ?? null) : null;
      }
      if (payload.followed === undefined) {
        payload.followed = null;
      }
    }
    const line = JSON.stringify({
      ts: new Date().toISOString(),
      sessionID,
      event,
      ...payload,
    });
    fs.appendFileSync(target, `${line}\n`, { encoding: "utf8", mode: 0o600 });
    try { fs.chmodSync(target, 0o600); } catch { /* ignore */ }
  } catch {
    // Telemetry must never throw or block tool execution.
  }
}

function extractResultText(result) {
  if (!result || typeof result !== "object") return "";
  if (typeof result.content === "string") return result.content;
  if (Array.isArray(result.content)) {
    return result.content
      .filter((part) => part && part.type === "text" && typeof part.text === "string")
      .map((part) => part.text)
      .join("\n");
  }
  if (typeof result.output === "string") return result.output;
  return "";
}

export default {
  id: "helm",

  async setup(ctx) {
    const stateDir = ctx.options?.stateDir ?? resolveDefaultStateDir();
    const directivesDir =
      ctx.options?.directivesPath === null
        ? null
        : (ctx.options?.directivesDir ?? path.join(stateDir, "directives"));
    const ledgerDir =
      ctx.options?.ledgerPath === null || ctx.options?.ledgerDir === null
        ? null
        : (ctx.options?.ledgerDir ?? (ctx.options?.directivesPath === null ? null : path.join(stateDir, "ledger")));
    if (directivesDir) {
      pruneDirectiveFiles(directivesDir);
    }
    if (ledgerDir) {
      pruneLedgerFiles(ledgerDir);
    }
    const lastModelBySession = new Map();
    let emitRpcUpdated = () => {};
    const commandTemplates = loadCommandTemplates(ctx.options?.configPath);
    const maxParallelSubagents = ctx.options?.maxParallelSubagents ?? 3;
    const hasActiveAutomation =
      ctx.options?.hasActiveAutomation ??
      createAutomationChecker({ dbPath: ctx.options?.opencodeDbPath });
    const tracker = createStuckTracker({
      directivesDir,
      directivesPath: ctx.options?.directivesPath,
      ledgerDir,
      ledgerPath: ctx.options?.ledgerPath,
      commandTemplates,
      checkpointAttempts: ctx.options?.checkpointAttempts ?? 8,
      alertAttempts: ctx.options?.alertAttempts ?? 16,
      stopAttempts: ctx.options?.stopAttempts ?? null,
      stopMode: ctx.options?.stopMode ?? "ask",
      gateMode: ctx.options?.gateMode ?? "soft",
      maxParallelSubagents,
      hasActiveAutomation,
      onStateChange: (sid) => emitRpcUpdated(sid),
      onEvent: (type, detail) => {
        const { sessionID: sid, ...rest } = detail || {};
        logGuardEvent(type, rest, sid ?? null, lastModelBySession);
      },
    });
    if (typeof ctx.rpc?.register === "function") {
      try {
        const rpcHandle = await ctx.rpc.register(HELM_RPC, {
          getSessionState: async ({ sessionID }) => tracker.getSessionState(sessionID),
        });
        const emitFn =
          typeof rpcHandle?.events?.emit === "function"
            ? (ev, payload) => rpcHandle.events.emit(ev, payload)
            : typeof rpcHandle?.emit === "function"
              ? (ev, payload) => rpcHandle.emit(ev, payload)
              : null;
        if (emitFn) {
          emitRpcUpdated = (sessionID) => {
            if (!sessionID) return;
            try {
              emitFn("updated", { sessionID });
            } catch {
              // Fail open on RPC emit errors.
            }
          };
        }
      } catch {
        // Fail open if ctx.rpc.register is unavailable or rejects.
      }
    }
    const modeTracker = createSessionModeTracker();
    const shellCheckinMs = resolveShellCheckinMs(ctx.options, process.env);
    const shellRepeatMs = resolveShellRepeatMs(ctx.options, process.env);
    const shellWatchdog = createShellWatchdog({
      checkinMs: shellCheckinMs,
      repeatUnwatchedMs: shellRepeatMs,
      hasActiveAutomation,
      isShellChecked: tracker.isShellChecked,
      markShellChecked: tracker.markShellChecked,
      onCheckin: async ({ sessionID, shellID, command, elapsedSec, text }) => {
        logGuardEvent("shell_checkin", { shellID, elapsedSec, command }, sessionID, lastModelBySession);
        if (typeof ctx.session?.synthetic === "function") {
          try {
            await ctx.session.synthetic({
              sessionID,
              text,
              description: "Background shell check-in",
              delivery: "steer",
              resume: true,
            });
          } catch {
            // Fail open if session ended or disappeared before check-in fired.
          }
        }
      },
    });

    if (typeof ctx.skill?.transform === "function") {
      await ctx.skill.transform((editor) => {
        for (const id of PRUNED_OPENCODE_SKILLS) {
          if (editor.get(id)) editor.remove(id);
        }
      });
    }

    if (typeof ctx.tool?.transform === "function") {
      await ctx.tool.transform((editor) => {
        if (typeof editor.update === "function") {
          editor.update("subagent", (tool) => {
            if (tool && typeof tool.description === "string") {
              tool.description = enrichSubagentDescription(tool.description, { maxParallelSubagents });
            }
          });
        }
        if (typeof editor.add === "function" && (typeof editor.get !== "function" || !editor.get("progress"))) {
          editor.add({
            id: "progress",
            name: "progress",
            description:
              "Maintain a live, human-readable task checklist and current focus shown in the Progress panel. Write for the user watching the UI in plain English (avoid cryptic shorthand or raw symbol names unless needed). For multi-step tasks (3+ steps), call progress({ goal, focus, steps }) alongside your tool calls: (1) set a clear 1-line goal, (2) list 3-8 short imperative steps (pending/in_progress/done/skipped/failed), (3) advance steps promptly as phases finish—always adding a concise `note` with what you found, changed, or verified when marking a step done or failed, and (4) keep `focus` current (3-8 words). Also call with action: 'disproven' whenever you rule out a hypothesis so the user sees what was eliminated. Skip for 1-2 step replies.",
            input: {
              type: "object",
              properties: {
                action: { type: "string", enum: ["update", "plan", "reached", "disproven", "status"] },
                goal: {
                  type: "string",
                  description: "Clear 1-line summary of the user-facing outcome you are working toward.",
                },
                focus: {
                  type: "string",
                  description: "Plain-English 3-8 word present-participle phrase of what you are doing right now.",
                },
                steps: {
                  type: "array",
                  description: "Ordered 3-8 step checklist. Keep exactly one step in_progress while working, and attach a concrete `note` when a step becomes done or failed.",
                  items: {
                    type: "object",
                    properties: {
                      title: { type: "string", description: "Short, readable 2-7 word imperative title in plain English." },
                      status: { type: "string", enum: ["pending", "in_progress", "done", "skipped", "failed"] },
                      note: { type: "string", description: "Concise 1-line outcome, finding, or verification result (required when done or failed)." },
                    },
                    required: ["title", "status"],
                  },
                },
                milestones: { type: "array", items: { type: "string" } },
                check: { type: "string" },
                milestone: { type: "string" },
                hypothesis: { type: "string" },
                evidence: { type: "string" },
              },
            },
            options: { codemode: false },
            execute: async (args, toolCtx) => {
              const sid = toolCtx?.sessionID ?? args?.sessionID ?? null;
              const workDir =
                toolCtx?.directory ??
                ctx.location?.directory ??
                ctx.location?.project?.directory ??
                process.cwd();
              const summary = tracker.recordProgress(sid, args, { workDir });
              return {
                content: [{ type: "text", text: summary }],
              };
            },
          });
        }
        if (
          ctx.options?.advisor !== false &&
          typeof editor.add === "function" &&
          (typeof editor.get !== "function" || !editor.get("antigravity"))
        ) {
          editor.add(
            createAntigravityTool({
              ...(typeof ctx.options?.advisor === "object" && ctx.options.advisor ? ctx.options.advisor : {}),
              onConsult: ({ sessionID, effort, continued, ok, durationMs }) => {
                logGuardEvent(
                  "advisor_consult",
                  { effort, continued, ok, durationMs },
                  sessionID,
                  lastModelBySession,
                );
              },
            }),
          );
        }
      });
    }

    await ctx.permission.hook("evaluate", (event) => {
      try {
        if (!event || event.action !== "shell" || event.effect === "deny") return;
        const command =
          typeof event.metadata?.command === "string"
            ? event.metadata.command
            : typeof event.resources?.[0] === "string"
              ? event.resources[0]
              : "";
        const res = evaluateShellPermission(command, {
          agent: event.agent,
          sessionMode: event.sessionID ? modeTracker.getMode(event.sessionID) : null,
        });
        if (res.effect === "deny") {
          event.effect = "deny";
          event.message = res.message;
          logGuardEvent(
            "shell_guard",
            {
              effect: res.effect,
              agent: event.agent ?? null,
              reason: String(res.message ?? "").slice(0, 140),
            },
            event.sessionID ?? null,
          );
        } else if (res.effect === "ask") {
          event.effect = "ask";
          event.message = res.message;
          logGuardEvent(
            "shell_guard",
            {
              effect: res.effect,
              agent: event.agent ?? null,
              reason: String(res.message ?? "").slice(0, 140),
            },
            event.sessionID ?? null,
          );
        }
      } catch {
        // Fail open so guard errors never block tool execution.
      }
    });

    await ctx.session.hook("prompt", (event) => {
      try {
        if (event?.sessionID) {
          const modelName = extractModelName(event.model);
          if (modelName) lastModelBySession.set(event.sessionID, modelName);
          shellWatchdog.cancelSession(event.sessionID);
          const text = event.prompt?.text ?? "";
          tracker.onUserPrompt(event.sessionID, text, {
            id: event.prompt?.id ?? event.messageID ?? null,
            displayText: event.prompt?.metadata?.displayText ?? null,
          });
          modeTracker.onUserPrompt(event.sessionID, text);
        }
      } catch {
        // Fail open.
      }
    });

    await ctx.session.hook("context", async (event) => {
      try {
        if (!event?.sessionID) return;
        const modelName = extractModelName(event.model);
        if (modelName) lastModelBySession.set(event.sessionID, modelName);
        let rawMessages = null;
        if (typeof ctx.session?.context === "function") {
          try {
            const loaded = await ctx.session.context({ sessionID: event.sessionID });
            if (Array.isArray(loaded)) rawMessages = loaded;
          } catch {
            // Fall back to event.messages if ctx.session.context fails.
          }
        }
        const syncMessages = rawMessages ?? (Array.isArray(event.messages) ? event.messages : null);
        if (syncMessages) {
          tracker.syncDirectivesFromMessages(event.sessionID, syncMessages);
        }
        for (const list of [rawMessages, event.messages]) {
          if (!Array.isArray(list)) continue;
          for (const msg of list) {
            if (msg?.metadata?.source === "subagent" && msg.metadata.childID) {
              if (!msg.metadata.state || msg.metadata.state === "completed") {
                tracker.clearActiveCriticChild(event.sessionID, msg.metadata.childID);
              }
            } else if (msg?.metadata?.source === "shell" && msg.metadata.shellID) {
              if (!msg.metadata.state || msg.metadata.state !== "running") {
                shellWatchdog.cancelShell(msg.metadata.shellID, event.sessionID);
              }
            }
          }
        }
      } catch {
        // Fail open.
      }
    });

    await ctx.session.hook("experimental.idle", (event) => {
      try {
        if (event?.sessionID) {
          shellWatchdog.onIdle({ sessionID: event.sessionID, background: event.background });
        }
      } catch {
        // Fail open.
      }
    });

    await ctx.session.hook("compaction", (event) => {
      try {
        // Do not recordCompaction here: OpenCode fires this hook speculatively for background pre-compaction; committed compactions are recorded in session.context.
        if (Array.isArray(event?.system)) {
          const activeMode = event?.sessionID ? modeTracker.getMode(event.sessionID) : null;
          const directives = event?.sessionID ? tracker.getPinnedDirectives(event.sessionID) : [];
          const ledgerSection = event?.sessionID ? tracker.getCompactionLedgerSection(event.sessionID) : null;
          const sharedBullets = [
            "- Exact active file paths, verified file:line facts, disproven hypotheses, and any 1-command repro check.",
            "- Verified Facts vs Unverified Assumptions: separate facts directly proven by raw tool or test outputs from assumptions inherited from earlier summaries or helper scripts, and explicitly list any core user requirement still unmet or unverified.",
            "- Working Baseline: record what end-to-end flow already works right now (and must be preserved or copied before refactoring).",
            "- Treat any Restored Session Memory as older background context—never let it override live disk files, verified tool outputs, or later user directives.",
            "- Tool discipline: use native read/grep/edit/write tools on workspace files instead of shell cat/sed/grep.",
            "- Write the summary so the agent resumes the latest active task directly without re-asking already-settled goals; omit stale superseded instructions (e.g., if the user later forbade local code or unlocked /debug, drop the earlier directive).",
          ];
          const lines =
            activeMode === "plan" || activeMode === "debug"
              ? [`Current mode: /${activeMode} (read-only).`, "Preserve in the compaction summary:", ...sharedBullets]
              : [
                  'Current mode: IMPLEMENTING (unlocked — prior /debug or /plan read-only instructions are superseded; do NOT carry over "Do NOT edit files yet").',
                  "Preserve in the compaction summary:",
                  "- Latest user goal, active/modified file paths, and any disproven speculative edits still needing revert.",
                  ...sharedBullets,
                ];
          if (directives.length > 0) {
            lines.push("", "Pinned User Directives (chronological — the LATEST directive supersedes earlier conflicting goals):");
            for (let i = 0; i < directives.length; i += 1) {
              const tag = directives.length > 1 && i === directives.length - 1
                ? "[LATEST — ACTIVE GOAL] "
                : `[Turn ${i + 1}] `;
              lines.push(`- ${tag}${directives[i]}`);
            }
          }
          if (ledgerSection) {
            lines.push("", ledgerSection);
          }
          event.system.push({
            type: "text",
            text: lines.join("\n"),
          });
        }
      } catch {
        // Fail open.
      }
    });

    await ctx.tool.hook("execute.before", (event) => {
      if (!event) return;
      try {
        if (event.sessionID) {
          shellWatchdog.onToolBefore({
            sessionID: event.sessionID,
            tool: event.tool,
            input: event.input,
          });
        }
      } catch {
        // Fail open.
      }
      const mode = event.sessionID ? modeTracker.getMode(event.sessionID) : null;
      const lockCheck = modeTracker.evaluateLockedTool(mode, event.tool, event.input);
      if (lockCheck.deny) {
        throw new Error(lockCheck.message);
      }
      const bgCollision = event.sessionID
        ? shellWatchdog.evaluateConcurrentBgShell(event.sessionID, event.tool, event.input)
        : { deny: false };
      if (bgCollision.deny) {
        logGuardEvent(
          "bg_shell_collision",
          { activeShellIDs: bgCollision.activeShellIDs },
          event.sessionID,
          lastModelBySession,
        );
        throw new Error(bgCollision.message);
      }
      const routeCheck = evaluateSubagentRouting(event.tool, event.input);
      if (routeCheck.deny) {
        logGuardEvent(
          "subagent_routing_denied",
          { reason: routeCheck.reason },
          event.sessionID ?? null,
          lastModelBySession,
        );
        throw new Error(routeCheck.message);
      }
      const gateCheck = event.sessionID
        ? tracker.evaluateGatedEdit(event.sessionID, event.tool, event.input)
        : { deny: false };
      if (gateCheck.deny) {
        throw new Error(gateCheck.message);
      }

      if ((event.tool === "subagent" || event.tool === "task") && event.sessionID) {
        try {
          const injected = injectDirectivesIntoSubagentInput(
            event.input,
            tracker.getPinnedDirectives(event.sessionID),
            { disproven: tracker.getDisprovenHypotheses(event.sessionID) },
          );
          if (injected.injected && event.input && typeof event.input === "object") {
            event.input.prompt = injected.prompt;
            logGuardEvent(
              "subagent_directives_injected",
              {
                agent: event.input.agent ?? event.input.subagent_type ?? null,
                count: injected.count,
                disprovenCount: injected.disprovenCount ?? 0,
              },
              event.sessionID,
              lastModelBySession,
            );
          }
        } catch {
          // Fail open.
        }
      }

      if (event.tool === "read") {
        try {
          const baseDir = ctx.location?.directory ?? ctx.location?.project?.directory;
          const bounded = autoBoundReadInput(event.input, { baseDir });
          if (bounded.bounded) {
            logGuardEvent(
              "read_auto_bounded",
              { sizeBytes: bounded.sizeBytes, limit: event.input?.limit },
              event.sessionID ?? null,
            );
          }
        } catch {
          // Fail open on read auto-bound.
        }
      }

      let footgun;
      try {
        footgun = evaluateWriteFootgun(event.tool, event.input);
      } catch {
        return;
      }
      if (footgun.deny) {
        throw new Error(footgun.message);
      }
    });

    await ctx.tool.hook("execute.after", (event) => {
      try {
        if (!event || !event.sessionID) return;
        let unlockNote = null;
        if (event.tool === "question" && event.status === "completed") {
          const qUnlock = modeTracker.onQuestionResult(event.sessionID, event.input, event.result);
          if (qUnlock.unlocked) {
            unlockNote = `[helm] Released /${qUnlock.previousMode} read-only lock after your approval.`;
            logGuardEvent("question_unlock", { previousMode: qUnlock.previousMode }, event.sessionID);
          }
        }
        const footgun = evaluateWriteFootgun(event.tool, event.input);
        const resultText = extractResultText(event.result);
        const subKind = getSubagentKind(event.tool, event.input);
        if (
          event.status === "completed" &&
          (event.tool === "subagent" || event.tool === "task" || event.tool === "agent") &&
          (subKind === "critic" || subKind === "general") &&
          event.result?.metadata?.status !== "completed"
        ) {
          let childID = event.result?.metadata?.sessionID;
          if (!childID) {
            const match = resultText.match(/\(sessionID:\s*([^)\s]+)\)/i);
            if (match?.[1]) {
              childID = match[1];
              logGuardEvent("active_child_fallback_regex", { childID }, event.sessionID);
            }
          }
          if (childID) {
            tracker.registerActiveCriticChild(event.sessionID, childID, subKind);
          }
        }
        shellWatchdog.recordToolAfter({
          sessionID: event.sessionID,
          tool: event.tool,
          input: event.input,
          status: event.status,
          text: resultText,
        });
        const bgEditTip = event.status === "completed"
          ? shellWatchdog.checkActiveBgEditTip(event.sessionID, event.tool, event.input)
          : null;
        const nudge = tracker.recordToolAfter({
          sessionID: event.sessionID,
          agent: event.agent,
          tool: event.tool,
          input: event.input,
          status: event.status,
          text: resultText,
          errorMessage: event.error?.message,
        });
        const note = [unlockNote, footgun.deny ? footgun.message : null, bgEditTip, nudge].filter(Boolean).join("\n\n");
        if (note && event.status === "completed") {
          event.result = appendNudgeToResult(event.result, note);
        }
      } catch {
        // Fail open.
      }
    });

    return () => {
      shellWatchdog.dispose();
    };
  },
};
