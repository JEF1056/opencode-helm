import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  PRUNED_OPENCODE_SKILLS,
  appendNudgeToResult,
  createSessionModeTracker,
  createShellWatchdog,
  createStuckTracker,
  enrichSubagentDescription,
  evaluateShellPermission,
  evaluateWriteFootgun,
  healEditInput,
  injectDirectivesIntoSubagentInput,
  resolveShellCheckinMs,
} from "./guard.mjs";

function logGuardEvent(event, detail = {}, sessionID = null) {
  try {
    if (process.env.OPENCODE_DEBUG_GUARD_TELEMETRY === "0") return;
    const target =
      process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH ||
      path.join(path.dirname(fileURLToPath(import.meta.url)), "events.jsonl");
    const line = JSON.stringify({
      ts: new Date().toISOString(),
      sessionID,
      event,
      ...detail,
    });
    fs.appendFileSync(target, `${line}\n`, "utf8");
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
  id: "debug-guard",

  async setup(ctx) {
    const tracker = createStuckTracker({
      onEvent: (type, detail) => {
        const { sessionID: sid, ...rest } = detail || {};
        logGuardEvent(type, rest, sid ?? null);
      },
    });
    const modeTracker = createSessionModeTracker();
    const shellCheckinMs = resolveShellCheckinMs(ctx.options, process.env);
    const shellWatchdog = createShellWatchdog({
      checkinMs: shellCheckinMs,
      onCheckin: async ({ sessionID, shellID, command, elapsedSec, text }) => {
        logGuardEvent("shell_checkin", { shellID, elapsedSec, command }, sessionID);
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
              tool.description = enrichSubagentDescription(tool.description);
            }
          });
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
        } else if (res.effect === "ask") {
          event.effect = "ask";
          event.message = res.message;
        }
      } catch {
        // Fail open so guard errors never block tool execution.
      }
    });

    await ctx.session.hook("prompt", (event) => {
      try {
        if (event?.sessionID) {
          shellWatchdog.cancelSession(event.sessionID);
          const text = event.prompt?.text ?? "";
          tracker.onUserPrompt(event.sessionID, text);
          modeTracker.onUserPrompt(event.sessionID, text);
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
        if (event?.sessionID) tracker.recordCompaction(event.sessionID);
        if (Array.isArray(event?.system)) {
          const activeMode = event?.sessionID ? modeTracker.getMode(event.sessionID) : null;
          const directives = event?.sessionID ? tracker.getPinnedDirectives(event.sessionID) : [];
          const constraints = event?.sessionID ? tracker.getPinnedConstraints(event.sessionID) : [];
          const pinnedAll = [];
          for (const item of [...constraints, ...directives]) {
            if (!pinnedAll.some((p) => p === item || p.includes(item) || item.includes(p))) {
              pinnedAll.push(item);
            }
          }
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
          if (pinnedAll.length > 0) {
            lines.push("", "Pinned User Directives (MUST survive compaction verbatim):");
            for (const dir of pinnedAll) lines.push(`- ${dir}`);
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
        if (event.sessionID) shellWatchdog.cancelSession(event.sessionID);
      } catch {
        // Fail open.
      }
      const mode = event.sessionID ? modeTracker.getMode(event.sessionID) : null;
      const lockCheck = modeTracker.evaluateLockedTool(mode, event.tool, event.input);
      if (lockCheck.deny) {
        throw new Error(lockCheck.message);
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
            tracker.getPinnedConstraints(event.sessionID),
          );
          if (injected.injected && event.input && typeof event.input === "object") {
            event.input.prompt = injected.prompt;
            logGuardEvent(
              "subagent_directives_injected",
              {
                agent: event.input.agent ?? event.input.subagent_type ?? null,
                count: injected.count,
              },
              event.sessionID,
            );
          }
        } catch {
          // Fail open.
        }
      }

      if (event.tool === "edit") {
        try {
          const healed = healEditInput(event.input);
          if (healed.healed && event.input && typeof event.input === "object") {
            event.input.oldString = healed.oldString;
            event.input.newString = healed.newString;
            logGuardEvent(
              "edit_healed",
              {
                reason: healed.reason,
                file: path.basename(String(event.input.filePath ?? event.input.path ?? "")),
              },
              event.sessionID,
            );
          }
        } catch {
          // Fail open on edit healing.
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
            unlockNote = `[debug-guard] Released /${qUnlock.previousMode} read-only lock after your approval.`;
            logGuardEvent("question_unlock", { previousMode: qUnlock.previousMode }, event.sessionID);
          }
        }
        const footgun = evaluateWriteFootgun(event.tool, event.input);
        const resultText = extractResultText(event.result);
        shellWatchdog.recordToolAfter({
          tool: event.tool,
          status: event.status,
          text: resultText,
        });
        const nudge = tracker.recordToolAfter({
          sessionID: event.sessionID,
          agent: event.agent,
          tool: event.tool,
          input: event.input,
          status: event.status,
          text: resultText,
          errorMessage: event.error?.message,
        });
        const note = [unlockNote, footgun.deny ? footgun.message : null, nudge].filter(Boolean).join("\n\n");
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
