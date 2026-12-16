import {
  PRUNED_OPENCODE_SKILLS,
  appendNudgeToResult,
  createSessionModeTracker,
  createStuckTracker,
  evaluateShellPermission,
  evaluateWriteFootgun,
  healEditInput,
} from "./guard.mjs";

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
    const tracker = createStuckTracker();
    const modeTracker = createSessionModeTracker();

    if (typeof ctx.skill?.transform === "function") {
      await ctx.skill.transform((editor) => {
        for (const id of PRUNED_OPENCODE_SKILLS) {
          if (editor.get(id)) editor.remove(id);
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
          tracker.onUserPrompt(event.sessionID);
          modeTracker.onUserPrompt(event.sessionID, event.prompt?.text ?? "");
        }
      } catch {
        // Fail open.
      }
    });

    await ctx.session.hook("compaction", (event) => {
      try {
        if (event?.sessionID) tracker.recordCompaction(event.sessionID);
        if (Array.isArray(event?.system)) {
          event.system.push({
            type: "text",
            text: [
              "Preserve in the compaction summary:",
              "- Exact active file paths, verified file:line facts, disproven hypotheses, and any 1-command repro check.",
              "- Tool discipline: use native read/grep/edit/write tools on workspace files instead of shell cat/sed/grep.",
            ].join("\n"),
          });
        }
      } catch {
        // Fail open.
      }
    });

    await ctx.tool.hook("execute.before", (event) => {
      if (!event) return;
      const mode = event.sessionID ? modeTracker.getMode(event.sessionID) : null;
      const lockCheck = modeTracker.evaluateLockedTool(mode, event.tool, event.input);
      if (lockCheck.deny) {
        throw new Error(lockCheck.message);
      }

      if (event.tool === "edit") {
        try {
          const healed = healEditInput(event.input);
          if (healed.healed && event.input && typeof event.input === "object") {
            event.input.oldString = healed.oldString;
            event.input.newString = healed.newString;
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
        const footgun = evaluateWriteFootgun(event.tool, event.input);
        const nudge = tracker.recordToolAfter({
          sessionID: event.sessionID,
          tool: event.tool,
          input: event.input,
          status: event.status,
          text: extractResultText(event.result),
          errorMessage: event.error?.message,
        });
        const note = [footgun.deny ? footgun.message : null, nudge].filter(Boolean).join("\n\n");
        if (note && event.status === "completed") {
          event.result = appendNudgeToResult(event.result, note);
        }
      } catch {
        // Fail open.
      }
    });
  },
};
