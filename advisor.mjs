import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const DEFAULT_ADVISOR_DIR = path.join(os.homedir(), "antigravity-advisor", "cli-project");
export const DEFAULT_ADVISOR_AGENT = "advisor";
export const DEFAULT_ADVISOR_EFFORT = "medium";
export const DEFAULT_ADVISOR_TIMEOUT_MS = 0;
export const VALID_EFFORTS = new Set(["low", "medium", "high"]);
const STREAM_PROGRESS_THROTTLE_MS = 250;
export const ADVISOR_READ_ONLY_SETTINGS = JSON.stringify({
  permissions: { deny: ["write_file(*)", "command(*)"] },
});

const EXTRA_BIN_DIRS = ["/opt/homebrew/bin", "/usr/local/bin"];
const ANSI_ESCAPE_RE = /\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])/g;

function isExecutableFile(filePath) {
  try {
    fs.accessSync(filePath, fs.constants.X_OK);
    return fs.statSync(filePath).isFile();
  } catch {
    return false;
  }
}

export function resolveAgyBinary(override, env = process.env, existsFn = isExecutableFile) {
  const explicit = typeof override === "string" && override.trim() ? override.trim() : null;
  if (explicit) return explicit;
  const envBin = typeof env?.OPENCODE_HELM_AGY_BIN === "string" && env.OPENCODE_HELM_AGY_BIN.trim()
    ? env.OPENCODE_HELM_AGY_BIN.trim()
    : null;
  if (envBin) return envBin;

  const pathDirs = (env?.PATH || "").split(path.delimiter).filter(Boolean);
  for (const dir of pathDirs) {
    const candidate = path.join(dir, "agy");
    if (existsFn(candidate)) return candidate;
  }

  for (const candidate of [
    "/opt/homebrew/bin/agy",
    "/usr/local/bin/agy",
    path.join(os.homedir(), ".local", "bin", "agy"),
  ]) {
    if (existsFn(candidate)) return candidate;
  }
  return null;
}

export function buildAgyEnv(env = process.env) {
  const current = typeof env?.PATH === "string" && env.PATH.length > 0 ? env.PATH.split(path.delimiter) : [];
  const merged = [...current];
  for (const dir of EXTRA_BIN_DIRS) {
    if (!merged.includes(dir)) merged.push(dir);
  }
  return {
    ...env,
    PATH: merged.join(path.delimiter),
  };
}

export function buildAgyArgs({
  prompt,
  conversation,
  effort = DEFAULT_ADVISOR_EFFORT,
  agent = DEFAULT_ADVISOR_AGENT,
  timeoutMs = DEFAULT_ADVISOR_TIMEOUT_MS,
}) {
  const args = [
    "-p",
    prompt,
    "--output-format",
    "stream-json",
    "--agent",
    agent,
    "--effort",
    effort,
    "--disable-slash-commands",
    "--settings",
    ADVISOR_READ_ONLY_SETTINGS,
  ];
  if (typeof timeoutMs === "number" && timeoutMs > 0) {
    const timeoutSec = Math.max(1, Math.ceil(timeoutMs / 1000));
    args.push("--print-timeout", `${timeoutSec}s`);
  }
  if (typeof conversation === "string" && conversation.trim()) {
    args.push("--conversation", conversation.trim());
  }
  return args;
}

export function parseAgyStreamLine(line) {
  if (typeof line !== "string") return null;
  const trimmed = line.trim();
  if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) return null;
  try {
    const parsed = JSON.parse(trimmed);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function unwrapAgyEnvelope(parsed) {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  if (parsed.event === "result" && parsed.result && typeof parsed.result === "object" && !Array.isArray(parsed.result)) {
    return parsed.result;
  }
  return parsed;
}

export function parseAgyJsonOutput(stdout) {
  if (typeof stdout !== "string") return null;
  const trimmed = stdout.trim();
  if (!trimmed) return null;
  try {
    return unwrapAgyEnvelope(JSON.parse(trimmed));
  } catch {
    const lines = trimmed.split(/\r?\n/);
    for (let i = lines.length - 1; i >= 0; i -= 1) {
      const parsed = parseAgyStreamLine(lines[i]);
      if (parsed) return unwrapAgyEnvelope(parsed);
    }
    return null;
  }
}

export function formatAdvisorError(reason) {
  const raw = reason instanceof Error ? reason.message : String(reason ?? "unknown error");
  const clean = raw
    .replace(ANSI_ESCAPE_RE, "")
    .replace(/\s+/g, " ")
    .trim();
  const capped = clean.length > 240 ? `${clean.slice(0, 237)}...` : clean;
  return `Antigravity advisor failed: ${capped || "unknown error"}`;
}

function advisorErrorResult(reason) {
  return {
    content: [{ type: "text", text: formatAdvisorError(reason) }],
    metadata: { title: "Consulting Antigravity advisor", error: true },
  };
}

export function createAntigravityTool(options = {}) {
  const spawnImpl = options.spawnImpl ?? spawn;
  const existsDirFn =
    options.existsDirFn ??
    ((dir) => {
      try {
        return fs.statSync(dir).isDirectory();
      } catch {
        return false;
      }
    });
  const existsBinFn = options.existsBinFn ?? isExecutableFile;
  const timeoutMs =
    typeof options.timeoutMs === "number" && options.timeoutMs > 0
      ? options.timeoutMs
      : 0;
  const agent =
    typeof options.agent === "string" && options.agent.trim()
      ? options.agent.trim()
      : DEFAULT_ADVISOR_AGENT;
  const onConsult = typeof options.onConsult === "function" ? options.onConsult : null;

  return {
    id: "antigravity",
    name: "antigravity",
    description:
      "Consult the Antigravity advisor agent for code review, architecture feedback, or a second opinion. Returns the advisor's answer; pass conversation to continue a thread.",
    input: {
      type: "object",
      properties: {
        prompt: {
          type: "string",
          description: "Question, code context, or review request for the advisor.",
        },
        conversation: {
          type: "string",
          description: "Optional conversation ID from a previous response to continue the thread.",
        },
        effort: {
          type: "string",
          enum: ["low", "medium", "high"],
          description: "Reasoning effort level (default: medium).",
        },
      },
      required: ["prompt"],
      additionalProperties: false,
    },
    options: { codemode: false },
    execute: async (args, toolCtx) => {
      const startedAt = Date.now();
      const prompt = typeof args?.prompt === "string" ? args.prompt.trim() : "";
      if (!prompt) {
        return advisorErrorResult("prompt must be a non-empty string");
      }

      const effort = args?.effort === undefined || args?.effort === "" ? DEFAULT_ADVISOR_EFFORT : String(args.effort);
      if (!VALID_EFFORTS.has(effort)) {
        return advisorErrorResult(`invalid effort "${effort}" (expected low, medium, or high)`);
      }

      const conversation =
        typeof args?.conversation === "string" && args.conversation.trim()
          ? args.conversation.trim()
          : undefined;

      const emitConsult = (ok) => {
        if (!onConsult) return;
        try {
          onConsult({
            sessionID: toolCtx?.sessionID ?? null,
            effort,
            continued: Boolean(conversation),
            ok,
            durationMs: Date.now() - startedAt,
          });
        } catch {
          // Telemetry must never break tool execution.
        }
      };

      const advisorDir =
        options.advisorDir || process.env.OPENCODE_HELM_ADVISOR_DIR || DEFAULT_ADVISOR_DIR;
      if (!existsDirFn(advisorDir)) {
        emitConsult(false);
        return advisorErrorResult(`advisor directory not found at ${advisorDir}`);
      }

      const agyBin = resolveAgyBinary(options.agyBin, process.env, existsBinFn);
      if (!agyBin) {
        emitConsult(false);
        return advisorErrorResult("agy CLI binary not found in PATH");
      }

      try {
        await toolCtx?.progress?.({ title: "Consulting Antigravity advisor" });
      } catch {
        // Progress updates are best-effort.
      }

      if (toolCtx?.signal?.aborted) {
        emitConsult(false);
        return advisorErrorResult("request aborted");
      }

      const cliArgs = buildAgyArgs({
        prompt,
        conversation,
        effort,
        agent,
        timeoutMs,
      });

      return new Promise((resolve) => {
        let settled = false;
        let timedOut = false;
        let aborted = false;
        let stdout = "";
        let stderr = "";
        let lineBuf = "";
        let convId = conversation || "";
        let streamedText = "";
        let finalResult = null;
        let liveTitle = "Consulting Antigravity advisor";
        let lastProgressAt = 0;
        let progressTimer = null;
        let killTimer = null;

        let child;
        try {
          child = spawnImpl(agyBin, cliArgs, {
            cwd: advisorDir,
            env: buildAgyEnv(process.env),
            stdio: ["ignore", "pipe", "pipe"],
            shell: false,
          });
        } catch (err) {
          emitConsult(false);
          resolve(advisorErrorResult(err instanceof Error ? err.message : "failed to spawn agy"));
          return;
        }

        const terminateChild = () => {
          try {
            child.kill("SIGTERM");
          } catch {
            // Ignore kill errors if process already exited.
          }
          killTimer = setTimeout(() => {
            try {
              child.kill("SIGKILL");
            } catch {
              // Ignore if already dead.
            }
          }, 2000);
          killTimer.unref?.();
        };

        const timer =
          timeoutMs > 0
            ? setTimeout(() => {
                timedOut = true;
                terminateChild();
              }, timeoutMs)
            : null;
        timer?.unref?.();

        const onAbort = () => {
          aborted = true;
          terminateChild();
        };
        toolCtx?.signal?.addEventListener?.("abort", onAbort, { once: true });

        const emitProgress = () => {
          lastProgressAt = Date.now();
          if (progressTimer) {
            clearTimeout(progressTimer);
            progressTimer = null;
          }
          try {
            const p = toolCtx?.progress?.({
              title: liveTitle,
              ...(streamedText ? { output: streamedText } : {}),
              ...(convId ? { conversation: convId } : {}),
              effort,
            });
            if (p && typeof p.catch === "function") p.catch(() => {});
          } catch {
            // Progress updates are best-effort.
          }
        };

        const scheduleProgress = () => {
          if (typeof toolCtx?.progress !== "function") return;
          const elapsed = Date.now() - lastProgressAt;
          if (elapsed >= STREAM_PROGRESS_THROTTLE_MS) {
            emitProgress();
          } else if (!progressTimer) {
            progressTimer = setTimeout(emitProgress, STREAM_PROGRESS_THROTTLE_MS - elapsed);
            progressTimer.unref?.();
          }
        };

        const handleStreamLine = (line) => {
          const msg = parseAgyStreamLine(line);
          if (!msg) return;
          if (msg.event === "init") {
            if (typeof msg.conversation_id === "string" && msg.conversation_id.trim()) {
              convId = msg.conversation_id.trim();
            }
            emitProgress();
            return;
          }
          if (msg.event === "step_update" && msg.step_update && typeof msg.step_update === "object") {
            const u = msg.step_update;
            if (!convId && typeof u.conversation_id === "string" && u.conversation_id.trim()) {
              convId = u.conversation_id.trim();
            }
            let changed = false;
            if (typeof u.text_delta === "string" && u.text_delta) {
              streamedText += u.text_delta;
              changed = true;
            }
            const nextTitle =
              u.step_type === "agent_response"
                ? "Advisor: responding..."
                : u.step_type && u.step_type !== "user_input"
                  ? "Advisor: working..."
                  : liveTitle;
            if (nextTitle !== liveTitle) {
              liveTitle = nextTitle;
              changed = true;
            }
            if (changed) scheduleProgress();
            return;
          }
          if (msg.event === "result" && msg.result && typeof msg.result === "object") {
            finalResult = msg.result;
          }
        };

        const cleanup = () => {
          if (timer) clearTimeout(timer);
          if (progressTimer) clearTimeout(progressTimer);
          if (killTimer) clearTimeout(killTimer);
          toolCtx?.signal?.removeEventListener?.("abort", onAbort);
        };

        const finish = (result, ok) => {
          if (settled) return;
          settled = true;
          cleanup();
          emitConsult(ok);
          resolve(result);
        };

        child.stdout?.setEncoding?.("utf8");
        child.stderr?.setEncoding?.("utf8");
        child.stdout?.on?.("data", (chunk) => {
          stdout += chunk;
          lineBuf += chunk;
          let idx;
          while ((idx = lineBuf.indexOf("\n")) !== -1) {
            const line = lineBuf.slice(0, idx);
            lineBuf = lineBuf.slice(idx + 1);
            handleStreamLine(line);
          }
        });
        child.stderr?.on?.("data", (chunk) => {
          stderr += chunk;
        });

        child.on?.("error", (err) => {
          finish(advisorErrorResult(err?.message || "spawn error"), false);
        });

        child.on?.("close", (code, signal) => {
          if (lineBuf.trim()) {
            handleStreamLine(lineBuf);
            lineBuf = "";
          }
          if (progressTimer) emitProgress();
          if (aborted) {
            finish(advisorErrorResult("request aborted"), false);
            return;
          }
          if (timedOut) {
            finish(advisorErrorResult(`timed out after ${Math.ceil(timeoutMs / 1000)}s`), false);
            return;
          }

          const envelope = finalResult ?? parseAgyJsonOutput(stdout);
          if (envelope && envelope.status === "SUCCESS" && typeof envelope.response === "string") {
            const answer = envelope.response.trim();
            if (!answer) {
              finish(advisorErrorResult("advisor returned an empty response"), false);
              return;
            }
            const resultConvId =
              typeof envelope.conversation_id === "string" && envelope.conversation_id.trim()
                ? envelope.conversation_id.trim()
                : convId;
            const text = resultConvId ? `${answer}\n\nconversation: ${resultConvId}` : answer;
            finish(
              {
                content: [{ type: "text", text }],
                metadata: {
                  title: "Consulting Antigravity advisor",
                  ...(resultConvId ? { conversation: resultConvId } : {}),
                  effort,
                },
              },
              true,
            );
            return;
          }

          if (envelope && (envelope.error || envelope.status)) {
            const msg = envelope.error || `advisor exited with status ${envelope.status}`;
            finish(advisorErrorResult(msg), false);
            return;
          }

          if (code !== 0) {
            const firstStderrLine = stderr.split(/\r?\n/).find((l) => l.trim()) || "";
            const reason = firstStderrLine || `agy exited with ${signal ? `signal ${signal}` : `code ${code}`}`;
            finish(advisorErrorResult(reason), false);
            return;
          }

          finish(advisorErrorResult("invalid JSON response from agy CLI"), false);
        });
      });
    },
  };
}
