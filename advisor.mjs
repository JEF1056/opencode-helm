import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const DEFAULT_ADVISOR_DIR = path.join(os.homedir(), "antigravity-advisor", "cli-project");
export const DEFAULT_ADVISOR_AGENT = "advisor";
export const DEFAULT_ADVISOR_TIMEOUT_MS = 120_000;
export const VALID_EFFORTS = new Set(["low", "medium", "high"]);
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
  effort = "high",
  agent = DEFAULT_ADVISOR_AGENT,
  timeoutMs = DEFAULT_ADVISOR_TIMEOUT_MS,
}) {
  const timeoutSec = Math.max(1, Math.ceil(timeoutMs / 1000));
  const args = [
    "-p",
    prompt,
    "--output-format",
    "json",
    "--agent",
    agent,
    "--effort",
    effort,
    "--disable-slash-commands",
    "--print-timeout",
    `${timeoutSec}s`,
    "--settings",
    ADVISOR_READ_ONLY_SETTINGS,
  ];
  if (typeof conversation === "string" && conversation.trim()) {
    args.push("--conversation", conversation.trim());
  }
  return args;
}

export function parseAgyJsonOutput(stdout) {
  if (typeof stdout !== "string") return null;
  const trimmed = stdout.trim();
  if (!trimmed) return null;
  try {
    const parsed = JSON.parse(trimmed);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
  } catch {
    const lines = trimmed.split(/\r?\n/);
    for (let i = lines.length - 1; i >= 0; i -= 1) {
      const line = lines[i].trim();
      if (!line.startsWith("{") || !line.endsWith("}")) continue;
      try {
        const parsed = JSON.parse(line);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          return parsed;
        }
      } catch {
        // Keep scanning upward for a valid JSON envelope.
      }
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
      : DEFAULT_ADVISOR_TIMEOUT_MS;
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
          description: "Reasoning effort level (default: high).",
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

      const effort = args?.effort === undefined || args?.effort === "" ? "high" : String(args.effort);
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

        const timer = setTimeout(() => {
          timedOut = true;
          terminateChild();
        }, timeoutMs);
        timer.unref?.();

        const onAbort = () => {
          aborted = true;
          terminateChild();
        };
        toolCtx?.signal?.addEventListener?.("abort", onAbort, { once: true });

        const cleanup = () => {
          clearTimeout(timer);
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
        });
        child.stderr?.on?.("data", (chunk) => {
          stderr += chunk;
        });

        child.on?.("error", (err) => {
          finish(advisorErrorResult(err?.message || "spawn error"), false);
        });

        child.on?.("close", (code, signal) => {
          if (aborted) {
            finish(advisorErrorResult("request aborted"), false);
            return;
          }
          if (timedOut) {
            finish(advisorErrorResult(`timed out after ${Math.ceil(timeoutMs / 1000)}s`), false);
            return;
          }

          const envelope = parseAgyJsonOutput(stdout);
          if (envelope && envelope.status === "SUCCESS" && typeof envelope.response === "string") {
            const answer = envelope.response.trim();
            if (!answer) {
              finish(advisorErrorResult("advisor returned an empty response"), false);
              return;
            }
            const convId =
              typeof envelope.conversation_id === "string" && envelope.conversation_id.trim()
                ? envelope.conversation_id.trim()
                : "";
            const text = convId ? `${answer}\n\nconversation: ${convId}` : answer;
            finish(
              {
                content: [{ type: "text", text }],
                metadata: {
                  title: "Consulting Antigravity advisor",
                  ...(convId ? { conversation: convId } : {}),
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
