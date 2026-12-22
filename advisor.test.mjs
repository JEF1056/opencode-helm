import test from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import path from "node:path";
import {
  ADVISOR_READ_ONLY_SETTINGS,
  DEFAULT_ADVISOR_DIR,
  buildAgyArgs,
  buildAgyEnv,
  createAntigravityTool,
  formatAdvisorError,
  parseAgyJsonOutput,
  resolveAgyBinary,
} from "./advisor.mjs";
import { createStuckTracker } from "./guard.mjs";

function makeFakeSpawn(behavior) {
  const calls = [];
  const spawnImpl = (cmd, args, opts) => {
    calls.push({ cmd, args, opts });
    const child = new EventEmitter();
    child.stdout = new EventEmitter();
    child.stdout.setEncoding = () => {};
    child.stderr = new EventEmitter();
    child.stderr.setEncoding = () => {};
    child.killedWith = [];
    child.kill = (sig) => {
      child.killedWith.push(sig);
      if (behavior.onKill) {
        behavior.onKill(child, sig);
      } else {
        queueMicrotask(() => child.emit("close", null, sig));
      }
    };
    if (behavior.throwOnSpawn) {
      throw behavior.throwOnSpawn;
    }
    queueMicrotask(() => behavior.run?.(child, { cmd, args, opts }));
    return child;
  };
  return { spawnImpl, calls };
}

test("buildAgyArgs constructs read-only stream-json args with default medium effort and no timeout", () => {
  const defaults = buildAgyArgs({ prompt: "Check this" });
  assert.equal(defaults.includes("--dangerously-skip-permissions"), false);
  assert.equal(defaults.includes("--disable-slash-commands"), true);
  assert.equal(defaults[defaults.indexOf("--output-format") + 1], "stream-json");
  assert.equal(defaults[defaults.indexOf("--agent") + 1], "advisor");
  assert.equal(defaults[defaults.indexOf("--effort") + 1], "medium");
  assert.equal(defaults.includes("--print-timeout"), false);
  assert.equal(defaults[defaults.indexOf("--settings") + 1], ADVISOR_READ_ONLY_SETTINGS);

  const args = buildAgyArgs({
    prompt: "Review auth flow",
    conversation: "conv-123",
    effort: "high",
    agent: "advisor",
    timeoutMs: 120_000,
  });
  assert.equal(args[args.indexOf("--effort") + 1], "high");
  assert.equal(args[args.indexOf("--print-timeout") + 1], "120s");
  assert.equal(args[args.indexOf("--conversation") + 1], "conv-123");
});

test("resolveAgyBinary and buildAgyEnv handle homebrew fallback paths", () => {
  const bin = resolveAgyBinary(undefined, { PATH: "/usr/bin:/bin" }, (p) => p === "/opt/homebrew/bin/agy");
  assert.equal(bin, "/opt/homebrew/bin/agy");

  const env = buildAgyEnv({ PATH: "/usr/bin" });
  const dirs = env.PATH.split(path.delimiter);
  assert.equal(dirs.includes("/opt/homebrew/bin"), true);
  assert.equal(dirs.includes("/usr/local/bin"), true);
});

test("parseAgyJsonOutput parses single envelope or noisy stdout with trailing JSON line", () => {
  assert.deepEqual(parseAgyJsonOutput('{"status":"SUCCESS","response":"ok"}'), {
    status: "SUCCESS",
    response: "ok",
  });
  assert.deepEqual(parseAgyJsonOutput('some debug line\n{"status":"SUCCESS","response":"hi"}\n'), {
    status: "SUCCESS",
    response: "hi",
  });
  assert.equal(parseAgyJsonOutput("not json at all"), null);
});

test("createAntigravityTool single-turn and multi-turn return clean markdown, invoke progress, and isolate cwd", async () => {
  const { spawnImpl, calls } = makeFakeSpawn({
    run: (child) => {
      child.stdout.emit(
        "data",
        JSON.stringify({
          conversation_id: "conv-uuid-1",
          status: "SUCCESS",
          response: "## Finding\n\nRotate refresh tokens.\n",
          usage: { total_tokens: 42 },
        }),
      );
      child.stderr.emit("data", "noisy stderr warning should not leak\n");
      child.emit("close", 0, null);
    },
  });

  const progressUpdates = [];
  const consultEvents = [];
  const tool = createAntigravityTool({
    advisorDir: "/tmp/custom-advisor-dir",
    agyBin: "/opt/homebrew/bin/agy",
    existsDirFn: (d) => d === "/tmp/custom-advisor-dir",
    spawnImpl,
    onConsult: (ev) => consultEvents.push(ev),
  });

  const res1 = await tool.execute(
    { prompt: "What is the main risk?" },
    {
      sessionID: "s-1",
      directory: "/Users/someone/project",
      progress: async (u) => progressUpdates.push(u),
    },
  );

  assert.equal(res1.output, undefined);
  assert.equal(res1.content[0].type, "text");
  assert.equal(
    res1.content[0].text,
    "## Finding\n\nRotate refresh tokens.\n\nconversation: conv-uuid-1",
  );
  assert.equal(res1.content[0].text.includes("noisy stderr"), false);
  assert.equal(res1.content[0].text.includes("total_tokens"), false);
  assert.deepEqual(progressUpdates, [{ title: "Consulting Antigravity advisor" }]);
  assert.equal(calls[0].opts.cwd, "/tmp/custom-advisor-dir");
  assert.notEqual(calls[0].opts.cwd, process.cwd());
  assert.equal(calls[0].args[calls[0].args.indexOf("--effort") + 1], "medium");
  assert.equal(calls[0].args.includes("--print-timeout"), false);
  assert.equal(calls[0].args.includes("--conversation"), false);
  assert.equal(consultEvents[0].ok, true);
  assert.equal(consultEvents[0].continued, false);

  await tool.execute(
    { prompt: "Follow-up", conversation: "conv-uuid-1", effort: "low" },
    { sessionID: "s-1" },
  );
  assert.equal(calls[1].args[calls[1].args.indexOf("--conversation") + 1], "conv-uuid-1");
  assert.equal(calls[1].args[calls[1].args.indexOf("--effort") + 1], "low");
  assert.equal(consultEvents[1].continued, true);
});

test("createAntigravityTool handles errors, malformed JSON, missing dir/bin, timeout, and AbortSignal cleanly", async () => {
  // Missing dir
  const noDirTool = createAntigravityTool({
    advisorDir: "/tmp/nonexistent-advisor-dir",
    existsDirFn: () => false,
  });
  const noDirRes = await noDirTool.execute({ prompt: "hi" });
  assert.match(noDirRes.content[0].text, /^Antigravity advisor failed: advisor directory not found/);
  assert.equal(DEFAULT_ADVISOR_DIR.endsWith(path.join("antigravity-advisor", "cli-project")), true);

  // Missing binary
  const noBinTool = createAntigravityTool({
    existsDirFn: () => true,
    existsBinFn: () => false,
  });
  const prevAgy = process.env.OPENCODE_HELM_AGY_BIN;
  delete process.env.OPENCODE_HELM_AGY_BIN;
  try {
    const noBinRes = await noBinTool.execute({ prompt: "hi" });
    assert.match(noBinRes.content[0].text, /^Antigravity advisor failed: agy CLI binary not found/);
  } finally {
    if (prevAgy !== undefined) process.env.OPENCODE_HELM_AGY_BIN = prevAgy;
  }

  // Invalid effort
  const badEffortRes = await noDirTool.execute({ prompt: "hi", effort: "max" });
  assert.match(badEffortRes.content[0].text, /^Antigravity advisor failed: invalid effort/);

  // JSON error envelope
  const errEnvSpawn = makeFakeSpawn({
    run: (child) => {
      child.stdout.emit(
        "data",
        JSON.stringify({ status: "ERROR", error: "authentication required\n\x1b[31mdetails\x1b[0m" }),
      );
      child.emit("close", 1, null);
    },
  });
  const errEnvTool = createAntigravityTool({
    existsDirFn: () => true,
    agyBin: "/opt/homebrew/bin/agy",
    spawnImpl: errEnvSpawn.spawnImpl,
  });
  const errEnvRes = await errEnvTool.execute({ prompt: "hi" });
  assert.equal(errEnvRes.content[0].text, "Antigravity advisor failed: authentication required details");

  // Malformed JSON
  const badJsonSpawn = makeFakeSpawn({
    run: (child) => {
      child.stdout.emit("data", "not-json");
      child.emit("close", 0, null);
    },
  });
  const badJsonTool = createAntigravityTool({
    existsDirFn: () => true,
    agyBin: "/opt/homebrew/bin/agy",
    spawnImpl: badJsonSpawn.spawnImpl,
  });
  const badJsonRes = await badJsonTool.execute({ prompt: "hi" });
  assert.equal(badJsonRes.content[0].text, "Antigravity advisor failed: invalid JSON response from agy CLI");

  // Timeout
  const timeoutSpawn = makeFakeSpawn({ run: () => {} });
  const timeoutTool = createAntigravityTool({
    existsDirFn: () => true,
    agyBin: "/opt/homebrew/bin/agy",
    timeoutMs: 25,
    spawnImpl: timeoutSpawn.spawnImpl,
  });
  const timeoutRes = await timeoutTool.execute({ prompt: "hi" });
  assert.match(timeoutRes.content[0].text, /^Antigravity advisor failed: timed out/);

  // AbortSignal
  const ac = new AbortController();
  const abortSpawn = makeFakeSpawn({
    run: () => {
      setTimeout(() => ac.abort(), 10);
    },
  });
  const abortTool = createAntigravityTool({
    existsDirFn: () => true,
    agyBin: "/opt/homebrew/bin/agy",
    timeoutMs: 5000,
    spawnImpl: abortSpawn.spawnImpl,
  });
  const abortRes = await abortTool.execute({ prompt: "hi" }, { signal: ac.signal });
  assert.equal(abortRes.content[0].text, "Antigravity advisor failed: request aborted");
  assert.equal(formatAdvisorError("\x1b[31mbad\x1b[0m\n  err"), "Antigravity advisor failed: bad err");
});

test("createStuckTracker resets gates and logs advisor evolution on successful antigravity consult", () => {
  const tracker = createStuckTracker({ directivesPath: null, ledgerPath: null });
  for (let i = 0; i < 6; i += 1) {
    tracker.recordToolAfter({ sessionID: "adv-1", tool: "edit", input: { filePath: "/repo/a.js" }, status: "completed", text: "ok" });
    tracker.recordToolAfter({ sessionID: "adv-1", tool: "shell", input: { command: "npm test" }, status: "completed", text: "FAIL" });
  }
  assert.equal(tracker.getSessionState("adv-1").gatedTargets.length > 0, true);

  // Failed advisor call must not unlock gates
  tracker.recordToolAfter({
    sessionID: "adv-1",
    tool: "antigravity",
    input: { prompt: "help" },
    status: "completed",
    text: "Antigravity advisor failed: timeout",
  });
  assert.equal(tracker.getSessionState("adv-1").gatedTargets.length > 0, true);

  // Successful advisor call unlocks gates and logs evolution
  tracker.recordToolAfter({
    sessionID: "adv-1",
    tool: "antigravity",
    input: { prompt: "help" },
    status: "completed",
    text: "Try checking line 42.\n\nconversation: abc",
  });
  const st = tracker.getSessionState("adv-1");
  assert.deepEqual(st.gatedTargets, []);
  assert.equal(st.evolution.some((e) => e.kind === "advisor"), true);
});

test("createAntigravityTool streams NDJSON deltas via toolCtx.progress", async () => {
  const { spawnImpl } = makeFakeSpawn({
    run: (child) => {
      const init = JSON.stringify({ event: "init", conversation_id: "conv-stream-1" });
      const d1 = JSON.stringify({
        event: "step_update",
        step_update: { step_type: "agent_response", text_delta: "First " },
      });
      const d2 = JSON.stringify({
        event: "step_update",
        step_update: { step_type: "agent_response", text_delta: "part." },
      });
      const res = JSON.stringify({
        event: "result",
        result: {
          conversation_id: "conv-stream-1",
          status: "SUCCESS",
          response: "First part.\n",
        },
      });
      // Split across chunk boundaries to verify line buffering.
      child.stdout.emit("data", `${init}\n${d1.slice(0, 20)}`);
      child.stdout.emit("data", `${d1.slice(20)}\n${d2}\n${res}\n`);
      child.emit("close", 0, null);
    },
  });

  const progressUpdates = [];
  const tool = createAntigravityTool({
    existsDirFn: () => true,
    agyBin: "/opt/homebrew/bin/agy",
    spawnImpl,
  });

  const out = await tool.execute(
    { prompt: "Stream check" },
    { sessionID: "s-stream", progress: async (u) => progressUpdates.push(u) },
  );

  assert.equal(out.content[0].text, "First part.\n\nconversation: conv-stream-1");
  assert.equal(out.metadata.effort, "medium");
  assert.equal(out.metadata.conversation, "conv-stream-1");
  assert.equal(progressUpdates.some((u) => u.conversation === "conv-stream-1"), true);
  assert.equal(progressUpdates.some((u) => u.output?.includes("First ")), true);
});
