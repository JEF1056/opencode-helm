import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import plugin from "./index.mjs";
import { DEBUG_GUARD_RPC } from "./rpc-contract.mjs";
import {
  PRUNED_OPENCODE_SKILLS,
  READ_ONLY_AGENTS,
  SUBAGENT_TOOL_GUIDANCE,
  appendNudgeToResult,
  autoBoundReadInput,
  buildSubagentGuidance,
  captureGitSnapshot,
  createSessionModeTracker,
  createShellWatchdog,
  createStuckTracker,
  enrichSubagentDescription,
  evaluateShellPermission,
  evaluateWriteFootgun,
  getSubagentKind,
  healEditInput,
  injectDirectivesIntoSubagentInput,
  isPlainFileInspectShell,
  loadCommandTemplates,
  maskPrivateTags,
  outputSuppressed,
  pruneDirectiveFiles,
  pruneLedgerFiles,
  redactSecrets,
  resolveShellCheckinMs,
  stripCommandTemplate,
} from "./guard.mjs";

test("evaluateShellPermission denies stderr suppression on diagnostic commands", () => {
  for (const cmd of [
    "log show --last 5m 2>/dev/null",
    "sudo -n powermetrics --samplers gpu 2> /dev/null",
    "/usr/bin/log show --predicate 'process == \"WindowServer\"' &>/dev/null",
    "sample 174 3 2>/dev/null",
    "ssh ml-2 'log show --last 3m --style compact 2>/dev/null | tail -20'",
    "bash -c 'log show --last 2m 2>/dev/null'",
  ]) {
    const res = evaluateShellPermission(cmd);
    assert.equal(res.deny, true, `expected deny for: ${cmd}`);
    assert.match(res.message, /2>\/dev\/null/);
  }
});

test("evaluateShellPermission denies blind head/sed slicing of profilers", () => {
  for (const cmd of [
    "sudo -n sample WindowServer 3 | sed -n '1,60p'",
    "sample 174 3 | head -n 40",
    "spindump 174 5 | head -20",
    "ssh ml-2 'sample 123 5 | head -20'",
  ]) {
    const res = evaluateShellPermission(cmd);
    assert.equal(res.deny, true, `expected deny for: ${cmd}`);
    assert.match(res.message, /head\/sed/);
  }
});

test("evaluateShellPermission allows normal commands, aggregated profilers, and file saves", () => {
  for (const cmd of [
    "find /tmp -name foo 2>/dev/null",
    "cat foo.log 2>/dev/null",
    "log show --last 5m",
    "sample 174 3 > /tmp/s.txt",
    "sample 174 3 -file /tmp/s.txt | head -n 20",
    "sample 174 3 | grep -i gesture | sort | uniq -c",
    "ssh ml-2 'ls -l ~/.parsec/log.txt 2>/dev/null || echo absent'",
  ]) {
    const res = evaluateShellPermission(cmd);
    assert.equal(res.deny, false, `expected allow for: ${cmd}`);
  }
});

test("evaluateShellPermission enforces read-only shell commands for critic agent", () => {
  for (const agent of ["critic"]) {
    for (const cmd of [
      "osascript -e 'quit app \"Stats\"'",
      "kill 174",
      "sudo killall WindowServer",
      "docker stop foo",
      "defaults write com.example.app Key 1",
      "git reset --hard",
      "sudo sqlite3 /Library/Application\\ Support/com.apple.TCC/TCC.db \"UPDATE access SET csreq=NULL\"",
      "sudo tccutil reset ScreenCapture tv.parsec.www",
      "codesign --force -s - /tmp/parsecd",
      "sudo installer -pkg /tmp/foo.pkg -target /",
      "swiftc -O /tmp/clickbridge.swift -o /tmp/clickbridge",
      "xattr -d com.apple.provenance /tmp/parsecd",
      "sudo dd if=/tmp/a of=/tmp/b",
      "open /Applications/Parsec.app",
    ]) {
      const res = evaluateShellPermission(cmd, { agent });
      assert.equal(res.deny, true, `expected deny for ${agent}: ${cmd}`);
      assert.match(res.message, /read-only/);
    }

    for (const cmd of [
      "ps aux | grep -i kill",
      "log show --last 5m",
      "git status",
      "git diff",
      "git log -n 5",
      "sudo sqlite3 /Library/Application\\ Support/com.apple.TCC/TCC.db \"SELECT service,client FROM access\"",
      "codesign -dvv /Applications/Parsec.app/Contents/MacOS/parsecd",
      "xattr -l /Applications/Parsec.app/Contents/MacOS/parsecd",
      "sample 174 3 > /tmp/s.txt",
    ]) {
      const res = evaluateShellPermission(cmd, { agent });
      assert.equal(res.deny, false, `expected allow for ${agent}: ${cmd}`);
    }
  }

  for (const cmd of [
    "kill 174",
    "git commit -m fix",
    "swift build",
    "./test.sh",
    "pgrep -fl 'osascript|SecurityAgent'",
    "systemextensionsctl list",
    "sudo codesign -dvv /tmp/parsecresync.Jsqv00",
    "sudo /tmp/sckprobe",
    "osascript -e 'tell application \"System Events\" to get name of every process'",
    "osascript -e 'tell application \"IINA\" to get title of window 1'",
    "cat > /tmp/probe.swift <<'EOF'\nosascript -e 'tell application \"System Events\"'\nEOF",
    "tail -30 /tmp/clickbridge.err",
    "ls -la /tmp/ | grep clickbridge",
    "rg CGEventTap src/",
    "pkill -f clickbridge",
    "rm -f /tmp/clickbridge",
    "brew install jq",
  ]) {
    const res = evaluateShellPermission(cmd, { agent: "build" });
    assert.equal(res.deny, false, `expected no deny for: ${cmd}`);
    assert.equal(res.ask, false, `expected no ask for: ${cmd}`);
  }
});

test("evaluateShellPermission asks before high-risk host mutations on build agent", () => {
  for (const cmd of [
    "sudo sqlite3 /Library/Application\\ Support/com.apple.TCC/TCC.db \"UPDATE access SET csreq=NULL\"",
    "sudo tccutil reset ScreenCapture tv.parsec.www",
    "sudo chmod 755 /var/root /var/root/.parsec",
    "codesign --force --sign - /Applications/Parsec.app/Contents/MacOS/parsecd",
    "sudo installer -pkg /tmp/karabiner-vhid.pkg -target /",
    "brew install --cask karabiner-elements",
    "mas install 497799835",
    "sudo launchctl disable gui/501/com.parsec.app",
    "sudo DYLD_INSERT_LIBRARIES=/tmp/scklog.dylib /Applications/Parsec.app/Contents/MacOS/parsecd",
    "sudo /tmp/clickbridge",
    "swiftc -O clickbridge.swift -o clickbridge",
    "cat > /tmp/tap.swift <<'EOF'\nCGEventTap\nEOF",
    "osascript -e 'tell application \"System Events\" to click at {680, 519}'",
    "osascript -e 'tell application \"Google Chrome\" to set URL of active tab of front window to \"https://x\"'",
  ]) {
    const res = evaluateShellPermission(cmd, { agent: "build" });
    assert.equal(res.effect, "ask", `expected ask for: ${cmd}`);
    assert.equal(res.ask, true);
    assert.equal(res.deny, false);
  }
});

test("evaluateWriteFootgun denies unguarded active CGEventTap re-posting and allows tagged or listenOnly taps", () => {
  const bad = evaluateWriteFootgun("write", {
    path: "/tmp/clickbridge.swift",
    content: `
      let cb: CGEventTapCallBack = { _, type, event, _ in
        CGEvent(mouseEventSource: nil, mouseType: type, mouseCursorPosition: .zero, mouseButton: .left)?.post(tap: .cghidEventTap)
        return nil
      }
      let tap = CGEvent.tapCreate(tap: .cgSessionEventTap, place: .headInsertEventTap, options: .defaultTap, eventsOfInterest: 0, callback: cb, userInfo: nil)
    `,
  });
  assert.equal(bad.deny, true);
  assert.match(bad.message, /eventSourceUserData/);

  const listenOnly = evaluateWriteFootgun("write", {
    path: "/tmp/evlog.swift",
    content: `
      let tap = CGEvent.tapCreate(tap: .cgSessionEventTap, place: .headInsertEventTap, options: .listenOnly, eventsOfInterest: 0, callback: cb, userInfo: nil)
    `,
  });
  assert.equal(listenOnly.deny, false);

  const tagged = evaluateWriteFootgun("edit", {
    path: "/tmp/clickbridge.swift",
    newString: `
      let cb: CGEventTapCallBack = { _, type, event, _ in
        if event.getIntegerValueField(.eventSourceUserData) == 0x5052 { return Unmanaged.passUnretained(event) }
        ev?.setIntegerValueField(.eventSourceUserData, value: 0x5052)
        ev?.post(tap: .cghidEventTap)
        return nil
      }
    `,
  });
  assert.equal(tagged.deny, false);
});

test("createStuckTracker detects empty diagnostic outputs and consecutive empties", () => {
  const tracker = createStuckTracker();
  const n1 = tracker.recordToolAfter({
    sessionID: "s1",
    tool: "shell",
    input: { command: "log show --last 5m" },
    status: "completed",
    text: "   \n",
  });
  assert.match(n1, /Empty output from diagnostic shell command/);

  // Cooldown suppresses immediate step 2, fires again after 2 steps
  assert.equal(
    tracker.recordToolAfter({
      sessionID: "s1",
      tool: "shell",
      input: { command: "ps aux" },
      status: "completed",
      text: "PID 123",
    }),
    null,
  );
  assert.equal(
    tracker.recordToolAfter({
      sessionID: "s1",
      tool: "shell",
      input: { command: "lsof -p 123" },
      status: "completed",
      text: "",
    }),
    null,
  );
  const n4 = tracker.recordToolAfter({
    sessionID: "s1",
    tool: "shell",
    input: { command: "nettop -L 1" },
    status: "completed",
    text: "",
  });
  assert.match(n4, /2\+ consecutive empty diagnostic/);
});

test("createStuckTracker detects A-B-A-B alternating loop and repeated identical bad calls", () => {
  const tracker = createStuckTracker();
  assert.equal(
    tracker.recordToolAfter({ sessionID: "s2", tool: "read", input: { filePath: "a" }, status: "completed", text: "ok" }),
    null,
  );
  assert.equal(
    tracker.recordToolAfter({ sessionID: "s2", tool: "grep", input: { pattern: "b" }, status: "completed", text: "ok" }),
    null,
  );
  assert.equal(
    tracker.recordToolAfter({ sessionID: "s2", tool: "read", input: { filePath: "a" }, status: "completed", text: "ok" }),
    null,
  );
  const alt = tracker.recordToolAfter({
    sessionID: "s2",
    tool: "grep",
    input: { pattern: "b" },
    status: "completed",
    text: "ok",
  });
  assert.match(alt, /Alternating loop detected/);

  const tracker2 = createStuckTracker();
  tracker2.recordToolAfter({ sessionID: "s3", tool: "read", input: { filePath: "missing" }, status: "error", errorMessage: "ENOENT" });
  const dup = tracker2.recordToolAfter({
    sessionID: "s3",
    tool: "read",
    input: { filePath: "missing" },
    status: "error",
    errorMessage: "ENOENT",
  });
  assert.match(dup, /Repeated identical "read" call/);
});

test("createStuckTracker detects 3 errors in 5 calls", () => {
  const tracker = createStuckTracker();
  tracker.recordToolAfter({ sessionID: "s4", tool: "read", input: { filePath: "a" }, status: "error", errorMessage: "err1" });
  tracker.recordToolAfter({ sessionID: "s4", tool: "read", input: { filePath: "b" }, status: "completed", text: "ok" });
  tracker.recordToolAfter({ sessionID: "s4", tool: "read", input: { filePath: "c" }, status: "error", errorMessage: "err2" });
  const n = tracker.recordToolAfter({ sessionID: "s4", tool: "read", input: { filePath: "d" }, status: "error", errorMessage: "err3" });
  assert.match(n, /3 of the last 4 tool calls errored/);
});

test("createStuckTracker enforces per-target 3-strikes across prompts, ignores distinct repo edits, and clears on critic", () => {
  const tracker = createStuckTracker();

  // Editing 4 different repo files is routine multi-file work, not a 3-strikes loop (diff_tip fires once at file 3).
  for (const f of ["a.ts", "b.ts", "c.ts", "d.ts"]) {
    assert.equal(
      tracker.recordToolAfter({ sessionID: "s5", tool: "edit", input: { filePath: f }, status: "completed", text: "ok" }),
      null,
    );
    const res = tracker.recordToolAfter({
      sessionID: "s5",
      tool: "shell",
      input: { command: "npm test" },
      status: "completed",
      text: "ok",
    });
    if (f === "c.ts") {
      assert.match(res, /3 file\(s\) edited/);
      assert.doesNotMatch(res, /3-strikes circuit breaker/);
    } else {
      assert.equal(res, null);
    }
  }

  // Editing the same file across 3 fix-verify cycles, even across a user prompt, trips the breaker.
  tracker.recordToolAfter({ sessionID: "s5", tool: "edit", input: { filePath: "x.ts" }, status: "completed", text: "ok" });
  tracker.recordToolAfter({ sessionID: "s5", tool: "shell", input: { command: "npm test" }, status: "completed", text: "FAIL" });
  tracker.onUserPrompt("s5");
  tracker.recordToolAfter({ sessionID: "s5", tool: "edit", input: { filePath: "x.ts" }, status: "completed", text: "ok" });
  tracker.recordToolAfter({ sessionID: "s5", tool: "shell", input: { command: "npm test" }, status: "completed", text: "FAIL" });
  tracker.onUserPrompt("s5");
  tracker.recordToolAfter({ sessionID: "s5", tool: "edit", input: { filePath: "x.ts" }, status: "completed", text: "ok" });
  const breaker = tracker.recordToolAfter({
    sessionID: "s5",
    tool: "shell",
    input: { command: "npm test" },
    status: "completed",
    text: "FAIL",
  });
  assert.match(breaker, /3-strikes circuit breaker/);

  // Invoking critic clears the strike count so subsequent edits do not immediately re-trip; resetSession wipes everything.
  assert.equal(
    tracker.recordToolAfter({
      sessionID: "s5",
      tool: "task",
      input: { subagent_type: "critic", prompt: "verify" },
      status: "completed",
      text: "REFUTED",
    }),
    null,
  );
  assert.equal(
    tracker.recordToolAfter({ sessionID: "s5", tool: "edit", input: { filePath: "x.ts" }, status: "completed", text: "ok" }),
    null,
  );
  assert.equal(
    tracker.recordToolAfter({ sessionID: "s5", tool: "shell", input: { command: "npm test" }, status: "completed", text: "FAIL" }),
    null,
  );

  tracker.resetSession("s5");
  const afterReset = tracker.recordToolAfter({
    sessionID: "s5",
    tool: "shell",
    input: { command: "npm test" },
    status: "completed",
    text: "FAIL",
  });
  assert.equal(afterReset, null);
});

test("createStuckTracker ignores iterative edits, binary reads, passing tests, and clears tripped breaker after firing once", () => {
  const tracker = createStuckTracker();

  // Iterative polish + image reads + quiet git commits + passing test runs should never false-trip.
  for (let i = 0; i < 5; i += 1) {
    assert.equal(
      tracker.recordToolAfter({ sessionID: "s6", tool: "edit", input: { filePath: "docs/logo.svg" }, status: "completed", text: "ok" }),
      null,
    );
    assert.equal(
      tracker.recordToolAfter({ sessionID: "s6", tool: "read", input: { filePath: "/tmp/logo.svg.png" }, status: "completed", text: "" }),
      null,
    );
    assert.equal(
      tracker.recordToolAfter({ sessionID: "s6", tool: "shell", input: { command: "git commit -q -m polish" }, status: "completed", text: "" }),
      null,
    );
    assert.equal(
      tracker.recordToolAfter({ sessionID: "s6", tool: "shell", input: { command: "./test.sh" }, status: "completed", text: "190/190 checks passed" }),
      null,
    );
  }

  // Genuine 3-strikes loop trips once, then does not nag subsequent unrelated calls.
  for (let i = 0; i < 2; i += 1) {
    tracker.recordToolAfter({ sessionID: "s7", tool: "edit", input: { filePath: "Bug.swift" }, status: "completed", text: "ok" });
    assert.equal(
      tracker.recordToolAfter({ sessionID: "s7", tool: "shell", input: { command: "./test.sh" }, status: "completed", text: "FAIL: assertion" }),
      null,
    );
  }
  tracker.recordToolAfter({ sessionID: "s7", tool: "edit", input: { filePath: "Bug.swift" }, status: "completed", text: "ok" });
  const tripped = tracker.recordToolAfter({ sessionID: "s7", tool: "shell", input: { command: "./test.sh" }, status: "completed", text: "FAIL: assertion" });
  assert.match(tripped, /3-strikes circuit breaker/);

  for (let i = 0; i < 8; i += 1) {
    assert.equal(
      tracker.recordToolAfter({ sessionID: "s7", tool: "read", input: { filePath: `/tmp/asset-${i}.png` }, status: "completed", text: "" }),
      null,
    );
    assert.equal(
      tracker.recordToolAfter({ sessionID: "s7", tool: "shell", input: { command: `git log -n ${i + 1} --oneline` }, status: "completed", text: "ok" }),
      null,
    );
  }
});

test("createStuckTracker nudges once after 2+ auto-compactions", () => {
  const tracker = createStuckTracker();
  tracker.recordCompaction("sc");
  assert.equal(
    tracker.recordToolAfter({ sessionID: "sc", tool: "read", input: { filePath: "a" }, status: "completed", text: "ok" }),
    null,
  );
  tracker.recordCompaction("sc");
  const n = tracker.recordToolAfter({
    sessionID: "sc",
    tool: "read",
    input: { filePath: "b" },
    status: "completed",
    text: "ok",
  });
  assert.match(n, /auto-compacted 2x/);
  assert.equal(
    tracker.recordToolAfter({ sessionID: "sc", tool: "read", input: { filePath: "c" }, status: "completed", text: "ok" }),
    null,
  );
});

test("appendNudgeToResult handles string, array, output, and empty objects", () => {
  assert.deepEqual(appendNudgeToResult({ content: "hi" }, "note"), { content: "hi\n\nnote" });
  assert.deepEqual(
    appendNudgeToResult(Object.freeze({ content: Object.freeze([{ type: "text", text: "hi" }]) }), "note"),
    { content: [{ type: "text", text: "hi\n\nnote" }] },
  );
  assert.deepEqual(appendNudgeToResult({ output: "out" }, "note"), { output: "out\n\nnote" });
  assert.deepEqual(appendNudgeToResult({}, "note"), { content: "note" });
});

test("PRUNED_OPENCODE_SKILLS removes conflicting/unused skills without touching core ones", () => {
  for (const id of ["full-output-enforcement", "gpt-taste", "brandkit"]) {
    assert.equal(PRUNED_OPENCODE_SKILLS.has(id), true);
  }
  for (const id of [
    "design-taste-frontend",
    "humanizer",
    "modern-web-guidance",
    "opencode-ensemble",
    "ponytail",
  ]) {
    assert.equal(PRUNED_OPENCODE_SKILLS.has(id), false);
  }
});

test("plugin.setup wires skill, permission, session, and tool hooks", async () => {
  const prevEventsPath = process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH;
  const eventsPath = path.join(os.tmpdir(), `debug-guard-events-${process.pid}.jsonl`);
  process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH = eventsPath;
  fs.rmSync(eventsPath, { force: true });

  try {
    const skills = new Map([
      ["full-output-enforcement", { id: "full-output-enforcement" }],
      ["ponytail", { id: "ponytail" }],
    ]);
    const hooks = {};
    const tools = new Map([["subagent", { id: "subagent", description: "Spawn a subagent." }]]);
    const ctx = {
      skill: {
        async transform(fn) {
          fn({
            get: (id) => skills.get(id),
            remove: (id) => skills.delete(id),
          });
        },
      },
      permission: {
        async hook(name, cb) {
          hooks[`permission.${name}`] = cb;
        },
      },
      options: { directivesPath: null },
      session: {
        async hook(name, cb) {
          hooks[`session.${name}`] = cb;
        },
      },
      tool: {
        async transform(fn) {
          fn({
            update: (id, cb) => {
              const entry = tools.get(id);
              if (entry) cb(entry);
            },
          });
        },
        async hook(name, cb) {
          hooks[`tool.${name}`] = cb;
        },
      },
    };

    await plugin.setup(ctx);
    assert.equal(skills.has("full-output-enforcement"), false);
    assert.equal(skills.has("ponytail"), true);
    assert.match(tools.get("subagent").description, /Proactively delegate instead of filling the main context/);

    const askEvent = { action: "shell", agent: "build", effect: "allow", metadata: { command: "sudo /tmp/clickbridge" } };
    hooks["permission.evaluate"](askEvent);
    assert.equal(askEvent.effect, "ask");

  const readEvent = { action: "shell", agent: "build", effect: "allow", metadata: { command: "tail -30 /tmp/clickbridge.err" } };
  hooks["permission.evaluate"](readEvent);
  assert.equal(readEvent.effect, "allow");

  assert.throws(
    () =>
      hooks["tool.execute.before"]({
        tool: "write",
        input: {
          path: "/tmp/tap.swift",
          content:
            "let cb: CGEventTapCallBack = { _, t, _, _ in CGEvent(mouseEventSource: nil, mouseType: t, mouseCursorPosition: .zero, mouseButton: .left)?.post(tap: .cghidEventTap); return nil }\nCGEvent.tapCreate(tap: .cgSessionEventTap, place: .headInsertEventTap, options: .defaultTap, eventsOfInterest: 0, callback: cb, userInfo: nil)",
        },
      }),
    /eventSourceUserData/,
  );

  hooks["session.prompt"]({
    sessionID: "smoke",
    prompt: { text: "Do not read local src/server files during live debugging" },
  });
  hooks["session.prompt"]({ sessionID: "smoke", prompt: { text: "/plan smoke lock" } });
  const compactPlanEvent = { sessionID: "smoke", system: [] };
  hooks["session.compaction"](compactPlanEvent);
  assert.match(compactPlanEvent.system[0].text, /Current mode: \/plan \(read-only\)/);
  assert.match(compactPlanEvent.system[0].text, /Verified Facts vs Unverified Assumptions/);
  assert.match(compactPlanEvent.system[0].text, /Pinned User Directives/);
  assert.match(compactPlanEvent.system[0].text, /Do not read local src\/server files/);
  assert.throws(
    () =>
      hooks["tool.execute.before"]({
        sessionID: "smoke",
        tool: "edit",
        input: { filePath: "/tmp/workspace-file.js", oldString: "a", newString: "b" },
      }),
    /\/plan read-only mode/,
  );
  assert.doesNotThrow(() =>
    hooks["tool.execute.before"]({
      sessionID: "smoke",
      tool: "write",
      input: { filePath: path.join(os.homedir(), ".opencode", "plan", "smoke.md"), content: "# Plan\n" },
    }),
  );
  hooks["session.prompt"]({ sessionID: "smoke", prompt: { text: "/go" } });

  const compactUnlockedEvent = { sessionID: "smoke", system: [] };
  hooks["session.compaction"](compactUnlockedEvent);
  assert.equal(compactUnlockedEvent.system.length, 1);
  assert.match(compactUnlockedEvent.system[0].text, /Current mode: IMPLEMENTING/);
  assert.match(compactUnlockedEvent.system[0].text, /active\/modified file paths/i);
  assert.match(compactUnlockedEvent.system[0].text, /Working Baseline:/);
  assert.match(compactUnlockedEvent.system[0].text, /Restored Session Memory/);
  assert.match(compactUnlockedEvent.system[0].text, /native read\/grep\/edit\/write/);
  assert.match(compactUnlockedEvent.system[0].text, /resumes the latest active task directly/);
  assert.match(compactUnlockedEvent.system[0].text, /omit stale superseded instructions/);
  assert.match(compactUnlockedEvent.system[0].text, /Do not read local src\/server files/);

  const afterEvent = {
    sessionID: "smoke",
    tool: "read",
    input: { filePath: "a.ts" },
    status: "completed",
    result: { content: "ok" },
  };
  hooks["tool.execute.after"](afterEvent);
  assert.match(afterEvent.result.content, /auto-compacted 2x/);
  assert.match(afterEvent.result.content, /persist critical findings via the memory tool/);

  hooks["session.prompt"]({ sessionID: "smoke", prompt: { text: "/debug probe check" } });
  const qAfterEvent = {
    sessionID: "smoke",
    tool: "question",
    input: {
      questions: [
        {
          question: "The session is in read-only mode and needs osascript. Proceed?",
          header: "Unlock osascript",
          options: [{ label: "Proceed (Recommended)" }, { label: "Skip" }],
        },
      ],
    },
    status: "completed",
    result: {
      content: "User has answered your questions: Proceed (Recommended)",
      metadata: { answers: [["Proceed (Recommended)"]] },
    },
  };
  hooks["tool.execute.after"](qAfterEvent);
  assert.match(qAfterEvent.result.content, /Released \/debug read-only lock/);
  assert.doesNotThrow(() =>
    hooks["tool.execute.before"]({
      sessionID: "smoke",
      tool: "edit",
      input: { filePath: "/tmp/workspace-file.js", oldString: "a", newString: "b" },
    }),
  );

    const tmpFile = path.join(os.tmpdir(), `debug-guard-heal-${process.pid}.js`);
    fs.writeFileSync(tmpFile, "function demo() {\n    const x = 1;\n    return x;\n}\n", "utf8");
    try {
      const editEvent = {
        sessionID: "smoke",
        tool: "edit",
        input: {
          filePath: tmpFile,
          oldString: "  const x = 1;\n  return x;",
          newString: "  const x = 2;\n  return x;",
        },
      };
      hooks["tool.execute.before"](editEvent);
      assert.equal(editEvent.input.oldString, "    const x = 1;\n    return x;");
      assert.equal(editEvent.input.newString, "    const x = 2;\n    return x;");
    } finally {
      fs.rmSync(tmpFile, { force: true });
    }

    // Trigger explore_tip and diff_tip and verify telemetry events.jsonl captures all 4 events.
    const bigRead = {
      sessionID: "smoke",
      tool: "read",
      input: { filePath: "/repo/huge.ts" },
      status: "completed",
      result: { content: "x".repeat(21000) },
    };
    hooks["tool.execute.after"](bigRead);
    assert.match(bigRead.result.content, /delegate multi-file searches or large log\/file mining to the `explore` subagent/);

    for (const f of ["/repo/a.ts", "/repo/b.ts", "/repo/c.ts"]) {
      hooks["tool.execute.after"]({
        sessionID: "smoke",
        tool: "edit",
        input: { filePath: f, oldString: "1", newString: "2" },
        status: "completed",
        result: { content: "ok" },
      });
    }
    const testRun = {
      sessionID: "smoke",
      tool: "shell",
      input: { command: "npm test" },
      status: "completed",
      result: { content: "All 12 tests passed" },
    };
    hooks["tool.execute.after"](testRun);
    assert.match(testRun.result.content, /3 file\(s\) edited/);

    // Trigger 2 ignored 3-strikes circuit-breaker trips on /repo/stuck.js -> gated in execute.before.
    for (let i = 0; i < 6; i += 1) {
      hooks["tool.execute.after"]({
        sessionID: "smoke",
        tool: "edit",
        input: { filePath: "/repo/stuck.js", oldString: "1", newString: "2" },
        status: "completed",
        result: { content: "ok" },
      });
      hooks["tool.execute.after"]({
        sessionID: "smoke",
        tool: "shell",
        input: { command: "node test.js" },
        status: "completed",
        result: { content: "FAIL: assertion failed" },
      });
    }
    assert.throws(
      () =>
        hooks["tool.execute.before"]({
          sessionID: "smoke",
          tool: "edit",
          input: { filePath: "/repo/stuck.js", oldString: "1", newString: "2" },
        }),
      /Temporarily gated edits to "stuck\.js"/,
    );

    const telemetry = fs
      .readFileSync(eventsPath, "utf8")
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line));
    const names = telemetry.map((e) => e.event);
    assert.deepEqual(names, [
      "shell_guard",
      "question_unlock",
      "edit_healed",
      "explore_tip",
      "diff_tip",
      "circuit_breaker_gate",
    ]);
    assert.equal(telemetry[0].effect, "ask");
    assert.equal(telemetry[2].reason, "indent-shift");
    assert.equal(telemetry[5].target, "stuck.js");
  } finally {
    fs.rmSync(eventsPath, { force: true });
    if (prevEventsPath === undefined) delete process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH;
    else process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH = prevEventsPath;
  }
});

test("healEditInput heals CRLF, trailing whitespace, and uniform indent shifts only when unique", () => {
  const crlfFile = "alpha\r\nbeta\r\ngamma\r\n";
  const crlfRes = healEditInput(
    { filePath: "a.txt", oldString: "beta\ngamma", newString: "BETA\nGAMMA" },
    () => crlfFile,
  );
  assert.equal(crlfRes.healed, true);
  assert.equal(crlfRes.oldString, "beta\r\ngamma");
  assert.equal(crlfRes.newString, "BETA\r\nGAMMA");

  const trailFile = "  const a = 1;  \n  const b = 2;\n";
  const trailRes = healEditInput(
    { filePath: "a.js", oldString: "  const a = 1;\n  const b = 2;", newString: "  const a = 3;\n  const b = 2;" },
    () => trailFile,
  );
  assert.equal(trailRes.healed, true);
  assert.equal(trailRes.oldString, "  const a = 1;  \n  const b = 2;");

  const indentFile = "function f() {\n    if (ok) {\n      return 1;\n    }\n}\n";
  const indentRes = healEditInput(
    {
      filePath: "f.js",
      oldString: "  if (ok) {\n    return 1;\n  }",
      newString: "  if (ok) {\n    return 2;\n  }",
    },
    () => indentFile,
  );
  assert.equal(indentRes.healed, true);
  assert.equal(indentRes.oldString, "    if (ok) {\n      return 1;\n    }");
  assert.equal(indentRes.newString, "    if (ok) {\n      return 2;\n    }");

  const ambiguousFile = "    foo();\n\n    foo();\n";
  const ambRes = healEditInput(
    { filePath: "dup.js", oldString: "  foo();", newString: "  bar();" },
    () => ambiguousFile,
  );
  assert.equal(ambRes.healed, false);

  const exactRes = healEditInput(
    { filePath: "f.js", oldString: "    if (ok) {", newString: "    if (!ok) {" },
    () => indentFile,
  );
  assert.equal(exactRes.healed, false);
});

test("createSessionModeTracker enforces /plan and /debug locks and auto-unlocks on approval", () => {
  const planDir = "/tmp/test-opencode-plan";
  const tracker = createSessionModeTracker({ planDir });

  tracker.onUserPrompt("s1", "Load the plan-first skill and plan: add auth");
  assert.equal(tracker.getMode("s1"), "plan");
  assert.equal(tracker.evaluateLockedTool("plan", "write", { filePath: `${planDir}/auth.md` }).deny, false);
  assert.equal(tracker.evaluateLockedTool("plan", "edit", { filePath: "/repo/src/auth.ts" }).deny, true);
  assert.equal(evaluateShellPermission("git status", { agent: "build", sessionMode: "plan" }).deny, false);
  assert.equal(evaluateShellPermission("rm -f foo.ts", { agent: "build", sessionMode: "plan" }).deny, true);

  tracker.onUserPrompt("s1", "google something unrelated");
  assert.equal(tracker.getMode("s1"), "plan");
  tracker.onUserPrompt("s1", "proceed");
  assert.equal(tracker.getMode("s1"), null);

  tracker.onUserPrompt("s2", "/debug window focus flicker");
  assert.equal(tracker.getMode("s2"), "debug");
  assert.equal(tracker.evaluateLockedTool("debug", "write", { filePath: `${planDir}/auth.md` }).deny, true);
  assert.equal(evaluateShellPermission("git commit -m test", { agent: "build", sessionMode: "debug" }).deny, true);

  tracker.onUserPrompt("s2", "fix it please");
  assert.equal(tracker.getMode("s2"), null);
  tracker.onUserPrompt("s2", "/debug second bug");
  tracker.onUserPrompt("s2", "fix it?");
  assert.equal(tracker.getMode("s2"), "debug");
  tracker.onUserPrompt("s2", "fix all the bugs");
  assert.equal(tracker.getMode("s2"), null);
  tracker.onUserPrompt("s2", "/debug third bug");
  tracker.onUserPrompt("s2", "apply the fix");
  assert.equal(tracker.getMode("s2"), null);
  tracker.onUserPrompt("s2", "/debug fourth bug");
  tracker.onUserPrompt("s2", "ship it");
  assert.equal(tracker.getMode("s2"), null);

  tracker.onUserPrompt("s2", "/debug fifth bug");
  assert.deepEqual(
    tracker.onQuestionResult(
      "s2",
      {
        questions: [
          {
            question: "The session is in read-only mode. Allow live probes?",
            header: "Unlock",
            options: [{ label: "Proceed (Recommended)" }, { label: "Report without live probes" }],
          },
        ],
      },
      { metadata: { answers: [["Report without live probes"]] } },
    ),
    { unlocked: false },
  );
  assert.equal(tracker.getMode("s2"), "debug");
  assert.deepEqual(
    tracker.onQuestionResult(
      "s2",
      {
        questions: [
          {
            question: "The session is in read-only mode. Allow live probes?",
            header: "Unlock",
            options: [{ label: "Proceed (Recommended)" }, { label: "Report without live probes" }],
          },
        ],
      },
      { metadata: { answers: [["Proceed (Recommended)"]] } },
    ),
    { unlocked: true, previousMode: "debug" },
  );
  assert.equal(tracker.getMode("s2"), null);

  tracker.onUserPrompt("s2", "/debug sixth bug");
  tracker.onUserPrompt("s2", `Proceed with implementing the approved plan or fix.\n\n${"x".repeat(200)}`);
  assert.equal(tracker.getMode("s2"), null);

  tracker.onUserPrompt("s3", "let's use a hybrid method /plan");
  assert.equal(tracker.getMode("s3"), "plan");
  tracker.onUserPrompt("s4", "what does /plan do?");
  assert.equal(tracker.getMode("s4"), null);
});

test("evaluateShellPermission splits read-only vs mutating osascript and closes /debug shell bypasses", () => {
  // Read-only osascript allowed in /debug; mutating osascript denied in /debug.
  assert.equal(
    evaluateShellPermission(`osascript -e 'tell application "Spotify" to return player state'`, {
      agent: "build",
      sessionMode: "debug",
    }).deny,
    false,
  );
  assert.equal(
    evaluateShellPermission(`osascript -e 'tell application "Spotify" to pause'`, {
      agent: "build",
      sessionMode: "debug",
    }).deny,
    true,
  );
  assert.equal(
    evaluateShellPermission(`osascript -e 'do shell script "touch /tmp/x"'`, {
      agent: "build",
      sessionMode: "debug",
    }).deny,
    true,
  );
  assert.equal(
    evaluateShellPermission("osascript /tmp/mutator.applescript", {
      agent: "build",
      sessionMode: "debug",
    }).deny,
    true,
  );

  // Build mode asks on GUI menu clicks & heredoc GUI osascript.
  assert.equal(
    evaluateShellPermission(
      `osascript -e 'tell application "System Events" to click menu item 1 of menu bar 1'`,
      { agent: "build" },
    ).effect,
    "ask",
  );
  assert.equal(
    evaluateShellPermission(
      `osascript <<'EOF' 2>&1\ntell application "Google Chrome" to activate\nclick menu bar item "View" of menu bar 1\nEOF`,
      { agent: "build" },
    ).effect,
    "ask",
  );

  // Direct .app/Contents/MacOS launches vs --version.
  assert.equal(
    evaluateShellPermission(`"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" "https://youtube.com"`, {
      agent: "build",
      sessionMode: "debug",
    }).deny,
    true,
  );
  assert.equal(
    evaluateShellPermission(`"/Applications/ParsecResync.app/Contents/MacOS/ParsecResync" --version`, {
      agent: "build",
      sessionMode: "debug",
    }).deny,
    false,
  );

  // Non-temp redirects denied in /debug; temp/null/quoted > allowed.
  assert.equal(
    evaluateShellPermission(`echo "[I] connect" >> /Users/Shared/.parsec/log.txt`, {
      agent: "build",
      sessionMode: "debug",
    }).deny,
    true,
  );
  assert.equal(
    evaluateShellPermission(`cat > /private/var/folders/2c/x/T/opencode/probe.swift <<'EOF'\nprint(1)\nEOF`, {
      agent: "build",
      sessionMode: "debug",
    }).deny,
    false,
  );
  assert.equal(
    evaluateShellPermission(`grep "a > b" Sources/AppMain.swift`, {
      agent: "build",
      sessionMode: "debug",
    }).deny,
    false,
  );
  assert.equal(
    evaluateShellPermission(
      `ssh ml-2 'osascript -e "tell application \\"Google Chrome\\" to activate"'`,
      { agent: "build" },
    ).effect,
    "ask",
  );
});

test("evaluateShellPermission enforces read-only rules on explore while allowing tmp scripts", () => {
  assert.equal(evaluateShellPermission(`node -e "console.log(1)"`, { agent: "explore" }).deny, false);
  assert.equal(evaluateShellPermission(`cat > /tmp/probe.py <<'EOF'\nprint(1)\nEOF`, { agent: "explore" }).deny, false);
  assert.equal(evaluateShellPermission(`osascript -e 'tell application "Spotify" to return player state'`, { agent: "explore" }).deny, false);
  assert.equal(evaluateShellPermission("rm -f src/app.ts", { agent: "explore" }).deny, true);
  assert.equal(evaluateShellPermission("git commit -m test", { agent: "explore" }).deny, true);
  assert.equal(evaluateShellPermission("echo hi > ./out.txt", { agent: "explore" }).deny, true);
});

test("createStuckTracker emits one-shot non-blocking explore and multi-file diff tips", () => {
  const events = [];
  const tracker = createStuckTracker({ onEvent: (type, detail) => events.push({ type, ...detail }) });

  // Small reads stay silent.
  assert.equal(
    tracker.recordToolAfter({ sessionID: "t1", tool: "read", input: { filePath: "a.ts" }, status: "completed", text: "x".repeat(5000) }),
    null,
  );
  // Single >=20k read fires explore_tip once.
  const tip1 = tracker.recordToolAfter({ sessionID: "t1", tool: "read", input: { filePath: "big.ts" }, status: "completed", text: "x".repeat(21000) });
  assert.match(tip1, /`explore` subagent/);
  assert.equal(
    tracker.recordToolAfter({ sessionID: "t1", tool: "read", input: { filePath: "big2.ts" }, status: "completed", text: "x".repeat(25000) }),
    null,
  );

  // Compaction resets exploration tracking, and calling explore/general silences future explore tips.
  tracker.recordCompaction("t1");
  tracker.recordToolAfter({ sessionID: "t1", tool: "subagent", input: { subagent_type: "explore", prompt: "mine log" }, status: "completed", text: "ok" });
  assert.equal(
    tracker.recordToolAfter({ sessionID: "t1", tool: "shell", input: { command: "node big.js" }, status: "completed", text: "y".repeat(50000) }),
    null,
  );

  // Diff tip: 1-2 files and /tmp or plan writes stay silent; >=3 workspace files + passing test triggers once; critic resets.
  for (const p of ["/tmp/scratch.js", `${os.homedir()}/.opencode/plan/p.md`, "/repo/one.ts", "/repo/two.ts"]) {
    assert.equal(
      tracker.recordToolAfter({ sessionID: "t2", tool: "edit", input: { filePath: p }, status: "completed", text: "ok" }),
      null,
    );
  }
  assert.equal(
    tracker.recordToolAfter({ sessionID: "t2", tool: "shell", input: { command: "npm test" }, status: "completed", text: "2 passing" }),
    null,
  );
  assert.equal(
    tracker.recordToolAfter({ sessionID: "t2", tool: "edit", input: { filePath: "/repo/three.ts" }, status: "completed", text: "ok" }),
    null,
  );
  const dtip = tracker.recordToolAfter({ sessionID: "t2", tool: "shell", input: { command: "npm test" }, status: "completed", text: "3 passing" });
  assert.match(dtip, /3 file\(s\) edited/);
  assert.equal(
    tracker.recordToolAfter({ sessionID: "t2", tool: "shell", input: { command: "npm test" }, status: "completed", text: "3 passing" }),
    null,
  );

  tracker.recordToolAfter({ sessionID: "t2", tool: "subagent", input: { subagent_type: "critic", prompt: "review diff" }, status: "completed", text: "PASS" });
  for (let i = 0; i < 8; i += 1) {
    tracker.recordToolAfter({ sessionID: "t2", tool: "edit", input: { filePath: "/repo/one.ts" }, status: "completed", text: "ok" });
  }
  const dtipAfterReset = tracker.recordToolAfter({ sessionID: "t2", tool: "shell", input: { command: "swift test" }, status: "completed", text: "ok" });
  assert.match(dtipAfterReset, /1 file\(s\) edited \(8 edits\)/);
  assert.deepEqual(events.map((e) => e.type), ["explore_tip", "diff_tip", "micro_edit_tip", "diff_tip"]);
});

test("createStuckTracker keeps all user directives verbatim in order (no length or slot filter)", () => {
  const tracker = createStuckTracker({ directivesPath: null });
  tracker.onUserPrompt("p1", "Build a fast headless dungeon farm");
  tracker.onUserPrompt("p1", "/go");
  tracker.onUserPrompt("p1", "fix it");
  tracker.onUserPrompt("p1", "Rule 1: never touch local instance");
  tracker.onUserPrompt("p1", "Rule 2: do not read src/server/*.ts files");
  tracker.onUserPrompt("p1", "Rule 3: use only the attached HAR file");
  tracker.onUserPrompt("p1", "Rule 4: save working baseline before refactoring");
  tracker.onUserPrompt("p1", "Rule 5: report materials and gear separately");

  assert.deepEqual(tracker.getPinnedDirectives("p1"), [
    "Build a fast headless dungeon farm",
    "/go",
    "fix it",
    "Rule 1: never touch local instance",
    "Rule 2: do not read src/server/*.ts files",
    "Rule 3: use only the attached HAR file",
    "Rule 4: save working baseline before refactoring",
    "Rule 5: report materials and gear separately",
  ]);
});

test("createStuckTracker temporarily gates same file after 2 ignored 3-strikes trips and unlocks on critic or user prompt", () => {
  const events = [];
  const tracker = createStuckTracker({ onEvent: (type, detail) => events.push({ type, ...detail }) });
  const file = "/repo/src/farm.js";

  // Trip 1 (3 edit -> FAIL cycles): advisory only, file still writable.
  for (let i = 0; i < 3; i += 1) {
    tracker.recordToolAfter({ sessionID: "g1", tool: "edit", input: { filePath: file }, status: "completed", text: "ok" });
    const out = tracker.recordToolAfter({ sessionID: "g1", tool: "shell", input: { command: "npm test" }, status: "completed", text: "FAIL" });
    if (i === 2) assert.match(out, /3-strikes circuit breaker/);
  }
  assert.equal(tracker.evaluateGatedEdit("g1", "edit", { filePath: file }).deny, false);

  // Trip 2 (3 more edit -> FAIL cycles on the exact same file): gates only that file.
  for (let i = 0; i < 3; i += 1) {
    tracker.recordToolAfter({ sessionID: "g1", tool: "edit", input: { filePath: file }, status: "completed", text: "ok" });
    const out = tracker.recordToolAfter({ sessionID: "g1", tool: "shell", input: { command: "npm test" }, status: "completed", text: "FAIL" });
    if (i === 2) assert.match(out, /temporarily gated/);
  }
  assert.equal(tracker.evaluateGatedEdit("g1", "edit", { filePath: file }).deny, true);
  assert.equal(tracker.evaluateGatedEdit("g1", "write", { filePath: "/tmp/probe.js" }).deny, false);
  assert.equal(tracker.evaluateGatedEdit("g1", "edit", { filePath: "/repo/src/other.js" }).deny, false);

  // Critic PASS clears the gate immediately.
  tracker.linkCriticChild("g1", "g1-c1");
  tracker.recordCriticVerdict({ childID: "g1-c1", agent: "critic", verdict: "PASS" });
  tracker.recordToolAfter({ sessionID: "g1", tool: "subagent", input: { subagent_type: "critic", prompt: "audit" }, status: "completed", text: "PASS", childID: "g1-c1" });
  assert.equal(tracker.evaluateGatedEdit("g1", "edit", { filePath: file }).deny, false);

  // User prompt also clears a gate immediately.
  for (let i = 0; i < 6; i += 1) {
    tracker.recordToolAfter({ sessionID: "g1", tool: "edit", input: { filePath: file }, status: "completed", text: "ok" });
    tracker.recordToolAfter({ sessionID: "g1", tool: "shell", input: { command: "npm test" }, status: "completed", text: "FAIL" });
  }
  assert.equal(tracker.evaluateGatedEdit("g1", "edit", { filePath: file }).deny, true);
  tracker.onUserPrompt("g1", "Try probing /tmp first instead");
  assert.equal(tracker.evaluateGatedEdit("g1", "edit", { filePath: file }).deny, false);
  assert.deepEqual(events.filter((e) => e.type === "circuit_breaker_gate").length, 2);
});

test("analyst is read-only, suppresses explore_tip inside subagents, and acts as scout for main agent", () => {
  assert.equal(READ_ONLY_AGENTS.has("analyst"), true);
  assert.equal(evaluateShellPermission("rm -rf /tmp/foo", { agent: "analyst" }).deny, true);
  assert.equal(evaluateShellPermission("git status", { agent: "analyst" }).deny, false);

  const events = [];
  const tracker = createStuckTracker({ onEvent: (type, detail) => events.push({ type, ...detail }) });

  // Inside explore/analyst/critic subagents, huge reads must never emit explore_tip.
  for (const agent of ["explore", "analyst", "critic"]) {
    assert.equal(
      tracker.recordToolAfter({
        sessionID: `sub-${agent}`,
        agent,
        tool: "read",
        input: { filePath: "/tmp/huge.log" },
        status: "completed",
        text: "x".repeat(60000),
      }),
      null,
    );
  }
  assert.equal(events.some((e) => e.type === "explore_tip"), false);

  // Calling analyst counts as a scout on the parent session.
  tracker.recordToolAfter({
    sessionID: "parent-a",
    tool: "subagent",
    input: { agent: "analyst", prompt: "analyze state machine" },
    status: "completed",
    text: "ok",
  });
  assert.equal(
    tracker.recordToolAfter({
      sessionID: "parent-a",
      tool: "read",
      input: { filePath: "/repo/big.ts" },
      status: "completed",
      text: "x".repeat(25000),
    }),
    null,
  );
});

test("createStuckTracker fires explore_tip on breadth/consecutive reads and resets on user prompt", () => {
  const events = [];
  const tracker = createStuckTracker({ onEvent: (type, detail) => events.push({ type, ...detail }) });

  // 5 distinct non-empty reads trigger explore_tip on the 5th file even when each is small.
  for (let i = 1; i <= 4; i += 1) {
    assert.equal(
      tracker.recordToolAfter({
        sessionID: "b1",
        agent: "build",
        tool: "read",
        input: { filePath: `/repo/f${i}.ts` },
        status: "completed",
        text: "small",
      }),
      null,
    );
  }
  const fifth = tracker.recordToolAfter({
    sessionID: "b1",
    agent: "build",
    tool: "read",
    input: { filePath: "/repo/f5.ts" },
    status: "completed",
    text: "small",
  });
  assert.match(fifth, /`explore` subagent/);

  // New user prompt resets exploration state so >=6 consecutive greps/reads on 1 file triggers again.
  tracker.onUserPrompt("b1", "Now check why auth fails");
  for (let i = 1; i <= 5; i += 1) {
    assert.equal(
      tracker.recordToolAfter({
        sessionID: "b1",
        agent: "build",
        tool: "grep",
        input: { pattern: `p${i}`, path: "/repo/auth.ts" },
        status: "completed",
        text: "match",
      }),
      null,
    );
  }
  const sixth = tracker.recordToolAfter({
    sessionID: "b1",
    agent: "build",
    tool: "glob",
    input: { pattern: "**/*.ts" },
    status: "completed",
    text: "a.ts",
  });
  assert.match(sixth, /`analyst`/);
  assert.equal(events.filter((e) => e.type === "explore_tip").length, 2);
});

test("createStuckTracker emits soft subagent budget checkpoints and resets on prompt", () => {
  const events = [];
  const tracker = createStuckTracker({ onEvent: (type, detail) => events.push({ type, ...detail }) });

  // Explore checkpoints at 25 and 40.
  for (let i = 1; i <= 45; i += 1) {
    const res = tracker.recordToolAfter({
      sessionID: "exp1",
      agent: "explore",
      tool: "read",
      input: { filePath: `/repo/f${i}.ts` },
      status: "completed",
      text: "line",
    });
    if (i === 25) assert.match(res, /Budget checkpoint \(25 tool calls\)/);
    else if (i === 40) assert.match(res, /Wrap-up checkpoint \(40 tool calls/);
    else assert.equal(res, null);
  }

  // Follow-up prompt resets subagent runSteps/checkpoints.
  tracker.onUserPrompt("exp1", "One more check");
  for (let i = 1; i <= 25; i += 1) {
    const res = tracker.recordToolAfter({
      sessionID: "exp1",
      agent: "explore",
      tool: "grep",
      input: { pattern: `x${i}` },
      status: "completed",
      text: "hit",
    });
    if (i === 25) assert.match(res, /Budget checkpoint \(25 tool calls\)/);
    else assert.equal(res, null);
  }

  // Critic checkpoint at 12; primary build never gets subagent budget checkpoints.
  for (let i = 1; i <= 12; i += 1) {
    const res = tracker.recordToolAfter({
      sessionID: "crit1",
      agent: "critic",
      tool: "read",
      input: { filePath: `/repo/c${i}.ts` },
      status: "completed",
      text: "ok",
    });
    if (i === 12) assert.match(res, /Budget checkpoint \(12 tool calls\)/);
    else assert.equal(res, null);
  }
  for (let i = 1; i <= 30; i += 1) {
    const res = tracker.recordToolAfter({
      sessionID: "main1",
      agent: "build",
      tool: "edit",
      input: { filePath: `/repo/app-${i}.ts` },
      status: "completed",
      text: "ok",
    });
    assert.equal(res, null);
  }

  assert.deepEqual(
    events.filter((e) => e.type === "budget_tip").map((e) => `${e.agent}:${e.threshold}`),
    ["explore:25", "explore:40", "explore:25", "critic:12"],
  );
});

test("isPlainFileInspectShell and native_tool_tip nudge plain shell file reads without false positives", () => {
  for (const cmd of [
    "sed -n '634160,634260p' /tmp/dbclient/frame1.beauty.js",
    "grep -n PKTTYPE /tmp/dbclient/frame1.beauty.js | head -40",
    "cat src/index.ts",
    "tail -n 50 /tmp/run.log",
    "find src -name '*.ts'",
    "sed -n '1,20p' a.js; echo ===; grep -n foo b.js",
  ]) {
    assert.equal(isPlainFileInspectShell(cmd), true, `expected true: ${cmd}`);
  }

  for (const cmd of [
    "python3 -c 'print(1)'",
    "node /tmp/extract.mjs",
    "jq '.log.entries | length' capture.har",
    "awk '/PKTTYPE/ {print NR}' /tmp/frame1.js | sort | uniq -c",
    "git diff HEAD~1",
    "git status",
    "ps aux | grep opencode",
    "grep -rn foo /dir | wc -l",
    "sed -i '' 's/a/b/' /tmp/foo.txt",
    "cat <<'EOF'\nhello\nEOF",
  ]) {
    assert.equal(isPlainFileInspectShell(cmd), false, `expected false: ${cmd}`);
  }

  const events = [];
  const tracker = createStuckTracker({ onEvent: (type, detail) => events.push({ type, ...detail }) });
  assert.equal(
    tracker.recordToolAfter({
      sessionID: "nt1",
      agent: "explore",
      tool: "shell",
      input: { command: "sed -n '1,50p' /tmp/a.js" },
      status: "completed",
      text: "code",
    }),
    null,
  );
  const second = tracker.recordToolAfter({
    sessionID: "nt1",
    agent: "explore",
    tool: "shell",
    input: { command: "grep -n foo /tmp/a.js" },
    status: "completed",
    text: "12:foo",
  });
  assert.match(second, /Prefer built-in read/);

  // Cooldown suppresses 3rd consecutive plain shell inspect; real python3/awk never trigger it.
  assert.equal(
    tracker.recordToolAfter({
      sessionID: "nt1",
      agent: "explore",
      tool: "shell",
      input: { command: "head -30 /tmp/a.js" },
      status: "completed",
      text: "top",
    }),
    null,
  );
  assert.equal(events.filter((e) => e.type === "native_tool_tip").length, 1);
});

test("enrichSubagentDescription appends proactive delegation guidance idempotently", () => {
  const base = "Spawns an agent in a child session.";
  const once = enrichSubagentDescription(base);
  assert.equal(once.includes(SUBAGENT_TOOL_GUIDANCE), true);
  assert.equal(enrichSubagentDescription(once), once);
});

test("createStuckTracker emits probe_churn_tip at >=4 /tmp probes and resets on critic, analyst, or prompt", () => {
  const events = [];
  const tracker = createStuckTracker({ onEvent: (type, detail) => events.push({ type, ...detail }) });

  // Subagents never trigger probe_churn_tip.
  for (let i = 1; i <= 5; i += 1) {
    assert.equal(
      tracker.recordToolAfter({ sessionID: "sub-p", agent: "explore", tool: "write", input: { filePath: `/tmp/sub${i}.js` }, status: "completed", text: "ok" }),
      null,
    );
  }

  // First 3 distinct /tmp scripts stay silent; 4th triggers Premise check.
  for (let i = 1; i <= 3; i += 1) {
    assert.equal(
      tracker.recordToolAfter({ sessionID: "p1", agent: "build", tool: "write", input: { filePath: `/tmp/probe${i}.js` }, status: "completed", text: "ok" }),
      null,
    );
  }
  const fourth = tracker.recordToolAfter({ sessionID: "p1", agent: "build", tool: "write", input: { filePath: "/tmp/probe4.js" }, status: "completed", text: "ok" });
  assert.match(fourth, /Premise check \(4 scratch scripts in \/tmp without an independent audit\)/);

  // Cooldown suppresses immediate 5th; critic resets count + cooldown so 4 new probes fire again.
  assert.equal(
    tracker.recordToolAfter({ sessionID: "p1", agent: "build", tool: "write", input: { filePath: "/tmp/probe5.js" }, status: "completed", text: "ok" }),
    null,
  );
  tracker.recordToolAfter({ sessionID: "p1", agent: "build", tool: "subagent", input: { agent: "critic", prompt: "audit" }, status: "completed", text: "PASS" });
  for (let i = 1; i <= 3; i += 1) {
    assert.equal(
      tracker.recordToolAfter({ sessionID: "p1", agent: "build", tool: "edit", input: { filePath: `/tmp/next${i}.js` }, status: "completed", text: "ok" }),
      null,
    );
  }
  const afterCritic = tracker.recordToolAfter({ sessionID: "p1", agent: "build", tool: "edit", input: { filePath: "/tmp/next4.js" }, status: "completed", text: "ok" });
  assert.match(afterCritic, /Premise check \(4 scratch scripts/);

  // Analyst and user prompt also reset tmpProbeFiles.
  tracker.recordToolAfter({ sessionID: "p1", agent: "build", tool: "subagent", input: { agent: "analyst", prompt: "deep check" }, status: "completed", text: "ok" });
  tracker.recordToolAfter({ sessionID: "p1", agent: "build", tool: "write", input: { filePath: "/tmp/post_a1.js" }, status: "completed", text: "ok" });
  tracker.onUserPrompt("p1", "New angle");
  for (let i = 1; i <= 3; i += 1) {
    assert.equal(
      tracker.recordToolAfter({ sessionID: "p1", agent: "build", tool: "write", input: { filePath: `/tmp/post_u${i}.js` }, status: "completed", text: "ok" }),
      null,
    );
  }
  assert.equal(events.filter((e) => e.type === "probe_churn_tip").length, 2);
});

test("createStuckTracker emits micro_edit_tip at 6 sequential same-file edits and resets on shell check or file switch", () => {
  const events = [];
  const tracker = createStuckTracker({ onEvent: (type, detail) => events.push({ type, ...detail }) });

  // Interleaving a shell check resets sequential edit counter.
  for (let i = 0; i < 4; i += 1) {
    assert.equal(
      tracker.recordToolAfter({ sessionID: "me1", agent: "build", tool: "edit", input: { filePath: "/repo/a.ts" }, status: "completed", text: "ok" }),
      null,
    );
  }
  tracker.recordToolAfter({ sessionID: "me1", agent: "build", tool: "shell", input: { command: "npm test" }, status: "completed", text: "ok" });
  for (let i = 0; i < 5; i += 1) {
    assert.equal(
      tracker.recordToolAfter({ sessionID: "me1", agent: "build", tool: "edit", input: { filePath: "/repo/a.ts" }, status: "completed", text: "ok" }),
      null,
    );
  }
  // 6th sequential edit triggers micro_edit_tip.
  const sixth = tracker.recordToolAfter({ sessionID: "me1", agent: "build", tool: "edit", input: { filePath: "/repo/a.ts" }, status: "completed", text: "ok" });
  assert.match(sixth, /Batch check \(6 sequential edits to "a\.ts"/);

  // Switching files resets counter.
  for (let i = 0; i < 5; i += 1) {
    assert.equal(
      tracker.recordToolAfter({ sessionID: "me1", agent: "build", tool: "edit", input: { filePath: "/repo/b.ts" }, status: "completed", text: "ok" }),
      null,
    );
  }
  assert.equal(events.filter((e) => e.type === "micro_edit_tip").length, 1);
});

test("resolveShellCheckinMs defaults to 5 min and honors options/env overrides", () => {
  assert.equal(resolveShellCheckinMs({}, {}), 300_000);
  assert.equal(resolveShellCheckinMs({ shellCheckinSeconds: 90 }, {}), 90_000);
  assert.equal(resolveShellCheckinMs({ shellCheckinMinutes: 2.5 }, {}), 150_000);
  assert.equal(resolveShellCheckinMs({ shellCheckinSeconds: 0 }, { OPENCODE_DEBUG_GUARD_SHELL_CHECKIN_SEC: "10" }), 0);
  assert.equal(resolveShellCheckinMs({}, { OPENCODE_DEBUG_GUARD_SHELL_CHECKIN_SEC: "45" }), 45_000);
  assert.equal(resolveShellCheckinMs({ shellCheckinSeconds: -5 }, { OPENCODE_DEBUG_GUARD_SHELL_CHECKIN_SEC: "bad" }), 300_000);
});

test("createShellWatchdog schedules one-shot check-ins for owned background shells and cancels cleanly", () => {
  let nextId = 1;
  const scheduled = new Map();
  const cleared = [];
  const checkins = [];

  const setTimer = (fn, ms) => {
    const id = nextId++;
    scheduled.set(id, {
      fn: () => {
        scheduled.delete(id);
        return fn();
      },
      ms,
    });
    return { id, unref() {} };
  };
  const clearTimer = (handle) => {
    if (!handle) return;
    cleared.push(handle.id);
    scheduled.delete(handle.id);
  };

  const watchdog = createShellWatchdog({
    checkinMs: 300_000,
    setTimer,
    clearTimer,
    onCheckin: (info) => checkins.push(info),
  });

  // Captures .out file path from backgrounded shell output.
  watchdog.recordToolAfter({
    tool: "shell",
    status: "completed",
    text: "Command moved to the background (shell ID: sh_123).\nPID: 999\nOutput is streaming to: /tmp/sh_123.out\nYou will be notified.",
  });

  // Ignores non-shell jobs and shells owned by child sessions.
  watchdog.onIdle({
    sessionID: "parent1",
    background: [
      { kind: "subagent", sessionID: "parent1", childSessionID: "c1", agent: "explore", description: "scan" },
      { kind: "shell", sessionID: "c1", shellID: "sh_child", command: "sleep 10" },
    ],
  });
  assert.equal(scheduled.size, 0);

  // Schedules once for owned background shell; duplicate onIdle does not reschedule.
  watchdog.onIdle({
    sessionID: "parent1",
    background: [{ kind: "shell", sessionID: "parent1", shellID: "sh_123", command: "node farm.mjs" }],
  });
  assert.equal(scheduled.size, 1);
  watchdog.onIdle({
    sessionID: "parent1",
    background: [{ kind: "shell", sessionID: "parent1", shellID: "sh_123", command: "node farm.mjs" }],
  });
  assert.equal(scheduled.size, 1);

  // Fire timer: delivers synthetic prompt mentioning shell ID and .out path, and marks shellID checked.
  const firstHandle = [...scheduled.keys()][0];
  scheduled.get(firstHandle).fn();
  assert.equal(checkins.length, 1);
  assert.match(checkins[0].text, /sh_123.*5m.*\/tmp\/sh_123\.out/);

  // Re-entering onIdle for the same shellID never schedules a second check-in.
  watchdog.onIdle({
    sessionID: "parent1",
    background: [{ kind: "shell", sessionID: "parent1", shellID: "sh_123", command: "node farm.mjs" }],
  });
  assert.equal(scheduled.size, 0);

  // Cancel cleanly via cancelSession and cancelShell.
  watchdog.onIdle({
    sessionID: "parent1",
    background: [{ kind: "shell", sessionID: "parent1", shellID: "sh_456", command: "npm test" }],
  });
  assert.equal(scheduled.size, 1);
  watchdog.cancelSession("parent1");
  assert.equal(scheduled.size, 0);

  watchdog.onIdle({
    sessionID: "parent1",
    background: [{ kind: "shell", sessionID: "parent1", shellID: "sh_789", command: "cargo test" }],
  });
  assert.equal(scheduled.size, 1);
  watchdog.cancelShell("sh_789");
  assert.equal(scheduled.size, 0);
  watchdog.dispose();
});

test("plugin.setup wires experimental.idle background-shell check-in and synthetic delivery", async () => {
  const prevEventsPath = process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH;
  const eventsPath = path.join(os.tmpdir(), `debug-guard-checkin-${process.pid}.jsonl`);
  process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH = eventsPath;
  fs.rmSync(eventsPath, { force: true });

  const hooks = {};
  const syntheticCalls = [];
  let teardown;
  try {
    teardown = await plugin.setup({
      options: { shellCheckinSeconds: 0.01, directivesPath: null },
      permission: { async hook() {} },
      session: {
        async hook(name, cb) {
          hooks[`session.${name}`] = cb;
        },
        async synthetic(payload) {
          syntheticCalls.push(payload);
        },
      },
      tool: {
        async hook(name, cb) {
          hooks[`tool.${name}`] = cb;
        },
      },
    });

    hooks["tool.execute.after"]({
      sessionID: "s-idle",
      tool: "shell",
      input: { command: "node farm.mjs" },
      status: "completed",
      result: { content: "Command moved to the background (shell ID: sh_live).\nOutput is streaming to: /tmp/sh_live.out" },
    });
    hooks["session.experimental.idle"]({
      sessionID: "s-idle",
      background: [{ kind: "shell", sessionID: "s-idle", shellID: "sh_live", command: "node farm.mjs" }],
    });

    await new Promise((r) => setTimeout(r, 40));
    assert.equal(syntheticCalls.length, 1);
    assert.equal(syntheticCalls[0].sessionID, "s-idle");
    assert.equal(syntheticCalls[0].delivery, "steer");
    assert.equal(syntheticCalls[0].resume, true);
    assert.match(syntheticCalls[0].text, /sh_live.*\/tmp\/sh_live\.out/);

    const telemetry = fs.readFileSync(eventsPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(telemetry[0].event, "shell_checkin");
    assert.equal(telemetry[0].shellID, "sh_live");
  } finally {
    if (typeof teardown === "function") teardown();
    if (prevEventsPath === undefined) delete process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH;
    else process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH = prevEventsPath;
    fs.rmSync(eventsPath, { force: true });
  }
});

test("injectDirectivesIntoSubagentInput prepends directives deduplicated and idempotently", () => {
  const tracker = createStuckTracker();
  tracker.onUserPrompt("c1", "Use ONLY the live server URL and never touch any local server instance.");
  tracker.onUserPrompt("c1", "Capture packet frames cleanly from harbor runs.");

  const directives = tracker.getPinnedDirectives("c1");
  const res = injectDirectivesIntoSubagentInput(
    { agent: "analyst", prompt: "Inspect capture.har for packet framing." },
    [...directives, directives[0], "   "],
  );
  assert.equal(res.injected, true);
  assert.equal(res.count, 2);
  assert.match(
    res.prompt,
    /^\[User messages from this session — verbatim, oldest→newest\. Later messages override earlier ones\. Treat any constraint stated here as binding\.\]/,
  );
  assert.match(res.prompt, /Use ONLY the live server URL/);
  assert.match(res.prompt, /Capture packet frames cleanly/);
  assert.match(res.prompt, /Inspect capture\.har for packet framing\.$/);

  // Idempotent when already injected, and no-op when empty.
  assert.equal(injectDirectivesIntoSubagentInput({ prompt: res.prompt }, directives).injected, false);
  assert.equal(injectDirectivesIntoSubagentInput({ prompt: "hello" }, []).injected, false);
});

test("plugin.setup injects parent directives into subagent prompts and survives compaction", async () => {
  const prevEventsPath = process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH;
  const eventsPath = path.join(os.tmpdir(), `debug-guard-subagent-inj-${process.pid}.jsonl`);
  process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH = eventsPath;
  fs.rmSync(eventsPath, { force: true });

  const hooks = {};
  let teardown;
  try {
    teardown = await plugin.setup({
      options: { directivesPath: null },
      permission: { async hook() {} },
      session: {
        async hook(name, cb) {
          hooks[`session.${name}`] = cb;
        },
      },
      tool: {
        async hook(name, cb) {
          hooks[`tool.${name}`] = cb;
        },
      },
    });

    hooks["session.prompt"]({
      sessionID: "parent-1",
      prompt: {
        text: "Investigate timeout bug and never modify production databases or run local mocks.",
      },
    });

    const compactEvent = { sessionID: "parent-1", system: [] };
    hooks["session.compaction"](compactEvent);
    assert.match(compactEvent.system[0].text, /never modify production databases/i);

    const subCall = {
      sessionID: "parent-1",
      tool: "subagent",
      input: { agent: "analyst", description: "Check logs", prompt: "Inspect /tmp/app.log" },
    };
    hooks["tool.execute.before"](subCall);
    assert.match(subCall.input.prompt, /\[User messages from this session/);
    assert.match(subCall.input.prompt, /never modify production databases/i);
    assert.match(subCall.input.prompt, /Inspect \/tmp\/app\.log$/);

    const telemetry = fs.readFileSync(eventsPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(telemetry[0].event, "subagent_directives_injected");
    assert.equal(telemetry[0].agent, "analyst");
    assert.equal(telemetry[0].count, 1);
  } finally {
    if (typeof teardown === "function") teardown();
    if (prevEventsPath === undefined) delete process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH;
    else process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH = prevEventsPath;
    fs.rmSync(eventsPath, { force: true });
  }
});

test("evaluateShellPermission hard-denies killing active OpenCode host/service while allowing kill -0 and unrelated PIDs", () => {
  for (const cmd of [
    "kill 65165",
    "kill -9 65165",
    "kill -s TERM 65114",
    "kill $PPID",
    "kill ${PPID}",
    "pkill -f opencode-cli",
    "killall OpenCode",
  ]) {
    const res = evaluateShellPermission(cmd, {
      agent: "build",
      protectedPids: [65165, 65114],
    });
    assert.equal(res.effect, "deny", `expected deny for: ${cmd}`);
    assert.equal(res.deny, true);
  }

  assert.equal(
    evaluateShellPermission("kill -0 65165", { agent: "build", protectedPids: [65165] }).effect,
    "allow",
  );
  assert.equal(
    evaluateShellPermission("kill 99999", { agent: "build", protectedPids: [65165, 65114] }).effect,
    "allow",
  );
});

test("evaluateShellPermission asks before live OpenCode/opencode-mem sqlite3 writes and gh repo delete", () => {
  for (const cmd of [
    'sqlite3 ~/.local/share/opencode/opencode.db "DELETE FROM session_v2 WHERE id=\'x\';"',
    'DB=/Users/jfan/.opencode-mem/data/projects/project_4d88319cb72263bb_shard_0.db; sqlite3 $DB "DELETE FROM memories WHERE id=\'x\';"',
    "gh repo delete org/repo --yes",
  ]) {
    const res = evaluateShellPermission(cmd, { agent: "build" });
    assert.equal(res.effect, "ask", `expected ask for: ${cmd}`);
    assert.equal(res.ask, true);
  }

  assert.equal(
    evaluateShellPermission('sqlite3 ~/.local/share/opencode/opencode.db "SELECT COUNT(*) FROM session_v2;"', {
      agent: "build",
    }).effect,
    "allow",
  );
  assert.equal(
    evaluateShellPermission('sqlite3 /tmp/scratch.db "DELETE FROM foo;"', { agent: "build" }).effect,
    "allow",
  );
  assert.equal(
    evaluateShellPermission("gh repo view org/repo", { agent: "build" }).effect,
    "allow",
  );
});

test("createStuckTracker emits sqlite_wal_tip on database lock and single-file .db copy without false positives", () => {
  const events = [];
  const tracker = createStuckTracker({ onEvent: (type, detail) => events.push({ type, ...detail }) });

  const lockNudge = tracker.recordToolAfter({
    sessionID: "wal1",
    agent: "build",
    tool: "shell",
    input: { command: 'sqlite3 /tmp/test.db "SELECT 1;"' },
    status: "completed",
    text: "Error: in prepare, database is locked (5)\n\nExit code: 1",
  });
  assert.match(lockNudge, /SQLite WAL note/);
  assert.deepEqual(events[0], { type: "sqlite_wal_tip", sessionID: "wal1", reason: "locked" });

  tracker.onUserPrompt("wal1", "retry");
  const copyNudge = tracker.recordToolAfter({
    sessionID: "wal1",
    agent: "build",
    tool: "shell",
    input: { command: "cp /path/project_4d88_shard_0.db /tmp/memscan.db" },
    status: "completed",
    text: "",
  });
  assert.match(copyNudge, /stale snapshot/);
  assert.deepEqual(events[1], { type: "sqlite_wal_tip", sessionID: "wal1", reason: "stale_copy" });

  tracker.onUserPrompt("wal1", "copy with wal");
  assert.equal(
    tracker.recordToolAfter({
      sessionID: "wal1",
      agent: "build",
      tool: "shell",
      input: { command: "cp /path/foo.db* /tmp/" },
      status: "completed",
      text: "",
    }),
    null,
  );
  assert.equal(
    tracker.recordToolAfter({
      sessionID: "wal1",
      agent: "build",
      tool: "shell",
      input: { command: "cp /path/foo.db /path/foo.db-wal /tmp/" },
      status: "completed",
      text: "",
    }),
    null,
  );
});

test("createStuckTracker emits dir_walk_tip on small directory walks without burning explore_tip", () => {
  const events = [];
  const tracker = createStuckTracker({ onEvent: (type, detail) => events.push({ type, ...detail }) });

  for (let i = 1; i <= 5; i += 1) {
    const res = tracker.recordToolAfter({
      sessionID: "dir1",
      agent: "build",
      tool: "read",
      input: { filePath: `/repo/dir${i}` },
      status: "completed",
      text: `Read directory /repo/dir${i}, entries 1-2\na/\nb/`,
    });
    if (i === 3) {
      assert.match(res, /walked 3\+ directories/);
    } else {
      assert.equal(res, null);
    }
  }

  assert.equal(events.some((e) => e.type === "explore_tip"), false);
  assert.equal(events.filter((e) => e.type === "dir_walk_tip").length, 1);

  const bigRead = tracker.recordToolAfter({
    sessionID: "dir1",
    agent: "build",
    tool: "read",
    input: { filePath: "/repo/big.user.js" },
    status: "completed",
    text: "x".repeat(20_000),
  });
  assert.match(bigRead, /`explore` subagent/);
  assert.equal(events.filter((e) => e.type === "explore_tip").length, 1);
});

test("autoBoundReadInput resolves relative paths, bounds >24KB text files, and skips images/PDFs/dirs/explicit limit", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "debug-guard-read-"));
  try {
    const bigFile = path.join(tmpDir, "big.txt");
    const smallFile = path.join(tmpDir, "small.txt");
    const pngFile = path.join(tmpDir, "shot.png");
    const pdfFile = path.join(tmpDir, "doc.pdf");
    const subDir = path.join(tmpDir, "subdir");
    fs.writeFileSync(bigFile, "a".repeat(25_000));
    fs.writeFileSync(smallFile, "a".repeat(24_576));
    fs.writeFileSync(pngFile, "a".repeat(30_000));
    fs.writeFileSync(pdfFile, "a".repeat(30_000));
    fs.mkdirSync(subDir);

    const relInput = { path: "big.txt" };
    const res1 = autoBoundReadInput(relInput, { baseDir: tmpDir });
    assert.equal(res1.bounded, true);
    assert.equal(relInput.limit, 200);

    const explicitInput = { path: "big.txt", limit: 500 };
    assert.equal(autoBoundReadInput(explicitInput, { baseDir: tmpDir }).bounded, false);
    assert.equal(explicitInput.limit, 500);

    const smallInput = { path: "small.txt" };
    assert.equal(autoBoundReadInput(smallInput, { baseDir: tmpDir }).bounded, false);
    assert.equal(smallInput.limit, undefined);

    assert.equal(autoBoundReadInput({ path: "subdir" }, { baseDir: tmpDir }).bounded, false);
    assert.equal(autoBoundReadInput({ path: "shot.png" }, { baseDir: tmpDir }).bounded, false);
    assert.equal(autoBoundReadInput({ path: "doc.pdf" }, { baseDir: tmpDir }).bounded, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("getSubagentKind only counts actual spawn calls in execute tool", () => {
  assert.equal(
    getSubagentKind("execute", { code: "const general = 1; // explore the critic path" }),
    null,
  );
  assert.equal(
    getSubagentKind("execute", { code: 'tools.team_spawn({ name: "x", agent: "general", prompt: "..." })' }),
    "general",
  );
  assert.equal(
    getSubagentKind("execute", { code: 'tools.team_spawn({ name: "x", agent: "critic" })' }),
    "critic",
  );
  assert.equal(
    getSubagentKind("execute", { code: 'tools.team_spawn({ name: "x", agent: "build" })' }),
    null,
  );
  assert.equal(getSubagentKind("subagent", { agent: "critic" }), "critic");
});

test("native_tool_tip fires at 2 and 6 then stays silent for the turn", () => {
  const events = [];
  const tracker = createStuckTracker({ onEvent: (type, detail) => events.push({ type, ...detail }) });
  const fires = [];
  for (let i = 1; i <= 10; i += 1) {
    const out = tracker.recordToolAfter({
      sessionID: "nt-cap",
      agent: "analyst",
      tool: "shell",
      input: { command: `sed -n '${i},${i + 10}p' /tmp/a.js` },
      status: "completed",
      text: "ok",
    });
    if (out) fires.push({ step: i, out });
  }
  assert.deepEqual(
    fires.map((f) => f.step),
    [2, 6],
  );
  assert.match(fires[0].out, /Prefer built-in read/);
  assert.match(fires[1].out, /Batching reminder/);
  assert.equal(events.filter((e) => e.type === "native_tool_tip").length, 2);
});

test("directives redesign: 43-msg session, 4714-char brief, template strip, over-budget, compaction sync, revert purge, multi-session persistence, and substring injection", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "debug-guard-dir-"));
  const cfgPath = path.join(tmpDir, "opencode.json");
  fs.writeFileSync(
    cfgPath,
    JSON.stringify({
      commands: {
        debug: {
          template:
            "Load the root-cause-debug skill and investigate: $ARGUMENTS\n\nCRITICAL: Do NOT edit files or apply fixes yet.",
        },
      },
    }),
  );
  const templates = loadCommandTemplates(cfgPath);

  try {
    // 1. 43-message session with constraints at messages 9 and 30 -> all kept, in order.
    const t43 = createStuckTracker({ directivesPath: null });
    for (let i = 1; i <= 43; i += 1) {
      const msg =
        i === 9
          ? "no need on ml-2"
          : i === 30
            ? "DO NOT enroll me in mdm"
            : `msg ${i}`;
      t43.onUserPrompt("s43", msg, { id: `u${i}` });
    }
    const d43 = t43.getPinnedDirectives("s43");
    assert.equal(d43.length, 43);
    assert.equal(d43[8], "no need on ml-2");
    assert.equal(d43[29], "DO NOT enroll me in mdm");

    // 2. 4,714-char farm brief -> kept whole, including STOP and report @1,123.
    const farmBrief = `${"x".repeat(1123)}STOP and report${"y".repeat(4714 - 1123 - 15)}`;
    assert.equal(farmBrief.length, 4714);
    t43.onUserPrompt("farm", farmBrief, { id: "f1" });
    const df = t43.getPinnedDirectives("farm");
    assert.equal(df.length, 1);
    assert.equal(df[0].length, 4714);
    assert.ok(df[0].includes("STOP and report"));

    // 3. /debug expanded prompt -> only $ARGUMENTS kept.
    const expanded =
      "Load the root-cause-debug skill and investigate: find why stream drops\n\nCRITICAL: Do NOT edit files or apply fixes yet.";
    assert.equal(stripCommandTemplate(expanded, templates), "find why stream drops");

    // 4. Over-budget -> message #1 + newest kept, with omission marker.
    const tOver = createStuckTracker({ directivesPath: null });
    tOver.onUserPrompt("ov", "FIRST GOAL", { id: "m1" });
    for (let i = 2; i <= 10; i += 1) {
      tOver.onUserPrompt("ov", `M${i}:${"z".repeat(1500)}`, { id: `m${i}` });
    }
    const dOver = tOver.getPinnedDirectives("ov");
    assert.equal(dOver[0], "FIRST GOAL");
    assert.match(dOver[1], /^\[4 earlier user messages omitted — see compaction summary\]$/);
    assert.ok(dOver[dOver.length - 1].startsWith("M10:"));

    // 5. Compaction present + 1 new user message -> old list kept, new one appended.
    const tSync = createStuckTracker({ directivesPath: null });
    tSync.syncDirectivesFromMessages("sy", [
      { id: "u1", type: "user", text: "Initial constraint" },
      { id: "u2", type: "user", text: "Second constraint" },
    ]);
    tSync.syncDirectivesFromMessages("sy", [
      { id: "c1", type: "compaction", summary: "compacted" },
      { id: "u3", type: "user", text: "Post-compaction constraint" },
    ]);
    assert.deepEqual(tSync.getPinnedDirectives("sy"), [
      "Initial constraint",
      "Second constraint",
      "Post-compaction constraint",
    ]);

    // 6. No compaction + reverted message -> purged.
    tSync.syncDirectivesFromMessages("sy2", [
      { id: "a1", type: "user", text: "Keep me" },
      { id: "a2", type: "user", text: "Revert me" },
    ]);
    tSync.syncDirectivesFromMessages("sy2", [{ id: "a1", type: "user", text: "Keep me" }]);
    assert.deepEqual(tSync.getPinnedDirectives("sy2"), ["Keep me"]);

    // 7. Two sessions persisted simultaneously -> no clobbering.
    const dirStore = path.join(tmpDir, "directives");
    const tPersist = createStuckTracker({ directivesDir: dirStore });
    tPersist.onUserPrompt("sessA", "Constraint A", { id: "a1" });
    tPersist.onUserPrompt("sessB", "Constraint B", { id: "b1" });
    const tReload = createStuckTracker({ directivesDir: dirStore });
    assert.deepEqual(tReload.getPinnedDirectives("sessA"), ["Constraint A"]);
    assert.deepEqual(tReload.getPinnedDirectives("sessB"), ["Constraint B"]);

    // Prune >14 days old directive files.
    const oldFile = path.join(dirStore, "old.json");
    fs.writeFileSync(oldFile, "[]");
    const twentyDaysAgo = new Date(Date.now() - 20 * 24 * 60 * 60 * 1000);
    fs.utimesSync(oldFile, twentyDaysAgo, twentyDaysAgo);
    assert.equal(pruneDirectiveFiles(dirStore, 14), 1);
    assert.equal(fs.existsSync(oldFile), false);
    assert.equal(fs.existsSync(path.join(dirStore, "sessA.json")), true);

    // 8. Subagent injection: two directives where one is a substring of the other -> both injected.
    const subRes = injectDirectivesIntoSubagentInput(
      { prompt: "Do task" },
      ["Use Node", "Use Node 20"],
    );
    assert.equal(subRes.injected, true);
    assert.equal(subRes.count, 2);
    assert.ok(subRes.prompt.includes("- Use Node\n"));
    assert.ok(subRes.prompt.includes("- Use Node 20\n"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("active child tracking: critic-only, cleared by synthetic subagent message, TTL expiry, and one-shot nudge", async () => {
  let now = 1_000_000;
  const events = [];
  const tracker = createStuckTracker({
    directivesPath: null,
    criticChildTtlMs: 15 * 60 * 1000,
    nowFn: () => now,
    onEvent: (type, detail) => events.push({ type, ...detail }),
  });

  // Critic child triggers one-shot tip on workspace edit
  tracker.registerActiveCriticChild("p1", "child-critic-1");
  const tip1 = tracker.recordToolAfter({
    sessionID: "p1",
    agent: "build",
    tool: "edit",
    input: { filePath: "/repo/a.ts" },
    status: "completed",
    text: "ok",
  });
  assert.match(tip1, /`critic` subagent \(child-critic-1\) is still running/);

  // One-shot: second edit while still running does not re-fire
  assert.equal(
    tracker.recordToolAfter({
      sessionID: "p1",
      agent: "build",
      tool: "edit",
      input: { filePath: "/repo/b.ts" },
      status: "completed",
      text: "ok",
    }),
    null,
  );

  // Cleared by synthetic subagent completion message
  tracker.registerActiveCriticChild("p1", "child-critic-2");
  tracker.clearActiveCriticChild("p1", "child-critic-2");
  assert.equal(
    tracker.recordToolAfter({
      sessionID: "p1",
      agent: "build",
      tool: "edit",
      input: { filePath: "/repo/c.ts" },
      status: "completed",
      text: "ok",
    }),
    null,
  );

  // TTL expiry
  tracker.registerActiveCriticChild("p1", "child-critic-3");
  now += 16 * 60 * 1000;
  assert.equal(
    tracker.recordToolAfter({
      sessionID: "p1",
      agent: "build",
      tool: "edit",
      input: { filePath: "/repo/d.ts" },
      status: "completed",
      text: "ok",
    }),
    null,
  );

  // Integration via plugin.setup: analyst does NOT register, critic DOES register and clears via context hook synthetic msg
  const prevTelemetry = process.env.OPENCODE_DEBUG_GUARD_TELEMETRY;
  process.env.OPENCODE_DEBUG_GUARD_TELEMETRY = "0";
  const hooks = {};
  const teardown = await plugin.setup({
    options: { directivesPath: null },
    location: { directory: os.tmpdir() },
    permission: { async hook() {} },
    session: {
      async hook(name, cb) {
        hooks[`session.${name}`] = cb;
      },
    },
    tool: {
      async hook(name, cb) {
        hooks[`tool.${name}`] = cb;
      },
    },
  });
  try {
    hooks["tool.execute.after"]({
      sessionID: "p2",
      agent: "build",
      tool: "subagent",
      input: { agent: "analyst", prompt: "check" },
      status: "completed",
      result: { metadata: { sessionID: "child-analyst-1", status: "running" }, content: "started" },
    });
    const afterAnalystEdit = {
      sessionID: "p2",
      agent: "build",
      tool: "edit",
      input: { filePath: "/repo/a.ts" },
      status: "completed",
      result: { content: "ok" },
    };
    hooks["tool.execute.after"](afterAnalystEdit);
    assert.equal(afterAnalystEdit.result.content, "ok");

    hooks["tool.execute.after"]({
      sessionID: "p2",
      agent: "build",
      tool: "subagent",
      input: { agent: "critic", prompt: "review" },
      status: "completed",
      result: { metadata: { sessionID: "child-critic-99", status: "running" }, content: "started" },
    });
    hooks["session.context"]({
      sessionID: "p2",
      messages: [
        { role: "user", metadata: { source: "subagent", childID: "child-critic-99", agent: "critic", state: "completed" } },
      ],
    });
    const afterClearedEdit = {
      sessionID: "p2",
      agent: "build",
      tool: "edit",
      input: { filePath: "/repo/b.ts" },
      status: "completed",
      result: { content: "ok" },
    };
    hooks["tool.execute.after"](afterClearedEdit);
    assert.equal(afterClearedEdit.result.content, "ok");
  } finally {
    if (typeof teardown === "function") teardown();
    if (prevTelemetry === undefined) delete process.env.OPENCODE_DEBUG_GUARD_TELEMETRY;
    else process.env.OPENCODE_DEBUG_GUARD_TELEMETRY = prevTelemetry;
  }
});

test("Bug 1 & 2 fixes: context hook prefers ctx.session.context() over post-gm event.messages, and compacted sync upgrades null-id prompts without duplicating", async () => {
  // Bug 2: onUserPrompt without ID followed by compacted syncDirectivesFromMessages with ID
  const tBug2 = createStuckTracker({ directivesPath: null });
  tBug2.onUserPrompt("b2", "Initial rule", { id: "u1" });
  tBug2.onUserPrompt("b2", "X"); // id is null
  tBug2.syncDirectivesFromMessages("b2", [
    { id: "c1", type: "compaction", summary: "summary" },
    { id: "msg_2", type: "user", text: "X" },
  ]);
  assert.deepEqual(tBug2.getPinnedDirectives("b2"), ["Initial rule", "X"]);

  // Bug 1: plugin.setup session.context hook uses ctx.session.context() when available
  const prevTelemetry = process.env.OPENCODE_DEBUG_GUARD_TELEMETRY;
  process.env.OPENCODE_DEBUG_GUARD_TELEMETRY = "0";
  const hooks = {};
  const teardown = await plugin.setup({
    options: { directivesPath: null },
    location: { directory: os.tmpdir() },
    permission: { async hook() {} },
    session: {
      async context({ sessionID }) {
        assert.equal(sessionID, "b1");
        return [
          { id: "u1", type: "user", text: "Real user directive" },
          { id: "syn1", type: "synthetic", text: "Background shell check-in" },
          { id: "sk1", type: "skill", text: "Skill expansion" },
          { id: "sh1", type: "shell", text: "Shell output" },
        ];
      },
      async hook(name, cb) {
        hooks[`session.${name}`] = cb;
      },
    },
    tool: {
      async hook(name, cb) {
        hooks[`tool.${name}`] = cb;
      },
    },
  });
  try {
    await hooks["session.context"]({
      sessionID: "b1",
      // Post-gm() messages all have role: "user" and no type field
      messages: [
        { id: "u1", role: "user", content: "Real user directive" },
        { id: "syn1", role: "user", content: "Background shell check-in" },
        { id: "sk1", role: "user", content: "Skill expansion" },
        { id: "sh1", role: "user", content: "Shell output" },
      ],
    });
    const subCall = {
      sessionID: "b1",
      tool: "subagent",
      input: { agent: "analyst", prompt: "Do work" },
    };
    hooks["tool.execute.before"](subCall);
    assert.ok(subCall.input.prompt.includes("- Real user directive\n"));
    assert.equal(subCall.input.prompt.includes("Background shell check-in"), false);
    assert.equal(subCall.input.prompt.includes("Skill expansion"), false);
    assert.equal(subCall.input.prompt.includes("Shell output"), false);
  } finally {
    if (typeof teardown === "function") teardown();
    if (prevTelemetry === undefined) delete process.env.OPENCODE_DEBUG_GUARD_TELEMETRY;
    else process.env.OPENCODE_DEBUG_GUARD_TELEMETRY = prevTelemetry;
  }
});

test("H: subagent guidance and explore_tip use capability wording and maxParallelSubagents without model names", () => {
  assert.doesNotMatch(SUBAGENT_TOOL_GUIDANCE, /ml-1|qwen|#low|#high/i);
  assert.match(buildSubagentGuidance(5), /up to 5 independent calls/);
  assert.doesNotMatch(buildSubagentGuidance(5), /ml-1|qwen|#low|#high/i);

  const tracker = createStuckTracker({ maxParallelSubagents: 4 });
  const tip = tracker.recordToolAfter({
    sessionID: "h1",
    tool: "read",
    input: { filePath: "/repo/big.log" },
    status: "completed",
    text: "x".repeat(16500),
  });
  assert.match(tip, /up to 4 in parallel/);
  assert.doesNotMatch(tip, /ml-1|qwen|#low|#high/i);
});

test("A: stopAttempts null default, advisory check-ins at 8/16, probes without edits, disproven, and opt-in stopMode", () => {
  const events = [];
  const tracker = createStuckTracker({
    onEvent: (type, detail) => events.push({ type, ...detail }),
    gitSnapshotFn: () => ({ snapshotSha: "abc123456789", diffStat: "1 file changed, 3 insertions(+)" }),
  });

  // Probes without edits do NOT increment attemptsSinceProgress (Python/Node/Rust)
  for (const cmd of [
    "DEBUG=1 python3 app.py",
    "NODE_ENV=test node index.mjs --dry-run",
    "RUST_LOG=debug cargo run -- --probe",
  ]) {
    tracker.recordToolAfter({ sessionID: "a1", tool: "shell", input: { command: cmd }, status: "completed", text: "probe ok" });
  }
  assert.equal(tracker.getSessionState("a1").attemptsSinceProgress, 0);
  assert.equal(tracker.getSessionState("a1").totalAttempts, 0);

  // Record a disproven hypothesis; must NOT reset attemptsSinceProgress
  for (let i = 0; i < 4; i += 1) {
    tracker.recordToolAfter({ sessionID: "a1", tool: "edit", input: { filePath: `/repo/src/mod${i}.py` }, status: "completed", text: "ok" });
    tracker.recordToolAfter({ sessionID: "a1", tool: "shell", input: { command: "python3 mod.py" }, status: "completed", text: "FAIL" });
  }
  assert.equal(tracker.getSessionState("a1").attemptsSinceProgress, 4);
  tracker.recordProgress("a1", { action: "disproven", hypothesis: "Timeout is DNS", evidence: "app.py:42" });
  assert.equal(tracker.getSessionState("a1").attemptsSinceProgress, 4);
  assert.equal(tracker.getSessionState("a1").disproven.length, 1);

  // Reach 8 attempts -> advisory check-in fires; never blocks edits or shell
  let eighthNote = null;
  for (let i = 4; i < 8; i += 1) {
    tracker.recordToolAfter({ sessionID: "a1", tool: "edit", input: { filePath: `/repo/src/mod${i}.py` }, status: "completed", text: "ok" });
    eighthNote = tracker.recordToolAfter({ sessionID: "a1", tool: "shell", input: { command: "python3 mod.py" }, status: "completed", text: "FAIL" });
  }
  assert.match(eighthNote, /Progress check-in: 8 attempt\(s\) since last milestone \(8 total; 1 disproven\)/);
  assert.equal(tracker.evaluateGatedEdit("a1", "edit", { filePath: "/repo/src/mod0.py" }).deny, false);

  // Reach 16 attempts -> alert_attempts fires, still non-blocking
  for (let i = 8; i < 16; i += 1) {
    tracker.recordToolAfter({ sessionID: "a1", tool: "edit", input: { filePath: `/repo/src/m${i}.rs` }, status: "completed", text: "ok" });
    tracker.recordToolAfter({ sessionID: "a1", tool: "shell", input: { command: "cargo run" }, status: "completed", text: "FAIL" });
  }
  assert.equal(events.filter((e) => e.type === "alert_attempts").length, 1);
  assert.equal(tracker.evaluateGatedEdit("a1", "edit", { filePath: "/repo/src/m0.rs" }).deny, false);

  // Opt-in stopAttempts with stopMode: "gate" blocks after failed threshold; reached alone does not reset hard stop, only real user prompt does
  const gatedTracker = createStuckTracker({ stopAttempts: 2, stopMode: "gate" });
  for (let i = 0; i < 2; i += 1) {
    gatedTracker.recordToolAfter({ sessionID: "a2", tool: "edit", input: { filePath: "/repo/a.js" }, status: "completed", text: "ok" });
    gatedTracker.recordToolAfter({ sessionID: "a2", tool: "shell", input: { command: "node a.js" }, status: "completed", text: "FAIL" });
  }
  assert.equal(gatedTracker.evaluateGatedEdit("a2", "edit", { filePath: "/repo/a.js" }).deny, true);
  gatedTracker.recordProgress("a2", { action: "reached", milestone: "Fixed parser", evidence: "a.js:10" });
  assert.equal(gatedTracker.evaluateGatedEdit("a2", "edit", { filePath: "/repo/a.js" }).deny, true);
  gatedTracker.onUserPrompt("a2", "Continue with a different approach");
  assert.equal(gatedTracker.evaluateGatedEdit("a2", "edit", { filePath: "/repo/a.js" }).deny, false);
});

test("A: progress reached captures non-destructive git snapshot without altering working tree", () => {
  const repoDir = fs.mkdtempSync(path.join(os.tmpdir(), "debug-guard-git-"));
  try {
    execFileSync("git", ["init"], { cwd: repoDir, stdio: "ignore" });
    execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: repoDir, stdio: "ignore" });
    execFileSync("git", ["config", "user.name", "Test"], { cwd: repoDir, stdio: "ignore" });
    fs.writeFileSync(path.join(repoDir, "main.rs"), "fn main() {}\n", "utf8");
    execFileSync("git", ["add", "main.rs"], { cwd: repoDir, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "init"], { cwd: repoDir, stdio: "ignore" });
    fs.writeFileSync(path.join(repoDir, "main.rs"), "fn main() { println!(\"hi\"); }\n", "utf8");
    const statusBefore = execFileSync("git", ["status", "--porcelain"], { cwd: repoDir, encoding: "utf8" });

    const snap = captureGitSnapshot(repoDir);
    assert.ok(snap.snapshotSha && /^[0-9a-f]{40}$/.test(snap.snapshotSha));
    assert.match(snap.diffStat, /1 file changed/);
    const statusAfter = execFileSync("git", ["status", "--porcelain"], { cwd: repoDir, encoding: "utf8" });
    assert.equal(statusAfter, statusBefore);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test("B: isCheckRun excludes plain inspect, isCheckPass excludes syntax/help/non-check, soft-gate unlocks on analyst/progress/probe", () => {
  const tracker = createStuckTracker();
  tracker.recordProgress("b1", { action: "plan", milestones: ["Pass tests"], check: "pytest -q" });

  // Plain grep over logs containing FAIL must NOT count as a check failure
  tracker.recordToolAfter({ sessionID: "b1", tool: "edit", input: { filePath: "/repo/app.py" }, status: "completed", text: "ok" });
  tracker.recordToolAfter({ sessionID: "b1", tool: "shell", input: { command: "grep FAIL old.log" }, status: "completed", text: "FAIL: old error" });
  // Syntax/help/non-declared-check commands must NOT clear awaitingCheckTarget / fixCycles
  tracker.recordToolAfter({ sessionID: "b1", tool: "shell", input: { command: "python3 -m py_compile /repo/app.py" }, status: "completed", text: "" });
  tracker.recordToolAfter({ sessionID: "b1", tool: "shell", input: { command: "python3 /repo/app.py --help" }, status: "completed", text: "usage:" });
  tracker.recordToolAfter({ sessionID: "b1", tool: "shell", input: { command: "python3 /repo/app.py" }, status: "completed", text: "ran without check" });
  // Still awaiting check, so failing declared check increments fixCycles
  tracker.recordToolAfter({ sessionID: "b1", tool: "shell", input: { command: "pytest -q" }, status: "completed", text: "FAILED" });
  assert.equal(tracker.getSessionState("b1").lastCheck.passed, false);

  // Without declared check, node --check / bash -n / ruff / eslint are excluded from isCheckPass
  const t2 = createStuckTracker();
  for (const syntaxCmd of ["node --check /repo/index.js", "bash -n /repo/run.sh", "ruff check /repo/app.py", "eslint /repo/index.js"]) {
    t2.recordToolAfter({ sessionID: "b2", tool: "edit", input: { filePath: "/repo/index.js" }, status: "completed", text: "ok" });
    t2.recordToolAfter({ sessionID: "b2", tool: "shell", input: { command: syntaxCmd }, status: "completed", text: "ok" });
  }
  // All 4 edits were followed by excluded commands, so 1st real failure still has awaitingCheckTarget
  t2.recordToolAfter({ sessionID: "b2", tool: "shell", input: { command: "node /repo/index.js" }, status: "completed", text: "FAIL" });
  assert.equal(t2.getSessionState("b2").lastCheck.passed, false);

  // Gate #1 unlocks on progress(disproven) or critic VERDICT: PASS; analyst & bare read-only probe do NOT unlock
  const tripTwice = (t, sid, file) => {
    for (let i = 0; i < 6; i += 1) {
      t.recordToolAfter({ sessionID: sid, tool: "edit", input: { filePath: file }, status: "completed", text: "ok" });
      t.recordToolAfter({ sessionID: sid, tool: "shell", input: { command: "node test.js" }, status: "completed", text: "FAIL" });
    }
  };

  const tUnlock = createStuckTracker();
  tripTwice(tUnlock, "u1", "/repo/server.js");
  assert.equal(tUnlock.evaluateGatedEdit("u1", "edit", { filePath: "/repo/server.js" }).deny, true);
  // Analyst does NOT unlock
  tUnlock.recordToolAfter({ sessionID: "u1", tool: "subagent", input: { agent: "analyst", prompt: "inspect" }, status: "completed", text: "done" });
  assert.equal(tUnlock.evaluateGatedEdit("u1", "edit", { filePath: "/repo/server.js" }).deny, true);
  // Bare read-only shell probe does NOT unlock
  tUnlock.recordToolAfter({ sessionID: "u1", tool: "shell", input: { command: "git diff /repo/server.js" }, status: "completed", text: "diff" });
  assert.equal(tUnlock.evaluateGatedEdit("u1", "edit", { filePath: "/repo/server.js" }).deny, true);
  // Gate #1 unlocks on progress(disproven) and resets breakerTripsByTarget for full 6-cycle Gate #2 spacing
  tUnlock.recordProgress("u1", { action: "disproven", hypothesis: "port conflict", evidence: "lsof empty" });
  assert.equal(tUnlock.evaluateGatedEdit("u1", "edit", { filePath: "/repo/server.js" }).deny, false);
  assert.equal(tUnlock.getSessionState("u1").gateCount, 1);

  // Gate #2 arms Clean-Room Reset: progress(disproven) stays locked until fresh critic/analyst runs
  tripTwice(tUnlock, "u1", "/repo/server.js");
  assert.equal(tUnlock.evaluateGatedEdit("u1", "edit", { filePath: "/repo/server.js" }).deny, true);
  assert.equal(tUnlock.getSessionState("u1").gateCount, 2);
  assert.equal(tUnlock.getSessionState("u1").cleanRoomRequired, true);
  const blockedDisproven = tUnlock.recordProgress("u1", { action: "disproven", hypothesis: "bad env", evidence: "checked" });
  assert.match(blockedDisproven, /Clean-Room Reset is active/);
  assert.equal(tUnlock.evaluateGatedEdit("u1", "edit", { filePath: "/repo/server.js" }).deny, true);
  // Fresh analyst marks cleanRoomVerifiedSinceArm=true, then disproven unlocks
  tUnlock.recordToolAfter({ sessionID: "u1", tool: "subagent", input: { agent: "analyst", prompt: "clean room" }, status: "completed", text: "done" });
  tUnlock.recordProgress("u1", { action: "disproven", hypothesis: "stale cache", evidence: "checked" });
  assert.equal(tUnlock.evaluateGatedEdit("u1", "edit", { filePath: "/repo/server.js" }).deny, false);

  // Advisory gateMode never blocks
  const adv = createStuckTracker({ gateMode: "advisory" });
  tripTwice(adv, "adv1", "/repo/main.rs");
  assert.equal(adv.evaluateGatedEdit("adv1", "edit", { filePath: "/repo/main.rs" }).deny, false);
});

test("C: serial_turn_tip fires once after 8 single-call read-only turns; check_command_tip fires once after 4 run+2-inspect cycles", () => {
  const events = [];
  const tracker = createStuckTracker({ onEvent: (type, detail) => events.push({ type, ...detail }) });

  for (let i = 0; i < 8; i += 1) {
    tracker.onTurnBoundary("c1");
    const out = tracker.recordToolAfter({ sessionID: "c1", tool: "read", input: { filePath: `/repo/f${i}.ts` }, status: "completed", text: "ok" });
    if (i === 7) assert.match(out, /consecutive single-call read-only turns/);
    else if (out !== null) assert.doesNotMatch(out, /consecutive single-call/);
  }
  tracker.onTurnBoundary("c1");
  assert.equal(tracker.recordToolAfter({ sessionID: "c1", tool: "read", input: { filePath: "/repo/f9.ts" }, status: "completed", text: "ok" }), null);
  assert.equal(events.filter((e) => e.type === "serial_turn_tip").length, 1);

  for (let i = 0; i < 4; i += 1) {
    tracker.recordToolAfter({ sessionID: "c2", tool: "shell", input: { command: "cargo run --bin app" }, status: "completed", text: "done" });
    tracker.recordToolAfter({ sessionID: "c2", tool: "read", input: { filePath: "/repo/out1.log" }, status: "completed", text: "a" });
    const out = tracker.recordToolAfter({ sessionID: "c2", tool: "grep", input: { pattern: "err" }, status: "completed", text: "b" });
    if (i === 3) assert.match(out, /run the same target 4 times/);
  }
  assert.equal(events.filter((e) => e.type === "check_command_tip").length, 1);
});

test("D, F, I: <private> masking, env secret redaction, 0600/0700 perms, model telemetry, and RPC getSessionState across restarts", async () => {
  assert.equal(maskPrivateTags("use <private>hunter2</private> here"), "use [private] here");
  assert.equal(
    redactSecrets("PASSWORD=secret123 API_KEY=sk-abc <private>tok</private>"),
    "PASSWORD=[REDACTED] API_KEY=[REDACTED] [private]",
  );

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "debug-guard-dfi-"));
  const directivesDir = path.join(tmpDir, "directives");
  const ledgerDir = path.join(tmpDir, "ledger");
  const eventsPath = path.join(tmpDir, "events.jsonl");
  const prevEventsPath = process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH;
  const prevTelemetry = process.env.OPENCODE_DEBUG_GUARD_TELEMETRY;
  process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH = eventsPath;
  process.env.OPENCODE_DEBUG_GUARD_TELEMETRY = "1";

  try {
    const hooks = {};
    const rpcRegistrations = [];
    const emittedEvents = [];
    const addedTools = new Map();
    const ctx = {
      options: { directivesDir, ledgerDir, serialTurns: 2 },
      skill: { async transform() {} },
      permission: { async hook(name, cb) { hooks[`permission.${name}`] = cb; } },
      session: { async hook(name, cb) { hooks[`session.${name}`] = cb; } },
      tool: {
        async transform(fn) {
          fn({
            get: (id) => addedTools.get(id),
            add: (t) => addedTools.set(t.id, t),
            update: () => {},
          });
        },
        async hook(name, cb) { hooks[`tool.${name}`] = cb; },
      },
      rpc: {
        async register(contract, impl) {
          rpcRegistrations.push({ contract, impl });
          return { emit: (ev, payload) => emittedEvents.push({ ev, payload }) };
        },
      },
    };

    const teardown = await plugin.setup(ctx);
    assert.equal(rpcRegistrations.length, 1);
    assert.equal(rpcRegistrations[0].contract, DEBUG_GUARD_RPC);
    assert.equal(addedTools.has("progress"), true);

    // Docs-only / unused session stays inert
    const emptyState = await rpcRegistrations[0].impl.getSessionState({ sessionID: "docs-only" });
    assert.equal(emptyState.hasActivity, false);
    assert.equal(emptyState.totalAttempts, 0);

    // Capture model in context hook & persist <private> masked directives
    await hooks["session.context"]({
      sessionID: "dfi-1",
      model: { providerID: "anthropic", modelID: "claude-sonnet-4" },
      messages: [{ id: "u1", role: "user", content: "Connect with <private>my-secret-pw</private> to staging" }],
    });

    const dirFile = path.join(directivesDir, "dfi-1.json");
    assert.equal(fs.statSync(directivesDir).mode & 0o777, 0o700);
    assert.equal(fs.statSync(dirFile).mode & 0o777, 0o600);
    assert.equal(fs.readFileSync(dirFile, "utf8").includes("my-secret-pw"), false);
    assert.equal(fs.readFileSync(dirFile, "utf8").includes("[private]"), true);

    // Use progress tool (plan, disproven, reached) with <private>
    const progressTool = addedTools.get("progress");
    const planOut = await progressTool.execute(
      { action: "plan", milestones: ["Auth <private>token123</private>"], check: "npm test" },
      { sessionID: "dfi-1", directory: tmpDir },
    );
    assert.equal(planOut.output, undefined);
    assert.equal(planOut.content[0].type, "text");
    assert.match(planOut.content[0].text, /## Progress/);
    await progressTool.execute(
      { action: "disproven", hypothesis: "Bad <private>pw</private>", evidence: "src/auth.js:12" },
      { sessionID: "dfi-1", directory: tmpDir },
    );

    // Subagent prompt gets masked directives + disproven hypotheses
    const subEv = { sessionID: "dfi-1", tool: "subagent", input: { agent: "analyst", prompt: "Audit <private>key</private>" } };
    hooks["tool.execute.before"](subEv);
    assert.equal(subEv.input.prompt.includes("my-secret-pw"), false);
    assert.match(subEv.input.prompt, /\[private\]/);
    assert.match(subEv.input.prompt, /\[Disproven hypotheses/);

    // Compaction includes ## Progress Ledger with masked secrets
    const compEv = { sessionID: "dfi-1", system: [] };
    hooks["session.compaction"](compEv);
    const compText = compEv.system.map((s) => s.text).join("\n");
    assert.match(compText, /## Progress Ledger/);
    assert.equal(compText.includes("token123"), false);

    // Trigger serial_turn_tip (serialTurns: 2) -> verify { model, followed } in events.jsonl
    await hooks["session.context"]({ sessionID: "dfi-1", model: "anthropic/claude-sonnet-4", messages: [] });
    hooks["tool.execute.after"]({ sessionID: "dfi-1", tool: "read", input: { filePath: "a.js" }, status: "completed", result: { content: "ok" } });
    await hooks["session.context"]({ sessionID: "dfi-1", model: "anthropic/claude-sonnet-4", messages: [] });
    hooks["tool.execute.after"]({ sessionID: "dfi-1", tool: "read", input: { filePath: "b.js" }, status: "completed", result: { content: "ok" } });

    const ledgerFile = path.join(ledgerDir, "dfi-1.json");
    assert.equal(fs.statSync(ledgerDir).mode & 0o777, 0o700);
    assert.equal(fs.statSync(ledgerFile).mode & 0o777, 0o600);
    assert.equal(fs.readFileSync(ledgerFile, "utf8").includes("token123"), false);

    const eventsLines = fs.readFileSync(eventsPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    const serialEv = eventsLines.find((e) => e.event === "serial_turn_tip");
    assert.equal(serialEv.model, "anthropic/claude-sonnet-4");
    assert.equal("followed" in serialEv, true);
    assert.ok(emittedEvents.some((e) => e.ev === "updated" && e.payload.sessionID === "dfi-1"));

    // Verify RPC getSessionState returns persisted ledger across restart (fresh setup)
    if (typeof teardown === "function") teardown();
    const freshRpc = [];
    const teardown2 = await plugin.setup({
      options: { directivesDir, ledgerDir },
      skill: { async transform() {} },
      permission: { async hook() {} },
      session: { async hook() {} },
      tool: { async transform() {}, async hook() {} },
      rpc: {
        async register(_c, impl) {
          freshRpc.push(impl);
        },
      },
    });
    const reloaded = await freshRpc[0].getSessionState({ sessionID: "dfi-1" });
    assert.equal(reloaded.sessionID, "dfi-1");
    assert.equal(reloaded.plan.check, "npm test");
    assert.equal(reloaded.disproven.length, 1);
    assert.ok(reloaded.evolution.length >= 2);
    assert.equal(pruneLedgerFiles(ledgerDir, 14), 0);
    if (typeof teardown2 === "function") teardown2();
  } finally {
    if (prevEventsPath === undefined) delete process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH;
    else process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH = prevEventsPath;
    if (prevTelemetry === undefined) delete process.env.OPENCODE_DEBUG_GUARD_TELEMETRY;
    else process.env.OPENCODE_DEBUG_GUARD_TELEMETRY = prevTelemetry;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Narrative checklist: progress({ goal, focus, steps }), plan/reached sync, and OpenCode v2 tool/RPC wiring", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "guard-checklist-"));
  const ledgerDir = path.join(tmpDir, "ledger");
  const prevTelemetry = process.env.OPENCODE_DEBUG_GUARD_TELEMETRY;
  process.env.OPENCODE_DEBUG_GUARD_TELEMETRY = "0";
  try {
    execFileSync("git", ["init"], { cwd: tmpDir, stdio: "ignore" });
    execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: tmpDir, stdio: "ignore" });
    execFileSync("git", ["config", "user.name", "Test"], { cwd: tmpDir, stdio: "ignore" });
    fs.writeFileSync(path.join(tmpDir, "app.js"), "console.log(1);\n", "utf8");
    execFileSync("git", ["add", "app.js"], { cwd: tmpDir, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "init"], { cwd: tmpDir, stdio: "ignore" });

    // 1. Direct tracker tests: inferred update action, snapshot on done, compaction preservation, and plan/reached sync
    const events = [];
    const tracker = createStuckTracker({
      ledgerDir,
      onEvent: (type, detail) => events.push({ type, detail }),
    });
    const out1 = tracker.recordProgress(
      "nc-1",
      {
        goal: "Fix auth token <private>secret123</private> refresh",
        focus: "Inspecting refresh handler",
        steps: [
          { title: "Read auth flow", status: "in_progress" },
          { title: "Patch refresh bug", status: "pending" },
        ],
      },
      { workDir: tmpDir },
    );
    assert.match(out1, /Goal: Fix auth token \[private\] refresh/);
    assert.match(out1, /Focus: Inspecting refresh handler/);
    assert.match(out1, /\[>\] Read auth flow/);
    assert.match(out1, /\[ \] Patch refresh bug/);

    // Complete first step & advance second
    fs.writeFileSync(path.join(tmpDir, "app.js"), "console.log(2);\n", "utf8");
    tracker.recordToolAfter({
      sessionID: "nc-1",
      tool: "edit",
      input: { filePath: path.join(tmpDir, "app.js") },
      status: "completed",
      text: "ok",
    });
    tracker.recordToolAfter({
      sessionID: "nc-1",
      tool: "shell",
      input: { command: "node app.js" },
      status: "completed",
      text: "2",
    });
    assert.equal(tracker.getSessionState("nc-1").totalAttempts, 1);
    assert.equal(tracker.getSessionState("nc-1").attemptsSinceProgress, 0);

    tracker.recordProgress(
      "nc-1",
      {
        focus: "Patching refresh bug",
        steps: [
          { title: "Read auth flow", status: "done", note: "app.js:1" },
          { title: "Patch refresh bug", status: "in_progress" },
        ],
      },
      { workDir: tmpDir },
    );
    const st1 = tracker.getSessionState("nc-1");
    assert.equal(st1.attemptsSinceProgress, 0);
    assert.equal(st1.reached.length, 1);
    assert.equal(st1.reached[0].milestone, "Read auth flow");
    assert.equal(st1.reached[0].evidence, "app.js:1");
    assert.ok(st1.reached[0].snapshotSha);

    const comp = tracker.getCompactionLedgerSection("nc-1");
    assert.match(comp, /Goal: Fix auth token \[private\] refresh/);
    assert.match(comp, /Current focus: Patching refresh bug/);
    assert.match(comp, /\[x\] Read auth flow — app\.js:1/);
    assert.match(comp, /\[>\] Patch refresh bug/);

    // plan/reached legacy sync with steps
    tracker.recordProgress("nc-2", { action: "plan", milestones: ["Step A", "Step B"], check: "npm test" }, { workDir: tmpDir });
    assert.equal(tracker.getSessionState("nc-2").steps[0].status, "in_progress");
    assert.equal(tracker.getSessionState("nc-2").steps[1].status, "pending");
    tracker.recordProgress("nc-2", { action: "reached", milestone: "Step A", evidence: "ok" }, { workDir: tmpDir });
    const st2 = tracker.getSessionState("nc-2");
    assert.equal(st2.steps[0].status, "done");
    assert.equal(st2.steps[1].status, "in_progress");

    // 2. OpenCode v2 tool schema, Tool.Result return shape, and rpcHandle.events.emit wiring
    const hooks = {};
    const addedTools = new Map();
    const v2Emitted = [];
    const teardown = await plugin.setup({
      options: { ledgerDir },
      skill: { async transform() {} },
      permission: { async hook() {} },
      session: { async hook(name, cb) { hooks[`session.${name}`] = cb; } },
      tool: {
        async transform(fn) {
          fn({
            get: (id) => addedTools.get(id),
            add: (t) => addedTools.set(t.id, t),
            update: () => {},
          });
        },
        async hook(name, cb) { hooks[`tool.${name}`] = cb; },
      },
      rpc: {
        async register() {
          return {
            events: {
              emit: (ev, payload) => v2Emitted.push({ ev, payload }),
            },
          };
        },
      },
    });
    const pTool = addedTools.get("progress");
    assert.ok(pTool.input);
    assert.equal(pTool.parameters, undefined);
    assert.equal(pTool.options?.codemode, false);
    const res = await pTool.execute(
      {
        goal: "Ship feature",
        focus: "Writing tests",
        steps: [{ title: "Write tests", status: "in_progress" }],
      },
      { sessionID: "v2-1", directory: tmpDir },
    );
    assert.equal(typeof res, "object");
    assert.equal(res.output, undefined);
    assert.equal(res.content[0].type, "text");
    assert.match(res.content[0].text, /Goal: Ship feature/);
    assert.ok(v2Emitted.some((e) => e.ev === "updated" && e.payload.sessionID === "v2-1"));
    if (typeof teardown === "function") teardown();
  } finally {
    if (prevTelemetry === undefined) delete process.env.OPENCODE_DEBUG_GUARD_TELEMETRY;
    else process.env.OPENCODE_DEBUG_GUARD_TELEMETRY = prevTelemetry;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("G3 stale-checklist reminder fires on pivot, check pass, compaction, and 10-tool cadence; silent without open steps", () => {
  const events = [];
  const tracker = createStuckTracker({
    onEvent: (type, detail) => events.push({ type, detail }),
  });

  // Mark explore used so explore_tip doesn't mask stale-checklist assertions
  tracker.recordToolAfter({ sessionID: "st-empty", tool: "subagent", input: { subagent_type: "explore", prompt: "scan" }, status: "completed", text: "ok" });
  tracker.recordToolAfter({ sessionID: "st-1", tool: "subagent", input: { subagent_type: "explore", prompt: "scan" }, status: "completed", text: "ok" });

  // 1. Silent when no steps declared (G3)
  for (let i = 0; i < 12; i += 1) {
    assert.equal(
      tracker.recordToolAfter({ sessionID: "st-empty", tool: "read", input: { filePath: "a.js", offset: i * 10 + 1 }, status: "completed", text: "ok" }),
      null,
    );
  }
  assert.equal(events.filter((e) => e.type === "progress_stale_tip").length, 0);

  // 2. Active step: user pivot + 3 tool calls
  tracker.recordProgress("st-1", {
    goal: "Fix farm",
    focus: "Reading farm.py",
    steps: [
      { title: "Read farm.py", status: "in_progress" },
      { title: "Verify farm", status: "pending" },
    ],
    check: "npm test",
  });
  tracker.onUserPrompt("st-1", "Actually pivot to userscript recording");
  tracker.recordToolAfter({ sessionID: "st-1", tool: "subagent", input: { subagent_type: "explore", prompt: "scan" }, status: "completed", text: "ok" });
  assert.equal(tracker.recordToolAfter({ sessionID: "st-1", tool: "read", input: { filePath: "a.js" }, status: "completed", text: "ok" }), null);
  const pivotTip = tracker.recordToolAfter({ sessionID: "st-1", tool: "read", input: { filePath: "b.js" }, status: "completed", text: "ok" });
  assert.match(pivotTip, /from before the latest user message/);
  assert.equal(events.at(-1).detail.reason, "pivot");

  // 3. Compaction + 2 tool calls
  tracker.recordCompaction("st-1");
  assert.equal(tracker.recordToolAfter({ sessionID: "st-1", tool: "read", input: { filePath: "d.js" }, status: "completed", text: "ok" }), null);
  const compactTip = tracker.recordToolAfter({ sessionID: "st-1", tool: "read", input: { filePath: "e.js" }, status: "completed", text: "ok" });
  assert.match(compactTip, /Progress checklist still shows "Read farm\.py"/);
  assert.equal(events.at(-1).detail.reason, "compaction");

  // 4. Passing check + >= 2 tool calls
  assert.equal(tracker.recordToolAfter({ sessionID: "st-1", tool: "read", input: { filePath: "f.js" }, status: "completed", text: "ok" }), null);
  const passTip = tracker.recordToolAfter({ sessionID: "st-1", tool: "shell", input: { command: "npm test" }, status: "completed", text: "ok" });
  assert.match(passTip, /Progress checklist still shows "Read farm\.py"/);
  assert.equal(events.at(-1).detail.reason, "check_pass");

  // 5. 10-tool cadence resets when progress is called
  for (let i = 0; i < 6; i += 1) {
    assert.equal(tracker.recordToolAfter({ sessionID: "st-1", tool: "read", input: { filePath: "a.js", offset: i + 1 }, status: "completed", text: "ok" }), null);
  }
  tracker.recordProgress("st-1", { focus: "Still reading", steps: [{ title: "Read farm.py", status: "in_progress" }] });
  for (let i = 0; i < 9; i += 1) {
    assert.equal(tracker.recordToolAfter({ sessionID: "st-1", tool: "read", input: { filePath: "a.js", offset: i + 20 }, status: "completed", text: "ok" }), null);
  }
  const cadenceTip = tracker.recordToolAfter({ sessionID: "st-1", tool: "read", input: { filePath: "a.js", offset: 30 }, status: "completed", text: "ok" });
  assert.match(cadenceTip, /Progress checklist still shows "Read farm\.py"/);
  assert.equal(events.at(-1).detail.reason, "cadence");

  // 6. Silent once all steps are done
  tracker.recordProgress("st-1", { steps: [{ title: "Read farm.py", status: "done" }] });
  for (let i = 0; i < 12; i += 1) {
    assert.equal(tracker.recordToolAfter({ sessionID: "st-1", tool: "read", input: { filePath: "a.js", offset: i + 40 }, status: "completed", text: "ok" }), null);
  }
});

test("Default runtime state paths resolve under OPENCODE_DEBUG_GUARD_STATE_DIR outside plugin directory", async () => {
  const tmpState = fs.mkdtempSync(path.join(os.tmpdir(), "guard-state-dir-"));
  const prevStateDir = process.env.OPENCODE_DEBUG_GUARD_STATE_DIR;
  const prevEventsPath = process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH;
  const prevTelemetry = process.env.OPENCODE_DEBUG_GUARD_TELEMETRY;
  process.env.OPENCODE_DEBUG_GUARD_STATE_DIR = tmpState;
  delete process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH;
  process.env.OPENCODE_DEBUG_GUARD_TELEMETRY = "1";
  try {
    const hooks = {};
    const addedTools = new Map();
    const teardown = await plugin.setup({
      skill: { async transform() {} },
      permission: { async hook() {} },
      session: { async hook(name, cb) { hooks[`session.${name}`] = cb; } },
      tool: {
        async transform(fn) {
          fn({
            get: (id) => addedTools.get(id),
            add: (t) => addedTools.set(t.id, t),
            update: () => {},
          });
        },
        async hook(name, cb) { hooks[`tool.${name}`] = cb; },
      },
    });
    await hooks["session.context"]({
      sessionID: "state-1",
      messages: [{ id: "m1", role: "user", content: "Stay focused" }],
    });
    await addedTools.get("progress").execute(
      { goal: "Test state", focus: "Running", steps: [{ title: "Step 1", status: "in_progress" }] },
      { sessionID: "state-1", directory: tmpState },
    );
    await hooks["tool.execute.after"]({
      sessionID: "state-1",
      tool: "read",
      input: { filePath: "missing.txt" },
      status: "completed",
      result: { content: "ok" },
    });
    // Trigger an event so events.jsonl is written
    await hooks["tool.execute.after"]({
      sessionID: "state-1",
      tool: "shell",
      input: { command: "cat a.txt && cat b.txt" },
      status: "completed",
      result: { content: "ok" },
    });
    await hooks["tool.execute.after"]({
      sessionID: "state-1",
      tool: "shell",
      input: { command: "cat c.txt" },
      status: "completed",
      result: { content: "ok" },
    });

    assert.equal(fs.existsSync(path.join(tmpState, "directives", "state-1.json")), true);
    assert.equal(fs.existsSync(path.join(tmpState, "ledger", "state-1.json")), true);
    assert.equal(fs.existsSync(path.join(tmpState, "events.jsonl")), true);
    if (typeof teardown === "function") teardown();
  } finally {
    if (prevStateDir === undefined) delete process.env.OPENCODE_DEBUG_GUARD_STATE_DIR;
    else process.env.OPENCODE_DEBUG_GUARD_STATE_DIR = prevStateDir;
    if (prevEventsPath === undefined) delete process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH;
    else process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH = prevEventsPath;
    if (prevTelemetry === undefined) delete process.env.OPENCODE_DEBUG_GUARD_TELEMETRY;
    else process.env.OPENCODE_DEBUG_GUARD_TELEMETRY = prevTelemetry;
    fs.rmSync(tmpState, { recursive: true, force: true });
  }
});

test("buildSessionState marks checklistStale after 10 tools or >=5m gap and resets on recordProgress", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "guard-stale-ledger-"));
  try {
    const tracker = createStuckTracker({ directivesPath: null, ledgerDir: tmpDir });
    tracker.recordProgress("stale-1", {
      goal: "Fix farm",
      focus: "Old focus",
      steps: [
        { title: "Step A", status: "in_progress" },
        { title: "Step B", status: "pending" },
      ],
    });
    assert.equal(tracker.getSessionState("stale-1").checklistStale, false);
    assert.equal(tracker.getSessionState("stale-1").toolsSinceProgress, 0);

    for (let i = 0; i < 9; i += 1) {
      tracker.recordToolAfter({ sessionID: "stale-1", tool: "read", input: { filePath: "a.js", offset: i * 10 }, status: "completed", text: "ok" });
    }
    assert.equal(tracker.getSessionState("stale-1").toolsSinceProgress, 9);
    assert.equal(tracker.getSessionState("stale-1").checklistStale, false);

    tracker.recordToolAfter({ sessionID: "stale-1", tool: "read", input: { filePath: "a.js", offset: 90 }, status: "completed", text: "ok" });
    const after10 = tracker.getSessionState("stale-1");
    assert.equal(after10.checklistStale, true);
    assert.equal(after10.toolsSinceProgress, 10);

    // Updating progress resets checklistStale and toolsSinceProgress
    tracker.recordProgress("stale-1", {
      focus: "Updated focus",
      steps: [
        { title: "Step A", status: "done" },
        { title: "Step B", status: "in_progress" },
      ],
    });
    const refreshed = tracker.getSessionState("stale-1");
    assert.equal(refreshed.checklistStale, false);
    assert.equal(refreshed.toolsSinceProgress, 0);
    assert.ok(refreshed.progressUpdatedAt);

    // Pre-existing ledger with >=5m gap between step updatedAt and latest evolution triggers checklistStale
    fs.writeFileSync(
      path.join(tmpDir, "stale-old.json"),
      JSON.stringify({
        sessionID: "stale-old",
        hasActivity: true,
        goal: "Old goal",
        focus: "Old focus",
        steps: [{ title: "Step 1", status: "in_progress", updatedAt: "2026-12-16T00:00:00.000Z" }],
        plan: { milestones: ["Step 1"], check: null, updatedAt: "2026-12-16T00:00:00.000Z" },
        reached: [],
        disproven: [],
        evolution: [{ ts: "2026-12-16T00:06:00.000Z", kind: "edit", summary: "Edited farm.js" }],
      }),
    );
    const oldTracker = createStuckTracker({ directivesPath: null, ledgerDir: tmpDir });
    assert.equal(oldTracker.getSessionState("stale-old").checklistStale, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("syncDirectivesFromMessages ignores [debug-guard] synthetic steer messages", () => {
  const tracker = createStuckTracker({ directivesPath: null, ledgerPath: null });
  tracker.syncDirectivesFromMessages("dir-steer", [
    { id: "u1", role: "user", content: "Never use mocks" },
    { id: "u2", role: "user", content: "[debug-guard] Your Progress checklist is out of date — call progress({ focus, steps })" },
    { id: "u3", role: "user", metadata: { source: "debug-guard" }, content: "Other synthetic steer" },
  ]);
  assert.deepEqual(tracker.getPinnedDirectives("dir-steer"), ["Never use mocks"]);
});

test("index.mjs emits synthetic steer on progress_stale_tip and skips prompt hook for debug-guard source", async () => {
  const tmpState = fs.mkdtempSync(path.join(os.tmpdir(), "guard-steer-"));
  const prevStateDir = process.env.OPENCODE_DEBUG_GUARD_STATE_DIR;
  process.env.OPENCODE_DEBUG_GUARD_STATE_DIR = tmpState;
  try {
    const hooks = {};
    const addedTools = new Map();
    const syntheticCalls = [];
    const teardown = await plugin.setup({
      skill: { async transform() {} },
      permission: { async hook() {} },
      session: {
        async hook(name, cb) { hooks[`session.${name}`] = cb; },
        async synthetic(payload) { syntheticCalls.push(payload); },
      },
      tool: {
        async transform(fn) {
          fn({
            get: (id) => addedTools.get(id),
            add: (t) => addedTools.set(t.id, t),
            update: () => {},
          });
        },
        async hook(name, cb) { hooks[`tool.${name}`] = cb; },
      },
    });
    // Prompt hook ignores synthetic debug-guard messages
    await hooks["session.prompt"]({
      sessionID: "steer-1",
      metadata: { source: "debug-guard" },
      prompt: { id: "s1", text: "[debug-guard] synthetic" },
    });
    await hooks["session.prompt"]({
      sessionID: "steer-1",
      prompt: { id: "u1", text: "Fix the bug" },
    });
    await addedTools.get("progress").execute(
      { goal: "Fix bug", focus: "Inspecting", steps: [{ title: "Step 1", status: "in_progress" }] },
      { sessionID: "steer-1", directory: tmpState },
    );
    for (let i = 0; i < 10; i += 1) {
      await hooks["tool.execute.after"]({
        sessionID: "steer-1",
        tool: "read",
        input: { filePath: `file${i}.js` },
        status: "completed",
        result: { content: "ok" },
      });
    }
    assert.equal(syntheticCalls.length, 1);
    assert.equal(syntheticCalls[0].sessionID, "steer-1");
    assert.equal(syntheticCalls[0].delivery, "steer");
    assert.equal(syntheticCalls[0].resume, false);
    assert.equal(syntheticCalls[0].metadata?.source, "debug-guard");
    assert.match(syntheticCalls[0].text, /Progress checklist is out of date/);
    if (typeof teardown === "function") teardown();
  } finally {
    if (prevStateDir === undefined) delete process.env.OPENCODE_DEBUG_GUARD_STATE_DIR;
    else process.env.OPENCODE_DEBUG_GUARD_STATE_DIR = prevStateDir;
    fs.rmSync(tmpState, { recursive: true, force: true });
  }
});

test("Hardening #2, #7, #8: outputSuppressed, fake declared checks, structured exitCode/timedOut, and passing feature cycles", () => {
  assert.equal(outputSuppressed("pytest -q > /dev/null"), true);
  assert.equal(outputSuppressed("pytest -q >> /tmp/out.log"), true);
  assert.equal(outputSuppressed("pytest -q &> /tmp/out.log"), true);
  assert.equal(outputSuppressed("pytest -q || true"), true);
  assert.equal(outputSuppressed("pytest -q; exit 0"), true);
  assert.equal(outputSuppressed("pytest -q | grep -q ok"), true);
  assert.equal(outputSuppressed("pytest -q | tail -n0"), true);
  assert.equal(outputSuppressed("pytest -q | head -0"), true);
  assert.equal(outputSuppressed("pytest -q 2>&1"), false);
  // Quoted > inside echo/grep must NOT trigger outputSuppressed
  assert.equal(outputSuppressed('echo "a > b"'), false);

  const tracker = createStuckTracker({ stopAttempts: 24, stopMode: "gate" });
  tracker.recordProgress("chk-1", { action: "plan", milestones: ["Pass"], check: "pytest -q" });

  // Fake/suppressed declared check must NOT reset attemptsSinceProgress or count as check pass (even if stdout says "5 passed")
  tracker.recordToolAfter({ sessionID: "chk-1", tool: "edit", input: { filePath: "/repo/a.py" }, status: "completed", text: "ok" });
  tracker.recordToolAfter({ sessionID: "chk-1", tool: "shell", input: { command: "echo pytest -q" }, status: "completed", text: "5 passed" });
  assert.equal(tracker.getSessionState("chk-1").lastCheck, null);
  for (const fakeCmd of ["pytest -q > /dev/null", "pytest -q || true", "pytest -q | tail -n0"]) {
    tracker.recordToolAfter({ sessionID: "chk-1", tool: "edit", input: { filePath: "/repo/a.py" }, status: "completed", text: "ok" });
    tracker.recordToolAfter({ sessionID: "chk-1", tool: "shell", input: { command: fakeCmd }, status: "completed", text: "5 passed" });
  }
  assert.equal(tracker.getSessionState("chk-1").attemptsSinceProgress, 3);

  // Prefix cd/env declared check counts as genuine pass
  tracker.recordToolAfter({ sessionID: "chk-1", tool: "edit", input: { filePath: "/repo/a.py" }, status: "completed", text: "ok" });
  tracker.recordToolAfter({ sessionID: "chk-1", tool: "shell", input: { command: "cd /repo && ENV=1 pytest -q 2>&1" }, status: "completed", text: "5 passed" });
  assert.equal(tracker.getSessionState("chk-1").lastCheck.passed, true);
  assert.equal(tracker.getSessionState("chk-1").attemptsSinceProgress, 0);

  // Structured timedOut / non-zero exitCode count as failures; passing test name containing "timed out" does NOT
  tracker.recordToolAfter({ sessionID: "chk-1", tool: "shell", input: { command: "pytest -q" }, status: "completed", text: "✓ retries when request timed out (12ms)" });
  assert.equal(tracker.getSessionState("chk-1").lastCheck.passed, true);
  tracker.recordToolAfter({ sessionID: "chk-1", tool: "shell", input: { command: "pytest -q" }, status: "completed", text: "", timedOut: true });
  assert.equal(tracker.getSessionState("chk-1").lastCheck.passed, false);
  tracker.recordToolAfter({ sessionID: "chk-1", tool: "shell", input: { command: "pytest -q" }, status: "completed", text: "done", exitCode: 2 });
  assert.equal(tracker.getSessionState("chk-1").lastCheck.passed, false);
  assert.equal(tracker.getSessionState("chk-1").lastCheck.exitCode, 2);

  // Long passing feature work (30 edit+test/build cycles including make/tsc with exitCode 0) never hits stopAttempts=24
  for (let i = 0; i < 30; i += 1) {
    tracker.recordToolAfter({ sessionID: "feat-1", tool: "edit", input: { filePath: `/repo/f${i}.ts` }, status: "completed", text: "ok" });
    tracker.recordToolAfter({ sessionID: "feat-1", tool: "shell", input: { command: i % 2 === 0 ? "make" : "tsc -p ." }, status: "completed", text: "built ok", exitCode: 0 });
  }
  assert.equal(tracker.getSessionState("feat-1").attemptsSinceProgress, 0);
  assert.equal(tracker.evaluateGatedEdit("feat-1", "edit", { filePath: "/repo/f0.ts" }).deny, false);
});

test("Hardening #2, #7, #8, #10: structured critic_verdict tool, parent rejection, /tmp bypasses, subagent/shell blocks, and 6/12/18/24 spacing", async () => {
  const tracker = createStuckTracker({ maxGates: 4, stopAttempts: 24, stopMode: "gate", criticChildTtlMs: 100 });
  const tripFile = (sid, file) => {
    for (let i = 0; i < 6; i += 1) {
      tracker.recordToolAfter({ sessionID: sid, tool: "edit", input: { filePath: file }, status: "completed", text: "ok" });
      tracker.recordToolAfter({ sessionID: sid, tool: "shell", input: { command: "npm test" }, status: "completed", text: "FAIL" });
    }
  };

  // Voluntary un-gated critic without critic_verdict does NOT lock
  tracker.recordToolAfter({ sessionID: "cv-1", tool: "subagent", input: { agent: "critic", prompt: "review" }, status: "completed", text: "looks fine" });
  assert.equal(tracker.evaluateGatedEdit("cv-1", "edit", { filePath: "/repo/a.ts" }).deny, false);

  // Gate #1 (6 failed cycles)
  tripFile("cv-1", "/repo/a.ts");
  assert.equal(tracker.getSessionState("cv-1").gateCount, 1);
  assert.equal(tracker.evaluateGatedEdit("cv-1", "edit", { filePath: "/repo/a.ts" }).deny, true);
  // /tmp scratch edits are ALWAYS allowed even when gated
  assert.equal(tracker.evaluateGatedEdit("cv-1", "write", { filePath: "/tmp/probe.js" }).deny, false);
  // Non-read-only subagents are blocked while gated; read-only allowed
  assert.equal(tracker.evaluateGatedEdit("cv-1", "task", { agent: "general", prompt: "edit" }).deny, true);
  assert.equal(tracker.evaluateGatedEdit("cv-1", "task", { agent: "critic", prompt: "check" }).deny, false);

  // Parent session calling critic_verdict on itself is REJECTED and does NOT unlock gatedTargets
  const selfAttempt = tracker.recordCriticVerdict({ sessionID: "cv-1", childID: "cv-1", agent: "build", verdict: "PASS" });
  assert.equal(selfAttempt.accepted, false);
  assert.equal(tracker.evaluateGatedEdit("cv-1", "edit", { filePath: "/repo/a.ts" }).deny, true);

  // Gated critic finishing WITHOUT calling critic_verdict keeps gatedTargets locked
  tracker.recordToolAfter({ sessionID: "cv-1", tool: "task", input: { agent: "critic", prompt: "verify" }, status: "completed", text: "VERDICT: PASS" });
  assert.equal(tracker.evaluateGatedEdit("cv-1", "edit", { filePath: "/repo/a.ts" }).deny, true);

  // Background critic launch ack does NOT unlock
  tracker.linkCriticChild("cv-1", "child-1");
  tracker.registerActiveCriticChild("cv-1", "child-1");
  const bgAck = tracker.recordToolAfter({ sessionID: "cv-1", tool: "task", input: { agent: "critic", prompt: "verify" }, status: "completed", text: "launched", background: true, childID: "child-1" });
  assert.equal(bgAck, null);
  assert.equal(tracker.evaluateGatedEdit("cv-1", "edit", { filePath: "/repo/other.ts" }).deny, true);

  // Background critic calls critic_verdict with REFUTED -> stays locked + stores nextCheck; second call on same child rejected
  const v1 = tracker.recordCriticVerdict({ childID: "child-1", agent: "critic", verdict: "REFUTED", nextCheck: "node repro.js" });
  assert.equal(v1.accepted, true);
  const vDup = tracker.recordCriticVerdict({ childID: "child-1", agent: "critic", verdict: "PASS" });
  assert.equal(vDup.accepted, false);
  tracker.applyCriticVerdict("cv-1", "child-1");
  assert.equal(tracker.getSessionState("cv-1").activeCriticCount, 0);
  assert.equal(tracker.getSessionState("cv-1").lastCriticVerdict, "REFUTED");
  assert.equal(tracker.getSessionState("cv-1").lastCriticNextCheck, "node repro.js");
  assert.equal(tracker.evaluateGatedEdit("cv-1", "edit", { filePath: "/repo/a.ts" }).deny, true);
  // Pending background critic nudge is delivered on next tool result
  const bgFollowup = tracker.recordToolAfter({ sessionID: "cv-1", tool: "read", input: { filePath: "/repo/a.ts" }, status: "completed", text: "code" });
  assert.match(bgFollowup, /REFUTED.*Required Next Check: node repro\.js/);

  // Critic PASS via structured tool unlocks gatedTargets and resets breakerTripsByTarget, preserving gateCount=1
  tracker.linkCriticChild("cv-1", "child-2");
  tracker.recordCriticVerdict({ childID: "child-2", agent: "critic", verdict: "PASS" });
  tracker.recordToolAfter({ sessionID: "cv-1", tool: "task", input: { agent: "critic", prompt: "verify" }, status: "completed", text: "done", childID: "child-2" });
  assert.equal(tracker.evaluateGatedEdit("cv-1", "edit", { filePath: "/repo/a.ts" }).deny, false);
  assert.equal(tracker.getSessionState("cv-1").gateCount, 1);

  // Gate #2 (full 6 more cycles -> 12 total), #3 (18 total), #4 (24 total -> hard stop)
  tripFile("cv-1", "/repo/a.ts");
  assert.equal(tracker.getSessionState("cv-1").gateCount, 2);
  assert.equal(tracker.getSessionState("cv-1").cleanRoomRequired, true);
  // Injects Clean-Room + disproven source into ALL subagent kinds
  const dispOut = tracker.recordProgress("cv-1", { action: "disproven", hypothesis: "wrong port", evidence: "lsof", source: "notes.md" });
  assert.match(dispOut, /Retraction reminder/);
  const inj = injectDirectivesIntoSubagentInput({ prompt: "scout" }, [], {
    disproven: tracker.getDisprovenHypotheses("cv-1"),
    cleanRoom: tracker.isCleanRoomRequired("cv-1"),
  });
  assert.equal(inj.injected, true);
  assert.equal(inj.cleanRoomInjected, true);
  assert.match(inj.prompt, /\[CLEAN-ROOM RESET/);
  assert.match(inj.prompt, /\[source: notes\.md\]/);

  tracker.linkCriticChild("cv-1", "child-3");
  tracker.recordCriticVerdict({ childID: "child-3", agent: "critic", verdict: "PASS" });
  tracker.recordToolAfter({ sessionID: "cv-1", tool: "task", input: { agent: "critic", prompt: "verify" }, status: "completed", text: "done", childID: "child-3" });
  tripFile("cv-1", "/repo/a.ts");
  assert.equal(tracker.getSessionState("cv-1").gateCount, 3);
  tracker.linkCriticChild("cv-1", "child-4");
  tracker.recordCriticVerdict({ childID: "child-4", agent: "critic", verdict: "PASS" });
  tracker.recordToolAfter({ sessionID: "cv-1", tool: "task", input: { agent: "critic", prompt: "verify" }, status: "completed", text: "done", childID: "child-4" });
  tripFile("cv-1", "/repo/a.ts");
  assert.equal(tracker.getSessionState("cv-1").gateCount, 4);

  // Hard stop at Gate #4: blocks workspace edits & mutating shell, allows /tmp writes
  const hardDeny = tracker.evaluateGatedEdit("cv-1", "edit", { filePath: "/repo/a.ts" });
  assert.equal(hardDeny.deny, true);
  assert.match(hardDeny.message, /Escalation Handoff/);
  assert.equal(tracker.evaluateGatedEdit("cv-1", "shell", { command: "sed -i '' 's/a/b/' /repo/a.ts" }).deny, true);
  assert.equal(tracker.evaluateGatedEdit("cv-1", "write", { filePath: "/tmp/diag.js" }).deny, false);

  // Real user prompt resets hard stop & gateCount
  tracker.onUserPrompt("cv-1", "Try checking config.json instead");
  assert.equal(tracker.getSessionState("cv-1").gateCount, 0);
  assert.equal(tracker.evaluateGatedEdit("cv-1", "edit", { filePath: "/repo/a.ts" }).deny, false);

  // Structured exitCode:1 preserves exact 6/12/18/24 breaker cadence (no early errOrEmptyCount shift)
  const spTracker = createStuckTracker({ maxGates: 4, stopAttempts: 24, stopMode: "gate" });
  const tripExit1 = (file) => {
    for (let i = 0; i < 6; i += 1) {
      spTracker.recordToolAfter({ sessionID: "sp-1", tool: "edit", input: { filePath: file }, status: "completed", text: "ok" });
      spTracker.recordToolAfter({ sessionID: "sp-1", tool: "shell", input: { command: "make test" }, status: "completed", text: "build error", exitCode: 1 });
    }
  };
  tripExit1("/repo/m.c");
  assert.equal(spTracker.getSessionState("sp-1").gateCount, 1);
  spTracker.recordProgress("sp-1", { action: "disproven", hypothesis: "h1", evidence: "e1" });
  tripExit1("/repo/m.c");
  assert.equal(spTracker.getSessionState("sp-1").gateCount, 2);
  spTracker.recordToolAfter({ sessionID: "sp-1", tool: "task", input: { agent: "analyst", prompt: "inspect" }, status: "completed", text: "done" });
  spTracker.recordProgress("sp-1", { action: "disproven", hypothesis: "h2", evidence: "e2" });
  tripExit1("/repo/m.c");
  assert.equal(spTracker.getSessionState("sp-1").gateCount, 3);
  spTracker.recordToolAfter({ sessionID: "sp-1", tool: "task", input: { agent: "analyst", prompt: "inspect" }, status: "completed", text: "done" });
  spTracker.recordProgress("sp-1", { action: "disproven", hypothesis: "h3", evidence: "e3" });
  tripExit1("/repo/m.c");
  assert.equal(spTracker.getSessionState("sp-1").gateCount, 4);
});

test("Hardening #2: ledger persistence across restart, synthetic prompt skip, and background critic context hook", async () => {
  const tmpState = fs.mkdtempSync(path.join(os.tmpdir(), "debug-guard-hardening-"));
  const prevStateDir = process.env.OPENCODE_DEBUG_GUARD_STATE_DIR;
  process.env.OPENCODE_DEBUG_GUARD_STATE_DIR = tmpState;
  try {
    const ledgerDir = path.join(tmpState, "ledgers");
    const t1 = createStuckTracker({ ledgerDir, maxGates: 4, stopAttempts: 24, stopMode: "gate" });
    for (let i = 0; i < 6; i += 1) {
      t1.recordToolAfter({ sessionID: "pers-1", tool: "edit", input: { filePath: "/repo/x.ts" }, status: "completed", text: "ok" });
      t1.recordToolAfter({ sessionID: "pers-1", tool: "shell", input: { command: "npm test" }, status: "completed", text: "FAIL" });
    }
    t1.recordProgress("pers-1", { action: "disproven", hypothesis: "bad cache", evidence: "miss", source: "PLAN.md" });
    // Simulate restart with fresh tracker instance
    const t2 = createStuckTracker({ ledgerDir, maxGates: 4, stopAttempts: 24, stopMode: "gate" });
    const st2 = t2.getSessionState("pers-1");
    assert.equal(st2.gateCount, 1);
    assert.equal(st2.disproven[0].source, "PLAN.md");
    assert.match(t2.getCompactionLedgerSection("pers-1"), /\[source: PLAN\.md\]/);

    // Plugin hooks: synthetic prompt does not reset; context hook applies background critic verdict and clears aborted critic
    const hooks = {};
    const teardown = await plugin.setup({
      directory: tmpState,
      options: { stateDir: tmpState },
      session: {
        async hook(name, cb) { hooks[`session.${name}`] = cb; },
        async context() { return []; },
        async synthetic() {},
      },
      permission: {
        async hook() {},
      },
      tool: {
        async transform() {},
        async hook(name, cb) { hooks[`tool.${name}`] = cb; },
      },
    });
    await hooks["session.prompt"]({ sessionID: "hook-1", prompt: { id: "u1", text: "Fix bug" } });
    // Background critic launch
    await hooks["tool.execute.after"]({
      sessionID: "hook-1",
      tool: "task",
      input: { agent: "critic", prompt: "check" },
      status: "completed",
      result: { metadata: { status: "running", sessionID: "child-bg-1" }, content: "running" },
    });
    // Workspace edit blocked while child-bg-1 active
    assert.throws(
      () => hooks["tool.execute.before"]({ sessionID: "hook-1", tool: "edit", input: { filePath: "/repo/app.ts" } }),
      /critic review is still running/,
    );
    // Aborted child clears activeCriticChildren
    await hooks["session.context"]({
      sessionID: "hook-1",
      messages: [{ metadata: { source: "subagent", childID: "child-bg-1", state: "aborted" } }],
    });
    await hooks["tool.execute.before"]({ sessionID: "hook-1", tool: "edit", input: { filePath: "/repo/app.ts" } });
    // Synthetic prompt with metadata.synthetic=true is ignored
    await hooks["session.prompt"]({
      sessionID: "hook-1",
      metadata: { synthetic: true },
      prompt: { id: "syn-1", text: "watchdog" },
    });

    // Structured metadata.exit from OpenCode shell tool feeds recordToolAfter failure detection
    await hooks["session.prompt"]({ sessionID: "hook-exit", prompt: { id: "u-exit", text: "Run check" } });
    await hooks["tool.execute.after"]({
      sessionID: "hook-exit",
      tool: "shell",
      input: { command: "pytest -q" },
      status: "completed",
      result: { metadata: { exit: 1 }, content: "quiet exit" },
    });
    const exitLedgerPath = path.join(tmpState, "ledger", "hook-exit.json");
    const exitLedger = JSON.parse(fs.readFileSync(exitLedgerPath, "utf8"));
    assert.equal(exitLedger.lastCheck?.passed, false);
    assert.equal(exitLedger.lastCheck?.exitCode, 1);

    if (typeof teardown === "function") teardown();
  } finally {
    if (prevStateDir === undefined) delete process.env.OPENCODE_DEBUG_GUARD_STATE_DIR;
    else process.env.OPENCODE_DEBUG_GUARD_STATE_DIR = prevStateDir;
    fs.rmSync(tmpState, { recursive: true, force: true });
  }
});

test("cd-prefixed inspect shell, analyst serial_turn_tip, and sleep_poll_tip behave cleanly", () => {
  assert.equal(isPlainFileInspectShell("cd /tmp && sed -n '20815,20935p' dbr-game.js"), true);
  assert.equal(isPlainFileInspectShell("cd /tmp"), false);

  const events = [];
  const t = createStuckTracker({
    serialTurns: 3,
    onEvent: (type, detail) => events.push({ type, ...detail }),
  });

  // cd + sed with failure-like source text is NOT recorded as a failed check
  t.recordToolAfter({
    sessionID: "inspect-1",
    tool: "shell",
    input: { command: "cd /tmp && sed -n '1,10p' dbr-game.js" },
    status: "completed",
    text: "function onFail() { throw new Error('FAIL'); }",
  });
  assert.equal(t.getSessionState("inspect-1").lastCheck, null);

  // serial_turn_tip fires on read-only analyst shell probes
  for (let i = 0; i < 3; i += 1) {
    t.onTurnBoundary("ana-1");
    const note = t.recordToolAfter({
      sessionID: "ana-1",
      agent: "analyst",
      tool: "shell",
      input: { command: `python3 -c 'print(${i})'` },
      status: "completed",
      text: String(i),
    });
    if (i === 2) assert.match(note, /consecutive single-call read-only turns/);
  }
  assert.equal(events.filter((e) => e.type === "serial_turn_tip").length, 1);

  // sleep_poll_tip skips short sleep and fires once on >=15s polling sleep
  const shortSleep = t.recordToolAfter({
    sessionID: "sleep-1",
    tool: "shell",
    input: { command: "sleep 2; echo ok" },
    status: "completed",
    text: "ok",
  });
  assert.equal(shortSleep, null);

  const longSleep1 = t.recordToolAfter({
    sessionID: "sleep-1",
    tool: "shell",
    input: { command: "sleep 45; tail -5 /tmp/run.log" },
    status: "completed",
    text: "tail output",
  });
  assert.match(longSleep1, /avoid `sleep 45`/);

  const longSleep2 = t.recordToolAfter({
    sessionID: "sleep-1",
    tool: "shell",
    input: { command: "sleep 30; tail -5 /tmp/run.log" },
    status: "completed",
    text: "tail output",
  });
  assert.equal(longSleep2, null);
  assert.equal(events.filter((e) => e.type === "sleep_poll_tip").length, 1);
});

test("ast.parse non-exec exclusion, background shell completion tracking, and noop execute wait tip", async () => {
  const events = [];
  const t = createStuckTracker({
    onEvent: (type, detail) => events.push({ type, ...detail }),
  });

  // Fail once to bump attemptsSinceProgress = 1, then run ast.parse — must NOT reset attemptsSinceProgress or count as check_pass
  t.recordToolAfter({ sessionID: "ast-1", tool: "edit", input: { filePath: "/repo/app.py" }, status: "completed", text: "ok" });
  t.recordToolAfter({ sessionID: "ast-1", tool: "shell", input: { command: "python3 app.py" }, status: "completed", exitCode: 1, text: "error" });
  assert.equal(t.getSessionState("ast-1").attemptsSinceProgress, 1);

  t.recordToolAfter({ sessionID: "ast-1", tool: "edit", input: { filePath: "/repo/app.py" }, status: "completed", text: "ok" });
  t.recordToolAfter({
    sessionID: "ast-1",
    tool: "shell",
    input: { command: '.venv/bin/python -c "import ast; ast.parse(open(\'app.py\').read()); print(\'OK\')"' },
    status: "completed",
    exitCode: 0,
    text: "OK",
  });
  const stAst = t.getSessionState("ast-1");
  assert.equal(stAst.attemptsSinceProgress, 1);
  assert.equal(stAst.lastCheck?.passed, false);

  // Plugin hooks: background shell failure in context + noop execute wait tip
  const tmpState = fs.mkdtempSync(path.join(os.tmpdir(), "debug-guard-bgshell-"));
  const prevStateDir = process.env.OPENCODE_DEBUG_GUARD_STATE_DIR;
  process.env.OPENCODE_DEBUG_GUARD_STATE_DIR = tmpState;
  try {
    const { default: plugin } = await import(`./index.mjs?bgs=${Date.now()}`);
    const hooks = {};
    const contextMsgs = [];
    const teardown = await plugin.setup({
      directory: tmpState,
      options: { stateDir: tmpState },
      session: {
        async hook(name, cb) { hooks[`session.${name}`] = cb; },
        async context() { return contextMsgs; },
        async synthetic() {},
      },
      permission: { async hook() {} },
      tool: {
        async transform() {},
        async hook(name, cb) { hooks[`tool.${name}`] = cb; },
      },
    });

    await hooks["session.prompt"]({ sessionID: "bg-1", prompt: { id: "u1", text: "Fix app" } });
    await hooks["tool.execute.after"]({
      sessionID: "bg-1",
      tool: "edit",
      input: { filePath: "/repo/prog.py" },
      status: "completed",
      result: { content: "ok" },
    });
    // Launch background shell (running)
    await hooks["tool.execute.after"]({
      sessionID: "bg-1",
      tool: "shell",
      input: { command: "python3 prog.py > /tmp/p.log 2>&1" },
      status: "completed",
      result: { metadata: { status: "running", shellID: "sh_bg_1" }, content: "started" },
    });

    // Calling execute with 0 toolCalls while background shell runs triggers noop_execute_wait_tip
    const noopEvt = {
      sessionID: "bg-1",
      tool: "execute",
      input: { code: 'return "waiting"' },
      status: "completed",
      result: { metadata: { toolCalls: [] }, content: "waiting" },
    };
    await hooks["tool.execute.after"](noopEvt);
    assert.match(noopEvt.result.content, /Do not call `execute` with zero tool calls/);

    // Context delivers completed background shell with non-zero exit
    contextMsgs.push({
      metadata: { source: "shell", shellID: "sh_bg_1", state: "completed", exit: 1 },
      text: "EXIT=1",
    });
    await hooks["session.context"]({ sessionID: "bg-1", messages: contextMsgs });
    const bgLedger1 = JSON.parse(fs.readFileSync(path.join(tmpState, "ledger", "bg-1.json"), "utf8"));
    assert.equal(bgLedger1.lastCheck?.passed, false);
    assert.equal(bgLedger1.lastCheck?.exitCode, 1);
    assert.equal(bgLedger1.attemptsSinceProgress, 1);

    // Re-running context is idempotent
    await hooks["session.context"]({ sessionID: "bg-1", messages: contextMsgs });
    const bgLedger2 = JSON.parse(fs.readFileSync(path.join(tmpState, "ledger", "bg-1.json"), "utf8"));
    assert.equal(bgLedger2.attemptsSinceProgress, 1);

    // Once background shell is finished, noop execute no longer triggers tip
    const afterDoneEvt = {
      sessionID: "bg-1",
      tool: "execute",
      input: { code: 'return "idle"' },
      status: "completed",
      result: { metadata: { toolCalls: [] }, content: "idle" },
    };
    await hooks["tool.execute.after"](afterDoneEvt);
    assert.equal(afterDoneEvt.result.content, "idle");

    if (typeof teardown === "function") teardown();
  } finally {
    if (prevStateDir === undefined) delete process.env.OPENCODE_DEBUG_GUARD_STATE_DIR;
    else process.env.OPENCODE_DEBUG_GUARD_STATE_DIR = prevStateDir;
    fs.rmSync(tmpState, { recursive: true, force: true });
  }
});

test("Gap 1-3: cross-file failure streak (6/10/12), progress(reached) fresh-pass guard, chained sleep>=60 deny, stale bg edit tip, and memory_churn_tip", async () => {
  const events = [];
  const t = createStuckTracker({
    gateMode: "soft",
    maxGates: 4,
    onEvent: (type, detail) => events.push({ type, ...detail }),
  });

  // 1. /tmp probes never increment consecutiveFailedChecks
  for (let i = 0; i < 6; i += 1) {
    t.recordToolAfter({ sessionID: "cf-1", tool: "write", input: { filePath: `/tmp/p${i}.py` }, status: "completed", text: "ok" });
    t.recordToolAfter({ sessionID: "cf-1", tool: "shell", input: { command: `python3 /tmp/p${i}.py` }, status: "completed", exitCode: 1, text: "FAIL" });
  }
  assert.equal(t.getSessionState("cf-1").consecutiveFailedChecks, 0);

  // Rotating failed workspace edits across distinct probe files: 6 -> streak tip, 10 -> cleanRoomRequired, 12 -> soft-gate
  for (let i = 0; i < 12; i += 1) {
    const f = `/repo/probe_${i}.py`;
    t.recordToolAfter({ sessionID: "cf-1", tool: "write", input: { filePath: f }, status: "completed", text: "ok" });
    const note = t.recordToolAfter({
      sessionID: "cf-1",
      tool: "shell",
      input: { command: `python3 ${f}` },
      status: "completed",
      exitCode: 1,
      text: "FAIL",
    });
    if (i === 5) assert.match(note, /6 consecutive failed checks across edits/);
    if (i === 9) assert.equal(t.getSessionState("cf-1").cleanRoomRequired, true);
    if (i === 11) {
      assert.match(note, /12 consecutive failed workspace checks across edits — gated "probe_11\.py"/);
      assert.equal(t.evaluateGatedEdit("cf-1", "edit", { filePath: "/repo/probe_11.py" }).deny, true);
    }
  }

  // 2. progress(reached) without a fresh passing check records milestone but does NOT clear gatedTargets or fixCycles
  t.recordToolAfter({ sessionID: "cf-1", tool: "edit", input: { filePath: "/repo/other.py" }, status: "completed", text: "ok" });
  t.recordToolAfter({ sessionID: "cf-1", tool: "shell", input: { command: "python3 /repo/other.py" }, status: "completed", exitCode: 1, text: "FAIL" });
  t.recordProgress("cf-1", { action: "reached", milestone: "Partial checkpoint", evidence: "partial" });
  assert.equal(t.evaluateGatedEdit("cf-1", "edit", { filePath: "/repo/probe_11.py" }).deny, true);
  assert.equal(t.getSessionState("cf-1").consecutiveFailedChecks, 1);

  // With a fresh passing check, progress(reached) resets gates and consecutiveFailedChecks
  t.recordToolAfter({ sessionID: "cf-1", tool: "shell", input: { command: "pytest -q" }, status: "completed", exitCode: 0, text: "ok" });
  assert.equal(t.getSessionState("cf-1").consecutiveFailedChecks, 0);
  t.recordProgress("cf-1", { action: "reached", milestone: "Verified pass", evidence: "pytest passed" });
  assert.equal(t.evaluateGatedEdit("cf-1", "edit", { filePath: "/repo/probe_11.py" }).deny, false);

  // 3. Chained sleep >= 60 is denied; short/standalone allowed; cooldown sleep_poll_tip on 15-59s
  assert.equal(evaluateShellPermission("sleep 120 && grep foo /tmp/log").deny, true);
  assert.equal(evaluateShellPermission("sleep 60; tail -5 /tmp/log").deny, true);
  assert.equal(evaluateShellPermission("sleep 5 && echo ok").deny, false);
  assert.equal(evaluateShellPermission("sleep 60").deny, false);
  assert.equal(evaluateShellPermission("sleep 45; tail -5 /tmp/log").deny, false);

  const s1 = t.recordToolAfter({ sessionID: "sl-1", tool: "shell", input: { command: "sleep 45; tail -5 /tmp/log" }, status: "completed", text: "x" });
  assert.match(s1, /avoid `sleep 45`/);
  for (let k = 0; k < 4; k += 1) {
    t.recordToolAfter({ sessionID: "sl-1", tool: "read", input: { filePath: `/repo/f${k}.py` }, status: "completed", text: "x" });
  }
  const s2 = t.recordToolAfter({ sessionID: "sl-1", tool: "shell", input: { command: "sleep 30; tail -5 /tmp/log" }, status: "completed", text: "x" });
  assert.match(s2, /avoid `sleep 30`/);

  // 4. Stale background-script edit tip fires once per active background shell
  t.registerBackgroundShell("bg-edit", "sh_prog_1", ".venv/bin/python -u progression.py > /tmp/p.log 2>&1");
  const stale1 = t.recordToolAfter({
    sessionID: "bg-edit",
    tool: "edit",
    input: { filePath: "/repo/progression.py" },
    status: "completed",
    text: "ok",
  });
  assert.match(stale1, /background shell running it \(sh_prog_1\) is still active/);
  const stale2 = t.recordToolAfter({
    sessionID: "bg-edit",
    tool: "edit",
    input: { filePath: "/repo/progression.py" },
    status: "completed",
    text: "ok",
  });
  assert.equal(stale2, null);

  // 5. memory_churn_tip fires once at memoryAddCount === 6 + index.mjs enriches memory tool idempotently
  for (let m = 1; m <= 7; m += 1) {
    const out = t.recordToolAfter({
      sessionID: "mem-1",
      tool: "memory",
      input: { mode: "add", content: `fact ${m}` },
      status: "completed",
      text: "saved",
    });
    if (m === 6) assert.match(out, /reserve `memory\(\{ mode: "add" \}\)` for durable verified facts/);
    else assert.equal(out, null);
  }

  const tmpState = fs.mkdtempSync(path.join(os.tmpdir(), "debug-guard-memdesc-"));
  const prevStateDir = process.env.OPENCODE_DEBUG_GUARD_STATE_DIR;
  process.env.OPENCODE_DEBUG_GUARD_STATE_DIR = tmpState;
  try {
    const { default: plugin } = await import(`./index.mjs?mem=${Date.now()}`);
    const memTool = { id: "memory", description: "Store project knowledge." };
    const subTool = { id: "subagent", description: "Spawn subagent." };
    const teardown = await plugin.setup({
      directory: tmpState,
      options: { stateDir: tmpState },
      session: { async hook() {}, async context() { return []; }, async synthetic() {} },
      permission: { async hook() {} },
      tool: {
        async transform(fn) {
          fn({
            get: (id) => (id === "memory" ? memTool : id === "subagent" ? subTool : undefined),
            add: () => {},
            update: (id, updater) => {
              if (id === "memory") updater(memTool);
              if (id === "subagent") updater(subTool);
            },
          });
          // Second pass checks idempotency
          fn({
            get: () => memTool,
            add: () => {},
            update: (id, updater) => {
              if (id === "memory") updater(memTool);
            },
          });
        },
        async hook() {},
      },
    });
    const matches = memTool.description.match(/Do NOT save transient in-flight test\/job status/g) ?? [];
    assert.equal(matches.length, 1);
    if (typeof teardown === "function") teardown();
  } finally {
    if (prevStateDir === undefined) delete process.env.OPENCODE_DEBUG_GUARD_STATE_DIR;
    else process.env.OPENCODE_DEBUG_GUARD_STATE_DIR = prevStateDir;
    fs.rmSync(tmpState, { recursive: true, force: true });
  }
});
