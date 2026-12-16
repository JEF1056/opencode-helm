import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import plugin from "./index.mjs";
import {
  PRUNED_OPENCODE_SKILLS,
  READ_ONLY_AGENTS,
  SUBAGENT_TOOL_GUIDANCE,
  appendNudgeToResult,
  createSessionModeTracker,
  createShellWatchdog,
  createStuckTracker,
  enrichSubagentDescription,
  evaluateShellPermission,
  evaluateWriteFootgun,
  healEditInput,
  injectDirectivesIntoSubagentInput,
  isPlainFileInspectShell,
  resolveShellCheckinMs,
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
      "question_unlock",
      "edit_healed",
      "explore_tip",
      "diff_tip",
      "circuit_breaker_gate",
    ]);
    assert.equal(telemetry[1].reason, "indent-shift");
    assert.equal(telemetry[4].target, "stuck.js");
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

test("createStuckTracker pins initial goal and latest directives across overflow", () => {
  const tracker = createStuckTracker();
  tracker.onUserPrompt("p1", "Load the plan-first skill and plan: Build a fast headless dungeon farm");
  tracker.onUserPrompt("p1", "/go");
  tracker.onUserPrompt("p1", "fix it");
  tracker.onUserPrompt("p1", "Rule 1: never touch local instance");
  tracker.onUserPrompt("p1", "Rule 2: do not read src/server/*.ts files");
  tracker.onUserPrompt("p1", "Rule 3: use only the attached HAR file");
  tracker.onUserPrompt("p1", "Rule 4: save working baseline before refactoring");
  tracker.onUserPrompt("p1", "Rule 5: report materials and gear separately");

  assert.deepEqual(tracker.getPinnedDirectives("p1"), [
    "Build a fast headless dungeon farm",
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

  // Critic clears the gate immediately.
  tracker.recordToolAfter({ sessionID: "g1", tool: "subagent", input: { subagent_type: "critic", prompt: "audit" }, status: "completed", text: "REFUTED" });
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
      options: { shellCheckinSeconds: 0.01 },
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

test("createStuckTracker extracts constraints beyond 240 chars and injectDirectivesIntoSubagentInput prepends idempotently", () => {
  const tracker = createStuckTracker();
  const longPrompt = [
    "Resume and finish our standalone farm script on the live server with 100 runs and full logging of every single item, gold amount, material drop, and end-of-mission reward.",
    "",
    "Hard constraints:",
    "- Do NOT read local src/server/*.ts files because they are stale compared to production.",
    "- Never touch any local server instance; use ONLY the live server URL.",
  ].join("\n");

  tracker.onUserPrompt("c1", longPrompt);
  const constraints = tracker.getPinnedConstraints("c1");
  assert.deepEqual(constraints, [
    "Do NOT read local src/server/*.ts files because they are stale compared to production.",
    "Never touch any local server instance; use ONLY the live server URL.",
  ]);

  const res = injectDirectivesIntoSubagentInput(
    { agent: "analyst", prompt: "Inspect capture.har for packet framing." },
    tracker.getPinnedDirectives("c1"),
    constraints,
  );
  assert.equal(res.injected, true);
  assert.match(res.prompt, /^\[Inherited User Directives — MUST OBEY, NEVER VIOLATE\]/);
  assert.match(res.prompt, /Do NOT read local src\/server\/\*\.ts/);
  assert.match(res.prompt, /Never touch any local server instance/);
  assert.match(res.prompt, /Inspect capture\.har for packet framing\.$/);

  // Idempotent when already injected, and no-op when empty.
  assert.equal(injectDirectivesIntoSubagentInput({ prompt: res.prompt }, tracker.getPinnedDirectives("c1"), constraints).injected, false);
  assert.equal(injectDirectivesIntoSubagentInput({ prompt: "hello" }, [], []).injected, false);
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
        text: "Investigate timeout bug across a very long multi-paragraph explanation ".repeat(5) +
          "\n- Never modify production databases or run local mocks.\n- Do NOT read secret/*.key files.",
      },
    });

    const compactEvent = { sessionID: "parent-1", system: [] };
    hooks["session.compaction"](compactEvent);
    assert.match(compactEvent.system[0].text, /Never modify production databases/);
    assert.match(compactEvent.system[0].text, /Do NOT read secret\/\*\.key files/);

    const subCall = {
      sessionID: "parent-1",
      tool: "subagent",
      input: { agent: "analyst", description: "Check logs", prompt: "Inspect /tmp/app.log" },
    };
    hooks["tool.execute.before"](subCall);
    assert.match(subCall.input.prompt, /\[Inherited User Directives — MUST OBEY, NEVER VIOLATE\]/);
    assert.match(subCall.input.prompt, /Do NOT read secret\/\*\.key files/);
    assert.match(subCall.input.prompt, /Inspect \/tmp\/app\.log$/);

    const telemetry = fs.readFileSync(eventsPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(telemetry[0].event, "subagent_directives_injected");
    assert.equal(telemetry[0].agent, "analyst");
    assert.equal(telemetry[0].count >= 2, true);
  } finally {
    if (typeof teardown === "function") teardown();
    if (prevEventsPath === undefined) delete process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH;
    else process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH = prevEventsPath;
    fs.rmSync(eventsPath, { force: true });
  }
});
