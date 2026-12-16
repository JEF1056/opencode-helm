import test from "node:test";
import assert from "node:assert/strict";
import plugin from "./index.mjs";
import {
  PRUNED_OPENCODE_SKILLS,
  appendNudgeToResult,
  createStuckTracker,
  evaluateShellPermission,
  evaluateWriteFootgun,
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

  // Editing 4 different repo files is routine multi-file work, not a 3-strikes loop.
  for (const f of ["a.ts", "b.ts", "c.ts", "d.ts"]) {
    assert.equal(
      tracker.recordToolAfter({ sessionID: "s5", tool: "edit", input: { filePath: f }, status: "completed", text: "ok" }),
      null,
    );
    assert.equal(
      tracker.recordToolAfter({ sessionID: "s5", tool: "shell", input: { command: "npm test" }, status: "completed", text: "ok" }),
      null,
    );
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
  const skills = new Map([
    ["full-output-enforcement", { id: "full-output-enforcement" }],
    ["ponytail", { id: "ponytail" }],
  ]);
  const hooks = {};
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
      async hook(name, cb) {
        hooks[`tool.${name}`] = cb;
      },
    },
  };

  await plugin.setup(ctx);
  assert.equal(skills.has("full-output-enforcement"), false);
  assert.equal(skills.has("ponytail"), true);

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

  hooks["session.compaction"]({ sessionID: "smoke" });
  hooks["session.compaction"]({ sessionID: "smoke" });
  const afterEvent = {
    sessionID: "smoke",
    tool: "read",
    input: { filePath: "a.ts" },
    status: "completed",
    result: { content: "ok" },
  };
  hooks["tool.execute.after"](afterEvent);
  assert.match(afterEvent.result.content, /auto-compacted 2x/);
});
