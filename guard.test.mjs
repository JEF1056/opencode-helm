import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import plugin from "./index.mjs";
import { HELM_RPC } from "./rpc-contract.mjs";
import {
  PRUNED_OPENCODE_SKILLS,
  READ_ONLY_AGENTS,
  SUBAGENT_TOOL_GUIDANCE,
  appendNudgeToResult,
  autoBoundReadInput,
  buildSubagentGuidance,
  captureGitSnapshot,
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
  isNonCheckShell,
  isPlainFileInspectShell,
  loadCommandTemplates,
  maskPrivateTags,
  pruneDirectiveFiles,
  pruneLedgerFiles,
  redactSecrets,
  resolveShellCheckinMs,
  resolveShellRepeatMs,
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

  const preCommitRead = {
    sessionID: "smoke",
    tool: "read",
    input: { filePath: "pre.ts" },
    status: "completed",
    result: { content: "ok" },
  };
  hooks["tool.execute.after"](preCommitRead);
  assert.doesNotMatch(preCommitRead.result.content, /auto-compacted/);

  await hooks["session.context"]({
    sessionID: "smoke",
    messages: [{ id: "cmp-1", type: "compaction", status: "completed", summary: "s1" }],
  });
  await hooks["session.context"]({
    sessionID: "smoke",
    messages: [{ id: "cmp-1", type: "compaction", status: "completed", summary: "s1" }],
  });
  await hooks["session.context"]({
    sessionID: "smoke",
    messages: [{ id: "cmp-2", type: "compaction", status: "completed", summary: "s2" }],
  });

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

    // Trigger diff_tip and verify telemetry events.jsonl captures all events.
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
      "diff_tip",
      "circuit_breaker_gate",
    ]);
    assert.equal(telemetry[0].effect, "ask");
    assert.equal(telemetry[3].target, "stuck.js");
  } finally {
    fs.rmSync(eventsPath, { force: true });
    if (prevEventsPath === undefined) delete process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH;
    else process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH = prevEventsPath;
  }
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

test("createStuckTracker emits one-shot multi-file diff tips", () => {
  const events = [];
  const tracker = createStuckTracker({ onEvent: (type, detail) => events.push({ type, ...detail }) });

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
  assert.deepEqual(events.map((e) => e.type), ["diff_tip", "micro_edit_tip", "diff_tip"]);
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

test("analyst is read-only", () => {
  assert.equal(READ_ONLY_AGENTS.has("analyst"), true);
  assert.equal(evaluateShellPermission("rm -rf /tmp/foo", { agent: "analyst" }).deny, true);
  assert.equal(evaluateShellPermission("git status", { agent: "analyst" }).deny, false);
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

test("isPlainFileInspectShell classifies plain shell file reads without false positives", () => {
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
});

test("enrichSubagentDescription appends proactive delegation guidance idempotently", () => {
  const base = "Spawns an agent in a child session.";
  const once = enrichSubagentDescription(base);
  assert.equal(once.includes(SUBAGENT_TOOL_GUIDANCE), true);
  assert.equal(enrichSubagentDescription(once), once);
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
  assert.equal(resolveShellCheckinMs({ shellCheckinSeconds: 0 }, { OPENCODE_HELM_SHELL_CHECKIN_SEC: "10" }), 0);
  assert.equal(resolveShellCheckinMs({}, { OPENCODE_HELM_SHELL_CHECKIN_SEC: "45" }), 45_000);
  assert.equal(resolveShellCheckinMs({}, { OPENCODE_DEBUG_GUARD_SHELL_CHECKIN_SEC: "25" }), 25_000);
  assert.equal(resolveShellCheckinMs({ shellCheckinSeconds: -5 }, { OPENCODE_HELM_SHELL_CHECKIN_SEC: "bad" }), 300_000);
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

test("H: subagent guidance uses capability wording and maxParallelSubagents without model names", () => {
  assert.doesNotMatch(SUBAGENT_TOOL_GUIDANCE, /ml-1|qwen|#low|#high/i);
  assert.match(buildSubagentGuidance(5), /up to 5 independent calls/);
  assert.doesNotMatch(buildSubagentGuidance(5), /ml-1|qwen|#low|#high/i);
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
    tracker.recordToolAfter({ sessionID: "a1", tool: "shell", input: { command: "python3 mod.py" }, status: "completed", text: "ok" });
  }
  assert.equal(tracker.getSessionState("a1").attemptsSinceProgress, 4);
  tracker.recordProgress("a1", { action: "disproven", hypothesis: "Timeout is DNS", evidence: "app.py:42" });
  assert.equal(tracker.getSessionState("a1").attemptsSinceProgress, 4);
  assert.equal(tracker.getSessionState("a1").disproven.length, 1);

  // Reach 8 attempts -> advisory check-in fires; never blocks edits or shell
  let eighthNote = null;
  for (let i = 4; i < 8; i += 1) {
    tracker.recordToolAfter({ sessionID: "a1", tool: "edit", input: { filePath: `/repo/src/mod${i}.py` }, status: "completed", text: "ok" });
    eighthNote = tracker.recordToolAfter({ sessionID: "a1", tool: "shell", input: { command: "python3 mod.py" }, status: "completed", text: "ok" });
  }
  assert.match(eighthNote, /Progress check-in: 8 attempt\(s\) since last milestone \(8 total; 1 disproven\)/);
  assert.equal(tracker.evaluateGatedEdit("a1", "edit", { filePath: "/repo/src/mod0.py" }).deny, false);

  // Reach 16 attempts -> alert_attempts fires, still non-blocking
  for (let i = 8; i < 16; i += 1) {
    tracker.recordToolAfter({ sessionID: "a1", tool: "edit", input: { filePath: `/repo/src/m${i}.rs` }, status: "completed", text: "ok" });
    tracker.recordToolAfter({ sessionID: "a1", tool: "shell", input: { command: "cargo run" }, status: "completed", text: "ok" });
  }
  assert.equal(events.filter((e) => e.type === "alert_attempts").length, 1);
  assert.equal(tracker.evaluateGatedEdit("a1", "edit", { filePath: "/repo/src/m0.rs" }).deny, false);

  // Opt-in stopAttempts with stopMode: "gate" blocks after threshold until reached
  const gatedTracker = createStuckTracker({ stopAttempts: 2, stopMode: "gate" });
  for (let i = 0; i < 2; i += 1) {
    gatedTracker.recordToolAfter({ sessionID: "a2", tool: "edit", input: { filePath: "/repo/a.js" }, status: "completed", text: "ok" });
    gatedTracker.recordToolAfter({ sessionID: "a2", tool: "shell", input: { command: "node a.js" }, status: "completed", text: "ok" });
  }
  assert.equal(gatedTracker.evaluateGatedEdit("a2", "edit", { filePath: "/repo/a.js" }).deny, true);
  gatedTracker.recordProgress("a2", { action: "reached", milestone: "Fixed parser", evidence: "a.js:10" });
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
  // Ad-hoc /tmp probe scripts that exit 0 and print "failed" in log lines must NOT set lastCheck to failed
  tracker.recordToolAfter({ sessionID: "b1", tool: "shell", input: { command: "python3 /tmp/probe_keys.py > /tmp/keys.log 2>&1; grep -E 'OK' /tmp/keys.log" }, status: "completed", text: "login failed in packet log" });
  assert.equal(tracker.getSessionState("b1").lastCheck, null);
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

  // Soft-gate unlocks on analyst, progress disproven, and declared check pass — NOT read-only shell commands
  const tripTwice = (t, sid, file) => {
    for (let i = 0; i < 6; i += 1) {
      t.recordToolAfter({ sessionID: sid, tool: "edit", input: { filePath: file }, status: "completed", text: "ok" });
      t.recordToolAfter({ sessionID: sid, tool: "shell", input: { command: "node test.js" }, status: "completed", text: "FAIL" });
    }
  };

  const tUnlock = createStuckTracker();
  tripTwice(tUnlock, "u1", "/repo/server.js");
  assert.equal(tUnlock.evaluateGatedEdit("u1", "edit", { filePath: "/repo/server.js" }).deny, true);
  tUnlock.recordToolAfter({ sessionID: "u1", tool: "subagent", input: { agent: "analyst", prompt: "inspect" }, status: "completed", text: "done" });
  assert.equal(tUnlock.evaluateGatedEdit("u1", "edit", { filePath: "/repo/server.js" }).deny, false);

  tripTwice(tUnlock, "u1", "/repo/server.js");
  assert.equal(tUnlock.evaluateGatedEdit("u1", "edit", { filePath: "/repo/server.js" }).deny, true);
  tUnlock.recordProgress("u1", { action: "disproven", hypothesis: "port conflict", evidence: "lsof empty" });
  assert.equal(tUnlock.evaluateGatedEdit("u1", "edit", { filePath: "/repo/server.js" }).deny, false);

  tripTwice(tUnlock, "u1", "/repo/server.js");
  assert.equal(tUnlock.evaluateGatedEdit("u1", "edit", { filePath: "/repo/server.js" }).deny, true);
  tUnlock.recordToolAfter({ sessionID: "u1", tool: "shell", input: { command: "git diff /repo/server.js" }, status: "completed", text: "diff" });
  tUnlock.recordToolAfter({ sessionID: "u1", tool: "shell", input: { command: "tail -20 /tmp/run.log" }, status: "completed", text: "log" });
  assert.equal(tUnlock.evaluateGatedEdit("u1", "edit", { filePath: "/repo/server.js" }).deny, true);
  tUnlock.recordProgress("u1", { action: "plan", milestones: ["Fix server"], check: "node test.js" });
  tUnlock.recordToolAfter({ sessionID: "u1", tool: "shell", input: { command: "node test.js" }, status: "completed", text: "ok" });
  assert.equal(tUnlock.evaluateGatedEdit("u1", "edit", { filePath: "/repo/server.js" }).deny, false);

  // Advisory gateMode never blocks
  const adv = createStuckTracker({ gateMode: "advisory" });
  tripTwice(adv, "adv1", "/repo/main.rs");
  assert.equal(adv.evaluateGatedEdit("adv1", "edit", { filePath: "/repo/main.rs" }).deny, false);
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
      options: { directivesDir, ledgerDir },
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
    assert.equal(rpcRegistrations[0].contract, HELM_RPC);
    assert.equal(addedTools.has("progress"), true);
    assert.equal(addedTools.has("antigravity"), true);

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

    // Trigger diff_tip -> verify { model, followed } in events.jsonl
    await hooks["session.context"]({ sessionID: "dfi-1", model: "anthropic/claude-sonnet-4", messages: [] });
    for (const f of ["/repo/d1.js", "/repo/d2.js", "/repo/d3.js"]) {
      hooks["tool.execute.after"]({ sessionID: "dfi-1", tool: "edit", input: { filePath: f }, status: "completed", result: { content: "ok" } });
    }
    hooks["tool.execute.after"]({ sessionID: "dfi-1", tool: "shell", input: { command: "npm test" }, status: "completed", result: { content: "ok" } });

    const ledgerFile = path.join(ledgerDir, "dfi-1.json");
    assert.equal(fs.statSync(ledgerDir).mode & 0o777, 0o700);
    assert.equal(fs.statSync(ledgerFile).mode & 0o777, 0o600);
    assert.equal(fs.readFileSync(ledgerFile, "utf8").includes("token123"), false);

    const eventsLines = fs.readFileSync(eventsPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    const diffEv = eventsLines.find((e) => e.event === "diff_tip");
    assert.equal(diffEv.model, "anthropic/claude-sonnet-4");
    assert.equal("followed" in diffEv, true);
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
    assert.equal(tracker.getSessionState("nc-1").attemptsSinceProgress, 1);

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

test("Default runtime state paths resolve under OPENCODE_HELM_STATE_DIR and legacy OPENCODE_DEBUG_GUARD_STATE_DIR outside plugin directory", async () => {
  const tmpState = fs.mkdtempSync(path.join(os.tmpdir(), "helm-state-dir-"));
  const prevHelmStateDir = process.env.OPENCODE_HELM_STATE_DIR;
  const prevHelmEventsPath = process.env.OPENCODE_HELM_EVENTS_PATH;
  const prevHelmTelemetry = process.env.OPENCODE_HELM_TELEMETRY;
  const prevStateDir = process.env.OPENCODE_DEBUG_GUARD_STATE_DIR;
  const prevEventsPath = process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH;
  const prevTelemetry = process.env.OPENCODE_DEBUG_GUARD_TELEMETRY;
  process.env.OPENCODE_HELM_STATE_DIR = tmpState;
  delete process.env.OPENCODE_HELM_EVENTS_PATH;
  delete process.env.OPENCODE_DEBUG_GUARD_STATE_DIR;
  delete process.env.OPENCODE_DEBUG_GUARD_EVENTS_PATH;
  process.env.OPENCODE_HELM_TELEMETRY = "1";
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
    await addedTools.get("progress").execute(
      { action: "disproven", hypothesis: "old assumption", evidence: "app.js:1" },
      { sessionID: "state-1", directory: tmpState },
    );

    assert.equal(fs.existsSync(path.join(tmpState, "directives", "state-1.json")), true);
    assert.equal(fs.existsSync(path.join(tmpState, "ledger", "state-1.json")), true);
    assert.equal(fs.existsSync(path.join(tmpState, "events.jsonl")), true);
    if (typeof teardown === "function") teardown();
  } finally {
    if (prevHelmStateDir === undefined) delete process.env.OPENCODE_HELM_STATE_DIR;
    else process.env.OPENCODE_HELM_STATE_DIR = prevHelmStateDir;
    if (prevHelmEventsPath === undefined) delete process.env.OPENCODE_HELM_EVENTS_PATH;
    else process.env.OPENCODE_HELM_EVENTS_PATH = prevHelmEventsPath;
    if (prevHelmTelemetry === undefined) delete process.env.OPENCODE_HELM_TELEMETRY;
    else process.env.OPENCODE_HELM_TELEMETRY = prevHelmTelemetry;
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

test("syncDirectivesFromMessages ignores [helm] and legacy [debug-guard] synthetic steer messages", () => {
  const tracker = createStuckTracker({ directivesPath: null, ledgerPath: null });
  tracker.syncDirectivesFromMessages("dir-steer", [
    { id: "u1", role: "user", content: "Never use mocks" },
    { id: "u2", role: "user", content: "[helm] Your Progress checklist is out of date — call progress({ focus, steps })" },
    { id: "u2b", role: "user", content: "[debug-guard] Legacy synthetic steer" },
    { id: "u3", role: "user", metadata: { source: "helm" }, content: "Other synthetic steer" },
  ]);
  assert.deepEqual(tracker.getPinnedDirectives("dir-steer"), ["Never use mocks"]);
});

test("evaluateShellPermission denies sleep >= 15s polling while allowing short sleeps", () => {
  for (const cmd of [
    "sleep 15",
    "sleep 90; tail -20 /tmp/a.log",
    "sleep 2m",
    "nohup python3 app.py > /tmp/a.log 2>&1 & sleep 60",
  ]) {
    const res = evaluateShellPermission(cmd, { agent: "build" });
    assert.equal(res.deny, true, `expected deny for: ${cmd}`);
    assert.match(res.message, /sleep >= 15s/);
  }
  for (const cmd of [
    "sleep 2",
    "sleep 14",
    "kill 99999 2>/dev/null; sleep 1; echo ok",
  ]) {
    assert.equal(evaluateShellPermission(cmd, { agent: "build" }).deny, false, `expected allow for: ${cmd}`);
  }
});

test("isNonCheckShell excludes log tails, ps polls, git reads, and ast.parse from lastCheck and attempts", () => {
  const tracker = createStuckTracker({ directivesPath: null, ledgerPath: null });
  tracker.recordToolAfter({ sessionID: "nc-1", tool: "edit", input: { filePath: "/repo/progression.py" }, status: "completed", text: "ok" });
  for (const cmd of [
    "tail -6 /tmp/prog.log; ps -p 95033 >/dev/null && echo WRAPPER-RUNNING || echo WRAPPER-DONE",
    ".venv/bin/python -c \"import ast; ast.parse(open('progression.py').read())\" && echo SYNTAX-OK",
    "git -C /repo diff --stat",
  ]) {
    assert.equal(isNonCheckShell(cmd), true, `expected non-check: ${cmd}`);
    tracker.recordToolAfter({
      sessionID: "nc-1",
      tool: "shell",
      input: { command: cmd },
      status: "completed",
      text: "run failed earlier",
    });
  }
  assert.equal(tracker.getSessionState("nc-1").lastCheck, null);
  assert.equal(tracker.getSessionState("nc-1").attemptsSinceProgress, 0);
});

test("/tmp probe 3 zero-progress attempts gate __tmp_helper__ and 4 cross-file check failures gate __session__", () => {
  const tracker = createStuckTracker({ directivesPath: null, ledgerPath: null });

  // 3 edit -> erroring run cycles on /tmp probes gate further /tmp edits
  for (let i = 0; i < 3; i += 1) {
    tracker.recordToolAfter({ sessionID: "tmp-1", tool: "write", input: { filePath: `/tmp/probe_${i}.py` }, status: "completed", text: "ok" });
    tracker.recordToolAfter({ sessionID: "tmp-1", tool: "shell", input: { command: `python3 /tmp/probe_${i}.py` }, status: "error", errorMessage: "Exit code: 1", text: "" });
  }
  assert.equal(tracker.evaluateGatedEdit("tmp-1", "write", { filePath: "/tmp/probe_next.py" }).deny, true);
  tracker.recordToolAfter({ sessionID: "tmp-1", tool: "subagent", input: { agent: "critic", prompt: "audit" }, status: "completed", text: "INCOMPLETE" });
  assert.equal(tracker.evaluateGatedEdit("tmp-1", "write", { filePath: "/tmp/probe_next.py" }).deny, false);

  // 4 consecutive failures across different workspace files arm __session__ gate (read-only shell cannot bypass)
  for (let i = 0; i < 4; i += 1) {
    tracker.recordToolAfter({ sessionID: "xf-1", tool: "edit", input: { filePath: `/repo/f${i}.py` }, status: "completed", text: "ok" });
    const note = tracker.recordToolAfter({ sessionID: "xf-1", tool: "shell", input: { command: "pytest -q" }, status: "completed", text: "FAIL" });
    if (i === 3) {
      assert.match(note, /Session edits are temporarily gated/);
      assert.match(note, /antigravity/);
    }
  }
  assert.equal(tracker.evaluateGatedEdit("xf-1", "edit", { filePath: "/repo/other.py" }).deny, true);
  assert.equal(tracker.evaluateGatedEdit("xf-1", "write", { filePath: "/tmp/probe.py" }).deny, true);
  tracker.recordToolAfter({ sessionID: "xf-1", tool: "shell", input: { command: "tail -20 /tmp/out.log" }, status: "completed", text: "ok" });
  assert.equal(tracker.evaluateGatedEdit("xf-1", "edit", { filePath: "/repo/other.py" }).deny, true);
  tracker.recordProgress("xf-1", { action: "disproven", hypothesis: "bad key", evidence: "probe.py:12" });
  assert.equal(tracker.evaluateGatedEdit("xf-1", "edit", { filePath: "/repo/other.py" }).deny, false);
});

test("committed compactions ignore speculative hook, running/failed markers, dedup across reload, and migrate safely", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "dbg-compact-"));
  const ledgerDir = path.join(tmpDir, "ledger");
  const directivesDir = path.join(tmpDir, "directives");
  const hooks = Object.create(null);
  let rpcImpl = null;
  const teardown = await plugin.setup({
    options: { ledgerDir, directivesDir },
    skill: { async transform() {} },
    permission: { async hook() {} },
    session: {
      async hook(name, fn) {
        hooks[`session.${name}`] = fn;
      },
    },
    tool: { async transform() {}, async hook() {} },
    rpc: {
      async register(_c, impl) {
        rpcImpl = impl;
      },
    },
  });

  try {
    // Speculative background pre-compaction prompt hooks must not record compaction events.
    hooks["session.compaction"]({ sessionID: "cmp-s1", system: [] });
    hooks["session.compaction"]({ sessionID: "cmp-s1", system: [] });
    let state = await rpcImpl.getSessionState({ sessionID: "cmp-s1" });
    assert.equal(state.compactionCount, 0);
    assert.equal(state.hasActivity, false);
    assert.equal(state.evolution.some((e) => e.kind === "compaction"), false);

    // Running or failed compaction markers must also be ignored.
    await hooks["session.context"]({
      sessionID: "cmp-s1",
      messages: [
        { id: "c-run", type: "compaction", status: "running", summary: "" },
        { id: "c-fail", type: "compaction", status: "failed", summary: "err" },
      ],
    });
    state = await rpcImpl.getSessionState({ sessionID: "cmp-s1" });
    assert.equal(state.compactionCount, 0);
    assert.equal(state.hasActivity, false);

    // Completed compaction message records once and deduplicates across repeats and reloads.
    await hooks["session.context"]({
      sessionID: "cmp-s1",
      messages: [{ id: "c-real-1", type: "compaction", status: "completed", summary: "done" }],
    });
    await hooks["session.context"]({
      sessionID: "cmp-s1",
      messages: [{ id: "c-real-1", type: "compaction", status: "completed", summary: "done" }],
    });
    state = await rpcImpl.getSessionState({ sessionID: "cmp-s1" });
    assert.equal(state.compactionCount, 1);
    assert.equal(state.evolution.filter((e) => e.kind === "compaction").length, 1);

    const reloaded = createStuckTracker({ ledgerDir, directivesDir });
    reloaded.syncDirectivesFromMessages("cmp-s1", [
      { id: "c-real-1", type: "compaction", status: "completed", summary: "done" },
    ]);
    assert.equal(reloaded.getSessionState("cmp-s1").compactionCount, 1);
    reloaded.syncDirectivesFromMessages("cmp-s1", [
      { id: "c-real-1", type: "compaction", status: "completed", summary: "done" },
      { id: "c-real-2", type: "compaction", status: "completed", summary: "done 2" },
    ]);
    assert.equal(reloaded.getSessionState("cmp-s1").compactionCount, 2);

    // Legacy pre-fix ledger (compactionCount > 0 without seenCompactionIds) absorbs first committed marker without double-counting.
    fs.writeFileSync(
      path.join(ledgerDir, "cmp-legacy.json"),
      JSON.stringify({ compactionCount: 1, hasActivity: true, evolution: [] }),
    );
    const migTracker = createStuckTracker({ ledgerDir, directivesDir });
    migTracker.syncDirectivesFromMessages("cmp-legacy", [
      { id: "c-legacy", type: "compaction", status: "completed", summary: "legacy" },
    ]);
    assert.equal(migTracker.getSessionState("cmp-legacy").compactionCount, 1);
    migTracker.syncDirectivesFromMessages("cmp-legacy", [
      { id: "c-legacy", type: "compaction", status: "completed", summary: "legacy" },
      { id: "c-new", type: "compaction", status: "completed", summary: "new" },
    ]);
    assert.equal(migTracker.getSessionState("cmp-legacy").compactionCount, 2);
  } finally {
    if (typeof teardown === "function") teardown();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("stale checklist nudges model, while-sleep polling is denied, and edit timeline avoids internal sentinels", () => {
  // 1. While/until sleep polling loops are denied while bounded for-retry loops remain allowed
  for (const badCmd of [
    "timeout 480 bash -c 'while ! grep -q \"DONE\" /tmp/p.log; do sleep 5; done'",
    "while kill -0 123; do sleep 2; done",
  ]) {
    const res = evaluateShellPermission(badCmd, { agent: "build" });
    assert.equal(res.deny, true, `expected deny for: ${badCmd}`);
    assert.match(res.message, /while\/until sleep loop/i);
  }
  const allowedRetry = evaluateShellPermission(
    "for i in $(seq 1 3); do timeout 60 .venv/bin/python -u progression.py > log 2>&1; grep -q OK log && break; sleep 5; done",
    { agent: "build" },
  );
  assert.equal(allowedRetry.deny, false);

  // 2. Stale checklist nudges at 25 and 50 tools, resets on recordProgress
  const tracker = createStuckTracker({ directivesPath: null, ledgerPath: null });
  tracker.recordProgress("stale-nudge", {
    goal: "Fix mission loop",
    focus: "Debugging",
    steps: [{ title: "Prove M6 R0x87", status: "in_progress" }],
  });
  for (let i = 0; i < 24; i += 1) {
    const n = tracker.recordToolAfter({
      sessionID: "stale-nudge",
      tool: "read",
      input: { filePath: "a.py", offset: i * 50 },
      status: "completed",
      text: "ok",
    });
    assert.equal(n, null);
  }
  const nudge25 = tracker.recordToolAfter({
    sessionID: "stale-nudge",
    tool: "read",
    input: { filePath: "a.py", offset: 1200 },
    status: "completed",
    text: "ok",
  });
  assert.match(nudge25, /Progress checklist is stale \(25 tools/);
  assert.match(nudge25, /Prove M6 R0x87/);
  assert.match(nudge25, /do NOT mark zero-result or failed experiments "done"/);

  let nudge50 = null;
  for (let i = 25; i < 50; i += 1) {
    const n = tracker.recordToolAfter({
      sessionID: "stale-nudge",
      tool: "read",
      input: { filePath: "a.py", offset: i * 50 },
      status: "completed",
      text: "ok",
    });
    if (i === 49) nudge50 = n;
  }
  assert.match(nudge50, /Progress checklist is stale \(50 tools/);

  tracker.recordProgress("stale-nudge", { focus: "Refreshed" });
  assert.equal(tracker.getSessionState("stale-nudge").toolsSinceProgress, 0);

  // 3. Edit evolution logs actual basename for /tmp writes and skips __system__ shell mutations
  tracker.recordToolAfter({
    sessionID: "evo-clean",
    tool: "write",
    input: { filePath: "/tmp/probe6.py" },
    status: "completed",
    text: "ok",
  });
  tracker.recordToolAfter({
    sessionID: "evo-clean",
    tool: "shell",
    input: { command: "sed 's/a/b/' /tmp/in.txt > /tmp/out.txt" },
    status: "completed",
    text: "ok",
  });
  const evs = tracker.getSessionState("evo-clean").evolution;
  assert.equal(evs.some((e) => e.summary === "Edited probe6.py"), true);
  assert.equal(evs.some((e) => e.summary.includes("__tmp_helper__") || e.summary.includes("__system__")), false);
});

test("self-recovery gates zero-progress /tmp probes at 3 attempts, unlocks via analyst/disproven, and guards long/multiplied timeouts", () => {
  // 1. Three exit-0 /tmp probe edit->run cycles gate further /tmp writes while keeping workspace edits allowed
  const tracker = createStuckTracker({ directivesPath: null, ledgerPath: null });
  let gateNote = null;
  for (let i = 0; i < 3; i += 1) {
    tracker.recordToolAfter({
      sessionID: "sr-1",
      tool: "write",
      input: { filePath: `/tmp/probe_${i}.py` },
      status: "completed",
      text: "ok",
    });
    const note = tracker.recordToolAfter({
      sessionID: "sr-1",
      tool: "shell",
      input: { command: `python3 /tmp/probe_${i}.py` },
      status: "completed",
      text: "done",
    });
    if (i === 2) gateNote = note;
  }
  assert.match(gateNote, /Temporarily gated \/tmp probe scripts after 3 edit-run cycles/);
  assert.match(gateNote, /antigravity/);
  assert.equal(tracker.evaluateGatedEdit("sr-1", "write", { filePath: "/tmp/probe_7.py" }).deny, true);
  assert.equal(tracker.evaluateGatedEdit("sr-1", "edit", { filePath: "/repo/app.py" }).deny, false);

  // 2. Spawning analyst unlocks /tmp writes and resets counter (2 more cycles stay unlocked, 3rd re-gates)
  tracker.recordToolAfter({
    sessionID: "sr-1",
    tool: "subagent",
    input: { agent: "analyst", prompt: "inspect frame1.js" },
    status: "completed",
    text: "Root cause found",
  });
  assert.equal(tracker.evaluateGatedEdit("sr-1", "write", { filePath: "/tmp/probe_7.py" }).deny, false);
  for (let i = 0; i < 2; i += 1) {
    tracker.recordToolAfter({ sessionID: "sr-1", tool: "edit", input: { filePath: "/tmp/probe_7.py" }, status: "completed", text: "ok" });
    tracker.recordToolAfter({ sessionID: "sr-1", tool: "shell", input: { command: "python3 /tmp/probe_7.py" }, status: "completed", text: "ok" });
  }
  assert.equal(tracker.evaluateGatedEdit("sr-1", "write", { filePath: "/tmp/probe_8.py" }).deny, false);
  tracker.recordToolAfter({ sessionID: "sr-1", tool: "edit", input: { filePath: "/tmp/probe_7.py" }, status: "completed", text: "ok" });
  tracker.recordToolAfter({ sessionID: "sr-1", tool: "shell", input: { command: "python3 /tmp/probe_7.py" }, status: "completed", text: "ok" });
  assert.equal(tracker.evaluateGatedEdit("sr-1", "write", { filePath: "/tmp/probe_8.py" }).deny, true);

  // 3. Logging progress({ action: "disproven" }) also unlocks and resets /tmp probe counter
  tracker.recordProgress("sr-1", { action: "disproven", hypothesis: "S0x3f brute force", evidence: "probe8.log" });
  assert.equal(tracker.evaluateGatedEdit("sr-1", "write", { filePath: "/tmp/probe_8.py" }).deny, false);

  // 4. Denies nohup & >180s timeouts on /tmp scratch scripts, denies multiplied >300s loops, asks on non-build >300s timeouts
  for (const badCmd of [
    "nohup python3 /tmp/probe8.py > /tmp/p8.log 2>&1 &",
    "cd /tmp && nohup bash -c 'python3 probe8.py' > /tmp/p8.log 2>&1 &",
  ]) {
    const res = evaluateShellPermission(badCmd, { agent: "build" });
    assert.equal(res.deny, true, `expected deny for: ${badCmd}`);
    assert.match(res.message, /nohup/i);
  }
  for (const longTmpCmd of [
    "timeout 1500 .venv/bin/python -u /tmp/probe8.py",
    "cd /tmp && timeout 10m node check.js",
    "timeout -k 10 300 python3 /tmp/a.py",
  ]) {
    const res = evaluateShellPermission(longTmpCmd, { agent: "build" });
    assert.equal(res.deny, true, `expected deny for: ${longTmpCmd}`);
    assert.match(res.message, /<= 180s/);
  }
  const multDeny = evaluateShellPermission(
    "for i in 1 2 3; do CHAR=JEF1056 timeout 900 .venv/bin/python -u progression.py > /tmp/log 2>&1 && break; done; tail -55 /tmp/log",
    { agent: "build" },
  );
  assert.equal(multDeny.deny, true);
  assert.match(multDeny.message, /900s x 3 = 2700s/);

  const longDeny = evaluateShellPermission("timeout 600 .venv/bin/python -u progression.py", { agent: "build" });
  assert.equal(longDeny.effect, "deny");
  assert.equal(longDeny.deny, true);
  assert.match(longDeny.message, /Long shell timeout.*denied/);

  const multDeny2 = evaluateShellPermission(
    "for i in $(seq 1 5); do timeout 300 .venv/bin/python -u progression.py > /tmp/log 2>&1; grep -q OK /tmp/log && break; sleep 5; done",
    { agent: "build" },
  );
  assert.equal(multDeny2.effect, "deny");
  assert.equal(multDeny2.deny, true);

  for (const allowedCmd of [
    "timeout 15 bash -c 'until curl -sf http://localhost:3000/health; do sleep 1; done'",
    "timeout 180 python3 /tmp/probe.py",
    "timeout 120 .venv/bin/python -u progression.py",
    "timeout 600 cargo test",
  ]) {
    assert.equal(evaluateShellPermission(allowedCmd, { agent: "build" }).effect, "allow", `expected allow for: ${allowedCmd}`);
  }
  assert.equal(isPlainFileInspectShell("while true; do sleep 1; done"), false);
  assert.equal(isPlainFileInspectShell("nohup python3 /tmp/a.py &"), false);

  // 5. Reaching alertAttempts (16) nudges autonomous analyst/critic/antigravity escalation without blocking workspace edits
  let alertNote = null;
  for (let i = 0; i < 16; i += 1) {
    tracker.recordToolAfter({ sessionID: "sr-2", tool: "edit", input: { filePath: `/repo/f${i}.py` }, status: "completed", text: "ok" });
    const note = tracker.recordToolAfter({ sessionID: "sr-2", tool: "shell", input: { command: "python3 /repo/check.py" }, status: "completed", text: "ok" });
    if (i === 15) alertNote = note;
  }
  assert.match(alertNote, /16 edit-run attempts without reaching a milestone/);
  assert.match(alertNote, /analyst/);
  assert.match(alertNote, /critic/);
  assert.match(alertNote, /antigravity/);
  assert.equal(tracker.evaluateGatedEdit("sr-2", "edit", { filePath: "/repo/f16.py" }).deny, false);
});

test("wall-clock stall, missing checklist nudge, masked timeout failure detection, and watchdog onToolBefore", () => {
  let now = 1_000_000;
  const stallEvents = [];
  const tracker = createStuckTracker({
    directivesPath: null,
    ledgerPath: null,
    wallClockStallMs: 15 * 60_000,
    nowFn: () => now,
    onEvent: (type, detail) => stallEvents.push({ type, detail }),
  });

  for (let i = 0; i < 6; i += 1) {
    assert.equal(
      tracker.recordToolAfter({ sessionID: "wc-1", tool: "read", input: { filePath: "progression.py", offset: i * 40 }, status: "completed", text: "ok" }),
      null,
    );
  }
  // Masked timeout/rc=124 failure counts as check failure even if trailing `; tail` exits 0
  tracker.recordToolAfter({
    sessionID: "wc-1",
    tool: "edit",
    input: { filePath: "/repo/progression.py" },
    status: "completed",
    text: "ok",
  });
  tracker.recordToolAfter({
    sessionID: "wc-1",
    tool: "shell",
    input: { command: "timeout 120 .venv/bin/python -u progression.py > /tmp/c.log 2>&1; tail -10 /tmp/c.log" },
    status: "completed",
    text: "attempt 1 failed rc=124\nTimeoutError",
  });
  assert.equal(tracker.getSessionState("wc-1").lastCheck?.passed, false);

  // Advance clock past 15m and hit second check failure (>=10 tools, >=2 failures, empty steps) -> triggers missing checklist + wall_clock_stall
  now += 16 * 60_000;
  tracker.recordToolAfter({
    sessionID: "wc-1",
    tool: "edit",
    input: { filePath: "/repo/progression.py" },
    status: "completed",
    text: "ok",
  });
  const stallNote = tracker.recordToolAfter({
    sessionID: "wc-1",
    tool: "shell",
    input: { command: "timeout 120 .venv/bin/python -u progression.py > /tmp/c.log 2>&1; tail -10 /tmp/c.log" },
    status: "completed",
    text: "timed out waiting for R0x87",
  });
  assert.match(stallNote, /No progress checklist recorded after 10 tool calls/);
  assert.match(stallNote, /Wall-clock stall \(16m without a milestone/);
  assert.match(stallNote, /antigravity/);
  assert.equal(stallEvents.some((e) => e.type === "wall_clock_stall"), true);
  assert.equal(
    tracker.recordToolAfter({ sessionID: "wc-1", tool: "read", input: { filePath: "progression.py", offset: 400 }, status: "completed", text: "ok" }),
    null,
  );

  tracker.recordToolAfter({
    sessionID: "wc-1",
    tool: "antigravity",
    input: { prompt: "why is progression looping?" },
    status: "completed",
    text: "Check kill counter.\n\nconversation: c-1",
  });
  now += 5 * 60_000;
  const afterConsult = tracker.recordToolAfter({
    sessionID: "wc-1",
    tool: "shell",
    input: { command: "timeout 120 .venv/bin/python -u progression.py" },
    status: "completed",
    text: "attempt 1 failed rc=1",
  });
  assert.equal(afterConsult, null);

  const scheduled = new Map();
  let seq = 1;
  const wd = createShellWatchdog({
    checkinMs: 300_000,
    setTimer: (fn, ms) => {
      const id = seq++;
      scheduled.set(id, { fn, ms });
      return id;
    },
    clearTimer: (id) => {
      scheduled.delete(id);
    },
  });
  wd.recordToolAfter({
    tool: "shell",
    status: "completed",
    text: "Command moved to the background (shell ID: sh_bg1).\nOutput is streaming to: /tmp/sh_bg1.out",
  });
  wd.onIdle({
    sessionID: "s-bg",
    background: [{ kind: "shell", sessionID: "s-bg", shellID: "sh_bg1", command: "python3 progression.py" }],
  });
  assert.equal(scheduled.size, 1);

  wd.onToolBefore({ sessionID: "s-bg", tool: "progress", input: { focus: "Updating" } });
  wd.onToolBefore({ sessionID: "s-bg", tool: "read", input: { filePath: "a.py" } });
  wd.onToolBefore({ sessionID: "s-bg", tool: "shell", input: { command: "ls probe_*.py" } });
  assert.equal(scheduled.size, 1);

  wd.onToolBefore({ sessionID: "s-bg", tool: "shell", input: { command: "tail -20 /tmp/sh_bg1.out" } });
  assert.equal(scheduled.size, 0);
  wd.dispose();
});

test("helm audit fixes: bg shell cancel/collision, zero-result milestone preservation, chained check parsing, subagent routing, and compaction goal tags", async () => {
  // 1. isNonCheckShell evaluates NON_EXEC_CHECK_RE per segment
  assert.equal(isNonCheckShell('.venv/bin/python -c "import ast; ast.parse(open(\'a.py\').read())"'), true);
  assert.equal(
    isNonCheckShell('.venv/bin/python -c "import ast; ast.parse(open(\'a.py\').read())" && CHAR=JEF1056 timeout 120 .venv/bin/python -u progression.py'),
    false,
  );

  // 2. Zero-result done steps & updates during consecutiveCheckFailures do not wipe stall/breaker counters
  let now = 1_000_000;
  const tracker = createStuckTracker({ directivesPath: null, ledgerPath: null, nowFn: () => now });
  tracker.recordProgress("zr-1", {
    goal: "Farm gear",
    focus: "Testing",
    steps: [{ title: "Sweep all Path-A repeats for gear", status: "in_progress" }],
  });
  tracker.recordToolAfter({ sessionID: "zr-1", tool: "edit", input: { filePath: "/repo/progression.py" }, status: "completed", text: "ok" });
  tracker.recordToolAfter({ sessionID: "zr-1", tool: "shell", input: { command: "timeout 120 .venv/bin/python -u progression.py" }, status: "completed", text: "Traceback: boom" });
  assert.equal(tracker.getSessionState("zr-1").attemptsSinceProgress, 1);

  const summary = tracker.recordProgress("zr-1", {
    steps: [{ title: "Sweep all Path-A repeats for gear", status: "done", note: "36 runs, gear=0, trash-only" }],
  });
  assert.match(summary, /zero-result\/failed step notes do not reset/);
  assert.equal(tracker.getSessionState("zr-1").attemptsSinceProgress, 1);
  assert.equal(tracker.getSessionState("zr-1").lastCheck?.passed, false);

  // 3. background: true launch stub and empty redirected log do not count as check pass
  tracker.recordToolAfter({ sessionID: "zr-1", tool: "edit", input: { filePath: "/repo/progression.py" }, status: "completed", text: "ok" });
  tracker.recordToolAfter({
    sessionID: "zr-1",
    tool: "shell",
    input: { command: "timeout 120 .venv/bin/python -u progression.py > /tmp/out.log 2>&1", background: true },
    status: "completed",
    text: "Command moved to the background (shell ID: sh_stub1).",
  });
  assert.equal(tracker.getSessionState("zr-1").lastCheck?.passed, false);
  tracker.recordToolAfter({
    sessionID: "zr-1",
    tool: "shell",
    input: { command: "timeout 120 .venv/bin/python -u progression.py > /tmp/out.log 2>&1" },
    status: "completed",
    text: "",
  });
  assert.equal(tracker.getSessionState("zr-1").lastCheck?.passed, false);

  // 4. evaluateSubagentRouting catches antigravity & read-only general misroutes
  assert.equal(
    evaluateSubagentRouting("subagent", { agent: "general", description: "Antigravity: locked rift", prompt: "analyze" }).deny,
    true,
  );
  assert.equal(
    evaluateSubagentRouting("subagent", { agent: "general", description: "Fresh eyes", prompt: "Read-only: inspect files. Do NOT write files or run the game." }).deny,
    true,
  );
  assert.equal(
    evaluateSubagentRouting("subagent", { agent: "general", description: "Implement parser", prompt: "Edit src/parser.py" }).deny,
    false,
  );
  assert.equal(
    evaluateSubagentRouting("subagent", { agent: "analyst", description: "Read-only", prompt: "Read-only: inspect files. Do NOT write files." }).deny,
    false,
  );

  // 5. plugin.setup integration: shell completion cancels watchdog & collision guard, general subagent edit warning, compaction goal tags
  const prevTelemetry = process.env.OPENCODE_HELM_TELEMETRY;
  process.env.OPENCODE_HELM_TELEMETRY = "0";
  const hooks = {};
  const teardown = await plugin.setup({
    options: { directivesPath: null, shellCheckinSeconds: 60 },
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
    hooks["session.prompt"]({ sessionID: "p-int", prompt: { text: "Fix AC_Mission1Hard" } });
    hooks["session.prompt"]({ sessionID: "p-int", prompt: { text: "Instead farm Capstone until legendary drops" } });
    const cmpEv = { sessionID: "p-int", system: [] };
    hooks["session.compaction"](cmpEv);
    assert.match(cmpEv.system[0].text, /\[Turn 1\] Fix AC_Mission1Hard/);
    assert.match(cmpEv.system[0].text, /\[LATEST — ACTIVE GOAL\] Instead farm Capstone until legendary drops/);

    // Antigravity misroute throws in execute.before
    assert.throws(
      () => hooks["tool.execute.before"]({
        sessionID: "p-int",
        tool: "subagent",
        input: { agent: "general", description: "Antigravity: help", prompt: "second opinion" },
      }),
      /call the `antigravity` tool directly/,
    );

    // Background shell collision guard + edit warning + clear on context completion
    hooks["tool.execute.after"]({
      sessionID: "p-int",
      agent: "build",
      tool: "shell",
      input: { command: "CHAR=JEF1056 timeout 120 .venv/bin/python -u progression.py", background: true },
      status: "completed",
      result: { content: [{ type: "text", text: "Command moved to the background (shell ID: sh_live1)." }] },
    });
    assert.throws(
      () => hooks["tool.execute.before"]({
        sessionID: "p-int",
        tool: "shell",
        input: { command: "CHAR=JEF1056 timeout 120 .venv/bin/python -u progression.py", background: true },
      }),
      /sh_live1 is still running/,
    );
    const editRes = { content: [{ type: "text", text: "edited" }] };
    const editEv = {
      sessionID: "p-int",
      agent: "build",
      tool: "edit",
      input: { filePath: "/repo/progression.py" },
      status: "completed",
      result: editRes,
    };
    hooks["tool.execute.after"](editEv);
    assert.match(editEv.result.content.map((p) => p.text).join("\n"), /sh_live1 is still running progression\.py/);

    await hooks["session.context"]({
      sessionID: "p-int",
      messages: [{ metadata: { source: "shell", shellID: "sh_live1", state: "completed" } }],
    });
    assert.doesNotThrow(() => hooks["tool.execute.before"]({
      sessionID: "p-int",
      tool: "shell",
      input: { command: "CHAR=JEF1056 timeout 120 .venv/bin/python -u progression.py", background: true },
    }));

    // Active general subagent warns on concurrent parent edit and clears on completion
    hooks["tool.execute.after"]({
      sessionID: "p-int",
      agent: "build",
      tool: "subagent",
      input: { agent: "general", description: "Edit helper", prompt: "Edit helper.py" },
      status: "completed",
      result: { content: [{ type: "text", text: "Started (sessionID: child-gen-1)" }], metadata: { sessionID: "child-gen-1" } },
    });
    const genEditEv = {
      sessionID: "p-int",
      agent: "build",
      tool: "edit",
      input: { filePath: "/repo/other.py" },
      status: "completed",
      result: { content: [{ type: "text", text: "edited" }] },
    };
    hooks["tool.execute.after"](genEditEv);
    assert.match(genEditEv.result.content.map((p) => p.text).join("\n"), /`general` subagent \(child-gen-1\) is still running/);
    await hooks["session.context"]({
      sessionID: "p-int",
      messages: [{ metadata: { source: "subagent", childID: "child-gen-1", state: "completed" } }],
    });
  } finally {
    if (typeof teardown === "function") teardown();
    if (prevTelemetry === undefined) delete process.env.OPENCODE_HELM_TELEMETRY;
    else process.env.OPENCODE_HELM_TELEMETRY = prevTelemetry;
  }
});

test("session audit regressions: cd/git/py_compile non-checks, diff_tip filename false-positive, and bg launch attempts", () => {
  // 1. Setup/git/py_compile commands are not check runs.
  for (const cmd of [
    "cd /repo && .venv/bin/python -m py_compile all_farm.py && echo OK",
    'cd /repo && git add -A && git commit -m "Archive legacy files; all_farm.py smoke test"',
    'cd /repo && mkdir archive && for f in a.py test-replay-smoke.js; do git mv "$f" archive/; done && ls . archive',
  ]) {
    assert.equal(isNonCheckShell(cmd), true, `expected non-check: ${cmd}`);
  }

  // 2. git commit mentioning edited file and test must not record check_pass or attempts.
  const events = [];
  const tracker = createStuckTracker({
    directivesPath: null,
    ledgerPath: null,
    onEvent: (type, detail) => events.push({ type, ...detail }),
  });
  tracker.recordToolAfter({
    sessionID: "reg-1",
    tool: "edit",
    input: { filePath: "/repo/all_farm.py" },
    status: "completed",
    text: "ok",
  });
  tracker.recordToolAfter({
    sessionID: "reg-1",
    tool: "shell",
    input: { command: 'cd /repo && git add -A && git commit -m "fix all_farm.py smoke test"' },
    status: "completed",
    text: "[main abc123] fix all_farm.py smoke test",
  });
  let state = tracker.getSessionState("reg-1");
  assert.equal(state.lastCheck, null);
  assert.equal(state.totalAttempts, 0);
  assert.equal(state.evolution.some((e) => e.kind === "check_pass"), false);

  // 3. background: true launch must not increment totalAttempts/attemptsSinceProgress or log attempt.
  tracker.recordToolAfter({
    sessionID: "reg-1",
    tool: "shell",
    input: {
      command: "cd /repo && CHAR=JEF1056 .venv/bin/python -u all_farm.py > /tmp/run.log 2>&1",
      background: true,
    },
    status: "completed",
    text: "Started background shell (shell ID: sh_bg123)",
  });
  state = tracker.getSessionState("reg-1");
  assert.equal(state.totalAttempts, 0);
  assert.equal(state.attemptsSinceProgress, 0);
  assert.equal(state.evolution.some((e) => e.kind === "attempt"), false);

  // 4. Real runnable segment after cd && py_compile does record check_pass and lastCheck.
  tracker.recordToolAfter({
    sessionID: "reg-1",
    tool: "shell",
    input: { command: "cd /repo && .venv/bin/python -m py_compile all_farm.py && MODE=build .venv/bin/python -u all_farm.py" },
    status: "completed",
    text: "BUILD OK",
  });
  state = tracker.getSessionState("reg-1");
  assert.equal(state.lastCheck?.passed, true);
  assert.equal(state.totalAttempts, 1);
  assert.equal(state.evolution.some((e) => e.kind === "check_pass"), true);

  // 5. Hyphenated filename containing "test" inside git mv loop must not fire diff_tip after 8+ edits.
  for (let i = 0; i < 9; i += 1) {
    tracker.recordToolAfter({
      sessionID: "reg-2",
      tool: "edit",
      input: { filePath: "/repo/all_farm.py" },
      status: "completed",
      text: "ok",
    });
  }
  const archiveNudge = tracker.recordToolAfter({
    sessionID: "reg-2",
    tool: "shell",
    input: {
      command: 'cd /repo && mkdir archive && for f in a.py test-replay-smoke.js; do git mv "$f" archive/; done && ls . archive',
    },
    status: "completed",
    text: "archive",
  });
  assert.equal(events.some((e) => e.type === "diff_tip" && e.sessionID === "reg-2"), false);
  assert.equal(archiveNudge, null);
});

test("Fix 1: watcher milestones verify active automation and shell watchdog persists + adapts to automation state", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "helm-fix1-"));
  try {
    // 1. Real read-only createAutomationChecker against a temp sqlite3 DB
    const dbPath = path.join(tmpDir, "opencode.db");
    execFileSync("sqlite3", [
      dbPath,
      "CREATE TABLE automation (id TEXT PRIMARY KEY, session_id TEXT, status TEXT);" +
        "INSERT INTO automation VALUES ('a1', 's_watched', 'active'), ('a2', 's_paused', 'paused');",
    ]);
    const realChecker = createAutomationChecker({ dbPath });
    assert.equal(realChecker("s_watched"), true);
    assert.equal(realChecker("s_paused"), false);
    assert.equal(realChecker("s_missing"), false);
    assert.equal(realChecker("bad;id"), null);
    assert.equal(createAutomationChecker({ dbPath: path.join(tmpDir, "missing.db") })("s_watched"), null);

    // 2. recordProgress blocks done/reached on watcher milestones when hasActiveAutomation returns false
    const ledgerDir = path.join(tmpDir, "ledger");
    const events = [];
    let autoState = false;
    const tracker = createStuckTracker({
      ledgerDir,
      directivesPath: null,
      hasActiveAutomation: () => autoState,
      onEvent: (type, detail) => events.push({ type, ...detail }),
    });

    const updateBlocked = tracker.recordProgress("s1", {
      steps: [{ title: "Verify watcher automation (10-15m)", status: "done", note: "done" }],
    });
    assert.match(updateBlocked, /Cannot mark "Verify watcher automation \(10-15m\)" done: no active automation/);
    assert.equal(tracker.getSessionState("s1").steps[0].status, "in_progress");
    assert.equal(tracker.getSessionState("s1").reached.length, 0);
    assert.equal(events.filter((e) => e.type === "watcher_milestone_unverified").length, 1);

    const reachedBlocked = tracker.recordProgress("s1", {
      action: "reached",
      milestone: "Start monitoring cron",
      evidence: "set",
    });
    assert.match(reachedBlocked, /Cannot mark "Start monitoring cron" done: no active automation/);
    assert.equal(tracker.getSessionState("s1").reached.length, 0);
    assert.equal(events.filter((e) => e.type === "watcher_milestone_unverified").length, 2);

    autoState = true;
    tracker.recordProgress("s1", {
      steps: [{ title: "Verify watcher automation (10-15m)", status: "done", note: "active" }],
    });
    assert.equal(tracker.getSessionState("s1").steps[0].status, "done");
    assert.equal(tracker.getSessionState("s1").reached.length, 1);

    autoState = null;
    tracker.recordProgress("s1", {
      action: "reached",
      milestone: "Backup watcher verified",
      evidence: "fail-open",
    });
    assert.equal(tracker.getSessionState("s1").reached.length, 2);

    // 3. resolveShellRepeatMs defaults and overrides
    assert.equal(resolveShellRepeatMs({}, {}), 900_000);
    assert.equal(resolveShellRepeatMs({ shellRepeatSeconds: 120 }, {}), 120_000);
    assert.equal(resolveShellRepeatMs({}, { OPENCODE_HELM_SHELL_REPEAT_SEC: "0" }), 0);

    // Fake timer harness for watchdog tests
    const makeTimers = () => {
      let nextId = 1;
      const active = new Map();
      return {
        active,
        setTimer(fn, ms) {
          const id = nextId++;
          active.set(id, { fn, ms });
          return { id, unref() {} };
        },
        clearTimer(handle) {
          if (handle) active.delete(handle.id);
        },
      };
    };

    // 4. Suppress shell_checkin when hasActiveAutomation returns true
    const tWatched = makeTimers();
    const cWatched = [];
    const wdWatched = createShellWatchdog({
      checkinMs: 300_000,
      hasActiveAutomation: () => true,
      onCheckin: (ev) => cWatched.push(ev),
      setTimer: tWatched.setTimer,
      clearTimer: tWatched.clearTimer,
    });
    wdWatched.onIdle({
      sessionID: "s_w",
      background: [{ kind: "shell", sessionID: "s_w", shellID: "sh_1", command: "python3 farm.py" }],
    });
    assert.equal(tWatched.active.size, 0);
    assert.equal(cWatched.length, 0);

    // 5. Persist checkedShellIDs across tracker + watchdog reload (fail-open null => no duplicate check-in)
    const tReload = makeTimers();
    const cReload = [];
    const wd1 = createShellWatchdog({
      checkinMs: 300_000,
      hasActiveAutomation: () => null,
      isShellChecked: tracker.isShellChecked,
      markShellChecked: tracker.markShellChecked,
      onCheckin: (ev) => cReload.push(ev),
      setTimer: tReload.setTimer,
      clearTimer: tReload.clearTimer,
    });
    wd1.onIdle({
      sessionID: "s_p",
      background: [{ kind: "shell", sessionID: "s_p", shellID: "sh_persist", command: "python3 farm.py" }],
    });
    assert.equal(tReload.active.size, 1);
    const first = [...tReload.active.values()][0];
    assert.equal(first.ms, 300_000);
    first.fn();
    tReload.active.clear();
    await new Promise((r) => setImmediate(r));
    assert.equal(cReload.length, 1);
    assert.equal(tracker.isShellChecked("s_p", "sh_persist"), true);

    const trackerReloaded = createStuckTracker({
      ledgerDir,
      directivesPath: null,
      hasActiveAutomation: () => null,
    });
    assert.equal(trackerReloaded.isShellChecked("s_p", "sh_persist"), true);
    const wd2 = createShellWatchdog({
      checkinMs: 300_000,
      hasActiveAutomation: () => null,
      isShellChecked: trackerReloaded.isShellChecked,
      markShellChecked: trackerReloaded.markShellChecked,
      onCheckin: (ev) => cReload.push(ev),
      setTimer: tReload.setTimer,
      clearTimer: tReload.clearTimer,
    });
    wd2.onIdle({
      sessionID: "s_p",
      background: [{ kind: "shell", sessionID: "s_p", shellID: "sh_persist", command: "python3 farm.py" }],
    });
    assert.equal(tReload.active.size, 0);
    assert.equal(cReload.length, 1);

    // 6. Re-arm at repeatUnwatchedMs when hasActiveAutomation returns false and include missing-automation note
    const tUnwatched = makeTimers();
    const cUnwatched = [];
    const wdUnwatched = createShellWatchdog({
      checkinMs: 300_000,
      repeatUnwatchedMs: 900_000,
      hasActiveAutomation: () => false,
      isShellChecked: trackerReloaded.isShellChecked,
      markShellChecked: trackerReloaded.markShellChecked,
      onCheckin: (ev) => cUnwatched.push(ev),
      setTimer: tUnwatched.setTimer,
      clearTimer: tUnwatched.clearTimer,
    });
    wdUnwatched.onIdle({
      sessionID: "s_u",
      background: [{ kind: "shell", sessionID: "s_u", shellID: "sh_unwatched", command: "python3 farm.py" }],
    });
    assert.equal(tUnwatched.active.size, 1);
    const initial = [...tUnwatched.active.values()][0];
    assert.equal(initial.ms, 300_000);
    initial.fn();
    tUnwatched.active.clear();
    await new Promise((r) => setImmediate(r));
    assert.equal(cUnwatched.length, 1);
    assert.match(cUnwatched[0].text, /No active automation is monitoring this session/);

    // Subsequent idle re-arms at repeatUnwatchedMs (900s) instead of going permanently silent
    wdUnwatched.onIdle({
      sessionID: "s_u",
      background: [{ kind: "shell", sessionID: "s_u", shellID: "sh_unwatched", command: "python3 farm.py" }],
    });
    assert.equal(tUnwatched.active.size, 1);
    const repeat = [...tUnwatched.active.values()][0];
    assert.equal(repeat.ms, 900_000);
    repeat.fn();
    await new Promise((r) => setImmediate(r));
    assert.equal(cUnwatched.length, 2);
    assert.match(cUnwatched[1].text, /No active automation is monitoring this session/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("ses_d63840 fixes: CHECK_FAILURE_RE, bun check unlock, and shell in-place edit bypass", () => {
  const tracker = createStuckTracker({ directivesPath: null, ledgerPath: null });
  const sid = "ses-gate-fixes";

  // 1. Trigger __session__ gate with 4 consecutive failed checks (including piped Rust error[E0425], TS2339, could not compile)
  const failCases = [
    ["/repo/src/a.rs", "error[E0425]: cannot find value `extra` in this scope"],
    ["/repo/src/b.rs", "error TS2339: Property 'foo' does not exist on type 'Bar'"],
    ["/repo/src/c.rs", "error: could not compile `opencode-kit`"],
    ["/repo/src/d.rs", "FAILED test_foo"],
  ];
  for (const [filePath, out] of failCases) {
    tracker.recordToolAfter({
      sessionID: sid,
      tool: "edit",
      input: { filePath },
      status: "completed",
      text: "ok",
    });
    tracker.recordToolAfter({
      sessionID: sid,
      tool: "shell",
      input: { command: "cargo check -p opencode-kit 2>&1 | grep -A4 E0425 | head -20" },
      status: "completed",
      text: out,
    });
  }
  let state = tracker.getSessionState(sid);
  assert.equal(state.gatedTargets.includes("__session__"), true);
  assert.equal(state.lastCheck?.passed, false);

  // 2. Shell in-place edit bypasses are blocked while __session__ is gated, while reads/checks/tmp writes stay allowed
  assert.equal(
    tracker.evaluateGatedEdit(sid, "shell", { command: "perl -pi -e 's/a/b/' packages/tui/src/local.tsx" }).deny,
    true,
  );
  assert.equal(
    tracker.evaluateGatedEdit(sid, "shell", { command: "sed -i '' 's/a/b/' src/worker.rs" }).deny,
    true,
  );
  assert.equal(
    tracker.evaluateGatedEdit(sid, "shell", { command: "python3 -c \"open('src/app.py','w').write('x')\"" }).deny,
    true,
  );
  assert.equal(
    tracker.evaluateGatedEdit(sid, "shell", { command: "python3 -c \"open('/tmp/scratch.txt','w').write('x')\"" }).deny,
    false,
  );
  assert.equal(
    tracker.evaluateGatedEdit(sid, "shell", { command: "sed -n '1,20p' src/worker.rs" }).deny,
    false,
  );
  assert.equal(
    tracker.evaluateGatedEdit(sid, "shell", { command: "cargo check -p opencode-kit" }).deny,
    false,
  );
  assert.equal(
    tracker.evaluateGatedEdit(sid, "shell", { command: "git diff --stat" }).deny,
    false,
  );

  // 3. A passing bun run check clears __session__ gate even when plan.check is null
  tracker.recordToolAfter({
    sessionID: sid,
    tool: "shell",
    input: { command: "bun run check" },
    status: "completed",
    text: "✓ No type errors in 2,177 files",
  });
  state = tracker.getSessionState(sid);
  assert.equal(state.lastCheck?.passed, true);
  assert.equal(state.gatedTargets.length, 0);
  assert.equal(
    tracker.evaluateGatedEdit(sid, "shell", { command: "perl -pi -e 's/a/b/' packages/tui/src/local.tsx" }).deny,
    false,
  );
});

test("evaluateShellPermission blocks detached background shells while allowing tracked/waited/remote forms", () => {
  for (const cmd of [
    `export PATH="$HOME/.bun/bin:$PATH"\ncd /repo && nohup env OPENCODE_RUNE_VERSION=2.6.6 apps/desktop/scripts/build-app.sh /tmp/out > /tmp/build.log 2>&1 &\necho "started pid $!"`,
    "python3 all_farm.py > /tmp/f.log 2>&1 &",
    "setsid python3 worker.py",
    "python3 worker.py & disown",
  ]) {
    const res = evaluateShellPermission(cmd, { agent: "build" });
    assert.equal(res.deny, true, `expected deny for: ${cmd}`);
    assert.match(res.message, /background: true/);
  }
  for (const cmd of [
    "cmd1 & cmd2 & wait",
    "cargo check 2>&1 | tail -5",
    "git status && git diff",
    'curl "https://example.com?a=1&b=2"',
    'ssh ml-1 "nohup python3 job.py >/tmp/j.log 2>&1 &"',
  ]) {
    const res = evaluateShellPermission(cmd, { agent: "build" });
    assert.equal(res.deny, false, `expected allow for: ${cmd}, got: ${res.message}`);
  }
});

test("createShellWatchdog skips persistent shells from recordToolAfter and onIdle payload", () => {
  const scheduled = [];
  const checkins = [];
  const watchdog = createShellWatchdog({
    checkinMs: 5000,
    repeatUnwatchedMs: 15000,
    hasActiveAutomation: () => false,
    onCheckin: (ev) => checkins.push(ev),
    setTimer: (fn, ms) => {
      const handle = { fn, ms, cleared: false };
      scheduled.push(handle);
      return handle;
    },
    clearTimer: (handle) => {
      if (handle) handle.cleared = true;
    },
  });

  // Case 1: marked persistent via tool input (OpenCode strips `persistent` from experimental.idle background items)
  watchdog.recordToolAfter({
    sessionID: "s_persist",
    tool: "shell",
    input: { command: "npm run dev", persistent: true },
    status: "completed",
    text: "Started background process (shell ID: sh_persist_1)\nOutput is streaming to: /tmp/sh_persist_1.log",
  });
  watchdog.onIdle({
    sessionID: "s_persist",
    background: [{ kind: "shell", sessionID: "s_persist", shellID: "sh_persist_1", command: "npm run dev" }],
  });
  assert.equal(scheduled.length, 0);

  // Active shell tracking should still record it so collision checks work
  assert.equal(watchdog.getActiveShells("s_persist").some((s) => s.shellID === "sh_persist_1"), true);

  // Case 2: marked persistent directly on the onIdle background item
  watchdog.onIdle({
    sessionID: "s_persist_2",
    background: [
      { kind: "shell", sessionID: "s_persist_2", shellID: "sh_persist_2", command: "vite", persistent: true },
    ],
  });
  assert.equal(scheduled.length, 0);

  // Case 3: non-persistent shell still schedules a check-in
  watchdog.onIdle({
    sessionID: "s_normal",
    background: [{ kind: "shell", sessionID: "s_normal", shellID: "sh_normal_1", command: "python3 train.py" }],
  });
  assert.equal(scheduled.length, 1);
  scheduled[0].fn();
  assert.equal(checkins.length, 1);
  assert.equal(checkins[0].shellID, "sh_normal_1");

  watchdog.dispose();
});
