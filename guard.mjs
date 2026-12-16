import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const DIAGNOSTIC_VERBS = new Set([
  "log",
  "sample",
  "powermetrics",
  "spindump",
  "dmesg",
  "lldb",
  "fs_usage",
  "dtrace",
  "tccutil",
]);

const PROFILER_VERBS = new Set(["sample", "spindump"]);

const AGGREGATOR_VERBS = new Set(["sort", "uniq", "awk", "grep", "rg"]);

const EMPTY_DIAG_VERBS = new Set([
  "log",
  "sample",
  "powermetrics",
  "lsof",
  "ps",
  "nettop",
  "grep",
  "rg",
  "find",
  "osascript",
]);

const PREFIX_WRAPPERS = new Set(["sudo", "env", "command", "nohup", "time"]);

export const READ_ONLY_AGENTS = new Set(["critic", "explore", "analyst"]);

export const SUBAGENT_TOOL_GUIDANCE = [
  "Proactively delegate instead of filling the main context (parallelize up to 2-3 independent calls on ml-1):",
  "- explore (#low): fast multi-file search, symbol lookup, or scanning large logs/files (>500 lines).",
  "- analyst (#high): deep, complex, or ambiguous read-only investigation where low-reasoning scouting is not enough.",
  "- critic (#high): fresh-context verification before finalizing a non-trivial diagnosis or multi-file/state-machine diff.",
  "- general (#high): independent parallel implementation slices on disjoint files.",
  "When background subagent findings are needed before editing, yield and wait instead of coding blind.",
].join("\n");

export function enrichSubagentDescription(description) {
  if (typeof description !== "string" || !description) return SUBAGENT_TOOL_GUIDANCE;
  if (description.includes("Proactively delegate")) return description;
  return `${description}\n\n${SUBAGENT_TOOL_GUIDANCE}`;
}

const PLAIN_FILE_INSPECT_VERBS = new Set(["cat", "head", "tail", "sed", "nl", "grep", "rg", "find"]);
const NON_PLAIN_SHELL_VERBS = new Set([
  "python", "python3", "node", "jq", "awk", "perl", "ruby", "sqlite3", "git",
  "curl", "ssh", "ps", "lsof", "log", "sample", "spindump", "powermetrics",
  "osascript", "sort", "uniq", "wc", "diff", "comm", "xargs", "tar", "gzip",
  "unzip", "strings", "file", "stat", "du", "df", "npm", "npx", "cargo",
  "go", "swift", "pytest", "make", "cmake", "docker",
]);
const SUBAGENT_BUDGET_CHECKPOINTS = {
  explore: [25, 40],
  analyst: [35, 50],
  critic: [12],
};

export const PRUNED_OPENCODE_SKILLS = new Set([
  "brandkit",
  "full-output-enforcement",
  "gpt-taste",
  "high-end-visual-design",
  "image-to-code",
  "imagegen-frontend-mobile",
  "imagegen-frontend-web",
  "industrial-brutalist-ui",
  "minimalist-ui",
  "redesign-existing-projects",
  "stitch-design-taste",
]);

const MUTATING_VERBS = new Set([
  "kill",
  "killall",
  "pkill",
  "launchctl",
  "rm",
  "mv",
  "cp",
  "chmod",
  "chown",
  "tee",
  "tccutil",
  "installer",
  "open",
  "swiftc",
  "clang",
  "clang++",
  "cc",
  "gcc",
]);

const GUI_OSASCRIPT_RE =
  /\b(click\s+(?:at|menu|button|checkbox|radio|ui|window|sheet)|keystroke|key\s+code|set\s+url|execute\b.*\bjavascript|activate|quit|press\b|perform\s+action)\b/i;
const MUTATING_OSASCRIPT_RE =
  /\b(set\s+\w+|play|pause|stop|next\s+track|previous\s+track|open\s+location|do\s+shell\s+script|make\s+new|delete|close)\b/i;

const SQL_WRITE_RE = /\b(INSERT|UPDATE|DELETE|REPLACE|CREATE|DROP|ALTER|VACUUM)\b/i;
const PROTECTED_SYSTEM_PATH_RE = /(?:^|[\s"'])\/(Applications|System|Library|var\/root)(?:\/|[\s"']|$)/;
const INPUT_TAP_RE = /\b(CGEventTap|cghidEventTap|clickbridge)\b/;
const INPUT_TAP_EXEC_VERBS = new Set([
  "clickbridge",
  "swift",
  "swiftc",
  "clang",
  "clang++",
  "cc",
  "gcc",
  "bash",
  "sh",
  "zsh",
  "python",
  "python3",
  "nohup",
  "open",
]);

function stripHeredocs(command) {
  return command.replace(/<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?[^\n]*\n[\s\S]*?\n\s*\1(?:\s|$)/g, "<<HEREDOC ");
}

function hasAnyFlag(tokens, flags) {
  return tokens.slice(1).some((t) => flags.includes(t) || (/^-[a-zA-Z]+$/.test(t) && [...t.slice(1)].some((ch) => flags.includes(`-${ch}`))));
}

function isSafeRedirectTarget(target) {
  if (target === "/dev/null" || target.startsWith("&")) return true;
  return (
    target.startsWith("/tmp/") ||
    target.startsWith("/private/tmp/") ||
    target.startsWith("/var/folders/") ||
    target.startsWith("/private/var/folders/") ||
    target.startsWith("$TMPDIR/") ||
    target.startsWith("${TMPDIR}")
  );
}

function hasNonTempRedirect(rawSegment) {
  if (!rawSegment || !rawSegment.includes(">")) return false;
  let quote = null;
  let escaped = false;
  for (let i = 0; i < rawSegment.length; i += 1) {
    const ch = rawSegment[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && quote !== "'") {
      escaped = true;
      continue;
    }
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === ">") {
      let j = i + 1;
      if (rawSegment[j] === ">") j += 1;
      if (rawSegment[j] === "&") {
        i = j;
        continue;
      }
      while (j < rawSegment.length && /\s/.test(rawSegment[j])) j += 1;
      let target = "";
      let tq = null;
      while (j < rawSegment.length) {
        const tc = rawSegment[j];
        if (tq) {
          if (tc === tq) tq = null;
          else target += tc;
        } else if (tc === "'" || tc === '"') {
          tq = tc;
        } else if (/[\s;|&]/.test(tc)) {
          break;
        } else {
          target += tc;
        }
        j += 1;
      }
      if (target && !isSafeRedirectTarget(target)) {
        return true;
      }
      i = j - 1;
    }
  }
  return false;
}

function isMutatingOsascript(rawSegment, tokens, rawCommand) {
  const source = rawSegment.includes("<<HEREDOC") && rawCommand ? rawCommand : rawSegment;
  if (GUI_OSASCRIPT_RE.test(source) || MUTATING_OSASCRIPT_RE.test(source)) {
    return true;
  }
  const hasInlineExpr = hasAnyFlag(tokens, ["-e"]) || rawSegment.includes("<<HEREDOC");
  if (!hasInlineExpr) {
    // Running an external script file can perform arbitrary mutations.
    for (let i = 1; i < tokens.length; i += 1) {
      if (tokens[i] === "-l") {
        i += 1;
        continue;
      }
      if (!tokens[i].startsWith("-")) return true;
    }
  }
  return false;
}

function isMutatingSegment(verb, tokens, rawSegment = "", rawCommand = "") {
  if (hasNonTempRedirect(rawSegment)) return true;
  if (
    /\.app\/Contents\/MacOS\//.test(tokens[0] || "") &&
    !tokens.slice(1).some((t) => ["--version", "-v", "--help", "-h"].includes(t))
  ) {
    return true;
  }
  if (verb === "osascript") {
    return isMutatingOsascript(rawSegment, tokens, rawCommand);
  }
  if (MUTATING_VERBS.has(verb)) return true;
  const sub = tokens[1] || "";
  if (verb === "systemextensionsctl") {
    return ["reset", "developer", "uninstall"].includes(sub);
  }
  if (verb === "dd" && tokens.slice(1).some((t) => t.startsWith("of="))) return true;
  if (verb === "xattr" && hasAnyFlag(tokens, ["-d", "-w", "-c", "-r"])) return true;
  if (verb === "plutil" && tokens.slice(1).some((t) => ["-replace", "-insert", "-remove", "-convert"].includes(t))) return true;
  if (verb === "PlistBuddy") {
    const cmdText = tokens.slice(1).join(" ");
    if (/\b(Add|Set|Delete|Merge|Import|Copy|Clear)\b/i.test(cmdText)) return true;
  }
  if (verb === "codesign" && hasAnyFlag(tokens, ["-s", "--sign", "-f", "--force", "--remove-signature"])) return true;
  if (
    verb === "security" &&
    [
      "add-trusted-cert",
      "import",
      "delete-certificate",
      "add-generic-password",
      "delete-generic-password",
      "set-key-partition-list",
    ].includes(sub)
  ) {
    return true;
  }
  if (verb === "sqlite3" && SQL_WRITE_RE.test(rawSegment)) return true;
  if (verb === "defaults" && (sub === "write" || sub === "delete")) return true;
  if (verb === "docker" && ["stop", "restart", "rm", "kill"].includes(sub)) return true;
  if (verb === "sysctl" && tokens.slice(1).includes("-w")) return true;
  if (
    verb === "git" &&
    ["commit", "push", "reset", "checkout", "clean", "apply", "revert"].includes(sub)
  ) {
    return true;
  }
  return false;
}

function evaluateHighRiskHostMutation(command, pipelines) {
  if (/\bDYLD_INSERT_LIBRARIES\s*=/.test(command)) {
    return {
      ask: true,
      message:
        "[debug-guard] DYLD_INSERT_LIBRARIES runtime injection requires explicit user approval.",
    };
  }
  if (/\b(CGEventTap|cghidEventTap)\b/.test(command) && /(?:>>?|<<|\btee\b)/.test(command)) {
    return {
      ask: true,
      message:
        "[debug-guard] Global input tap / CGEventTap helper requires explicit user approval and critic verification.",
    };
  }

  let wrappedAsk = null;
  for (const pipe of pipelines) {
    for (const seg of pipe) {
      const { verb, tokens, text } = seg;
      if (
        verb === "clickbridge" ||
        (INPUT_TAP_EXEC_VERBS.has(verb) && INPUT_TAP_RE.test(text))
      ) {
        return {
          ask: true,
          message:
            "[debug-guard] Global input tap / CGEventTap helper requires explicit user approval and critic verification.",
        };
      }
      if (verb === "tccutil") {
        return {
          ask: true,
          message: `[debug-guard] TCC database modification ("tccutil") requires explicit user approval.`,
        };
      }
      if (verb === "sqlite3" && /TCC\.db/i.test(text) && SQL_WRITE_RE.test(text)) {
        return {
          ask: true,
          message: `[debug-guard] Writing to TCC.db via sqlite3 requires explicit user approval.`,
        };
      }
      if ((verb === "cp" || verb === "mv" || verb === "dd") && /TCC\.db/i.test(text)) {
        return {
          ask: true,
          message: `[debug-guard] Modifying TCC.db files requires explicit user approval.`,
        };
      }
      if (
        (verb === "killall" || verb === "pkill") &&
        /\b(tccd|replayd|WindowServer)\b/.test(text)
      ) {
        return {
          ask: true,
          message: `[debug-guard] Killing system daemon (${verb}) requires explicit user approval.`,
        };
      }
      if (verb === "security" && ["add-trusted-cert", "import"].includes(tokens[1] || "")) {
        return {
          ask: true,
          message: `[debug-guard] Modifying keychain certificates ("security ${tokens[1]}") requires explicit user approval.`,
        };
      }
      if (
        (verb === "chmod" ||
          verb === "chown" ||
          (verb === "codesign" && hasAnyFlag(tokens, ["-s", "--sign", "-f", "--force"])) ||
          (verb === "xattr" && hasAnyFlag(tokens, ["-d", "-w", "-c"]))) &&
        PROTECTED_SYSTEM_PATH_RE.test(text)
      ) {
        return {
          ask: true,
          message: `[debug-guard] Modifying permissions/signatures/xattrs on system or /Applications path ("${verb}") requires explicit user approval.`,
        };
      }
      if (verb === "installer" && tokens.slice(1).includes("-pkg")) {
        return {
          ask: true,
          message: `[debug-guard] Installing a macOS .pkg ("installer -pkg") requires explicit user approval.`,
        };
      }
      if (
        (verb === "brew" &&
          (tokens[1] === "install" || tokens[1] === "reinstall") &&
          tokens.slice(2).includes("--cask")) ||
        (verb === "mas" && tokens[1] === "install")
      ) {
        return {
          ask: true,
          message: `[debug-guard] Installing a macOS app/driver ("${verb} ${tokens[1]}") requires explicit user approval.`,
        };
      }
      if (verb === "systemextensionsctl" && ["reset", "developer", "uninstall"].includes(tokens[1] || "")) {
        return {
          ask: true,
          message: `[debug-guard] System extension mutation ("systemextensionsctl ${tokens[1]}") requires explicit user approval.`,
        };
      }
      if (
        verb === "launchctl" &&
        ["bootstrap", "bootout", "disable", "enable", "load", "unload"].includes(tokens[1] || "")
      ) {
        return {
          ask: true,
          message: `[debug-guard] launchd service mutation ("launchctl ${tokens[1]}") requires explicit user approval.`,
        };
      }
      if (verb === "osascript") {
        const source = text.includes("<<HEREDOC") && command ? command : text;
        if (GUI_OSASCRIPT_RE.test(source)) {
          return {
            ask: true,
            message: `[debug-guard] Mutating GUI osascript requires explicit user approval.`,
          };
        }
      }
    }
  }

  return { ask: false };
}

/**
 * Split a shell string on operators (; && || |) while respecting quotes and escapes.
 */
function splitShellSegments(command) {
  const segments = [];
  let cur = "";
  let quote = null;
  let escaped = false;

  for (let i = 0; i < command.length; i++) {
    const ch = command[i];
    if (escaped) {
      cur += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && quote !== "'") {
      cur += ch;
      escaped = true;
      continue;
    }
    if (quote) {
      if (ch === quote) quote = null;
      cur += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      cur += ch;
      continue;
    }
    const two = command.slice(i, i + 2);
    if (two === "&&" || two === "||") {
      segments.push({ text: cur.trim(), sepAfter: two });
      cur = "";
      i++;
      continue;
    }
    if (ch === ";" || ch === "|") {
      segments.push({ text: cur.trim(), sepAfter: ch });
      cur = "";
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) segments.push({ text: cur.trim(), sepAfter: null });
  return segments;
}

function tokenizeSimple(segment) {
  const tokens = [];
  let cur = "";
  let quote = null;
  let escaped = false;
  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i];
    if (escaped) {
      cur += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && quote !== "'") {
      escaped = true;
      continue;
    }
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (cur) {
        tokens.push(cur);
        cur = "";
      }
      continue;
    }
    cur += ch;
  }
  if (cur) tokens.push(cur);
  return tokens;
}

function extractVerb(segment) {
  const tokens = tokenizeSimple(segment);
  let i = 0;
  while (i < tokens.length) {
    const tok = tokens[i];
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) {
      i++;
      continue;
    }
    const base = path.posix.basename(tok);
    if (PREFIX_WRAPPERS.has(base)) {
      i++;
      if (base === "sudo") {
        while (i < tokens.length && tokens[i].startsWith("-")) {
          const flag = tokens[i];
          i++;
          if (flag === "-u" || flag === "-g" || flag === "-p" || flag === "-C") i++;
        }
      } else {
        while (i < tokens.length && tokens[i].startsWith("-")) i++;
      }
      continue;
    }
    return { verb: base, tokens: tokens.slice(i) };
  }
  return { verb: "", tokens: [] };
}

function hasStderrNullRedirect(segment) {
  return /(?:^|\s)(?:2>|&>)\s*\/dev\/null\b/.test(segment);
}

function hasRealFileOutput(segment, tokens) {
  for (let i = 0; i < tokens.length - 1; i++) {
    if (tokens[i] === "-file" && tokens[i + 1] !== "/dev/stdout" && tokens[i + 1] !== "-") {
      return true;
    }
  }
  // Check stdout file redirect like `> /tmp/out` or `1>/tmp/out` (not `/dev/null` and not `2>`)
  return /(?:^|[^2&])1?>\s*(?!\/dev\/null\b|&\d)\S+/.test(segment);
}

function isHeadOrLineSliceSed(verb, segment) {
  if (verb === "head") return true;
  if (verb === "sed") {
    return /(?:-n\s+['"]?\s*1\s*,\s*\d+\s*p|['"]\s*1\s*,\s*\d+\s*p['"]|\b1\s*,\s*\d+\s*q\b)/.test(
      segment,
    );
  }
  return false;
}

export function evaluateWriteFootgun(tool, input) {
  if (tool !== "write" && tool !== "edit") return { deny: false };
  const text = tool === "write" ? input?.content : input?.newString;
  if (typeof text !== "string" || !text) return { deny: false };

  const hasActiveTap =
    /\b(CGEvent\.tapCreate|CGEventTapCreate|CGEventTapCallBack)\b/.test(text) &&
    !/\.listenOnly\b/.test(text);
  const reposts = /\.(post|tapPostEvent)\s*\(|\bCGEventPost\s*\(/.test(text);
  const hasSelfTag =
    /\b(eventSourceUserData|kCGEventSourceUserData|setIntegerValueField|getIntegerValueField)\b/.test(
      text,
    );
  if (hasActiveTap && reposts && !hasSelfTag) {
    return {
      deny: true,
      message:
        "[debug-guard] Active CGEventTap re-posting events without an eventSourceUserData self-tag causes an infinite feedback loop. Tag synthetic events and ignore tagged events, or use .listenOnly.",
    };
  }
  return { deny: false };
}

const SSH_ARG_FLAGS = new Set([
  "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J",
  "-L", "-l", "-m", "-O", "-o", "-p", "-Q", "-R", "-S", "-W", "-w",
]);

function extractWrappedCommand(verb, tokens) {
  if (verb === "ssh") {
    let i = 1;
    while (i < tokens.length) {
      const tok = tokens[i];
      if (SSH_ARG_FLAGS.has(tok)) {
        i += 2;
        continue;
      }
      if (tok.startsWith("-")) {
        i += 1;
        continue;
      }
      const inner = tokens.slice(i + 1).join(" ").trim();
      return inner || null;
    }
    return null;
  }
  if (verb === "sh" || verb === "bash" || verb === "zsh") {
    for (let i = 1; i < tokens.length - 1; i++) {
      if (/^-[a-zA-Z]*c$/.test(tokens[i])) {
        return tokens[i + 1] || null;
      }
    }
  }
  return null;
}

/**
 * Evaluate whether a shell command hides diagnostic stderr, blindly slices profiler output,
 * mutates state from a read-only agent, or performs a high-risk host mutation.
 */
export function evaluateShellPermission(command, options = {}) {
  const { agent, sessionMode = null, _depth = 0 } = options;
  if (typeof command !== "string" || !command.trim()) {
    return { effect: "allow", deny: false, ask: false };
  }

  const stripped = stripHeredocs(command);
  const segments = splitShellSegments(stripped);

  // Group into pipelines (segments joined by `|`)
  const pipelines = [];
  let currentPipeline = [];
  for (const seg of segments) {
    const info = { ...seg, ...extractVerb(seg.text) };
    currentPipeline.push(info);
    if (seg.sepAfter !== "|") {
      pipelines.push(currentPipeline);
      currentPipeline = [];
    }
  }
  if (currentPipeline.length) pipelines.push(currentPipeline);

  let wrappedAsk = null;
  for (const pipe of pipelines) {
    for (const seg of pipe) {
      if (DIAGNOSTIC_VERBS.has(seg.verb) && hasStderrNullRedirect(seg.text)) {
        return {
          effect: "deny",
          deny: true,
          ask: false,
          message:
            `Diagnostic command "${seg.verb}" redirects stderr to /dev/null, which hides silent errors (permissions, flags, or shell builtins). Re-run without 2>/dev/null.`,
        };
      }
    }

    const profiler = pipe.find((seg) => PROFILER_VERBS.has(seg.verb));
    if (profiler && pipe.length > 1) {
      const hasAggregator = pipe.some((seg) => AGGREGATOR_VERBS.has(seg.verb));
      const savesFile = hasRealFileOutput(profiler.text, profiler.tokens);
      const hasBlindSlice = pipe.some((seg) => isHeadOrLineSliceSed(seg.verb, seg.text));
      if (hasBlindSlice && !hasAggregator && !savesFile) {
        return {
          effect: "deny",
          deny: true,
          ask: false,
          message:
            `Profiler "${profiler.verb}" is piped straight to head/sed, which hides dominant threads and call-graph branches. Inspect the full summary, aggregate with awk/sort/uniq, or save to a temp file first.`,
        };
      }
    }

    const isLockedMode = sessionMode === "plan" || sessionMode === "debug";
    if (READ_ONLY_AGENTS.has(agent) || isLockedMode) {
      for (const seg of pipe) {
        if (isMutatingSegment(seg.verb, seg.tokens, seg.text, command)) {
          return {
            effect: "deny",
            deny: true,
            ask: false,
            message:
              isLockedMode && !READ_ONLY_AGENTS.has(agent)
                ? `[debug-guard] Session is in /${sessionMode} read-only mode. Do not run mutating shell commands (${seg.verb}); run /go or reply "proceed" to unlock.`
                : `Agent "${agent}" is read-only. Do not mutate files, processes, or system state during diagnosis; report the verified fix and verification command for the build agent.`,
          };
        }
      }
    }

    if (_depth < 2) {
      for (const seg of pipe) {
        const inner = extractWrappedCommand(seg.verb, seg.tokens);
        if (inner) {
          const innerRes = evaluateShellPermission(inner, { ...options, _depth: _depth + 1 });
          if (innerRes.deny) return innerRes;
          if (innerRes.ask && !wrappedAsk) wrappedAsk = innerRes;
        }
      }
    }
  }

  const highRisk = evaluateHighRiskHostMutation(command, pipelines);
  if (highRisk.ask) {
    return { effect: "ask", deny: false, ask: true, message: highRisk.message };
  }
  if (wrappedAsk) {
    return wrappedAsk;
  }

  return { effect: "allow", deny: false, ask: false };
}

function normalizeInput(tool, input) {
  if (!input || typeof input !== "object") return String(input ?? "");
  if (tool === "shell" && typeof input.command === "string") {
    return input.command.trim().replace(/\s+/g, " ");
  }
  try {
    const keys = Object.keys(input).sort();
    const sorted = {};
    for (const k of keys) sorted[k] = input[k];
    return JSON.stringify(sorted);
  } catch {
    return String(input);
  }
}

function isDiagnosticShellCommand(input) {
  const cmd = input && typeof input.command === "string" ? input.command : "";
  if (!cmd) return false;
  if (cmd.includes("|")) return true;
  for (const seg of splitShellSegments(cmd)) {
    const { verb } = extractVerb(seg.text);
    if (EMPTY_DIAG_VERBS.has(verb)) return true;
  }
  return false;
}

function getFixTarget(tool, input) {
  if (LOCKED_WRITE_TOOLS.has(tool)) {
    const raw =
      (input && typeof input === "object" && (input.filePath || input.path)) || "__file__";
    const norm = String(raw);
    if (/^\/(?:private\/)?tmp\//.test(norm)) return "__tmp_helper__";
    return norm;
  }
  if (tool === "shell" && input && typeof input.command === "string") {
    const cmd = stripHeredocs(input.command);
    if (/\b(DYLD_INSERT_LIBRARIES|CGEventTap)\b/.test(input.command)) {
      return "__system__";
    }
    for (const seg of splitShellSegments(cmd)) {
      const { verb, tokens, text } = { text: seg.text, ...extractVerb(seg.text) };
      if (isMutatingSegment(verb, tokens, text)) {
        // Repo git commands and local test builds aren't host fix retries.
        if (verb === "git" || verb === "swiftc" || verb === "clang" || verb === "cc") continue;
        return "__system__";
      }
    }
  }
  return null;
}

function getSubagentKind(tool, input) {
  if (!input || typeof input !== "object") return null;
  if (tool === "task" || tool === "subagent" || tool === "agent") {
    const kind = input.subagent_type || input.agent;
    if (kind === "critic" || kind === "explore" || kind === "analyst" || kind === "general") {
      return kind;
    }
    return null;
  }
  if (tool === "execute" && typeof input.code === "string") {
    if (/\bcritic\b/.test(input.code)) return "critic";
    if (/\bexplore\b/.test(input.code)) return "explore";
    if (/\banalyst\b/.test(input.code)) return "analyst";
    if (/\bgeneral\b/.test(input.code)) return "general";
  }
  return null;
}

export function isPlainFileInspectShell(command) {
  if (typeof command !== "string" || !command.trim()) return false;
  if (/\$\(|`/.test(command)) return false;
  const stripped = stripHeredocs(command);
  const segments = splitShellSegments(stripped);
  if (segments.length === 0) return false;
  let hasInspectVerb = false;
  for (const seg of segments) {
    if (!seg.text) continue;
    if (seg.text.includes("<<HEREDOC") || hasNonTempRedirect(seg.text)) return false;
    const { verb, tokens } = extractVerb(seg.text);
    if (!verb) return false;
    if (NON_PLAIN_SHELL_VERBS.has(verb) || isMutatingSegment(verb, tokens, seg.text, command)) {
      return false;
    }
    if (verb === "sed" && tokens.slice(1).some((t) => t === "-i" || t.startsWith("-i") || t === "--in-place")) {
      return false;
    }
    if (verb === "find" && tokens.slice(1).some((t) => ["-delete", "-exec", "-execdir"].includes(t))) {
      return false;
    }
    if (PLAIN_FILE_INSPECT_VERBS.has(verb)) {
      hasInspectVerb = true;
    } else if (verb !== "echo") {
      return false;
    }
  }
  return hasInspectVerb;
}

/**
 * Create a per-session sliding-window stuck, circuit-breaker, compaction, and quality-tip tracker.
 */
const CHECK_FAILURE_RE =
  /\b(FAIL|FAILED|FAILURE|AssertionError|Traceback|Segmentation fault|fatal error|command not found|exit(?:ed)?(?:\s+with)?(?:\s+code)?\s*[:=]\s*[1-9]\d*|errors?:\s*[1-9]\d*)\b/i;
const CHECK_PASS_CMD_RE =
  /\b(test\.sh|build\.sh|pytest|vitest|jest|mocha|cargo\s+(?:test|build|check)|go\s+test|npm\s+(?:test|run\s+(?:test|build))|swift\s+(?:test|build)|node\s+--test)\b/i;
const BUILD_OR_TEST_CMD_RE =
  /\b(test\.sh|build\.sh|test|build|pytest|cargo|npm\s+(?:test|run\s+build)|swift\s+(?:test|build)|go\s+test|node\s+--test|jest|vitest)\b/i;

function isWorkspaceEditTarget(target) {
  return (
    Boolean(target) &&
    target !== "__tmp_helper__" &&
    target !== "__system__" &&
    !target.includes("/.opencode/plan/")
  );
}

export function createStuckTracker({ maxSessions = 100, windowSize = 12, onEvent = null } = {}) {
  const sessions = new Map();

  function getSession(sessionID) {
    let s = sessions.get(sessionID);
    if (s) {
      // Refresh LRU order
      sessions.delete(sessionID);
      sessions.set(sessionID, s);
      return s;
    }
    s = {
      step: 0,
      runSteps: 0,
      history: [],
      fixCycles: new Map(),
      breakerTripsByTarget: new Map(),
      gatedTargets: new Set(),
      awaitingCheckTarget: null,
      compactionCount: 0,
      pendingCompactionNudge: false,
      explorationChars: 0,
      explorationFiles: new Set(),
      consecutiveExploreCalls: 0,
      usedScout: false,
      exploreTipSent: false,
      budgetCheckpointsSent: new Set(),
      editedFiles: new Set(),
      editCount: 0,
      diffTipSent: false,
      tmpProbeFiles: new Set(),
      seqEditFile: null,
      seqEditCount: 0,
      pinnedDirectives: [],
      pinnedConstraints: [],
      lastNudgeByType: Object.create(null),
    };
    sessions.set(sessionID, s);
    if (sessions.size > maxSessions) {
      const oldest = sessions.keys().next().value;
      sessions.delete(oldest);
    }
    return s;
  }

  function resetSession(sessionID) {
    if (!sessionID) return;
    sessions.delete(sessionID);
  }

  const CONSTRAINT_LINE_RE =
    /\b(do not|don't|never|must not|cannot|forbid|prohibit|strictly|only\s+(?:the\s+)?(?:live|remote|prod|production))\b/i;

  function pinConstraintLines(s, text) {
    if (typeof text !== "string") return;
    for (const rawLine of text.split(/\r?\n/)) {
      let clean = rawLine.trim().replace(/^[-*•\d.)]+\s*/, "").replace(/\s+/g, " ");
      if (clean.length < 15 || clean.endsWith(":")) continue;
      if (!CONSTRAINT_LINE_RE.test(clean)) continue;
      if (clean.length > 220) clean = `${clean.slice(0, 217)}...`;
      if (s.pinnedConstraints.some((c) => c === clean || c.includes(clean))) continue;
      s.pinnedConstraints.push(clean);
      if (s.pinnedConstraints.length > 6) {
        s.pinnedConstraints.shift();
      }
    }
  }

  function pinDirective(s, text) {
    if (typeof text !== "string") return;
    pinConstraintLines(s, text);
    let normalized = text.trim().replace(/\s+/g, " ");
    if (!normalized || normalized.length < 15 || /^\/(?:go|plan|debug|verify)\s*$/i.test(normalized)) {
      return;
    }
    normalized = normalized.replace(
      /^Load the (?:plan-first|root-cause-debug) skill and (?:plan|investigate):\s*/i,
      "",
    );
    if (normalized.length > 240) {
      normalized = `${normalized.slice(0, 237)}...`;
    }
    if (!normalized || s.pinnedDirectives.includes(normalized)) return;
    if (s.pinnedDirectives.length < 5) {
      s.pinnedDirectives.push(normalized);
    } else {
      // Keep the initial session goal at [0] and the 4 latest follow-up directives.
      s.pinnedDirectives = [s.pinnedDirectives[0], ...s.pinnedDirectives.slice(2), normalized];
    }
  }

  function getPinnedDirectives(sessionID) {
    if (!sessionID) return [];
    const s = sessions.get(sessionID);
    return s ? [...s.pinnedDirectives] : [];
  }

  function getPinnedConstraints(sessionID) {
    if (!sessionID) return [];
    const s = sessions.get(sessionID);
    return s ? [...s.pinnedConstraints] : [];
  }

  function onUserPrompt(sessionID, text = "") {
    if (!sessionID) return;
    const hasSession = sessions.has(sessionID);
    const hasText = typeof text === "string" && text.trim().length > 0;
    if (!hasSession && !hasText) return;
    const s = getSession(sessionID);
    // Clear per-turn transient loops and any temporary same-file breaker gate on a user reply,
    // while preserving fixCycles so cross-turn 3-strikes still work.
    s.history = [];
    s.runSteps = 0;
    s.budgetCheckpointsSent.clear();
    s.awaitingCheckTarget = null;
    s.gatedTargets.clear();
    s.breakerTripsByTarget.clear();
    s.usedScout = false;
    s.exploreTipSent = false;
    s.explorationChars = 0;
    s.explorationFiles.clear();
    s.consecutiveExploreCalls = 0;
    s.tmpProbeFiles.clear();
    s.seqEditFile = null;
    s.seqEditCount = 0;
    delete s.lastNudgeByType.repeated_errors;
    delete s.lastNudgeByType.loop;
    delete s.lastNudgeByType.empty_diag;
    delete s.lastNudgeByType.probe_churn_tip;
    delete s.lastNudgeByType.micro_edit_tip;
    pinDirective(s, text);
  }

  function recordCompaction(sessionID) {
    if (!sessionID) return;
    const s = getSession(sessionID);
    s.compactionCount += 1;
    s.explorationChars = 0;
    s.explorationFiles.clear();
    s.consecutiveExploreCalls = 0;
    s.exploreTipSent = false;
    if (s.compactionCount >= 2) {
      s.pendingCompactionNudge = true;
    }
  }

  function canNudge(s, type, cooldown = 2) {
    const last = s.lastNudgeByType[type];
    if (last === undefined) return true;
    return s.step - last > cooldown;
  }

  function markNudged(s, type) {
    s.lastNudgeByType[type] = s.step;
  }

  function recordToolAfter({ sessionID, agent = null, tool, input, status, text, errorMessage }) {
    if (!sessionID) return null;
    const s = getSession(sessionID);
    s.step += 1;
    s.runSteps += 1;

    const subKind = status === "completed" ? getSubagentKind(tool, input) : null;
    if (subKind === "critic") {
      s.fixCycles.clear();
      s.breakerTripsByTarget.clear();
      s.gatedTargets.clear();
      s.awaitingCheckTarget = null;
      delete s.lastNudgeByType.circuit_breaker;
      delete s.lastNudgeByType.probe_churn_tip;
      delete s.lastNudgeByType.micro_edit_tip;
      s.editedFiles.clear();
      s.editCount = 0;
      s.diffTipSent = false;
      s.tmpProbeFiles.clear();
      s.seqEditFile = null;
      s.seqEditCount = 0;
    } else if (subKind === "analyst") {
      s.usedScout = true;
      s.explorationChars = 0;
      s.explorationFiles.clear();
      s.consecutiveExploreCalls = 0;
      delete s.lastNudgeByType.probe_churn_tip;
      delete s.lastNudgeByType.micro_edit_tip;
      s.tmpProbeFiles.clear();
      s.seqEditFile = null;
      s.seqEditCount = 0;
    } else if (subKind === "explore" || subKind === "general") {
      s.usedScout = true;
      s.explorationChars = 0;
      s.explorationFiles.clear();
      s.consecutiveExploreCalls = 0;
    }

    let compactionNote = null;
    if (s.pendingCompactionNudge && status === "completed") {
      s.pendingCompactionNudge = false;
      compactionNote =
        `[debug-guard] Session has auto-compacted ${s.compactionCount}x. ` +
        "Re-anchor on the latest user goal and verified facts; persist critical findings via the memory tool if needed, and keep working unless genuinely blocked (only suggest a fresh session to the user when you next pause if context is drifting).";
    }

    const sig = `${tool}:${normalizeInput(tool, input)}`;
    const isError = status === "error";
    const trimmed = typeof text === "string" ? text.trim() : "";
    const isEmpty = !isError && trimmed.length === 0;
    const isEmptyDiag = tool === "shell" && isEmpty && isDiagnosticShellCommand(input);
    const fixTarget = getFixTarget(tool, input);
    const isFix = fixTarget !== null;
    const errorSig = isError ? String(errorMessage ?? "").slice(0, 120) : "";

    const extraTips = [];
    const isReadOnlySubagent = READ_ONLY_AGENTS.has(agent);
    if (status === "completed" && !isError && !isReadOnlySubagent) {
      if (tool === "edit" || tool === "write" || tool === "patch" || tool === "multiedit") {
        s.consecutiveExploreCalls = 0;
      } else if ((tool === "read" || tool === "grep" || tool === "glob") && trimmed.length > 0) {
        s.consecutiveExploreCalls += 1;
        const fp = input && typeof input === "object" ? input.filePath ?? input.path : null;
        if (typeof fp === "string" && fp) s.explorationFiles.add(fp);
      }
      if (tool === "read" || tool === "grep" || tool === "shell") {
        s.explorationChars += trimmed.length;
      }
      if (!s.usedScout && !s.exploreTipSent) {
        const hitVolume =
          (tool === "read" || tool === "grep" || tool === "shell") &&
          (trimmed.length >= 16000 || s.explorationChars >= 32000);
        const hitBreadth = s.explorationFiles.size >= 5 || s.consecutiveExploreCalls >= 6;
        if (hitVolume || hitBreadth) {
          s.exploreTipSent = true;
          onEvent?.("explore_tip", {
            sessionID,
            chars: s.explorationChars,
            lastChars: trimmed.length,
            files: s.explorationFiles.size,
            calls: s.consecutiveExploreCalls,
          });
          extraTips.push(
            "[debug-guard] Tip: you are doing broad or heavy exploration inline — delegate multi-file searches or large log/file mining to the `explore` subagent (#low), or deep/ambiguous investigation to `analyst` (#high) (up to 2-3 in parallel on ml-1) to keep the main context lean.",
          );
        }
      }
    }

    const budgetThresholds = status === "completed" ? SUBAGENT_BUDGET_CHECKPOINTS[agent] : null;
    if (budgetThresholds) {
      for (let i = 0; i < budgetThresholds.length; i += 1) {
        const threshold = budgetThresholds[i];
        if (s.runSteps >= threshold && !s.budgetCheckpointsSent.has(threshold)) {
          s.budgetCheckpointsSent.add(threshold);
          onEvent?.("budget_tip", { sessionID, agent, step: s.runSteps, threshold });
          if (i === budgetThresholds.length - 1 && budgetThresholds.length > 1) {
            extraTips.push(
              `[debug-guard] Wrap-up checkpoint (${s.runSteps} tool calls, approaching step limit): stop chasing new branches, synthesize verified findings with exact file:line citations, and return to the parent (it can send a follow-up if needed).`,
            );
          } else {
            extraTips.push(
              `[debug-guard] Budget checkpoint (${s.runSteps} tool calls): parallelize remaining reads/greps or use one short python3/node script for large structured files; if you already have solid findings or hit diminishing returns, synthesize and return them now.`,
            );
          }
          break;
        }
      }
    }

    const isPlainFileInspect =
      tool === "shell" && status === "completed" && !isError && isPlainFileInspectShell(input?.command);
    if (isPlainFileInspect) {
      const plainInspectCount = s.history.filter((h) => h.isPlainFileInspect).length + 1;
      if (plainInspectCount >= 2 && canNudge(s, "native_tool_tip", 5)) {
        markNudged(s, "native_tool_tip");
        onEvent?.("native_tool_tip", { sessionID, agent: agent ?? null, count: plainInspectCount });
        extraTips.push(
          "[debug-guard] Prefer built-in read (with offset/limit), grep, and glob over repeated shell cat/head/tail/sed/grep/find — parallelize independent calls in one turn, or use one short python3/node script for structured extraction.",
        );
      }
    }

    if (
      status === "completed" &&
      (tool === "edit" || tool === "write" || tool === "patch" || tool === "multiedit") &&
      isWorkspaceEditTarget(fixTarget)
    ) {
      s.editedFiles.add(fixTarget);
      s.editCount += 1;
    }

    if (status === "completed" && !isError && !isReadOnlySubagent) {
      if (tool === "edit" || tool === "write" || tool === "patch" || tool === "multiedit") {
        const rawPath =
          input && typeof input === "object" ? String(input.filePath ?? input.path ?? "") : "";
        if (/^\/(?:private\/)?tmp\//.test(rawPath)) {
          s.tmpProbeFiles.add(rawPath);
          if (s.tmpProbeFiles.size >= 4 && canNudge(s, "probe_churn_tip", 8)) {
            markNudged(s, "probe_churn_tip");
            onEvent?.("probe_churn_tip", { sessionID, count: s.tmpProbeFiles.size });
            extraTips.push(
              `[debug-guard] Premise check (${s.tmpProbeFiles.size} scratch scripts in /tmp without an independent audit): pause and list the 2 foundational assumptions every attempt shared (environment, config, contract, or measurement); verify one directly against raw primary evidence or send raw evidence to \`analyst\`/\`critic\`.`,
            );
          }
        }
      }

      if (tool === "shell") {
        s.seqEditFile = null;
        s.seqEditCount = 0;
      } else if ((tool === "edit" || tool === "patch" || tool === "multiedit") && isWorkspaceEditTarget(fixTarget)) {
        if (s.seqEditFile === fixTarget) {
          s.seqEditCount += 1;
        } else {
          s.seqEditFile = fixTarget;
          s.seqEditCount = 1;
        }
        if (s.seqEditCount >= 6 && canNudge(s, "micro_edit_tip", 6)) {
          markNudged(s, "micro_edit_tip");
          onEvent?.("micro_edit_tip", {
            sessionID,
            file: path.basename(fixTarget),
            count: s.seqEditCount,
          });
          extraTips.push(
            `[debug-guard] Batch check (${s.seqEditCount} sequential edits to "${path.basename(fixTarget)}" without running a check): run a verification check before stacking more patches, or consolidate edits cleanly.`,
          );
        }
      }
    }

    if (
      tool === "shell" &&
      status === "completed" &&
      !isError &&
      !s.diffTipSent &&
      (s.editedFiles.size >= 3 || s.editCount >= 8) &&
      !CHECK_FAILURE_RE.test(trimmed) &&
      BUILD_OR_TEST_CMD_RE.test(String(input?.command ?? ""))
    ) {
      s.diffTipSent = true;
      onEvent?.("diff_tip", {
        sessionID,
        files: s.editedFiles.size,
        edits: s.editCount,
      });
      extraTips.push(
        `[debug-guard] Tip: ${s.editedFiles.size} file(s) edited (${s.editCount} edits) in this batch — before finishing, consider a quick git diff check (drop any disproven speculative edits) or a fresh-context critic review if you changed timing, state-machine, or core logic.`,
      );
    }

    const withCompaction = (msg) => {
      const parts = [msg, compactionNote, ...extraTips].filter(Boolean);
      return parts.length ? parts.join("\n\n") : null;
    };

    if (isFix) {
      s.awaitingCheckTarget = fixTarget;
    } else {
      const isCheckFailure = isError || (tool === "shell" && CHECK_FAILURE_RE.test(trimmed));
      const isCheckPass = !isCheckFailure && tool === "shell" && CHECK_PASS_CMD_RE.test(String(input?.command ?? ""));
      if (s.awaitingCheckTarget && isCheckFailure) {
        s.fixCycles.set(s.awaitingCheckTarget, (s.fixCycles.get(s.awaitingCheckTarget) ?? 0) + 1);
        s.awaitingCheckTarget = null;
      } else if (s.awaitingCheckTarget && isCheckPass) {
        s.fixCycles.delete(s.awaitingCheckTarget);
        s.awaitingCheckTarget = null;
      }
    }

    s.history.push({ tool, sig, isError, isEmpty, isEmptyDiag, isFix, isPlainFileInspect, errorSig, step: s.step });
    if (s.history.length > windowSize) s.history.shift();

    // 1. 3-Strikes circuit breaker (highest priority)
    const maxTargetCycles = Math.max(0, ...s.fixCycles.values());
    const errOrEmptyCount = s.history.filter((h) => h.isError || h.isEmptyDiag).length;
    const threeStrikesReady =
      (maxTargetCycles >= 3 && !isFix) || (s.step >= 12 && errOrEmptyCount >= 4);
    if (threeStrikesReady && canNudge(s, "circuit_breaker", 5)) {
      markNudged(s, "circuit_breaker");
      const newlyGated = [];
      for (const [k, v] of s.fixCycles) {
        if (v >= 3) {
          s.fixCycles.delete(k);
          if (isWorkspaceEditTarget(k)) {
            const trips = (s.breakerTripsByTarget.get(k) ?? 0) + 1;
            s.breakerTripsByTarget.set(k, trips);
            if (trips >= 2) {
              s.gatedTargets.add(k);
              newlyGated.push(path.basename(k));
              onEvent?.("circuit_breaker_gate", {
                sessionID,
                target: path.basename(k),
                trips,
              });
            }
          }
        }
      }
      const gateNotice = newlyGated.length
        ? ` Edits to "${newlyGated.join('", "')}" are now temporarily gated until you invoke the \`critic\` subagent, switch to a different file/probe in /tmp, or get a reply from the user.`
        : "";
      return withCompaction(
        "[debug-guard] 3-strikes circuit breaker: stop patching and do NOT rationalize residual symptoms. " +
          "List disproven hypotheses plus 2 competing hypotheses in a different subsystem/layer, " +
          `or hand off only (symptom + raw evidence + disproven list) to the fresh-context critic subagent or ask the user.${gateNotice}`,
      );
    }

    // 2. Repeated errors (>=3 errors in last 5 calls)
    const recent5 = s.history.slice(-5);
    const recentErrors = recent5.filter((h) => h.isError).length;
    if (recentErrors >= 3 && canNudge(s, "repeated_errors")) {
      markNudged(s, "repeated_errors");
      return withCompaction(
        `[debug-guard] ${recentErrors} of the last ${recent5.length} tool calls errored. ` +
          "Stop retrying variations — inspect the exact error root cause or switch layer/tools.",
      );
    }

    // 3. Mechanical / alternating loop
    const recent4 = s.history.slice(-4);
    if (recent4.length === 4) {
      const [a, b, c, d] = recent4;
      const alternating =
        !a.isFix && !b.isFix && a.sig === c.sig && b.sig === d.sig && a.sig !== b.sig;
      if (alternating && canNudge(s, "loop")) {
        markNudged(s, "loop");
        return withCompaction(
          "[debug-guard] Alternating loop detected (A->B->A->B). " +
            "Step back, list what both actions failed to prove, and test a different hypothesis.",
        );
      }
    }
    const sameBadCount = recent4.filter(
      (h) => h.sig === sig && (h.isError || h.isEmptyDiag),
    ).length;
    if (sameBadCount >= 2 && canNudge(s, "loop")) {
      markNudged(s, "loop");
      return withCompaction(
        `[debug-guard] Repeated identical "${tool}" call (${sameBadCount}x) with empty/error output. ` +
          "Do not repeat the same call — change flags, remove stderr suppression, or verify command syntax.",
      );
    }

    // 4. Empty diagnostic shell output
    if (tool === "shell" && status === "completed" && isEmpty && isDiagnosticShellCommand(input)) {
      const consecutiveEmpties = s.history
        .slice(-2)
        .filter((h) => h.tool === "shell" && h.isEmpty).length;
      if (canNudge(s, "empty_diag")) {
        markNudged(s, "empty_diag");
        if (consecutiveEmpties >= 2) {
          return withCompaction(
            "[debug-guard] 2+ consecutive empty diagnostic shell outputs. " +
              "Assume a silent failure, shell builtin collision (e.g., `type <cmd>`), or wrong predicate — verify stderr/exit code before proceeding.",
          );
        }
        return withCompaction(
          "[debug-guard] Empty output from diagnostic shell command. " +
            "Do not assume 'nothing found' — check exit status, stderr, quoting, and `type <cmd>`.",
        );
      }
    }

    return withCompaction(null);
  }

  function evaluateGatedEdit(sessionID, tool, input) {
    if (!sessionID) return { deny: false };
    const s = sessions.get(sessionID);
    if (!s || s.gatedTargets.size === 0) return { deny: false };
    if (!LOCKED_WRITE_TOOLS.has(tool)) return { deny: false };
    const target = getFixTarget(tool, input);
    if (target && isWorkspaceEditTarget(target) && s.gatedTargets.has(target)) {
      return {
        deny: true,
        message:
          `[debug-guard] Temporarily gated edits to "${path.basename(target)}" after 2 ignored 3-strikes circuit-breaker trips (6+ failed edit-check cycles on this file). ` +
          "Stop patching it blindly — run a read-only probe, invoke the fresh-context `critic` subagent, write an isolated probe in /tmp, or ask the user. Calling `critic` or receiving a user message unlocks this file immediately.",
      };
    }
    return { deny: false };
  }

  return {
    resetSession,
    onUserPrompt,
    getPinnedDirectives,
    getPinnedConstraints,
    evaluateGatedEdit,
    recordCompaction,
    recordToolAfter,
  };
}

/**
 * Prepend inherited parent user directives/constraints to a subagent prompt (idempotent).
 */
export function injectDirectivesIntoSubagentInput(input, directives = [], constraints = []) {
  if (!input || typeof input !== "object" || typeof input.prompt !== "string" || !input.prompt.trim()) {
    return { injected: false };
  }
  if (input.prompt.includes("[Inherited User Directives")) {
    return { injected: false };
  }
  const merged = [];
  for (const item of [...constraints, ...directives]) {
    if (typeof item !== "string") continue;
    const clean = item.trim();
    if (!clean) continue;
    if (merged.some((m) => m === clean || m.includes(clean) || clean.includes(m))) continue;
    merged.push(clean);
    if (merged.length >= 6) break;
  }
  if (merged.length === 0) return { injected: false };
  const block = [
    "[Inherited User Directives — MUST OBEY, NEVER VIOLATE]",
    ...merged.map((d) => `- ${d}`),
    "",
    input.prompt,
  ].join("\n");
  return { injected: true, prompt: block, count: merged.length };
}

/**
 * Return a new tool result object with `note` appended to its visible content/output.
 */
export function appendNudgeToResult(result, note) {
  if (!note) return result;
  const base = result && typeof result === "object" ? { ...result } : {};

  if (Array.isArray(base.content)) {
    const next = base.content.map((part) => (part && typeof part === "object" ? { ...part } : part));
    for (let i = next.length - 1; i >= 0; i--) {
      if (next[i]?.type === "text" && typeof next[i].text === "string") {
        next[i] = { ...next[i], text: next[i].text ? `${next[i].text}\n\n${note}` : note };
        base.content = next;
        return base;
      }
    }
    next.push({ type: "text", text: note });
    base.content = next;
    return base;
  }

  if (typeof base.content === "string") {
    base.content = base.content ? `${base.content}\n\n${note}` : note;
    return base;
  }

  if (typeof base.output === "string") {
    base.output = base.output ? `${base.output}\n\n${note}` : note;
    return base;
  }

  base.content = note;
  return base;
}

const DEFAULT_PLAN_DIR = path.join(os.homedir(), ".opencode", "plan");
const LOCKED_WRITE_TOOLS = new Set(["edit", "write", "patch", "multiedit", "apply_patch"]);
const SHORT_APPROVAL_RE =
  /^(?:go|proceed|fix(?:\s+(?:it|all|them|both|this|these|the\b))?|implement|approved?|do it|apply(?:\s+(?:it|the|this|these|all))?|make the (?:fix|change|edit)|ship it|yes,?\s*(?:go|proceed|fix|implement|do it|unlock))\b/i;
const QUESTION_UNLOCK_CONTEXT_RE =
  /\b(read-only|unlock|lock|proceed|live probe|allow edits?|harness|osascript|implement|apply)\b/i;
const QUESTION_UNLOCK_ANSWER_RE = /^(?:proceed|unlock|go|fix|implement|approve|yes)\b/i;

function countOccurrences(haystack, needle) {
  if (!needle) return 0;
  let count = 0;
  let idx = 0;
  while (true) {
    const found = haystack.indexOf(needle, idx);
    if (found === -1) return count;
    count += 1;
    idx = found + Math.max(1, needle.length);
  }
}

function splitLinesWithEol(text) {
  const lines = [];
  let start = 0;
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === "\r" && text[i + 1] === "\n") {
      lines.push({ body: text.slice(start, i), eol: "\r\n", raw: text.slice(start, i + 2) });
      i += 1;
      start = i + 1;
    } else if (text[i] === "\n") {
      lines.push({ body: text.slice(start, i), eol: "\n", raw: text.slice(start, i + 1) });
      start = i + 1;
    }
  }
  if (start < text.length) {
    lines.push({ body: text.slice(start), eol: "", raw: text.slice(start) });
  }
  return lines;
}

function reconstructFileSlice(fileLines, startIdx, count, includeLastEol) {
  let out = "";
  for (let k = 0; k < count; k += 1) {
    const entry = fileLines[startIdx + k];
    out += k < count - 1 || includeLastEol ? entry.raw : entry.body;
  }
  return out;
}

function defaultReadFile(filePath) {
  try {
    return fs.readFileSync(filePath, "utf8");
  } catch {
    return null;
  }
}

/**
 * Deterministically repair minor edit `oldString` mismatches (CRLF/LF, trailing whitespace,
 * or uniform leading-indent shift) when and only when a unique match exists in the target file.
 */
export function healEditInput(input, readFileFn = defaultReadFile) {
  if (!input || typeof input !== "object") return { healed: false };
  const filePath = input.filePath ?? input.path;
  const { oldString, newString } = input;
  if (
    typeof filePath !== "string" ||
    typeof oldString !== "string" ||
    typeof newString !== "string" ||
    !oldString
  ) {
    return { healed: false };
  }

  const content = readFileFn(filePath);
  if (typeof content !== "string" || content.includes(oldString)) {
    return { healed: false };
  }

  const fileEol = content.includes("\r\n") ? "\r\n" : "\n";
  const normalizeEol = (s) => s.replace(/\r\n/g, "\n").replace(/\n/g, fileEol);

  // 1. Exact line-ending normalization (\r\n <-> \n).
  const oldEolFixed = normalizeEol(oldString);
  if (oldEolFixed !== oldString && countOccurrences(content, oldEolFixed) === 1) {
    return {
      healed: true,
      oldString: oldEolFixed,
      newString: normalizeEol(newString),
      reason: "line-ending",
    };
  }

  // Line-oriented matchers for trailing whitespace and uniform leading indentation.
  const oldNorm = oldString.replace(/\r\n/g, "\n");
  const hasTrailingEol = oldNorm.endsWith("\n");
  const oldParts = oldNorm.split("\n");
  const oldLines = hasTrailingEol ? oldParts.slice(0, -1) : oldParts;
  if (oldLines.length === 0) return { healed: false };

  const fileLines = splitLinesWithEol(content);
  if (fileLines.length < oldLines.length) return { healed: false };

  // 2. Per-line trailing whitespace normalization.
  const trimMatches = [];
  for (let i = 0; i <= fileLines.length - oldLines.length; i += 1) {
    if (hasTrailingEol && fileLines[i + oldLines.length - 1].eol === "") continue;
    let ok = true;
    for (let k = 0; k < oldLines.length; k += 1) {
      if (fileLines[i + k].body.trimEnd() !== oldLines[k].trimEnd()) {
        ok = false;
        break;
      }
    }
    if (ok) trimMatches.push(i);
  }
  if (trimMatches.length === 1) {
    const candidate = reconstructFileSlice(fileLines, trimMatches[0], oldLines.length, hasTrailingEol);
    if (countOccurrences(content, candidate) === 1) {
      return {
        healed: true,
        oldString: candidate,
        newString: normalizeEol(newString),
        reason: "trailing-whitespace",
      };
    }
  }
  if (trimMatches.length > 1) return { healed: false };

  // 3. Uniform leading-indent shift (mirrors the exact shift onto newString).
  const indentMatches = [];
  for (let i = 0; i <= fileLines.length - oldLines.length; i += 1) {
    if (hasTrailingEol && fileLines[i + oldLines.length - 1].eol === "") continue;
    let addPrefix = null;
    let removePrefix = null;
    let ok = true;

    for (let k = 0; k < oldLines.length; k += 1) {
      const fBody = fileLines[i + k].body;
      const oBody = oldLines[k];
      const fBlank = fBody.trim() === "";
      const oBlank = oBody.trim() === "";
      if (fBlank && oBlank) continue;
      if (fBlank !== oBlank) {
        ok = false;
        break;
      }
      const fIndent = fBody.match(/^[ \t]*/)[0];
      const oIndent = oBody.match(/^[ \t]*/)[0];
      if (fBody.slice(fIndent.length) !== oBody.slice(oIndent.length)) {
        ok = false;
        break;
      }

      let curAdd = "";
      let curRemove = "";
      if (fIndent.startsWith(oIndent)) {
        curAdd = fIndent.slice(oIndent.length);
      } else if (oIndent.startsWith(fIndent)) {
        curRemove = oIndent.slice(fIndent.length);
      } else {
        ok = false;
        break;
      }

      if (addPrefix === null) {
        addPrefix = curAdd;
        removePrefix = curRemove;
      } else if (curAdd !== addPrefix || curRemove !== removePrefix) {
        ok = false;
        break;
      }
    }

    if (ok && addPrefix !== null && (addPrefix !== "" || removePrefix !== "")) {
      indentMatches.push({ index: i, addPrefix, removePrefix });
    }
  }

  if (indentMatches.length !== 1) return { healed: false };
  const match = indentMatches[0];
  const candidate = reconstructFileSlice(fileLines, match.index, oldLines.length, hasTrailingEol);
  if (countOccurrences(content, candidate) !== 1) return { healed: false };

  // Shift newString by the exact same uniform delta.
  const newNorm = newString.replace(/\r\n/g, "\n");
  const newHasTrailingEol = newNorm.endsWith("\n");
  const newParts = newNorm.split("\n");
  const newLines = newHasTrailingEol ? newParts.slice(0, -1) : newParts;
  const shiftedNewLines = [];
  for (const line of newLines) {
    if (line.trim() === "") {
      shiftedNewLines.push(line);
    } else if (match.addPrefix) {
      shiftedNewLines.push(match.addPrefix + line);
    } else if (match.removePrefix) {
      if (!line.startsWith(match.removePrefix)) return { healed: false };
      shiftedNewLines.push(line.slice(match.removePrefix.length));
    } else {
      shiftedNewLines.push(line);
    }
  }
  const shiftedNew = shiftedNewLines.join(fileEol) + (newHasTrailingEol ? fileEol : "");
  return {
    healed: true,
    oldString: candidate,
    newString: shiftedNew,
    reason: "indent-shift",
  };
}

function expandHome(p) {
  if (typeof p !== "string") return "";
  if (p === "~") return os.homedir();
  if (p.startsWith("~/")) return path.join(os.homedir(), p.slice(2));
  return p;
}

function isInsideDir(targetPath, baseDir) {
  const expanded = expandHome(targetPath);
  if (!expanded) return false;
  const resolvedBase = path.resolve(expandHome(baseDir));
  const resolvedTarget = path.resolve(expanded);
  const rel = path.relative(resolvedBase, resolvedTarget);
  return Boolean(rel) && !rel.startsWith("..") && !path.isAbsolute(rel);
}

/**
 * Per-session read-only lock tracker for /plan and /debug modes.
 */
export function createSessionModeTracker({ planDir = DEFAULT_PLAN_DIR, maxSessions = 64 } = {}) {
  const modes = new Map();

  function setMode(sessionID, mode) {
    if (!sessionID) return;
    if (mode !== "plan" && mode !== "debug") {
      modes.delete(sessionID);
      return;
    }
    if (modes.has(sessionID)) modes.delete(sessionID);
    modes.set(sessionID, mode);
    if (modes.size > maxSessions) {
      const oldest = modes.keys().next().value;
      if (oldest !== undefined) modes.delete(oldest);
    }
  }

  function getMode(sessionID) {
    return sessionID ? modes.get(sessionID) ?? null : null;
  }

  function onUserPrompt(sessionID, text = "") {
    if (!sessionID || typeof text !== "string") return null;
    const trimmed = text.trim();
    if (!trimmed) return getMode(sessionID);

    if (
      /^\/debug(?:\s|$)|\s\/debug$/i.test(trimmed) ||
      trimmed.startsWith("Load the root-cause-debug skill and investigate:")
    ) {
      setMode(sessionID, "debug");
      return "debug";
    }
    if (
      /^\/plan(?:\s|$)|\s\/plan$/i.test(trimmed) ||
      trimmed.startsWith("Load the plan-first skill and plan:")
    ) {
      setMode(sessionID, "plan");
      return "plan";
    }
    if (
      /^\/go(?:\s|$)/i.test(trimmed) ||
      trimmed.startsWith("Proceed with implementing the approved plan or fix.")
    ) {
      setMode(sessionID, null);
      return null;
    }
    if (trimmed.length <= 120 && !trimmed.endsWith("?") && SHORT_APPROVAL_RE.test(trimmed)) {
      setMode(sessionID, null);
      return null;
    }
    return getMode(sessionID);
  }

  function onQuestionResult(sessionID, input, result) {
    if (!sessionID) return { unlocked: false };
    const previousMode = getMode(sessionID);
    if (previousMode !== "plan" && previousMode !== "debug") {
      return { unlocked: false };
    }

    const parts = [];
    if (Array.isArray(input?.questions)) {
      for (const q of input.questions) {
        if (!q || typeof q !== "object") continue;
        if (typeof q.question === "string") parts.push(q.question);
        if (typeof q.header === "string") parts.push(q.header);
        if (Array.isArray(q.options)) {
          for (const opt of q.options) {
            if (typeof opt?.label === "string") parts.push(opt.label);
            if (typeof opt?.description === "string") parts.push(opt.description);
          }
        }
      }
    }
    const resultText =
      typeof result?.content === "string"
        ? result.content
        : Array.isArray(result?.content)
          ? result.content
              .filter((p) => p?.type === "text" && typeof p.text === "string")
              .map((p) => p.text)
              .join("\n")
          : typeof result?.output === "string"
            ? result.output
            : "";
    if (resultText) parts.push(resultText);

    const questionContext = parts.join(" ");
    if (!QUESTION_UNLOCK_CONTEXT_RE.test(questionContext)) {
      return { unlocked: false };
    }

    const answers = [];
    if (Array.isArray(result?.metadata?.answers)) {
      for (const entry of result.metadata.answers) {
        if (Array.isArray(entry)) {
          for (const a of entry) if (typeof a === "string") answers.push(a.trim());
        } else if (typeof entry === "string") {
          answers.push(entry.trim());
        }
      }
    }
    if (answers.length === 0 && resultText) {
      for (const match of resultText.matchAll(/="([^"]+)"/g)) {
        if (match[1]) answers.push(match[1].trim());
      }
    }

    if (answers.some((ans) => QUESTION_UNLOCK_ANSWER_RE.test(ans))) {
      setMode(sessionID, null);
      return { unlocked: true, previousMode };
    }
    return { unlocked: false };
  }

  function evaluateLockedTool(mode, tool, input) {
    if (mode !== "plan" && mode !== "debug") return { deny: false };
    if (!LOCKED_WRITE_TOOLS.has(tool)) return { deny: false };

    if (mode === "debug") {
      return {
        deny: true,
        message:
          '[debug-guard] Session is in /debug read-only mode. Run /go or reply "fix it" to allow edits.',
      };
    }

    const targetPath = input && typeof input === "object" ? input.filePath ?? input.path : "";
    if (isInsideDir(targetPath, planDir)) {
      return { deny: false };
    }
    return {
      deny: true,
      message:
        '[debug-guard] Session is in /plan read-only mode (only ~/.opencode/plan/* writable). Run /go or reply "proceed" to execute.',
    };
  }

  return {
    setMode,
    getMode,
    onUserPrompt,
    onQuestionResult,
    evaluateLockedTool,
  };
}

const DEFAULT_SHELL_CHECKIN_MS = 300_000;

/**
 * Resolve background-shell check-in interval in ms (`0` disables; defaults to 5 min).
 */
export function resolveShellCheckinMs(options = {}, env = process.env) {
  const secOpt = options?.shellCheckinSeconds;
  if (secOpt !== undefined && secOpt !== null && secOpt !== "") {
    const n = Number(secOpt);
    if (Number.isFinite(n) && n >= 0) return Math.round(n * 1000);
  }
  const minOpt = options?.shellCheckinMinutes;
  if (minOpt !== undefined && minOpt !== null && minOpt !== "") {
    const n = Number(minOpt);
    if (Number.isFinite(n) && n >= 0) return Math.round(n * 60_000);
  }
  const envSec = env?.OPENCODE_DEBUG_GUARD_SHELL_CHECKIN_SEC;
  if (typeof envSec === "string" && envSec.trim() !== "") {
    const n = Number(envSec);
    if (Number.isFinite(n) && n >= 0) return Math.round(n * 1000);
  }
  return DEFAULT_SHELL_CHECKIN_MS;
}

/**
 * Schedule a one-shot non-destructive check-in when a session stays idle on a background shell.
 */
export function createShellWatchdog({
  checkinMs = DEFAULT_SHELL_CHECKIN_MS,
  onCheckin = null,
  setTimer = setTimeout,
  clearTimer = clearTimeout,
} = {}) {
  const pendingBySession = new Map();
  const checkedShellIDs = new Set();
  const shellOutPaths = new Map();

  function rememberBounded(collection, key, val) {
    if (collection instanceof Set) {
      collection.add(key);
      if (collection.size > 200) collection.delete(collection.values().next().value);
    } else {
      collection.set(key, val);
      if (collection.size > 200) collection.delete(collection.keys().next().value);
    }
  }

  function recordToolAfter({ tool, status, text } = {}) {
    if (tool !== "shell" || status !== "completed" || typeof text !== "string" || !text) return;
    const idMatch = text.match(/\(shell ID:\s*([^)\s]+)\)/);
    if (!idMatch) return;
    const outMatch = text.match(/Output is streaming to:\s*(\S+)/);
    if (outMatch) {
      rememberBounded(shellOutPaths, idMatch[1], outMatch[1]);
    }
  }

  function cancelSession(sessionID) {
    if (!sessionID) return;
    const entry = pendingBySession.get(sessionID);
    if (!entry) return;
    clearTimer(entry.timer);
    pendingBySession.delete(sessionID);
  }

  function cancelShell(shellID) {
    if (!shellID) return;
    for (const [sid, entry] of pendingBySession.entries()) {
      if (entry.shellID === shellID) {
        clearTimer(entry.timer);
        pendingBySession.delete(sid);
      }
    }
  }

  function onIdle({ sessionID, background } = {}) {
    if (!sessionID || checkinMs <= 0 || !Array.isArray(background)) {
      cancelSession(sessionID);
      return;
    }
    const ownedShells = background.filter(
      (b) => b && b.kind === "shell" && b.sessionID === sessionID && b.shellID && !checkedShellIDs.has(b.shellID),
    );
    if (ownedShells.length === 0) {
      cancelSession(sessionID);
      return;
    }
    const target = ownedShells[0];
    const existing = pendingBySession.get(sessionID);
    if (existing && existing.shellID === target.shellID) return;

    cancelSession(sessionID);
    const timer = setTimer(() => {
      pendingBySession.delete(sessionID);
      rememberBounded(checkedShellIDs, target.shellID);
      const elapsedSec = Math.max(1, Math.round(checkinMs / 1000));
      const outPath = shellOutPaths.get(target.shellID) ?? null;
      const shortCmd = String(target.command ?? "").trim().replace(/\s+/g, " ").slice(0, 120);
      const durLabel = elapsedSec >= 60 && elapsedSec % 60 === 0 ? `${elapsedSec / 60}m` : `${elapsedSec}s`;
      const outHint = outPath ? ` (${outPath})` : "";
      const text =
        `[debug-guard] Background shell ${target.shellID} has been running for ${durLabel} without exiting` +
        (shortCmd ? ` (${shortCmd})` : "") +
        `. Check the tail of its output${outHint} once right now: if it is hung, looping, or misconfigured (e.g. missing explicit limits/timeout), kill it and fix the command; if it is an intentional long run making steady progress, briefly report progress and keep waiting.`;
      Promise.resolve(
        onCheckin?.({ sessionID, shellID: target.shellID, command: shortCmd, outPath, elapsedSec, text }),
      ).catch(() => {});
    }, checkinMs);
    if (timer && typeof timer.unref === "function") timer.unref();
    pendingBySession.set(sessionID, { shellID: target.shellID, command: target.command, timer });
  }

  function dispose() {
    for (const entry of pendingBySession.values()) {
      clearTimer(entry.timer);
    }
    pendingBySession.clear();
    checkedShellIDs.clear();
    shellOutPaths.clear();
  }

  return {
    recordToolAfter,
    onIdle,
    cancelSession,
    cancelShell,
    dispose,
  };
}
