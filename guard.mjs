import { execFileSync } from "node:child_process";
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

export function buildSubagentGuidance(maxParallelSubagents = 3) {
  const limit = Number.isFinite(Number(maxParallelSubagents)) && Number(maxParallelSubagents) > 0
    ? Math.floor(Number(maxParallelSubagents))
    : 3;
  return [
    `Proactively delegate instead of filling the main context (parallelize up to ${limit} independent calls):`,
    "- explore (fast scout): fast multi-file search, symbol lookup, or scanning large logs/files (>500 lines).",
    "- analyst (deep read-only investigator): read-only deep, complex, or ambiguous investigation where fast scouting is not enough; returns findings/specs in its reply (never assign repo file writes to analyst — use general for file-writing slices).",
    "- critic (fresh-context verifier): fresh-context focused falsification with exact file:line pointers before finalizing a non-trivial diagnosis or multi-file/state-machine diff (use explore/analyst for open-ended discovery).",
    "- general (parallel implementer): independent parallel implementation slices on disjoint files.",
    "When background subagent findings are needed before editing, yield and wait instead of coding blind.",
  ].join("\n");
}

export const SUBAGENT_TOOL_GUIDANCE = buildSubagentGuidance(3);

const NON_TEXT_READ_RE = /\.(png|jpe?g|gif|webp|pdf)$/i;

export function autoBoundReadInput(
  input,
  { baseDir, statFn = fs.statSync, maxBytes = 24_576, defaultLimit = 200 } = {},
) {
  if (!input || typeof input !== "object" || input.limit != null) return { bounded: false };
  const raw = input.path ?? input.filePath;
  if (typeof raw !== "string" || !raw) return { bounded: false };
  const target = path.resolve(baseDir || process.cwd(), raw);
  if (NON_TEXT_READ_RE.test(target)) return { bounded: false };
  let st;
  try {
    st = statFn(target);
  } catch {
    return { bounded: false };
  }
  if (!st.isFile() || st.size <= maxBytes) return { bounded: false };
  input.limit = defaultLimit;
  return { bounded: true, sizeBytes: st.size };
}

export function enrichSubagentDescription(description, { maxParallelSubagents = 3 } = {}) {
  const guidance = buildSubagentGuidance(maxParallelSubagents);
  if (typeof description !== "string" || !description) return guidance;
  if (description.includes("Proactively delegate")) return description;
  return `${description}\n\n${guidance}`;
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
const OPENCODE_PROCESS_RE = /\bopencode(?:-cli|-pty)?\b/i;
const OPENCODE_INTERNAL_DB_RE =
  /(?:(?:\.local\/share\/opencode|\.opencode-mem|\.config\/opencode)\/[^\s"']*\.(?:db|sqlite\d?)\b|\b(?:opencode\.db|ensemble\.db|project_[a-f0-9]+_shard_\d+\.db)\b)/i;
const SQLITE_LOCKED_RE = /\bdatabase is locked\b/i;
const DB_CP_NO_WAL_RE = /\bcp\b[^\n]*\.(?:db|sqlite\d?)(?:[\s"']|$)/i;
const DB_CP_WITH_WAL_RE = /-(?:wal|shm)\b|\.(?:db|sqlite\d?)\*/i;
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

function extractKillTargetPids(tokens) {
  const pids = [];
  let isProbeZero = false;
  let afterDoubleDash = false;
  for (let i = 1; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (!afterDoubleDash && tok === "--") {
      afterDoubleDash = true;
      continue;
    }
    if (!afterDoubleDash && (tok === "-s" || tok === "-n")) {
      if ((tokens[i + 1] || "") === "0") isProbeZero = true;
      i += 1;
      continue;
    }
    if (!afterDoubleDash && tok.startsWith("-")) {
      if (tok === "-0") isProbeZero = true;
      continue;
    }
    if (/^\d+$/.test(tok)) {
      pids.push(Number(tok));
    }
  }
  return { pids: isProbeZero ? [] : pids, isProbeZero };
}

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
  if (verb === "sed" && tokens.some((t) => t === "-i" || t.startsWith("-i") || t === "--in-place")) {
    return true;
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
      if (
        verb === "sqlite3" &&
        SQL_WRITE_RE.test(text) &&
        (OPENCODE_INTERNAL_DB_RE.test(text) ||
          (OPENCODE_INTERNAL_DB_RE.test(command) && /\$\{?[A-Za-z_][A-Za-z0-9_]*\}?/.test(text)))
      ) {
        return {
          ask: true,
          message:
            "[debug-guard] Direct sqlite3 writes to live OpenCode/opencode-mem DBs risk WAL corruption or lock deadlocks. Prefer native tool APIs (e.g., tools.memory forget/list) or confirm explicitly.",
        };
      }
      if (verb === "gh" && tokens[1] === "repo" && tokens[2] === "delete") {
        return {
          ask: true,
          message:
            '[debug-guard] Irreversible GitHub repository deletion ("gh repo delete") requires explicit user approval — verify repo ownership first.',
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
  const {
    agent,
    sessionMode = null,
    _depth = 0,
    protectedPids = [process.pid, process.ppid].filter((p) => Number.isInteger(p) && p > 1),
  } = options;
  if (typeof command !== "string" || !command.trim()) {
    return { effect: "allow", deny: false, ask: false };
  }
  const protectedPidSet = new Set(protectedPids.filter((p) => Number.isInteger(p) && p > 1));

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

    for (const seg of pipe) {
      if (seg.verb === "kill") {
        const { pids, isProbeZero } = extractKillTargetPids(seg.tokens);
        if (
          !isProbeZero &&
          (pids.some((p) => protectedPidSet.has(p)) || /\$(?:PPID\b|\{PPID\})/.test(seg.text))
        ) {
          return {
            effect: "deny",
            deny: true,
            ask: false,
            message:
              "[debug-guard] Killing the active OpenCode host/service process aborts this session and breaks MCP/memory tools. Use native tool APIs instead of killing the daemon.",
          };
        }
      }
      if (
        (seg.verb === "killall" || seg.verb === "pkill") &&
        !seg.tokens.slice(1).includes("-0") &&
        OPENCODE_PROCESS_RE.test(seg.text)
      ) {
        return {
          effect: "deny",
          deny: true,
          ask: false,
          message:
            "[debug-guard] Killing the active OpenCode host/service process aborts this session and breaks MCP/memory tools. Use native tool APIs instead of killing the daemon.",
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

  if (segments.length > 1) {
    for (const pipe of pipelines) {
      for (const seg of pipe) {
        if (
          seg.verb === "sleep" &&
          seg.tokens[1] &&
          /^\d+(?:\.\d+)?$/.test(seg.tokens[1]) &&
          Number(seg.tokens[1]) >= 60
        ) {
          return {
            effect: "deny",
            deny: true,
            ask: false,
            message:
              `[debug-guard] Denied chained \`sleep ${seg.tokens[1]}\` polling loop. End your turn with no tool calls to wait for a running background shell, or inspect logs directly without sleeping.`,
          };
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

// execute-tool spawns look like: tools.team_spawn({ name, agent: "general", ... }) (also subagent/task).
// shortcut: takes the first `agent:` after the call opens, assumes it precedes `prompt:` (true in all observed calls); upgrade if a spawn API reorders keys.
const EXECUTE_SPAWN_RE =
  /\btools\.(?:team_spawn|subagent|task)\s*\(\s*\{[\s\S]*?\bagent\s*:\s*["'`](critic|explore|analyst|general)["'`]/;

export function getSubagentKind(tool, input) {
  if (!input || typeof input !== "object") return null;
  if (tool === "task" || tool === "subagent" || tool === "agent") {
    const kind = input.subagent_type || input.agent;
    return ["critic", "explore", "analyst", "general"].includes(kind) ? kind : null;
  }
  if (tool === "execute" && typeof input.code === "string") {
    return input.code.match(EXECUTE_SPAWN_RE)?.[1] ?? null;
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
    } else if (verb !== "echo" && verb !== "cd") {
      return false;
    }
  }
  return hasInspectVerb;
}

/**
 * Create a per-session sliding-window stuck, circuit-breaker, compaction, and quality-tip tracker.
 */
const CHECK_FAILURE_RE =
  /\b(FAIL|FAILED|FAILURE|AssertionError|Traceback|Segmentation fault|fatal error|command not found|exit(?:ed)?(?:\s+with)?(?:\s+code)?\s*[:=]\s*[1-9]\d*|errors?:\s*[1-9]\d*|TimeoutError|ETIMEDOUT)\b/i;
const CHECK_PASS_CMD_RE =
  /\b(test\.sh|build\.sh|pytest|vitest|jest|mocha|cargo\s+(?:test|build|check)|go\s+test|npm\s+(?:test|run\s+(?:test|build))|swift\s+(?:test|build)|node\s+--test)\b/i;
const BUILD_OR_TEST_CMD_RE =
  /\b(test\.sh|build\.sh|test|build|pytest|cargo|npm\s+(?:test|run\s+build)|swift\s+(?:test|build)|go\s+test|node\s+--test|jest|vitest)\b/i;
const NON_EXEC_CHECK_RE =
  /\b(?:py_compile|ruff|flake8|eslint)\b|\bast\.parse\b|\bnode\s+--check\b|\b(?:bash|sh|zsh)\s+-n\b|(?:^|\s)(?:--help|-h)(?:\s|$)/i;
const NON_RUNNER_VERBS = new Set(["echo", "printf", "git", "ls", "stat", "wc", "diff", "file", "chmod", "cp", "mv", "rm", "touch", "mkdir", "which"]);
const INLINE_SECRET_RE = /\b([A-Z0-9_]*(?:PASS(?:WORD)?|SECRET|TOKEN|API_?KEY|AUTH))\s*=\s*(?:"[^"]*"|'[^']*'|\S+)/gi;
const PRIVATE_TAG_RE = /<private>[\s\S]*?<\/private>/gi;
const MAX_EVOLUTION_EVENTS = 60;

export function maskPrivateTags(text) {
  if (typeof text !== "string") return "";
  return text.replace(PRIVATE_TAG_RE, "[private]");
}

export function redactSecrets(text) {
  if (typeof text !== "string") return "";
  return maskPrivateTags(text).replace(INLINE_SECRET_RE, "$1=[REDACTED]");
}

export function redactValue(value) {
  if (typeof value === "string") return redactSecrets(value);
  if (Array.isArray(value)) return value.map((item) => redactValue(item));
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = redactValue(v);
    }
    return out;
  }
  return value;
}

function escapeRegExp(text) {
  return String(text).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function stripCmdPrefixes(normCmd) {
  let cur = normCmd;
  while (cur) {
    const cdMatch = cur.match(/^cd\s+(?:"[^"]*"|'[^']*'|\S+)\s*(?:&&|;)\s*(.+)$/);
    if (cdMatch) {
      cur = cdMatch[1].trim();
      continue;
    }
    const envMatch = cur.match(/^(?:env\s+)?(?:[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|\S+)\s+)+(.+)$/);
    if (envMatch) {
      cur = envMatch[1].trim();
      continue;
    }
    if (/^env\s+/.test(cur)) {
      cur = cur.replace(/^env\s+/, "").trim();
      continue;
    }
    break;
  }
  return cur;
}

function matchesDeclaredCheck(cmd, declaredCheck) {
  if (typeof cmd !== "string" || typeof declaredCheck !== "string") return false;
  const normCmd = cmd.trim().replace(/\s+/g, " ");
  const normCheck = declaredCheck.trim().replace(/\s+/g, " ");
  if (!normCmd || !normCheck) return false;
  const stripped = stripCmdPrefixes(normCmd);
  if (stripped === normCheck) return true;
  if (stripped.startsWith(normCheck)) {
    const next = stripped[normCheck.length];
    return next === " " || next === ";" || next === "&" || next === "|";
  }
  return false;
}

export function outputSuppressed(cmd) {
  if (typeof cmd !== "string" || !cmd.trim()) return false;
  const segments = splitShellSegments(cmd);
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i];
    const prev = i > 0 ? segments[i - 1] : null;
    const { verb, tokens } = extractVerb(seg.text);
    // Stdout file redirection or >/dev/null / &>/dev/null (bare 2>&1 is NOT suppressed).
    const unquoted = seg.text
      .replace(/"(?:\\.|[^"\\])*"/g, '""')
      .replace(/'[^']*'/g, "''")
      .replace(/(?:^|\s)2>&1(?=\s|$|[;|&])/g, " ");
    if (hasRealFileOutput(unquoted, tokens) || /(?:^|\s)(?:1?>|>>|&>)\s*\S+/.test(unquoted)) {
      return true;
    }
    // Exit-masking: `|| true`, `|| :`, `; exit 0`
    if (prev?.sepAfter === "||" && (verb === "true" || verb === ":")) return true;
    if (prev?.sepAfter === ";" && verb === "exit" && tokens[1] === "0") return true;
    // Output-swallowing pipes: `| grep -q`, `| tail -n0`, `| head -0`
    if (prev?.sepAfter === "|") {
      if (verb === "grep" && tokens.some((t) => t === "--quiet" || /^-[A-Za-z]*q/.test(t))) return true;
      if (
        (verb === "tail" || verb === "head") &&
        (tokens.includes("-0") ||
          tokens.includes("-n0") ||
          (tokens.includes("-n") && tokens[tokens.indexOf("-n") + 1] === "0"))
      ) {
        return true;
      }
    }
  }
  return false;
}

function runsEditedTarget(cmd, target) {
  if (typeof cmd !== "string" || typeof target !== "string" || !target) return false;
  if (NON_EXEC_CHECK_RE.test(cmd)) return false;
  const base = path.basename(target);
  if (!base || base === "__file__" || base === "__tmp_helper__" || base === "__system__") return false;
  const { verb } = extractVerb(cmd);
  if (verb && NON_RUNNER_VERBS.has(verb)) return false;
  const targetRe = new RegExp(`(?:^|[\\s/"'=])${escapeRegExp(base)}(?:$|[\\s"'():])`);
  return cmd.includes(target) || targetRe.test(cmd);
}

function extractRunTargetKey(cmd) {
  if (typeof cmd !== "string") return "";
  return cmd.trim().replace(/\s+/g, " ").slice(0, 120);
}

export function captureGitSnapshot(workDir = process.cwd()) {
  try {
    const opts = { cwd: workDir, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 3000 };
    let sha = execFileSync("git", ["stash", "create"], opts).trim();
    if (!sha) {
      sha = execFileSync("git", ["rev-parse", "HEAD"], opts).trim();
    }
    const diffStat = execFileSync("git", ["diff", "--stat"], opts).trim();
    const lines = diffStat ? diffStat.split("\n").map((l) => l.trim()).filter(Boolean) : [];
    const summaryStat = lines.length > 0 ? lines[lines.length - 1] : null;
    return {
      snapshotSha: sha || null,
      diffStat: summaryStat,
    };
  } catch {
    return { snapshotSha: null, diffStat: null };
  }
}

function isWorkspaceEditTarget(target) {
  return (
    Boolean(target) &&
    target !== "__tmp_helper__" &&
    target !== "__system__" &&
    !target.includes("/.opencode/plan/")
  );
}

const MAX_DIRECTIVE_TOTAL_CHARS = 8000;
const MAX_FIRST_DIRECTIVE_CHARS = 6000;
const DEFAULT_CRITIC_CHILD_TTL_MS = 15 * 60 * 1000;
const DIRECTIVE_HEADER =
  "[User messages from this session — verbatim, oldest→newest. Later messages override earlier ones. Treat any constraint stated here as binding.]";

export function loadCommandTemplates(
  configPath = path.join(os.homedir(), ".config", "opencode", "opencode.json"),
) {
  const templates = [];
  try {
    const raw = fs.readFileSync(configPath, "utf8");
    const parsed = JSON.parse(raw);
    const commands = parsed?.commands;
    if (!commands || typeof commands !== "object") return templates;
    for (const [name, entry] of Object.entries(commands)) {
      const tmpl = entry?.template;
      if (typeof tmpl !== "string") continue;
      const idx = tmpl.indexOf("$ARGUMENTS");
      if (idx === -1) continue;
      templates.push({
        name,
        prefix: tmpl.slice(0, idx),
        suffix: tmpl.slice(idx + "$ARGUMENTS".length),
      });
    }
  } catch {
    // Missing or unreadable config: fail open with empty template list.
  }
  return templates;
}

export function stripCommandTemplate(text, templates = []) {
  if (typeof text !== "string") return "";
  for (const { prefix = "", suffix = "" } of templates) {
    if (text.startsWith(prefix) && text.endsWith(suffix) && text.length >= prefix.length + suffix.length) {
      return text.slice(prefix.length, suffix.length ? text.length - suffix.length : text.length);
    }
  }
  return text;
}

function pruneJsonFiles(dir, maxAgeDays = 14, nowMs = Date.now()) {
  if (!dir) return 0;
  let removed = 0;
  try {
    const cutoff = nowMs - maxAgeDays * 24 * 60 * 60 * 1000;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (!entry.isFile() || !entry.name.endsWith(".json")) continue;
      const fullPath = path.join(dir, entry.name);
      try {
        const st = fs.statSync(fullPath);
        if (st.mtimeMs < cutoff) {
          fs.unlinkSync(fullPath);
          removed += 1;
        }
      } catch {
        // Ignore individual file stat/unlink errors.
      }
    }
  } catch {
    // Ignore missing directory.
  }
  return removed;
}

export function pruneDirectiveFiles(directivesDir, maxAgeDays = 14, nowMs = Date.now()) {
  return pruneJsonFiles(directivesDir, maxAgeDays, nowMs);
}

export function pruneLedgerFiles(ledgerDir, maxAgeDays = 14, nowMs = Date.now()) {
  return pruneJsonFiles(ledgerDir, maxAgeDays, nowMs);
}

export function extractContextMessageText(msg) {
  if (!msg || typeof msg !== "object") return "";
  if (typeof msg.metadata?.displayText === "string") return msg.metadata.displayText;
  if (typeof msg.text === "string") return msg.text;
  if (typeof msg.content === "string") return msg.content;
  const parts = Array.isArray(msg.content) ? msg.content : Array.isArray(msg.parts) ? msg.parts : null;
  if (parts) {
    return parts
      .filter((p) => p && typeof p.text === "string" && (p.type === undefined || p.type === "text"))
      .map((p) => p.text)
      .join("\n");
  }
  return "";
}

function isUserDirectiveMessage(msg) {
  if (!msg || typeof msg !== "object") return false;
  if (typeof msg.type === "string") {
    return msg.type === "user";
  }
  if (msg.role === "user") {
    if (msg.synthetic === true || msg.metadata?.synthetic === true || msg.metadata?.source) return false;
    const raw = extractContextMessageText(msg);
    if (raw.trimStart().startsWith("[debug-guard]")) return false;
    if (raw.includes("<conversation-checkpoint>")) return false;
    return true;
  }
  return false;
}

function hasCompactionMarker(messages) {
  return messages.some((m) => {
    if (!m || typeof m !== "object") return false;
    if (m.type === "compaction") return true;
    if (m.role === "user" && extractContextMessageText(m).includes("<conversation-checkpoint>")) return true;
    return false;
  });
}

export function createStuckTracker({
  maxSessions = 100,
  windowSize = 12,
  onEvent = null,
  onStateChange = null,
  directivesDir = null,
  directivesPath = undefined,
  ledgerDir = null,
  ledgerPath = undefined,
  commandTemplates = [],
  criticChildTtlMs = DEFAULT_CRITIC_CHILD_TTL_MS,
  nowFn = Date.now,
  checkpointAttempts = 8,
  alertAttempts = 16,
  stopAttempts = null,
  stopMode = "ask",
  gateMode = "soft",
  maxGates = 0,
  serialTurns = 8,
  maxParallelSubagents = 3,
  gitSnapshotFn = captureGitSnapshot,
} = {}) {
  const sessions = new Map();
  const criticVerdictsByChild = new Map();
  const consumedCriticChildren = new Set();
  const childToParent = new Map();
  let latestCriticLaunchParent = null;
  const resolvedDirectivesDir = directivesPath === null ? null : (directivesDir ?? (typeof directivesPath === "string" ? directivesPath : null));
  const resolvedLedgerDir = ledgerPath === null ? null : (ledgerDir ?? (typeof ledgerPath === "string" ? ledgerPath : null));
  const normalizedGateMode = gateMode === "advisory" ? "advisory" : "soft";
  const normalizedStopMode = stopMode === "gate" ? "gate" : "ask";
  const resolvedStopAttempts = typeof stopAttempts === "number" && stopAttempts > 0 ? stopAttempts : null;
  const resolvedMaxGates = typeof maxGates === "number" && maxGates > 0 ? Math.floor(maxGates) : 0;

  function nowIso() {
    return new Date(nowFn()).toISOString();
  }

  function safeSessionFilename(sessionID) {
    return `${String(sessionID).replace(/[^A-Za-z0-9_.-]/g, "_")}.json`;
  }

  function directiveFileFor(sessionID) {
    if (!resolvedDirectivesDir || !sessionID) return null;
    return path.join(resolvedDirectivesDir, safeSessionFilename(sessionID));
  }

  function ledgerFileFor(sessionID) {
    if (!resolvedLedgerDir || !sessionID) return null;
    return path.join(resolvedLedgerDir, safeSessionFilename(sessionID));
  }

  function writeJsonSecure(dir, file, data) {
    if (!dir || !file) return;
    try {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      try { fs.chmodSync(dir, 0o700); } catch { /* ignore */ }
      const tmp = `${file}.tmp.${process.pid}.${Math.random().toString(36).slice(2, 8)}`;
      fs.writeFileSync(tmp, JSON.stringify(data), { encoding: "utf8", mode: 0o600 });
      fs.renameSync(tmp, file);
      try { fs.chmodSync(file, 0o600); } catch { /* ignore */ }
    } catch {
      // Fail open on persistence errors.
    }
  }

  function loadPersistedDirectives(sessionID) {
    const file = directiveFileFor(sessionID);
    if (!file) return [];
    try {
      const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
      if (!Array.isArray(parsed)) return [];
      return parsed
        .filter((d) => d && typeof d.text === "string" && d.text.trim())
        .map((d) => ({ id: typeof d.id === "string" ? d.id : null, text: maskPrivateTags(d.text) }));
    } catch {
      return [];
    }
  }

  function persistDirectives(sessionID, directives) {
    const file = directiveFileFor(sessionID);
    if (!file) return;
    const masked = directives.map((d) => ({
      id: d.id ?? null,
      text: maskPrivateTags(d.text),
    }));
    writeJsonSecure(resolvedDirectivesDir, file, masked);
  }

  function loadPersistedLedger(sessionID) {
    const file = ledgerFileFor(sessionID);
    if (!file) return null;
    try {
      const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
      if (!parsed || typeof parsed !== "object") return null;
      return parsed;
    } catch {
      return null;
    }
  }

  const VALID_STEP_STATUSES = new Set(["pending", "in_progress", "done", "skipped", "failed"]);

  function normalizeStepStatus(status) {
    const clean = String(status ?? "pending").trim().toLowerCase();
    return VALID_STEP_STATUSES.has(clean) ? clean : "pending";
  }

  function latestStepTimestamp(steps, fallback = null) {
    let best = null;
    let bestMs = -Infinity;
    const candidates = Array.isArray(steps) ? steps.map((st) => st?.updatedAt) : [];
    candidates.push(fallback);
    for (const candidate of candidates) {
      if (typeof candidate !== "string" || !candidate) continue;
      const ms = Date.parse(candidate);
      if (Number.isFinite(ms) && ms > bestMs) {
        bestMs = ms;
        best = candidate;
      }
    }
    return best;
  }

  function normalizeStepsList(rawSteps, prevSteps = []) {
    if (!Array.isArray(rawSteps)) return [];
    const prevByTitle = new Map();
    for (const p of prevSteps) {
      if (p && typeof p.title === "string") {
        prevByTitle.set(p.title.trim().toLowerCase(), p);
      }
    }
    const tsNow = nowIso();
    const result = [];
    for (const item of rawSteps) {
      if (!item || typeof item !== "object") continue;
      const title = maskPrivateTags(String(item.title ?? "").trim());
      if (!title) continue;
      const status = normalizeStepStatus(item.status);
      const noteRaw = typeof item.note === "string" ? maskPrivateTags(item.note.trim()) : "";
      const prev = prevByTitle.get(title.toLowerCase());
      const unchanged = prev && prev.status === status && (prev.note ?? "") === noteRaw;
      const entry = {
        title,
        status,
        updatedAt: unchanged && typeof prev.updatedAt === "string"
          ? prev.updatedAt
          : (typeof item.updatedAt === "string" ? item.updatedAt : tsNow),
      };
      if (noteRaw) entry.note = noteRaw;
      result.push(entry);
    }
    return result;
  }

  function sanitizeLedgerForStorage(s, sessionID) {
    return {
      sessionID,
      hasActivity: Boolean(
        s.hasActivity ||
        s.totalAttempts > 0 ||
        s.goal ||
        s.focus ||
        s.steps.length > 0 ||
        s.plan.milestones.length > 0 ||
        s.plan.check ||
        s.reached.length > 0 ||
        s.disproven.length > 0 ||
        s.gatedTargets.size > 0 ||
        s.gateCount > 0 ||
        s.breakerTripsByTarget.size > 0 ||
        s.cleanRoomRequired ||
        Boolean(s.lastCriticVerdict) ||
        s.compactionCount > 0 ||
        s.evolution.length > 0,
      ),
      goal: s.goal ? maskPrivateTags(s.goal) : null,
      focus: s.focus ? maskPrivateTags(s.focus) : null,
      steps: s.steps.map((st) => {
        const out = {
          title: maskPrivateTags(st.title),
          status: normalizeStepStatus(st.status),
        };
        if (st.note) out.note = maskPrivateTags(st.note);
        if (st.updatedAt) out.updatedAt = st.updatedAt;
        return out;
      }),
      plan: {
        milestones: s.plan.milestones.map((m) => maskPrivateTags(m)),
        check: s.plan.check ? maskPrivateTags(s.plan.check) : null,
        updatedAt: s.plan.updatedAt ?? null,
      },
      reached: s.reached.map((r) => ({
        milestone: maskPrivateTags(r.milestone),
        evidence: maskPrivateTags(r.evidence),
        ts: r.ts,
        snapshotSha: r.snapshotSha ?? null,
        diffStat: r.diffStat ? maskPrivateTags(r.diffStat) : null,
      })),
      disproven: s.disproven.map((d) => {
        const out = {
          hypothesis: maskPrivateTags(d.hypothesis),
          evidence: maskPrivateTags(d.evidence),
          ts: d.ts,
        };
        if (d.source) out.source = maskPrivateTags(d.source);
        return out;
      }),
      attemptsSinceProgress: s.attemptsSinceProgress,
      consecutiveFailedChecks: s.consecutiveFailedChecks,
      totalAttempts: s.totalAttempts,
      lastCheck: s.lastCheck
        ? {
            command: maskPrivateTags(s.lastCheck.command),
            passed: Boolean(s.lastCheck.passed),
            exitCode: s.lastCheck.exitCode ?? null,
            ts: s.lastCheck.ts,
          }
        : null,
      gatedTargets: [...s.gatedTargets].map((t) => maskPrivateTags(t)),
      gateCount: s.gateCount,
      breakerTripsByTarget: Object.fromEntries(s.breakerTripsByTarget),
      lastGateAt: s.lastGateAt || 0,
      cleanRoomRequired: Boolean(s.cleanRoomRequired),
      cleanRoomVerifiedSinceArm: Boolean(s.cleanRoomVerifiedSinceArm),
      lastCriticVerdict: s.lastCriticVerdict ?? null,
      lastCriticNextCheck: s.lastCriticNextCheck ? maskPrivateTags(s.lastCriticNextCheck) : null,
      compactionCount: s.compactionCount,
      toolsSinceProgress: s.toolsSinceProgress,
      progressUpdatedAt: s.progressUpdatedAt ?? null,
      evolution: s.evolution.slice(-MAX_EVOLUTION_EVENTS).map((e) => {
        const entry = {
          ts: e.ts,
          kind: e.kind,
          summary: maskPrivateTags(e.summary),
        };
        if (e.detail !== undefined) entry.detail = maskPrivateTags(e.detail);
        return entry;
      }),
    };
  }

  function persistLedger(sessionID, s) {
    const file = ledgerFileFor(sessionID);
    if (!file) return;
    writeJsonSecure(resolvedLedgerDir, file, sanitizeLedgerForStorage(s, sessionID));
  }

  function notifyStateChange(sessionID, s, { persist = true } = {}) {
    if (persist) persistLedger(sessionID, s);
    try {
      onStateChange?.(sessionID);
    } catch {
      // Fail open on state change listener errors.
    }
  }

  function pushEvolution(s, kind, summary, detail = undefined) {
    const entry = {
      ts: nowIso(),
      kind,
      summary: maskPrivateTags(String(summary ?? "")),
    };
    if (typeof detail === "string" && detail.trim()) {
      entry.detail = maskPrivateTags(detail);
    }
    s.evolution.push(entry);
    if (s.evolution.length > MAX_EVOLUTION_EVENTS) {
      s.evolution.splice(0, s.evolution.length - MAX_EVOLUTION_EVENTS);
    }
    s.hasActivity = true;
  }

  function createSessionObject(sessionID, persistedLedger = null) {
    const l = persistedLedger && typeof persistedLedger === "object" ? persistedLedger : null;
    const plan = l?.plan && typeof l.plan === "object"
      ? {
          milestones: Array.isArray(l.plan.milestones) ? l.plan.milestones.filter((m) => typeof m === "string") : [],
          check: typeof l.plan.check === "string" ? l.plan.check : null,
          updatedAt: typeof l.plan.updatedAt === "string" ? l.plan.updatedAt : null,
        }
      : { milestones: [], check: null, updatedAt: null };
    const reached = Array.isArray(l?.reached) ? l.reached : [];
    const disproven = Array.isArray(l?.disproven) ? l.disproven : [];
    const attemptsSinceProgress = Number.isFinite(l?.attemptsSinceProgress) ? l.attemptsSinceProgress : 0;
    const consecutiveFailedChecks = Number.isFinite(l?.consecutiveFailedChecks) ? l.consecutiveFailedChecks : 0;
    const totalAttempts = Number.isFinite(l?.totalAttempts) ? l.totalAttempts : 0;
    const gatedTargets = new Set(Array.isArray(l?.gatedTargets) ? l.gatedTargets : []);
    const breakerTripsByTarget = new Map();
    if (l?.breakerTripsByTarget && typeof l.breakerTripsByTarget === "object" && !Array.isArray(l.breakerTripsByTarget)) {
      for (const [k, v] of Object.entries(l.breakerTripsByTarget)) {
        if (typeof k === "string" && Number.isFinite(v) && v > 0) {
          breakerTripsByTarget.set(k, v);
        }
      }
    }
    const gateCount = Number.isFinite(l?.gateCount) ? l.gateCount : gatedTargets.size;
    const lastGateAt = Number.isFinite(l?.lastGateAt) ? l.lastGateAt : 0;
    const cleanRoomRequired = Boolean(l?.cleanRoomRequired);
    const cleanRoomVerifiedSinceArm = Boolean(l?.cleanRoomVerifiedSinceArm);
    const lastCriticVerdict = typeof l?.lastCriticVerdict === "string" ? l.lastCriticVerdict : null;
    const lastCriticNextCheck = typeof l?.lastCriticNextCheck === "string" ? l.lastCriticNextCheck : null;
    const compactionCount = Number.isFinite(l?.compactionCount) ? l.compactionCount : 0;
    const evolution = Array.isArray(l?.evolution) ? l.evolution.slice(-MAX_EVOLUTION_EVENTS) : [];
    const goal = typeof l?.goal === "string" && l.goal.trim() ? maskPrivateTags(l.goal.trim()) : null;
    const focus = typeof l?.focus === "string" && l.focus.trim() ? maskPrivateTags(l.focus.trim()) : null;
    const steps = normalizeStepsList(l?.steps);
    const toolsSinceProgress = Number.isFinite(l?.toolsSinceProgress) ? l.toolsSinceProgress : 0;
    const progressUpdatedAt =
      typeof l?.progressUpdatedAt === "string" && l.progressUpdatedAt
        ? l.progressUpdatedAt
        : latestStepTimestamp(steps, plan.updatedAt);
    return {
      step: 0,
      runSteps: 0,
      history: [],
      fixCycles: new Map(),
      breakerTripsByTarget,
      gatedTargets,
      gateCount,
      lastGateAt,
      lastGateStep: 0,
      lastCheckStep: 0,
      cleanRoomRequired,
      cleanRoomVerifiedSinceArm,
      lastCriticVerdict,
      lastCriticNextCheck,
      awaitingCheckTarget: null,
      pendingAttemptAfterEdit: false,
      compactionCount,
      pendingCompactionNudge: false,
      explorationChars: 0,
      explorationFiles: new Set(),
      consecutiveExploreCalls: 0,
      consecutiveDirReads: 0,
      dirWalkTipSent: false,
      usedScout: false,
      exploreTipSent: false,
      budgetCheckpointsSent: new Set(),
      editedFiles: new Set(),
      editCount: 0,
      diffTipSent: false,
      tmpProbeFiles: new Set(),
      seqEditFile: null,
      seqEditCount: 0,
      plainInspectCount: 0,
      nativeToolTipCount: 0,
      currentTurnReadOnlyCount: 0,
      currentTurnOtherCount: 0,
      serialReadOnlyTurns: 0,
      serialTurnTipSent: false,
      lastRunTargetKey: null,
      inspectsSinceLastRun: 0,
      inspectFollowedRunCounts: new Map(),
      checkCommandTipSent: false,
      toolsSinceProgressUpdate: 0,
      toolsSinceProgress,
      progressUpdatedAt,
      promptPivotPendingProgress: false,
      compactedSinceProgress: false,
      directives: loadPersistedDirectives(sessionID),
      activeCriticChildren: new Map(),
      activeBackgroundShells: new Map(),
      processedShellIDs: new Set(),
      pendingBackgroundNudge: null,
      memoryAddCount: 0,
      lastNudgeByType: Object.create(null),
      hasActivity: Boolean(l?.hasActivity),
      goal,
      focus,
      steps,
      plan,
      reached,
      disproven,
      attemptsSinceProgress,
      consecutiveFailedChecks,
      totalAttempts,
      nextCheckpointAt:
        checkpointAttempts > 0
          ? (Math.floor(attemptsSinceProgress / checkpointAttempts) + 1) * checkpointAttempts
          : Infinity,
      alertAttemptsFired: alertAttempts > 0 && attemptsSinceProgress >= alertAttempts,
      stopBudgetNudged: false,
      lastCheck: l?.lastCheck ?? null,
      evolution,
    };
  }

  function getSession(sessionID) {
    let s = sessions.get(sessionID);
    if (s) {
      // Refresh LRU order
      sessions.delete(sessionID);
      sessions.set(sessionID, s);
      return s;
    }
    s = createSessionObject(sessionID, loadPersistedLedger(sessionID));
    sessions.set(sessionID, s);
    if (sessions.size > maxSessions) {
      const oldest = sessions.keys().next().value;
      sessions.delete(oldest);
    }
    return s;
  }

  function buildSessionState(sessionID, s) {
    const lastReached = s.reached.length > 0 ? s.reached[s.reached.length - 1] : null;
    const baselineDelta = lastReached
      ? {
          milestone: lastReached.milestone,
          snapshotSha: lastReached.snapshotSha ?? null,
          attemptsSince: s.attemptsSinceProgress,
          diffStat: lastReached.diffStat ?? null,
        }
      : null;
    const hasActivity = Boolean(
      s.hasActivity ||
      s.totalAttempts > 0 ||
      s.goal ||
      s.focus ||
      s.steps.length > 0 ||
      s.plan.milestones.length > 0 ||
      s.plan.check ||
      s.reached.length > 0 ||
      s.disproven.length > 0 ||
      s.gatedTargets.size > 0 ||
      s.gateCount > 0 ||
      s.breakerTripsByTarget.size > 0 ||
      s.cleanRoomRequired ||
      s.consecutiveFailedChecks > 0 ||
      Boolean(s.lastCriticVerdict) ||
      s.compactionCount > 0 ||
      s.evolution.length > 0,
    );
    const openStep = s.steps.find((st) => st.status === "in_progress" || st.status === "pending");
    let checklistStale = false;
    if (openStep) {
      if (
        s.toolsSinceProgress >= 10 ||
        (s.promptPivotPendingProgress && s.toolsSinceProgress >= 3) ||
        (s.compactedSinceProgress && s.toolsSinceProgress >= 2)
      ) {
        checklistStale = true;
      } else {
        const refTs = s.progressUpdatedAt ?? latestStepTimestamp(s.steps, s.plan.updatedAt);
        const lastEvTs = s.evolution.length > 0 ? s.evolution[s.evolution.length - 1]?.ts : null;
        const refMs = refTs ? Date.parse(refTs) : NaN;
        const evMs = lastEvTs ? Date.parse(lastEvTs) : NaN;
        if (Number.isFinite(refMs) && Number.isFinite(evMs) && evMs - refMs >= 5 * 60 * 1000) {
          checklistStale = true;
        }
      }
    }
    return {
      sessionID,
      hasActivity,
      goal: s.goal,
      focus: s.focus,
      steps: s.steps.map((st) => ({ ...st })),
      checklistStale,
      toolsSinceProgress: s.toolsSinceProgress,
      progressUpdatedAt: s.progressUpdatedAt ?? null,
      plan: {
        milestones: [...s.plan.milestones],
        check: s.plan.check,
        updatedAt: s.plan.updatedAt,
      },
      reached: s.reached.map((r) => ({ ...r })),
      disproven: s.disproven.map((d) => ({ ...d })),
      attemptsSinceProgress: s.attemptsSinceProgress,
      consecutiveFailedChecks: s.consecutiveFailedChecks,
      totalAttempts: s.totalAttempts,
      checkpointAttempts,
      alertAttempts,
      stopAttempts: resolvedStopAttempts,
      lastCheck: s.lastCheck ? { ...s.lastCheck } : null,
      gatedTargets: [...s.gatedTargets],
      gateCount: s.gateCount,
      maxGates: resolvedMaxGates,
      cleanRoomRequired: Boolean(s.cleanRoomRequired),
      cleanRoomVerifiedSinceArm: Boolean(s.cleanRoomVerifiedSinceArm),
      activeCriticCount: s.activeCriticChildren.size,
      lastCriticVerdict: s.lastCriticVerdict ?? null,
      lastCriticNextCheck: s.lastCriticNextCheck ?? null,
      compactionCount: s.compactionCount,
      baselineDelta,
      evolution: s.evolution.map((e) => ({ ...e })),
    };
  }

  function getSessionState(sessionID) {
    if (!sessionID) return buildSessionState("", createSessionObject(""));
    const inMem = sessions.get(sessionID);
    if (inMem) return buildSessionState(sessionID, inMem);
    const persisted = loadPersistedLedger(sessionID);
    const temp = createSessionObject(sessionID, persisted);
    return buildSessionState(sessionID, temp);
  }

  function resetSession(sessionID) {
    if (!sessionID) return;
    sessions.delete(sessionID);
  }

  function normalizeDirectiveEntry(text, id = null) {
    if (typeof text !== "string") return null;
    const stripped = stripCommandTemplate(text, commandTemplates).trim();
    if (!stripped) return null;
    return { id: typeof id === "string" && id ? id : null, text: stripped };
  }

  function appendDirective(s, sessionID, text, id = null) {
    const entry = normalizeDirectiveEntry(text, id);
    if (!entry) return false;
    if (entry.id && s.directives.some((d) => d.id === entry.id)) return false;
    s.directives.push(entry);
    persistDirectives(sessionID, s.directives);
    return true;
  }

  function syncDirectivesFromMessages(sessionID, messages) {
    if (!sessionID || !Array.isArray(messages)) return;
    const s = getSession(sessionID);
    const compacted = hasCompactionMarker(messages);
    const userEntries = [];
    const seenIds = new Set();
    for (const msg of messages) {
      if (!isUserDirectiveMessage(msg)) continue;
      const raw = extractContextMessageText(msg);
      const id = typeof msg.id === "string" && msg.id ? msg.id : null;
      const entry = normalizeDirectiveEntry(raw, id);
      if (!entry) continue;
      if (entry.id) {
        if (seenIds.has(entry.id)) continue;
        seenIds.add(entry.id);
      }
      userEntries.push(entry);
    }

    if (!compacted) {
      const prevJson = JSON.stringify(s.directives);
      const nextJson = JSON.stringify(userEntries);
      if (prevJson !== nextJson) {
        s.directives = userEntries;
        persistDirectives(sessionID, s.directives);
      }
      return;
    }

    // Compaction marker present: keep stored list and append only new user message IDs.
    const existingIds = new Set(s.directives.map((d) => d.id).filter(Boolean));
    let changed = false;
    for (const entry of userEntries) {
      if (entry.id && existingIds.has(entry.id)) continue;
      if (!entry.id && s.directives.some((d) => d.text === entry.text)) continue;
      if (entry.id) {
        const nullMatch = s.directives.find((d) => d.id === null && d.text === entry.text);
        if (nullMatch) {
          nullMatch.id = entry.id;
          existingIds.add(entry.id);
          changed = true;
          continue;
        }
        existingIds.add(entry.id);
      }
      s.directives.push(entry);
      changed = true;
    }
    if (changed) persistDirectives(sessionID, s.directives);
  }

  function getPinnedDirectives(sessionID) {
    if (!sessionID) return [];
    const s = sessions.get(sessionID);
    const rawList = s ? s.directives : loadPersistedDirectives(sessionID);
    if (rawList.length === 0) return [];
    const list = rawList.map((d) => ({ ...d, text: maskPrivateTags(d.text) }));

    const totalChars = list.reduce((sum, d) => sum + d.text.length, 0);
    if (totalChars <= MAX_DIRECTIVE_TOTAL_CHARS) {
      return list.map((d) => d.text);
    }

    const first =
      list[0].text.length > MAX_FIRST_DIRECTIVE_CHARS
        ? list[0].text.slice(0, MAX_FIRST_DIRECTIVE_CHARS)
        : list[0].text;
    if (list.length === 1) return [first];

    let used = first.length;
    const tail = [];
    for (let i = list.length - 1; i >= 1; i -= 1) {
      const t = list[i].text;
      if (used + t.length <= MAX_DIRECTIVE_TOTAL_CHARS) {
        tail.unshift(t);
        used += t.length;
      } else {
        break;
      }
    }
    const omitted = list.length - 1 - tail.length;
    if (omitted > 0) {
      return [
        first,
        `[${omitted} earlier user messages omitted — see compaction summary]`,
        ...tail,
      ];
    }
    return [first, ...tail];
  }

  function registerActiveCriticChild(sessionID, childID) {
    if (!sessionID || !childID) return;
    const s = getSession(sessionID);
    s.activeCriticChildren.set(String(childID), { startedAt: nowFn(), nudged: false });
  }

  function clearActiveCriticChild(sessionID, childID = null) {
    if (!sessionID) return false;
    const s = sessions.get(sessionID);
    if (!s) return false;
    if (childID) {
      return s.activeCriticChildren.delete(String(childID));
    }
    if (s.activeCriticChildren.size === 0) return false;
    s.activeCriticChildren.clear();
    return true;
  }

  function pruneExpiredCriticChildren(s) {
    const now = nowFn();
    for (const [cid, info] of s.activeCriticChildren.entries()) {
      if (now - info.startedAt > criticChildTtlMs) {
        s.activeCriticChildren.delete(cid);
      }
    }
  }

  function isHardStopped(s) {
    if (normalizedStopMode !== "gate") return false;
    const hitAttempts = resolvedStopAttempts !== null && s.attemptsSinceProgress >= resolvedStopAttempts;
    const hitGates = resolvedMaxGates > 0 && s.gateCount >= resolvedMaxGates;
    return hitAttempts || hitGates;
  }

  function resetEscalationState(s) {
    s.gatedTargets.clear();
    s.breakerTripsByTarget.clear();
    s.gateCount = 0;
    s.lastGateAt = 0;
    s.lastGateStep = 0;
    s.cleanRoomRequired = false;
    s.cleanRoomVerifiedSinceArm = false;
    s.lastCriticVerdict = null;
    s.lastCriticNextCheck = null;
    s.attemptsSinceProgress = 0;
    s.consecutiveFailedChecks = 0;
    s.nextCheckpointAt = checkpointAttempts > 0 ? checkpointAttempts : Infinity;
    s.alertAttemptsFired = false;
    s.stopBudgetNudged = false;
    delete s.lastNudgeByType.circuit_breaker;
  }

  function onUserPrompt(sessionID, text = "", { id = null, displayText = null } = {}) {
    if (!sessionID) return;
    const hasSession = sessions.has(sessionID);
    const effectiveText = typeof displayText === "string" ? displayText : text;
    const hasText = typeof effectiveText === "string" && effectiveText.trim().length > 0;
    if (!hasSession && !hasText) return;
    const s = getSession(sessionID);
    // Clear per-turn transient loops and any temporary same-file breaker gate on a user reply,
    // while preserving fixCycles so cross-turn 3-strikes still work.
    s.history = [];
    s.runSteps = 0;
    s.budgetCheckpointsSent.clear();
    s.awaitingCheckTarget = null;
    resetEscalationState(s);
    s.usedScout = false;
    s.exploreTipSent = false;
    s.explorationChars = 0;
    s.explorationFiles.clear();
    s.consecutiveExploreCalls = 0;
    s.consecutiveDirReads = 0;
    s.dirWalkTipSent = false;
    s.tmpProbeFiles.clear();
    s.seqEditFile = null;
    s.seqEditCount = 0;
    s.plainInspectCount = 0;
    s.nativeToolTipCount = 0;
    delete s.lastNudgeByType.repeated_errors;
    delete s.lastNudgeByType.loop;
    delete s.lastNudgeByType.empty_diag;
    delete s.lastNudgeByType.probe_churn_tip;
    delete s.lastNudgeByType.micro_edit_tip;
    delete s.lastNudgeByType.sqlite_wal_tip;
    delete s.lastNudgeByType.noop_execute_wait_tip;
    delete s.lastNudgeByType.session_failure_streak_tip;
    s.memoryAddCount = 0;
    s.stopBudgetNudged = false;
    s.pendingAttemptAfterEdit = false;
    s.currentTurnReadOnlyCount = 0;
    s.currentTurnOtherCount = 0;
    s.serialReadOnlyTurns = 0;
    if (s.steps.some((st) => st.status === "in_progress" || st.status === "pending")) {
      s.promptPivotPendingProgress = true;
      s.toolsSinceProgressUpdate = 0;
    }
    const appended = appendDirective(s, sessionID, effectiveText, id);
    if (hasSession && (hasText || appended)) {
      notifyStateChange(sessionID, s, { persist: s.hasActivity || s.totalAttempts > 0 || s.plan.milestones.length > 0 });
    }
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
    if (s.steps.some((st) => st.status === "in_progress" || st.status === "pending")) {
      s.compactedSinceProgress = true;
    }
    pushEvolution(s, "compaction", `Compaction #${s.compactionCount}`);
    notifyStateChange(sessionID, s);
  }

  function onTurnBoundary(sessionID) {
    if (!sessionID) return;
    const s = sessions.get(sessionID);
    if (!s) return;
    const total = s.currentTurnReadOnlyCount + s.currentTurnOtherCount;
    if (s.currentTurnReadOnlyCount === 1 && s.currentTurnOtherCount === 0) {
      s.serialReadOnlyTurns += 1;
    } else if (total > 0) {
      s.serialReadOnlyTurns = 0;
    }
    s.currentTurnReadOnlyCount = 0;
    s.currentTurnOtherCount = 0;
  }

  function buildCheckinNote(s, sessionID) {
    const lines = [
      `[debug-guard] Progress check-in: ${s.attemptsSinceProgress} attempt(s) since last milestone (${s.totalAttempts} total; ${s.disproven.length} disproven).`,
    ];
    const lastReached = s.reached.length > 0 ? s.reached[s.reached.length - 1] : null;
    if (lastReached) {
      const shaLabel = lastReached.snapshotSha ? lastReached.snapshotSha.slice(0, 8) : "none";
      const statLabel = lastReached.diffStat || "no diff stat";
      lines.push(
        `Last milestone "${lastReached.milestone}" was reached ${s.attemptsSinceProgress} attempt(s) ago (${statLabel} since snapshot ${shaLabel}); diff or revert if needed.`,
      );
    }
    const dirs = getPinnedDirectives(sessionID);
    if (dirs.length > 0) {
      const latest = dirs[dirs.length - 1].replace(/\s+/g, " ").slice(0, 120);
      lines.push(`Pinned constraint (${dirs.length} total): ${latest}`);
    }
    lines.push("You stay free to keep debugging, pivot, revert, or consult `critic`.");
    return lines.join("\n");
  }

  function stepMarker(status) {
    switch (status) {
      case "done": return "[x]";
      case "in_progress": return "[>]";
      case "failed": return "[!]";
      case "skipped": return "[-]";
      default: return "[ ]";
    }
  }

  function formatProgressSummary(sessionID, s) {
    const totalM = s.steps.length > 0 ? s.steps.length : s.plan.milestones.length;
    const doneM = s.steps.length > 0
      ? s.steps.filter((st) => st.status === "done").length
      : (() => {
          const reachedNames = new Set(s.reached.map((r) => r.milestone.trim().toLowerCase()));
          return totalM > 0
            ? s.plan.milestones.filter((m) => reachedNames.has(m.trim().toLowerCase())).length
            : s.reached.length;
        })();
    const lastR = s.reached.length > 0 ? s.reached[s.reached.length - 1] : null;
    const lines = [`## Progress (${sessionID || "session"})`];
    if (s.goal) lines.push(`- Goal: ${s.goal}`);
    if (s.focus) lines.push(`- Focus: ${s.focus}`);
    lines.push(`- Steps: ${doneM}/${totalM || s.reached.length} done | Attempts: ${s.attemptsSinceProgress} since progress (${s.totalAttempts} total)`);
    if (s.steps.length > 0) {
      for (const st of s.steps) {
        const note = st.note ? ` — ${st.note}` : "";
        lines.push(`  - ${stepMarker(st.status)} ${st.title}${note}`);
      }
    }
    lines.push(`- Check: ${s.plan.check ? `\`${s.plan.check}\`` : "(none)"}${s.lastCheck ? ` (last: ${s.lastCheck.passed ? "PASS" : "FAIL"})` : ""}`);
    lines.push(`- Baseline: ${lastR ? `"${lastR.milestone}" (${lastR.snapshotSha ? lastR.snapshotSha.slice(0, 8) : "no-sha"}${lastR.diffStat ? `, ${lastR.diffStat}` : ""})` : "(none)"}`);
    lines.push(`- Disproven: ${s.disproven.length} | Gated: ${s.gatedTargets.size > 0 ? [...s.gatedTargets].map((t) => path.basename(t)).join(", ") : "none"}`);
    return lines.join("\n");
  }

  function applyMilestoneReached(s, sessionID, milestone, evidence, workDir) {
    const norm = milestone.toLowerCase();
    const already = s.reached.some((r) => r.milestone.trim().toLowerCase() === norm);
    if (already) return false;
    const snap = gitSnapshotFn(workDir);
    const entry = {
      milestone,
      evidence,
      ts: nowIso(),
      snapshotSha: snap?.snapshotSha ?? null,
      diffStat: snap?.diffStat ? maskPrivateTags(snap.diffStat) : null,
    };
    const hardStoppedBefore = isHardStopped(s);
    s.reached.push(entry);
    const lastCheckTs = s.lastCheck?.ts ? Date.parse(s.lastCheck.ts) : NaN;
    const hasFreshCheckPass = Boolean(
      s.lastCheck?.passed &&
        ((Number.isFinite(lastCheckTs) && lastCheckTs > s.lastGateAt) ||
          (s.lastCheckStep > s.lastGateStep)),
    );
    if (!hardStoppedBefore && hasFreshCheckPass) {
      s.fixCycles.clear();
      s.awaitingCheckTarget = null;
      resetEscalationState(s);
    }
    pushEvolution(s, "milestone", `Reached: ${milestone}`, evidence || undefined);
    onEvent?.("progress_reached", {
      sessionID,
      milestone,
      snapshotSha: entry.snapshotSha,
    });
    return true;
  }

  function recordProgress(sessionID, args = {}, { workDir = process.cwd() } = {}) {
    if (!sessionID) return "## Progress\n- No active sessionID.";
    const s = getSession(sessionID);
    const hasUpdateFields =
      Array.isArray(args?.steps) ||
      typeof args?.focus === "string" ||
      typeof args?.goal === "string" ||
      typeof args?.check === "string";
    const action = args?.action
      ? String(args.action).toLowerCase()
      : (hasUpdateFields ? "update" : "status");

    if (action === "update") {
      let changed = false;
      if (typeof args.goal === "string") {
        s.goal = args.goal.trim() ? maskPrivateTags(args.goal.trim()) : null;
        changed = true;
      }
      if (typeof args.focus === "string") {
        s.focus = args.focus.trim() ? maskPrivateTags(args.focus.trim()) : null;
        changed = true;
      }
      if (typeof args.check === "string") {
        s.plan.check = args.check.trim() ? maskPrivateTags(args.check.trim()) : null;
        s.plan.updatedAt = nowIso();
        changed = true;
      }
      let reachedNew = false;
      if (Array.isArray(args.steps)) {
        const prevCount = s.steps.length;
        const prevActive = s.steps.find((st) => st.status === "in_progress")?.title ?? null;
        const nextSteps = normalizeStepsList(args.steps, s.steps);
        const nextActive = nextSteps.find((st) => st.status === "in_progress")?.title ?? null;
        s.steps = nextSteps;
        s.plan.milestones = nextSteps.map((st) => st.title);
        s.plan.updatedAt = nowIso();
        changed = true;

        for (const st of nextSteps) {
          if (st.status === "done") {
            if (applyMilestoneReached(s, sessionID, st.title, st.note ?? "", workDir)) {
              reachedNew = true;
            }
          }
        }
        if (!reachedNew && (nextSteps.length !== prevCount || nextActive !== prevActive)) {
          const msg = nextActive
            ? `Active step: ${nextActive}`
            : `Checklist updated (${nextSteps.length} step(s))`;
          pushEvolution(s, "milestone", msg, s.focus ?? undefined);
        }
      }
      if (changed) {
        s.toolsSinceProgressUpdate = 0;
        s.toolsSinceProgress = 0;
        s.progressUpdatedAt = nowIso();
        s.promptPivotPendingProgress = false;
        s.compactedSinceProgress = false;
        s.hasActivity = true;
        notifyStateChange(sessionID, s);
      }
      return formatProgressSummary(sessionID, s);
    }

    if (action === "plan") {
      if (typeof args.goal === "string") {
        s.goal = args.goal.trim() ? maskPrivateTags(args.goal.trim()) : null;
      }
      if (typeof args.focus === "string") {
        s.focus = args.focus.trim() ? maskPrivateTags(args.focus.trim()) : null;
      }
      const milestones = Array.isArray(args.milestones)
        ? args.milestones.map((m) => maskPrivateTags(String(m ?? "").trim())).filter(Boolean)
        : [];
      const check = typeof args.check === "string" && args.check.trim()
        ? maskPrivateTags(args.check.trim())
        : null;
      s.plan = {
        milestones,
        check,
        updatedAt: nowIso(),
      };
      const tsNow = nowIso();
      s.steps = milestones.map((title, idx) => ({
        title,
        status: idx === 0 ? "in_progress" : "pending",
        updatedAt: tsNow,
      }));
      s.toolsSinceProgressUpdate = 0;
      s.toolsSinceProgress = 0;
      s.progressUpdatedAt = tsNow;
      s.promptPivotPendingProgress = false;
      s.compactedSinceProgress = false;
      s.hasActivity = true;
      pushEvolution(s, "milestone", `Plan updated (${milestones.length} milestone(s))`, check ?? undefined);
      notifyStateChange(sessionID, s);
      return formatProgressSummary(sessionID, s);
    }

    if (action === "reached") {
      const milestone = maskPrivateTags(String(args.milestone ?? "").trim());
      const evidence = maskPrivateTags(String(args.evidence ?? "").trim());
      if (!milestone) return formatProgressSummary(sessionID, s);
      const norm = milestone.toLowerCase();
      const idx = s.steps.findIndex((st) => st.title.trim().toLowerCase() === norm);
      const tsNow = nowIso();
      let stepsSynced = false;
      if (idx >= 0) {
        const prev = s.steps[idx];
        const nextNote = evidence || prev.note;
        if (prev.status !== "done" || nextNote !== prev.note) {
          s.steps[idx] = {
            ...prev,
            status: "done",
            ...(nextNote ? { note: nextNote } : {}),
            updatedAt: tsNow,
          };
          stepsSynced = true;
        }
      } else {
        s.steps.push({
          title: milestone,
          status: "done",
          ...(evidence ? { note: evidence } : {}),
          updatedAt: tsNow,
        });
        s.plan.milestones = s.steps.map((st) => st.title);
        stepsSynced = true;
      }
      if (!s.steps.some((st) => st.status === "in_progress")) {
        const nextPending = s.steps.findIndex((st) => st.status === "pending");
        if (nextPending >= 0) {
          s.steps[nextPending] = { ...s.steps[nextPending], status: "in_progress", updatedAt: tsNow };
          stepsSynced = true;
        }
      }
      const added = applyMilestoneReached(s, sessionID, milestone, evidence, workDir);
      if (added || stepsSynced) {
        s.toolsSinceProgressUpdate = 0;
        s.toolsSinceProgress = 0;
        s.progressUpdatedAt = tsNow;
        s.promptPivotPendingProgress = false;
        s.compactedSinceProgress = false;
        notifyStateChange(sessionID, s);
      }
      return formatProgressSummary(sessionID, s);
    }

    if (action === "disproven") {
      const hypothesis = maskPrivateTags(String(args.hypothesis ?? "").trim());
      const evidence = maskPrivateTags(String(args.evidence ?? "").trim());
      const source = maskPrivateTags(String(args.source ?? "").trim());
      let cleanRoomBlocked = false;
      if (hypothesis) {
        const norm = hypothesis.toLowerCase();
        if (!s.disproven.some((d) => d.hypothesis.trim().toLowerCase() === norm)) {
          const entry = { hypothesis, evidence, ts: nowIso() };
          if (source) entry.source = source;
          s.disproven.push(entry);
        }
        s.lastCriticVerdict = null;
        s.lastCriticNextCheck = null;
        if (s.cleanRoomRequired && !s.cleanRoomVerifiedSinceArm) {
          cleanRoomBlocked = true;
        } else {
          // Unlocks soft-gate and resets per-target trip counts (6/12/18/24 spacing) without resetting gateCount or attemptsSinceProgress.
          s.fixCycles.clear();
          s.breakerTripsByTarget.clear();
          s.gatedTargets.clear();
          s.awaitingCheckTarget = null;
          delete s.lastNudgeByType.circuit_breaker;
        }
        pushEvolution(s, "disproven", `Disproven: ${hypothesis}`, evidence || undefined);
        onEvent?.("progress_disproven", { sessionID, hypothesis, ...(source ? { source } : {}) });
        notifyStateChange(sessionID, s);
      }
      const notes = [];
      if (cleanRoomBlocked) {
        notes.push(
          "[debug-guard] Clean-Room Reset is active: disproven entry recorded, but gated files stay locked until you run a fresh `critic` or `analyst` subagent to verify against primary sources.",
        );
      }
      if (source) {
        notes.push(
          `[debug-guard] Retraction reminder: mark [RETRACTED] or correct "${source}" (and call memory({ mode: "forget" }) if stored in opencode-mem).`,
        );
      }
      const baseSummary = formatProgressSummary(sessionID, s);
      return notes.length > 0 ? `${baseSummary}\n\n${notes.join("\n")}` : baseSummary;
    }

    return formatProgressSummary(sessionID, s);
  }

  function isCleanRoomRequired(sessionID) {
    if (!sessionID) return false;
    const s = sessions.get(sessionID);
    if (s) return Boolean(s.cleanRoomRequired);
    return Boolean(loadPersistedLedger(sessionID)?.cleanRoomRequired);
  }

  function getDisprovenHypotheses(sessionID) {
    if (!sessionID) return [];
    const s = sessions.get(sessionID);
    const list = s ? s.disproven : (loadPersistedLedger(sessionID)?.disproven ?? []);
    if (!Array.isArray(list)) return [];
    return list.map((d) => {
      const out = {
        hypothesis: maskPrivateTags(String(d?.hypothesis ?? "")),
        evidence: maskPrivateTags(String(d?.evidence ?? "")),
        ts: d?.ts ?? null,
      };
      if (typeof d?.source === "string" && d.source.trim()) {
        out.source = maskPrivateTags(d.source.trim());
      }
      return out;
    });
  }

  function getCompactionLedgerSection(sessionID) {
    if (!sessionID) return null;
    const state = getSessionState(sessionID);
    if (
      !state.hasActivity &&
      !state.goal &&
      !state.focus &&
      state.steps.length === 0 &&
      state.plan.milestones.length === 0 &&
      !state.plan.check &&
      state.reached.length === 0 &&
      state.disproven.length === 0
    ) {
      return null;
    }
    const lines = ["## Progress Ledger"];
    if (state.goal) lines.push(`- Goal: ${maskPrivateTags(state.goal)}`);
    if (state.focus) lines.push(`- Current focus: ${maskPrivateTags(state.focus)}`);
    if (state.plan.check) lines.push(`- Check command: \`${maskPrivateTags(state.plan.check)}\``);
    if (state.steps.length > 0) {
      lines.push("- Steps:");
      for (const st of state.steps) {
        const note = st.note ? ` — ${maskPrivateTags(st.note)}` : "";
        lines.push(`  - ${stepMarker(st.status)} ${maskPrivateTags(st.title)}${note}`);
      }
    } else if (state.plan.milestones.length > 0) {
      lines.push(`- Planned milestones: ${state.plan.milestones.map((m) => maskPrivateTags(m)).join(" | ")}`);
    }
    lines.push(`- Attempts: ${state.attemptsSinceProgress} since progress (${state.totalAttempts} total)`);
    if (state.reached.length > 0) {
      lines.push("- Reached milestones:");
      for (const r of state.reached) {
        const sha = r.snapshotSha ? ` [snapshot ${r.snapshotSha.slice(0, 8)}]` : "";
        const ev = r.evidence ? ` — ${maskPrivateTags(r.evidence)}` : "";
        lines.push(`  - ${maskPrivateTags(r.milestone)}${sha}${ev}`);
      }
    }
    if (state.disproven.length > 0) {
      lines.push("- Disproven hypotheses:");
      for (const d of state.disproven) {
        const ev = d.evidence ? ` — ${maskPrivateTags(d.evidence)}` : "";
        const src = d.source ? ` [source: ${maskPrivateTags(d.source)}]` : "";
        lines.push(`  - ${maskPrivateTags(d.hypothesis)}${ev}${src}`);
      }
    }
    return lines.join("\n");
  }

  function canNudge(s, type, cooldown = 2) {
    const last = s.lastNudgeByType[type];
    if (last === undefined) return true;
    return s.step - last > cooldown;
  }

  function markNudged(s, type) {
    s.lastNudgeByType[type] = s.step;
  }

  function noteCriticLaunch(sessionID) {
    if (sessionID) latestCriticLaunchParent = sessionID;
  }

  function linkCriticChild(parentSessionID, childID) {
    if (parentSessionID && childID) {
      childToParent.set(String(childID), parentSessionID);
    }
  }

  function recordCriticVerdict({ sessionID = null, childID = null, agent = null, verdict, nextCheck = null } = {}) {
    const childKey = childID ? String(childID) : null;
    const isRegisteredChild = Boolean(childKey && childToParent.has(childKey));
    const isCriticAgent = typeof agent === "string" && agent.trim().toLowerCase() === "critic";
    if (!isRegisteredChild && !isCriticAgent) {
      return {
        accepted: false,
        error: "[debug-guard] critic_verdict can only be called by an active critic subagent session.",
      };
    }
    if (childKey && (criticVerdictsByChild.has(childKey) || consumedCriticChildren.has(childKey))) {
      return {
        accepted: false,
        error: "[debug-guard] critic_verdict already recorded for this critic child.",
      };
    }
    const targetSession = sessionID ?? (childKey ? childToParent.get(childKey) : null) ?? latestCriticLaunchParent;
    if (childKey && targetSession && childKey === String(targetSession)) {
      return {
        accepted: false,
        error: "[debug-guard] critic_verdict cannot be called on the parent session itself.",
      };
    }
    const raw = String(verdict ?? "").trim().toUpperCase();
    const normVerdict = raw === "PASS" || raw === "REFUTED" || raw === "INCOMPLETE" ? raw : "INCOMPLETE";
    const normNext = typeof nextCheck === "string" && nextCheck.trim() ? maskPrivateTags(nextCheck.trim()) : null;
    const entry = { verdict: normVerdict, nextCheck: normNext, ts: nowFn() };
    if (childKey) {
      criticVerdictsByChild.set(childKey, entry);
    }
    if (targetSession) {
      const s = sessions.get(targetSession) ?? getSession(targetSession);
      s.pendingCriticVerdict = entry;
    }
    return { accepted: true, ...entry };
  }

  function applyCriticVerdictInternal(s, sessionID, childID = null) {
    s.fixCycles.clear();
    s.awaitingCheckTarget = null;
    delete s.lastNudgeByType.probe_churn_tip;
    delete s.lastNudgeByType.micro_edit_tip;
    s.editedFiles.clear();
    s.editCount = 0;
    s.diffTipSent = false;
    s.tmpProbeFiles.clear();
    s.seqEditFile = null;
    s.seqEditCount = 0;
    if (s.cleanRoomRequired) {
      s.cleanRoomVerifiedSinceArm = true;
    }
    const recorded =
      (childID ? criticVerdictsByChild.get(String(childID)) : null) ??
      s.pendingCriticVerdict ??
      null;
    if (childID) {
      criticVerdictsByChild.delete(String(childID));
      consumedCriticChildren.add(String(childID));
    }
    s.pendingCriticVerdict = null;

    if (!recorded) {
      if (s.gatedTargets.size === 0) {
        s.lastCriticVerdict = null;
        s.lastCriticNextCheck = null;
        pushEvolution(s, "critic", "Invoked critic subagent (no verdict)");
        return null;
      }
      s.lastCriticVerdict = "INCOMPLETE";
      s.lastCriticNextCheck = null;
      pushEvolution(s, "critic", "Critic finished without critic_verdict tool");
      onEvent?.("critic_verdict_blocked", { sessionID, verdict: "INCOMPLETE", nextCheck: null });
      return (
        "[debug-guard] Critic finished without calling `critic_verdict` — gated files remain locked. " +
        "Call `progress({ action: \"disproven\", hypothesis, evidence, source })` or re-run `critic` with `critic_verdict({ verdict: \"PASS\" })`."
      );
    }

    const { verdict, nextCheck } = recorded;
    s.lastCriticVerdict = verdict;
    s.lastCriticNextCheck = nextCheck;
    if (verdict === "PASS") {
      if (s.gatedTargets.size > 0) {
        s.breakerTripsByTarget.clear();
      }
      s.consecutiveFailedChecks = 0;
      s.gatedTargets.clear();
      s.pendingCriticVerdictNudge = null;
      delete s.lastNudgeByType.circuit_breaker;
      pushEvolution(s, "critic", "Critic verdict: PASS");
      return null;
    }
    pushEvolution(s, "critic", `Critic verdict: ${verdict}`, nextCheck || undefined);
    onEvent?.("critic_verdict_blocked", { sessionID, verdict, nextCheck });
    const nextCheckNote = nextCheck ? ` Required Next Check: ${nextCheck}` : "";
    return (
      `[debug-guard] Critic returned VERDICT: ${verdict} — gated files remain locked.${nextCheckNote} ` +
      "Call `progress({ action: \"disproven\", hypothesis, evidence, source })` to record the falsified premise before editing again."
    );
  }

  function applyCriticVerdict(sessionID, childID = null) {
    if (!sessionID) return null;
    if (childID) clearActiveCriticChild(sessionID, childID);
    const s = sessions.get(sessionID) ?? getSession(sessionID);
    const nudge = applyCriticVerdictInternal(s, sessionID, childID);
    if (nudge) {
      s.pendingCriticVerdictNudge = nudge;
    }
    notifyStateChange(sessionID, s);
    return nudge;
  }

  function applyShellCheckOutcome(s, { cmd, trimmed, numericExit, isError, countAttempt, target }) {
    const isCheckRun = !isPlainFileInspectShell(cmd);
    if (!isCheckRun) {
      return { isCheckRun: false, isCheckFailure: false, isCheckPass: false, suppressed: false, mutated: false };
    }
    const isCheckFailure =
      isError || (numericExit !== null && numericExit !== 0) || CHECK_FAILURE_RE.test(trimmed);
    const declaredCheck = s.plan?.check ?? null;
    const suppressed = outputSuppressed(cmd);
    const cmdVerb = extractVerb(cmd).verb;
    const nonExecCheck = NON_EXEC_CHECK_RE.test(cmd);
    const allowPassFromCmd = !suppressed && !nonExecCheck && (!cmdVerb || !NON_RUNNER_VERBS.has(cmdVerb));
    const isCheckPass =
      !isCheckFailure &&
      allowPassFromCmd &&
      (declaredCheck
        ? matchesDeclaredCheck(cmd, declaredCheck) || CHECK_PASS_CMD_RE.test(cmd)
        : CHECK_PASS_CMD_RE.test(cmd) || (target && runsEditedTarget(cmd, target)));

    let mutated = false;
    if (countAttempt) {
      s.totalAttempts += 1;
      if (isCheckFailure || suppressed) {
        s.attemptsSinceProgress += 1;
      } else if (isCheckPass || (numericExit === 0 && allowPassFromCmd)) {
        s.attemptsSinceProgress = 0;
        s.nextCheckpointAt = checkpointAttempts > 0 ? checkpointAttempts : Infinity;
        s.alertAttemptsFired = false;
        s.stopBudgetNudged = false;
      }
      pushEvolution(s, "attempt", `Attempt #${s.totalAttempts}: ${cmd.trim().slice(0, 80)}`);
      mutated = true;
    }

    if (isCheckPass || isCheckFailure || (declaredCheck && matchesDeclaredCheck(cmd, declaredCheck))) {
      const passed = !isCheckFailure && isCheckPass;
      if (passed) s.lastCheckStep = s.step;
      s.lastCheck = {
        command: maskPrivateTags(cmd.trim()).slice(0, 200),
        passed,
        exitCode: numericExit ?? (isError || isCheckFailure ? 1 : 0),
        ts: nowIso(),
      };
      pushEvolution(
        s,
        passed ? "check_pass" : "check_fail",
        `${passed ? "Check passed" : "Check failed"}: ${cmd.trim().slice(0, 80)}`,
      );
      mutated = true;
    }

    if (declaredCheck && !isCheckFailure && matchesDeclaredCheck(cmd, declaredCheck) && allowPassFromCmd) {
      resetEscalationState(s);
      s.awaitingCheckTarget = null;
      mutated = true;
    } else if (isCheckPass || (numericExit === 0 && allowPassFromCmd)) {
      s.attemptsSinceProgress = 0;
      s.consecutiveFailedChecks = 0;
      s.nextCheckpointAt = checkpointAttempts > 0 ? checkpointAttempts : Infinity;
      s.alertAttemptsFired = false;
      s.stopBudgetNudged = false;
      mutated = true;
    }

    if (target && isCheckFailure) {
      s.fixCycles.set(target, (s.fixCycles.get(target) ?? 0) + 1);
      if (isWorkspaceEditTarget(target)) {
        s.consecutiveFailedChecks += 1;
      }
      if (s.awaitingCheckTarget === target) s.awaitingCheckTarget = null;
      mutated = true;
    } else if (target && isCheckPass) {
      s.fixCycles.delete(target);
      if (s.awaitingCheckTarget === target) s.awaitingCheckTarget = null;
      mutated = true;
    }

    return { isCheckRun, isCheckFailure, isCheckPass, suppressed, mutated };
  }

  function evaluateSessionFailureStreak(s, sessionID, target) {
    const n = s.consecutiveFailedChecks;
    if (n < 6) return { gated: false, mutated: false, message: null };
    let mutated = false;
    let message = null;
    if (n >= 10 && !s.cleanRoomRequired) {
      s.cleanRoomRequired = true;
      s.cleanRoomVerifiedSinceArm = false;
      mutated = true;
      onEvent?.("clean_room_reset_armed", { sessionID, gateCount: s.gateCount, consecutiveFailedChecks: n });
    }
    if (n >= 12 && target && isWorkspaceEditTarget(target) && !s.gatedTargets.has(target)) {
      s.gateCount += 1;
      s.lastGateAt = nowFn();
      s.lastGateStep = s.step;
      s.gatedTargets.add(target);
      s.consecutiveFailedChecks = 0;
      mutated = true;
      pushEvolution(s, "gate", `Gated ${path.basename(target)} (${n} consecutive failed checks across edits)`);
      onEvent?.("circuit_breaker_gate", {
        sessionID,
        target: path.basename(target),
        reason: "cross_file_streak",
        consecutiveFailedChecks: n,
        gateMode: normalizedGateMode,
        gateCount: s.gateCount,
      });
      if (resolvedMaxGates > 0 && s.gateCount >= resolvedMaxGates) {
        onEvent?.("max_gates_reached", { sessionID, gateCount: s.gateCount, maxGates: resolvedMaxGates });
      }
      const thirdGateNote = s.gateCount >= 3 ? `\n\n${buildCheckinNote(s, sessionID)}` : "";
      message =
        `[debug-guard] ${n} consecutive failed workspace checks across edits — gated "${path.basename(target)}" (Gate #${s.gateCount}). ` +
        `Clean-Room Reset is armed: run a fresh \`critic\` (calling \`critic_verdict\`) or \`analyst\` on primary evidence and log \`progress({ action: "disproven", hypothesis, evidence, source })\` before editing again.${thirdGateNote}`;
      return { gated: true, mutated, message };
    }
    if (canNudge(s, "session_failure_streak_tip", 5)) {
      markNudged(s, "session_failure_streak_tip");
      onEvent?.("session_failure_streak_tip", { sessionID, consecutiveFailedChecks: n });
      const cleanRoomLine =
        s.cleanRoomRequired && !s.cleanRoomVerifiedSinceArm
          ? " Clean-Room Reset is armed: treat derived specs/summaries as unverified."
          : "";
      message =
        `[debug-guard] ${n} consecutive failed checks across edits with no passing check — record ruled-out causes via \`progress({ action: "disproven", hypothesis, evidence, source })\` and consult fresh-context \`critic\` before writing another probe.${cleanRoomLine}`;
    }
    return { gated: false, mutated, message };
  }

  function evaluateFixCycleGates(s, sessionID) {
    const newlyGated = [];
    let hitThirdGate = false;
    let mutated = false;
    for (const [k, v] of s.fixCycles) {
      if (v >= 3) {
        s.fixCycles.delete(k);
        if (isWorkspaceEditTarget(k)) {
          const trips = (s.breakerTripsByTarget.get(k) ?? 0) + 1;
          s.breakerTripsByTarget.set(k, trips);
          if (trips >= 2) {
            if (!s.gatedTargets.has(k)) {
              s.gateCount += 1;
              s.lastGateAt = nowFn();
              s.lastGateStep = s.step;
              if (s.gateCount >= 3) hitThirdGate = true;
            }
            s.gatedTargets.add(k);
            newlyGated.push(path.basename(k));
            pushEvolution(s, "gate", `Gated ${path.basename(k)} (mode: ${normalizedGateMode})`);
            mutated = true;
            onEvent?.("circuit_breaker_gate", {
              sessionID,
              target: path.basename(k),
              trips,
              gateMode: normalizedGateMode,
              gateCount: s.gateCount,
            });
            if (s.gateCount >= 2 && !s.cleanRoomRequired) {
              s.cleanRoomRequired = true;
              s.cleanRoomVerifiedSinceArm = false;
              onEvent?.("clean_room_reset_armed", { sessionID, gateCount: s.gateCount });
            }
            if (resolvedMaxGates > 0 && s.gateCount >= resolvedMaxGates) {
              onEvent?.("max_gates_reached", { sessionID, gateCount: s.gateCount, maxGates: resolvedMaxGates });
            }
          }
        }
      }
    }
    const cleanRoomNote = s.cleanRoomRequired && !s.cleanRoomVerifiedSinceArm
      ? ` Clean-Room Reset armed (Gate #${s.gateCount}): run a fresh \`critic\` or \`analyst\` first to quarantine derived docs/memories before \`progress(disproven)\` can unlock.`
      : "";
    const gateNotice = newlyGated.length
      ? normalizedGateMode === "advisory"
        ? ` (Advisory: "${newlyGated.join('", "')}" hit 2+ 3-strikes trips — consider \`critic\`, \`progress(disproven)\`, or a user check-in.)`
        : ` Edits to "${newlyGated.join('", "')}" are now temporarily gated until you log \`progress({ action: "disproven", ... })\`, invoke \`critic\` calling \`critic_verdict({ verdict: "PASS" })\`, pass the declared check / \`progress({ action: "reached", ... })\`, or get a reply from the user.${cleanRoomNote}`
      : "";
    const thirdGateNote = hitThirdGate ? `\n\n${buildCheckinNote(s, sessionID)}` : "";
    const breakerMessage =
      "[debug-guard] 3-strikes circuit breaker: stop patching and do NOT rationalize residual symptoms. " +
      "List disproven hypotheses plus 2 competing hypotheses in a different subsystem/layer, " +
      `or hand off only (symptom + raw evidence + disproven list) to the fresh-context critic subagent or ask the user.${gateNotice}${thirdGateNote}`;
    return { mutated, breakerMessage };
  }

  function registerBackgroundShell(sessionID, shellID, command = "") {
    if (!sessionID || !shellID) return;
    const s = getSession(sessionID);
    s.activeBackgroundShells.set(String(shellID), {
      command: String(command ?? ""),
      target: s.awaitingCheckTarget ?? null,
      countAttempt: Boolean(s.pendingAttemptAfterEdit),
      warnedStaleEdit: false,
    });
    s.pendingAttemptAfterEdit = false;
    s.awaitingCheckTarget = null;
  }

  function recordBackgroundShellComplete(sessionID, { shellID, state = "completed", exitCode = null, text = "" } = {}) {
    if (!sessionID || !shellID) return null;
    const s = getSession(sessionID);
    const id = String(shellID);
    if (s.processedShellIDs.has(id)) return null;
    s.processedShellIDs.add(id);
    if (s.processedShellIDs.size > 200) {
      const oldest = s.processedShellIDs.values().next().value;
      s.processedShellIDs.delete(oldest);
    }
    const entry = s.activeBackgroundShells.get(id);
    s.activeBackgroundShells.delete(id);
    if (!entry) return null;

    const numericExit = typeof exitCode === "number" && Number.isFinite(exitCode) ? exitCode : null;
    const isError = state !== "completed";
    const trimmed = typeof text === "string" ? text.trim() : "";
    const outcome = applyShellCheckOutcome(s, {
      cmd: entry.command,
      trimmed,
      numericExit,
      isError,
      countAttempt: entry.countAttempt,
      target: entry.target,
    });
    let stateMutated = outcome.mutated;
    const maxTargetCycles = Math.max(0, ...s.fixCycles.values());
    if (maxTargetCycles >= 3 && canNudge(s, "circuit_breaker", 5)) {
      markNudged(s, "circuit_breaker");
      const gateRes = evaluateFixCycleGates(s, sessionID);
      if (gateRes.mutated) stateMutated = true;
      s.pendingBackgroundNudge = gateRes.breakerMessage;
    } else if (outcome.isCheckFailure) {
      const streakRes = evaluateSessionFailureStreak(s, sessionID, entry.target);
      if (streakRes.mutated) stateMutated = true;
      if (streakRes.message) s.pendingBackgroundNudge = streakRes.message;
    }
    if (stateMutated) notifyStateChange(sessionID, s);
    return s.pendingBackgroundNudge;
  }

  function recordToolAfter({
    sessionID,
    agent = null,
    tool,
    input,
    status,
    text,
    errorMessage,
    background = false,
    childID = null,
    exitCode = null,
    timedOut = false,
    executeToolCallsCount = null,
  }) {
    if (!sessionID) return null;
    const s = getSession(sessionID);
    s.step += 1;
    s.runSteps += 1;

    const subKind = status === "completed" ? getSubagentKind(tool, input) : null;
    let stateMutated = false;
    let criticVerdictNudge = null;
    if (subKind === "critic") {
      if (background) {
        pushEvolution(s, "critic", "Launched critic subagent (background)");
        stateMutated = true;
      } else {
        criticVerdictNudge = applyCriticVerdictInternal(s, sessionID, childID);
        stateMutated = true;
      }
    } else if (subKind === "analyst") {
      s.usedScout = true;
      s.fixCycles.clear();
      s.awaitingCheckTarget = null;
      s.explorationChars = 0;
      s.explorationFiles.clear();
      s.consecutiveExploreCalls = 0;
      delete s.lastNudgeByType.probe_churn_tip;
      delete s.lastNudgeByType.micro_edit_tip;
      s.tmpProbeFiles.clear();
      s.seqEditFile = null;
      s.seqEditCount = 0;
      if (s.cleanRoomRequired) {
        s.cleanRoomVerifiedSinceArm = true;
      }
      pushEvolution(s, "analyst", "Invoked analyst subagent");
      stateMutated = true;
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
    const numericExit = typeof exitCode === "number" && Number.isFinite(exitCode) ? exitCode : null;
    const isError = status === "error" || Boolean(timedOut);
    const trimmed = typeof text === "string" ? text.trim() : "";
    const isEmpty = !isError && trimmed.length === 0;
    const isEmptyDiag = tool === "shell" && isEmpty && isDiagnosticShellCommand(input);
    const fixTarget = getFixTarget(tool, input);
    const isFix = fixTarget !== null;
    const errorSig = isError ? String(errorMessage ?? "").slice(0, 120) : "";

    const extraTips = [];
    const isReadOnlySubagent = READ_ONLY_AGENTS.has(agent);
    const isSmallDirRead =
      tool === "read" && /^Read directory\b/.test(trimmed) && trimmed.length < 4000;
    if (status === "completed" && !isError && !isReadOnlySubagent) {
      if (isSmallDirRead) {
        s.consecutiveDirReads += 1;
        if (s.consecutiveDirReads >= 3 && !s.dirWalkTipSent) {
          s.dirWalkTipSent = true;
          onEvent?.("dir_walk_tip", { sessionID, count: s.consecutiveDirReads });
          extraTips.push(
            "[debug-guard] Tip: you walked 3+ directories one by one via `read` — use `glob` (e.g. `**/*keyword*`) to locate target files in a single call.",
          );
        }
      } else {
        s.consecutiveDirReads = 0;
        if (tool === "edit" || tool === "write" || tool === "patch" || tool === "multiedit") {
          s.consecutiveExploreCalls = 0;
        } else if ((tool === "read" || tool === "grep" || tool === "glob") && trimmed.length > 0) {
          s.consecutiveExploreCalls += 1;
          const fp = input && typeof input === "object" ? input.filePath ?? input.path : null;
          if (typeof fp === "string" && fp) s.explorationFiles.add(fp);
        }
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
            `[debug-guard] Tip: you are doing broad or heavy exploration inline — delegate multi-file searches or large log/file mining to the \`explore\` subagent (fast scout), or deep/ambiguous investigation to \`analyst\` (deep read-only investigator) (up to ${maxParallelSubagents} in parallel) to keep the main context lean.`,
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
      s.plainInspectCount += 1;
      if (s.plainInspectCount >= 2 && s.nativeToolTipCount === 0) {
        s.nativeToolTipCount = 1;
        onEvent?.("native_tool_tip", { sessionID, agent: agent ?? null, count: s.plainInspectCount, fire: 1 });
        extraTips.push(
          "[debug-guard] Prefer built-in read (with offset/limit), grep, and glob over repeated shell cat/head/tail/sed/grep/find — parallelize independent calls in one turn, or use one short python3/node script for structured extraction.",
        );
      } else if (s.plainInspectCount >= 6 && s.nativeToolTipCount === 1) {
        s.nativeToolTipCount = 2;
        onEvent?.("native_tool_tip", { sessionID, agent: agent ?? null, count: s.plainInspectCount, fire: 2 });
        extraTips.push(
          "[debug-guard] Batching reminder: you've run 6+ plain shell file-inspect calls this turn — batch 3–5 parallel read/grep/glob lookups in one turn or run one short python3/node script instead of serial shell hops.",
        );
      }
    }

    if (tool === "shell") {
      const cmdStr = typeof input?.command === "string" ? input.command : "";
      const combinedOut = `${trimmed}\n${errorSig}`;
      const hitSqliteLock = /\bsqlite3\b/.test(cmdStr) && SQLITE_LOCKED_RE.test(combinedOut);
      const hitSingleDbCopy =
        status === "completed" &&
        !isError &&
        DB_CP_NO_WAL_RE.test(cmdStr) &&
        !DB_CP_WITH_WAL_RE.test(cmdStr);
      if ((hitSqliteLock || hitSingleDbCopy) && canNudge(s, "sqlite_wal_tip", 6)) {
        markNudged(s, "sqlite_wal_tip");
        onEvent?.("sqlite_wal_tip", {
          sessionID,
          reason: hitSqliteLock ? "locked" : "stale_copy",
        });
        extraTips.push(
          '[debug-guard] SQLite WAL note: "database is locked" means a live service owns writes, and copying a .db without its -wal/-shm reads a stale snapshot (missing recent writes). Use the service\'s tool API (e.g., tools.memory list/forget filtered in-memory inside execute) or sqlite3 ".backup" instead of raw file copies or killing the lock holder.',
        );
      }
    }

    if (
      status === "completed" &&
      (tool === "edit" || tool === "write" || tool === "patch" || tool === "multiedit" || tool === "apply_patch") &&
      isWorkspaceEditTarget(fixTarget)
    ) {
      s.editedFiles.add(fixTarget);
      s.editCount += 1;
      pruneExpiredCriticChildren(s);
      for (const [cid, info] of s.activeCriticChildren.entries()) {
        if (!info.nudged) {
          info.nudged = true;
          onEvent?.("active_child_edit_tip", { sessionID, childID: cid, agent: "critic" });
          extraTips.push(
            `[debug-guard] A \`critic\` subagent (${cid}) is still running in the background — editing workspace files now will make its review stale.`,
          );
          break;
        }
      }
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
              `[debug-guard] Premise check (${s.tmpProbeFiles.size} scratch scripts in /tmp without an independent audit): pause and list the 2 foundational assumptions every attempt shared (environment, config, contract, or measurement); verify one directly against raw primary evidence or send raw evidence to \`analyst\`/\`critic\`. Check whether your probe or log truncates or filters output (e.g. \`| head\`, length caps) before trusting it; if an external constraint blocks you, stop and report the raw evidence.`,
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

    const cmd = tool === "shell" ? String(input?.command ?? "") : "";
    const isReadOnlyToolCall =
      tool === "read" ||
      tool === "grep" ||
      tool === "glob" ||
      (tool === "shell" && (isPlainFileInspectShell(cmd) || isReadOnlySubagent));
    if (status === "completed" && !isError) {
      if (isReadOnlyToolCall) {
        s.currentTurnReadOnlyCount += 1;
      } else {
        s.currentTurnOtherCount += 1;
      }
      if (
        !s.serialTurnTipSent &&
        serialTurns > 0 &&
        isReadOnlyToolCall &&
        s.currentTurnReadOnlyCount === 1 &&
        s.currentTurnOtherCount === 0 &&
        s.serialReadOnlyTurns >= serialTurns - 1
      ) {
        s.serialTurnTipSent = true;
        onEvent?.("serial_turn_tip", { sessionID, turns: s.serialReadOnlyTurns + 1 });
        extraTips.push(
          `[debug-guard] Tip: ${s.serialReadOnlyTurns + 1}+ consecutive single-call read-only turns — batch independent reads/searches in one turn, combine multiple queries into one script, or save a reusable helper in /tmp.`,
        );
      }
    }

    if (tool === "shell" && status === "completed" && !isError && canNudge(s, "sleep_poll_tip", 3)) {
      let sleepSec = 0;
      for (const seg of splitShellSegments(cmd)) {
        if (!seg.text) continue;
        const { verb, tokens } = extractVerb(seg.text);
        if (verb === "sleep" && tokens[1] && /^\d+(?:\.\d+)?$/.test(tokens[1])) {
          sleepSec = Math.max(sleepSec, Number(tokens[1]));
        }
      }
      if (sleepSec >= 15) {
        markNudged(s, "sleep_poll_tip");
        onEvent?.("sleep_poll_tip", { sessionID, seconds: sleepSec });
        extraTips.push(
          `[debug-guard] Tip: avoid \`sleep ${sleepSec}\` shell polling loops — wait for the running command/background shell directly or bound runs with \`timeout <sec>\`.`,
        );
      }
    }

    if (tool === "memory" && status === "completed" && !isError && input?.mode === "add") {
      s.memoryAddCount += 1;
      if (s.memoryAddCount === 6) {
        onEvent?.("memory_churn_tip", { sessionID, count: s.memoryAddCount });
        extraTips.push(
          "[debug-guard] Tip: reserve `memory({ mode: \"add\" })` for durable verified facts (architecture, confirmed contracts, root causes). Keep in-flight status in `progress` and ruled-out hypotheses in `progress({ action: \"disproven\" })`.",
        );
      }
    }

    if (
      tool === "execute" &&
      status === "completed" &&
      !isError &&
      executeToolCallsCount === 0 &&
      s.activeBackgroundShells.size > 0 &&
      canNudge(s, "noop_execute_wait_tip", 2)
    ) {
      markNudged(s, "noop_execute_wait_tip");
      onEvent?.("noop_execute_wait_tip", { sessionID, activeShells: s.activeBackgroundShells.size });
      extraTips.push(
        "[debug-guard] Do not call `execute` with zero tool calls to wait on a background shell — end your turn with no tool calls and the host will wake you when it finishes.",
      );
    }

    const pendingBgVerdictNudge = s.pendingCriticVerdictNudge ?? null;
    if (pendingBgVerdictNudge) s.pendingCriticVerdictNudge = null;
    const pendingBgShellNudge = s.pendingBackgroundNudge ?? null;
    if (pendingBgShellNudge) s.pendingBackgroundNudge = null;
    const withCompaction = (msg) => {
      const parts = [criticVerdictNudge, pendingBgVerdictNudge, pendingBgShellNudge, msg, compactionNote, ...extraTips].filter(Boolean);
      return parts.length ? parts.join("\n\n") : null;
    };

    const priorAwaitingTarget = s.awaitingCheckTarget ?? null;
    const shellOutcome =
      tool === "shell" && !background
        ? applyShellCheckOutcome(s, {
            cmd,
            trimmed,
            numericExit,
            isError,
            countAttempt: s.pendingAttemptAfterEdit,
            target: priorAwaitingTarget,
          })
        : { isCheckRun: false, isCheckFailure: false, isCheckPass: false, suppressed: false, mutated: false };
    const { isCheckRun, isCheckPass } = shellOutcome;
    const declaredCheck = s.plan?.check ?? null;
    if (shellOutcome.mutated) stateMutated = true;

    if (!declaredCheck && !s.checkCommandTipSent) {
      if (isCheckRun && status === "completed") {
        const key = extractRunTargetKey(cmd);
        if (key) {
          if (s.lastRunTargetKey === key && s.inspectsSinceLastRun >= 2) {
            s.inspectFollowedRunCounts.set(key, (s.inspectFollowedRunCounts.get(key) ?? 0) + 1);
          } else if (s.lastRunTargetKey !== key) {
            s.lastRunTargetKey = key;
          }
          s.inspectsSinceLastRun = 0;
        }
      } else if (isReadOnlyToolCall && status === "completed" && !isError && s.lastRunTargetKey) {
        s.inspectsSinceLastRun += 1;
        if (s.inspectsSinceLastRun === 2) {
          const priorCycles = s.inspectFollowedRunCounts.get(s.lastRunTargetKey) ?? 0;
          if (priorCycles + 1 >= 4) {
            s.checkCommandTipSent = true;
            onEvent?.("check_command_tip", {
              sessionID,
              target: s.lastRunTargetKey,
              runs: priorCycles + 1,
            });
            extraTips.push(
              "[debug-guard] Tip: you've run the same target 4 times followed by 2+ inspection calls — write one command that runs it and prints every goal signal, and register it as `check` via `progress`.",
            );
          }
        }
      }
    }

    if (isFix) {
      s.awaitingCheckTarget = fixTarget;
      s.pendingAttemptAfterEdit = true;
      pushEvolution(s, "edit", `Edited ${path.basename(fixTarget)}`);
      if (isWorkspaceEditTarget(fixTarget)) {
        for (const [bgId, bgInfo] of s.activeBackgroundShells.entries()) {
          if (!bgInfo.warnedStaleEdit && runsEditedTarget(bgInfo.command, fixTarget)) {
            bgInfo.warnedStaleEdit = true;
            onEvent?.("stale_bg_edit_tip", {
              sessionID,
              shellID: bgId,
              target: path.basename(fixTarget),
            });
            extraTips.push(
              `[debug-guard] Note: you edited "${path.basename(fixTarget)}" while a background shell running it (${bgId}) is still active — edits on disk do not reload an already-running process; restart it to test the new code.`,
            );
            break;
          }
        }
      }
      stateMutated = true;
    } else if (shellOutcome.mutated && s.pendingAttemptAfterEdit) {
      s.pendingAttemptAfterEdit = false;
    }

    if (status === "completed" && !isError && !isReadOnlySubagent && tool !== "progress") {
      const openStep =
        s.steps.find((st) => st.status === "in_progress") ??
        s.steps.find((st) => st.status === "pending");
      if (openStep) {
        s.toolsSinceProgress += 1;
        if (s.toolsSinceProgress === 10) {
          stateMutated = true;
        }
        s.toolsSinceProgressUpdate += 1;
        const hitPivot = s.promptPivotPendingProgress && s.toolsSinceProgressUpdate >= 3;
        const hitCompact = s.compactedSinceProgress && s.toolsSinceProgressUpdate >= 2;
        const hitCheckPass = isCheckPass && s.toolsSinceProgressUpdate >= 2;
        const hitCadence = s.toolsSinceProgressUpdate >= 10;
        if (hitPivot || hitCompact || hitCheckPass || hitCadence) {
          s.toolsSinceProgressUpdate = 0;
          s.promptPivotPendingProgress = false;
          s.compactedSinceProgress = false;
          stateMutated = true;
          const reason = hitPivot ? "pivot" : hitCompact ? "compaction" : hitCheckPass ? "check_pass" : "cadence";
          onEvent?.("progress_stale_tip", { sessionID, reason, activeStep: openStep.title });
          extraTips.push(
            hitPivot
              ? `[debug-guard] Progress checklist still shows "${openStep.title}" from before the latest user message — update \`progress({ goal, focus, steps })\` to match your current plan.`
              : `[debug-guard] Progress checklist still shows "${openStep.title}" — call \`progress({ focus, steps })\` if you finished a step or moved on.`,
          );
        }
      }
    }

    if (checkpointAttempts > 0 && s.attemptsSinceProgress >= s.nextCheckpointAt) {
      s.nextCheckpointAt = s.attemptsSinceProgress + checkpointAttempts;
      onEvent?.("checkpoint_checkin", {
        sessionID,
        attemptsSinceProgress: s.attemptsSinceProgress,
        totalAttempts: s.totalAttempts,
        disprovenCount: s.disproven.length,
      });
      extraTips.push(buildCheckinNote(s, sessionID));
    }

    if (alertAttempts > 0 && s.attemptsSinceProgress >= alertAttempts && !s.alertAttemptsFired) {
      s.alertAttemptsFired = true;
      onEvent?.("alert_attempts", {
        sessionID,
        attemptsSinceProgress: s.attemptsSinceProgress,
        totalAttempts: s.totalAttempts,
      });
    }

    if (resolvedStopAttempts !== null && s.attemptsSinceProgress >= resolvedStopAttempts && !s.stopBudgetNudged) {
      s.stopBudgetNudged = true;
      onEvent?.("stop_attempts_reached", {
        sessionID,
        attemptsSinceProgress: s.attemptsSinceProgress,
        stopAttempts: resolvedStopAttempts,
        stopMode: normalizedStopMode,
      });
      if (normalizedStopMode === "ask") {
        extraTips.push(
          `[debug-guard] Opt-in stop budget reached (${s.attemptsSinceProgress}/${resolvedStopAttempts} attempts since last milestone). Ask the user before continuing or record a reached milestone.`,
        );
      }
    }

    s.history.push({ tool, sig, isError, isEmpty, isEmptyDiag, isFix, isPlainFileInspect, errorSig, step: s.step });
    if (s.history.length > windowSize) s.history.shift();

    const finalize = (msg) => {
      if (stateMutated) notifyStateChange(sessionID, s);
      return withCompaction(msg);
    };

    // 1. 3-Strikes circuit breaker (highest priority)
    const maxTargetCycles = Math.max(0, ...s.fixCycles.values());
    const errOrEmptyCount = s.history.filter((h) => h.isError || h.isEmptyDiag).length;
    const threeStrikesReady =
      (maxTargetCycles >= 3 && !isFix) || (s.step >= 12 && errOrEmptyCount >= 4);
    if (threeStrikesReady && canNudge(s, "circuit_breaker", 5)) {
      markNudged(s, "circuit_breaker");
      const gateRes = evaluateFixCycleGates(s, sessionID);
      if (gateRes.mutated) stateMutated = true;
      return finalize(gateRes.breakerMessage);
    }

    if (shellOutcome.isCheckFailure) {
      const streakRes = evaluateSessionFailureStreak(s, sessionID, priorAwaitingTarget);
      if (streakRes.mutated) stateMutated = true;
      if (streakRes.message) return finalize(streakRes.message);
    }

    // 2. Repeated errors (>=3 errors in last 5 calls)
    const recent5 = s.history.slice(-5);
    const recentErrors = recent5.filter((h) => h.isError).length;
    if (recentErrors >= 3 && canNudge(s, "repeated_errors")) {
      markNudged(s, "repeated_errors");
      return finalize(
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
        return finalize(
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
      return finalize(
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
          return finalize(
            "[debug-guard] 2+ consecutive empty diagnostic shell outputs. " +
              "Assume a silent failure, shell builtin collision (e.g., `type <cmd>`), or wrong predicate — verify stderr/exit code before proceeding.",
          );
        }
        return finalize(
          "[debug-guard] Empty output from diagnostic shell command. " +
            "Do not assume 'nothing found' — check exit status, stderr, quoting, and `type <cmd>`.",
        );
      }
    }

    return finalize(null);
  }

  function buildEscalationHandoff(s) {
    const gatedList = [...s.gatedTargets].map((t) => path.basename(t)).join(", ") || "none";
    const dispList = s.disproven.slice(-5).map((d) => `- ${d.hypothesis}${d.source ? ` [source: ${d.source}]` : ""}`).join("\n") || "- (none)";
    const lastCheckStr = s.lastCheck ? `${s.lastCheck.passed ? "PASS" : "FAIL"}: ${s.lastCheck.command}` : "(none)";
    return [
      `[debug-guard] Hard stop reached (attempts: ${s.attemptsSinceProgress}${resolvedStopAttempts !== null ? `/${resolvedStopAttempts}` : ""}, gates: ${s.gateCount}${resolvedMaxGates > 0 ? `/${resolvedMaxGates}` : ""}).`,
      "Escalation Handoff (ask the user before making further edits):",
      `- Goal: ${s.goal || "(unset)"}`,
      `- Gated targets: ${gatedList}`,
      `- Last check: ${lastCheckStr}`,
      `- Disproven:\n${dispList}`,
      "- Ask the user for the 1-2 missing facts or confirmation on how to proceed.",
    ].join("\n");
  }

  function evaluateGatedEdit(sessionID, tool, input) {
    if (!sessionID) return { deny: false };
    const s = sessions.get(sessionID);
    if (!s) return { deny: false };
    pruneExpiredCriticChildren(s);
    const hardStopped = isHardStopped(s);
    const hasActiveGate = normalizedGateMode !== "advisory" && s.gatedTargets.size > 0;
    if ((hardStopped || hasActiveGate) && (tool === "task" || tool === "subagent")) {
      const subAgent = String(input?.agent ?? input?.subagent_type ?? "").trim().toLowerCase();
      if (!READ_ONLY_AGENTS.has(subAgent)) {
        return {
          deny: true,
          message:
            "[debug-guard] Non-read-only subagent edits are blocked while workspace edits are gated or hard-stopped. " +
            "Use a read-only agent (`critic`, `analyst`, `explore`) or resolve the gate.",
        };
      }
    }
    if (hardStopped && tool === "shell") {
      const cmd = typeof input?.command === "string" ? input.command : "";
      if (evaluateShellPermission(cmd, { agent: "critic" }).effect === "deny") {
        return {
          deny: true,
          message: buildEscalationHandoff(s),
        };
      }
    }
    if (!LOCKED_WRITE_TOOLS.has(tool)) return { deny: false };
    const target = getFixTarget(tool, input);
    if (target && !isWorkspaceEditTarget(target)) {
      return { deny: false };
    }
    if (s.activeCriticChildren.size > 0) {
      return {
        deny: true,
        message: "[debug-guard] A critic review is still running — wait for its verdict before editing workspace files.",
      };
    }
    if (hardStopped) {
      return {
        deny: true,
        message: buildEscalationHandoff(s),
      };
    }
    if (!hasActiveGate) return { deny: false };
    if (target && isWorkspaceEditTarget(target) && s.gatedTargets.has(target)) {
      const cleanRoomLine = s.cleanRoomRequired && !s.cleanRoomVerifiedSinceArm
        ? " Clean-Room Reset is active: run a fresh `critic` or `analyst` first to quarantine derived docs/memories."
        : "";
      const nextCheckLine = s.lastCriticNextCheck
        ? ` Required Next Check: ${s.lastCriticNextCheck}.`
        : "";
      return {
        deny: true,
        message:
          `[debug-guard] Temporarily gated edits to "${path.basename(target)}" after 2 ignored 3-strikes circuit-breaker trips (6+ failed edit-check cycles on this file). ` +
          `Unlock via \`progress({ action: "disproven", hypothesis, evidence, source })\`, a \`critic\` calling \`critic_verdict({ verdict: "PASS" })\`, passing the declared check / \`progress({ action: "reached", ... })\`, or a user reply.${cleanRoomLine}${nextCheckLine}`,
      };
    }
    return { deny: false };
  }

  return {
    resetSession,
    onUserPrompt,
    onTurnBoundary,
    syncDirectivesFromMessages,
    getPinnedDirectives,
    getDisprovenHypotheses,
    isCleanRoomRequired,
    getCompactionLedgerSection,
    getSessionState,
    recordProgress,
    registerActiveCriticChild,
    clearActiveCriticChild,
    registerBackgroundShell,
    recordBackgroundShellComplete,
    noteCriticLaunch,
    linkCriticChild,
    recordCriticVerdict,
    applyCriticVerdict,
    evaluateGatedEdit,
    recordCompaction,
    recordToolAfter,
  };
}

/**
 * Prepend inherited parent user directives (and optional disproven hypotheses) to a subagent prompt (idempotent).
 */
export function injectDirectivesIntoSubagentInput(input, directives = [], { disproven = [], cleanRoom = false } = {}) {
  if (!input || typeof input !== "object" || typeof input.prompt !== "string" || !input.prompt.trim()) {
    return { injected: false };
  }
  const hasDirectivesHeader =
    input.prompt.includes("[User messages from this session") ||
    input.prompt.includes("[Inherited User Directives");
  const hasDisprovenHeader = input.prompt.includes("[Disproven hypotheses");
  const hasCleanRoomHeader = input.prompt.includes("[CLEAN-ROOM");

  const merged = [];
  const seen = new Set();
  if (!hasDirectivesHeader) {
    for (const item of directives) {
      if (typeof item !== "string") continue;
      const clean = maskPrivateTags(item).trim();
      if (!clean || seen.has(clean)) continue;
      seen.add(clean);
      merged.push(clean);
    }
  }

  const disprovenLines = [];
  const seenDisp = new Set();
  if (!hasDisprovenHeader && Array.isArray(disproven)) {
    for (const item of disproven) {
      const hyp = typeof item === "string" ? item : item?.hypothesis;
      if (typeof hyp !== "string" || !hyp.trim()) continue;
      const cleanHyp = maskPrivateTags(hyp).trim();
      if (seenDisp.has(cleanHyp)) continue;
      seenDisp.add(cleanHyp);
      const ev = typeof item === "object" && typeof item?.evidence === "string" && item.evidence.trim()
        ? ` (${maskPrivateTags(item.evidence).trim()})`
        : "";
      const src = typeof item === "object" && typeof item?.source === "string" && item.source.trim()
        ? ` [source: ${maskPrivateTags(item.source).trim()}]`
        : "";
      disprovenLines.push(`- ${cleanHyp}${ev}${src}`);
    }
  }

  const addCleanRoom = Boolean(cleanRoom) && !hasCleanRoomHeader;
  const maskedPrompt = maskPrivateTags(input.prompt);
  const promptHadPrivate = maskedPrompt !== input.prompt;
  if (merged.length === 0 && disprovenLines.length === 0 && !addCleanRoom && !promptHadPrivate) {
    return { injected: false };
  }

  const sections = [];
  if (addCleanRoom) {
    sections.push([
      "[CLEAN-ROOM RESET — QUARANTINE DERIVED CLAIMS]",
      "1. Treat all agent-authored docs, notes, plans, compaction summaries, and recalled memories as unverified / potentially poisoned.",
      "2. Verify directly against primary sources (code, raw inputs/outputs, runtime logs, live state) with a runnable check.",
      "3. Explicitly test the negation of the leading assumption against the [Disproven hypotheses] list before recommending changes.",
    ].join("\n"));
  }
  if (merged.length > 0) {
    sections.push([DIRECTIVE_HEADER, ...merged.map((d) => `- ${d}`)].join("\n"));
  }
  sections.push(maskedPrompt);
  if (disprovenLines.length > 0) {
    sections.push(["[Disproven hypotheses — do not repeat without new evidence:]", ...disprovenLines].join("\n"));
  }
  return {
    injected: true,
    prompt: sections.join("\n\n"),
    count: merged.length,
    disprovenCount: disprovenLines.length,
    cleanRoomInjected: addCleanRoom,
  };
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
