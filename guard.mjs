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

function parseDurationSeconds(tok) {
  if (typeof tok !== "string" || !tok) return null;
  if (/^inf(?:inity)?$/i.test(tok)) return Infinity;
  const m = tok.match(/^(\d+(?:\.\d+)?|\.\d+)([smhd])?$/i);
  if (!m) return null;
  const n = Number(m[1]);
  if (!Number.isFinite(n)) return null;
  const unit = m[2] ? m[2].toLowerCase() : "s";
  const mult = unit === "m" ? 60 : unit === "h" ? 3600 : unit === "d" ? 86400 : 1;
  return n * mult;
}

function extractSleepSeconds(tokens) {
  let total = 0;
  let sawDuration = false;
  for (let i = 1; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (tok === "--" || tok.startsWith("-")) continue;
    const secs = parseDurationSeconds(tok);
    if (secs === null) continue;
    if (secs === Infinity) return Infinity;
    total += secs;
    sawDuration = true;
  }
  return sawDuration ? total : 0;
}

function isTmpScriptCommand(stripped) {
  return (
    /(?:^|[\s'"=])\/(?:private\/)?tmp\/[^\s'"]+\.(?:py|sh|js|mjs|ts)\b/.test(stripped) ||
    /(?:^|&&|;|\s)cd\s+\/(?:private\/)?tmp\b/.test(stripped)
  );
}

function extractTimeoutSeconds(stripped) {
  let maxSecs = 0;
  for (const seg of splitShellSegments(stripped)) {
    const tokens = tokenizeSimple(seg.text);
    for (let i = 0; i < tokens.length; i += 1) {
      if (path.posix.basename(tokens[i]) !== "timeout") continue;
      let j = i + 1;
      while (j < tokens.length) {
        const t = tokens[j];
        if (t === "--") {
          j += 1;
          break;
        }
        if (t === "-k" || t === "-s" || t === "--kill-after" || t === "--signal") {
          j += 2;
          continue;
        }
        if (t.startsWith("-")) {
          j += 1;
          continue;
        }
        break;
      }
      if (j < tokens.length) {
        const secs = parseDurationSeconds(tokens[j]);
        if (secs !== null && secs > maxSecs) maxSecs = secs;
      }
      break;
    }
  }
  return maxSecs;
}

function extractLoopMultiplier(stripped) {
  let maxMult = 1;
  const seqRe = /\bfor\s+[A-Za-z_][A-Za-z0-9_]*\s+in\s+\$\(\s*seq\s+(?:\d+\s+)?(\d+)\s*\)/g;
  let m;
  while ((m = seqRe.exec(stripped)) !== null) {
    const n = Number.parseInt(m[1], 10);
    if (Number.isFinite(n) && n > maxMult) maxMult = n;
  }
  const braceRe = /\bfor\s+[A-Za-z_][A-Za-z0-9_]*\s+in\s+\{(\d+)\.\.(\d+)\}/g;
  while ((m = braceRe.exec(stripped)) !== null) {
    const a = Number.parseInt(m[1], 10);
    const b = Number.parseInt(m[2], 10);
    const n = Math.abs(b - a) + 1;
    if (Number.isFinite(n) && n > maxMult) maxMult = n;
  }
  const listRe = /\bfor\s+[A-Za-z_][A-Za-z0-9_]*\s+in\s+([^;\n$({]+);/g;
  while ((m = listRe.exec(stripped)) !== null) {
    const items = m[1].trim().split(/\s+/).filter(Boolean);
    if (items.length >= 2 && items.length > maxMult) maxMult = items.length;
  }
  return maxMult;
}

const LONG_BUILD_RE =
  /\b(?:cargo|cmake|xcodebuild|make|ninja|docker|podman|brew|npm\s+install|pip\s+install|uv\s+sync|git\s+clone|rsync)\b/;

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
        "[helm] DYLD_INSERT_LIBRARIES runtime injection requires explicit user approval.",
    };
  }
  if (/\b(CGEventTap|cghidEventTap)\b/.test(command) && /(?:>>?|<<|\btee\b)/.test(command)) {
    return {
      ask: true,
      message:
        "[helm] Global input tap / CGEventTap helper requires explicit user approval and critic verification.",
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
            "[helm] Global input tap / CGEventTap helper requires explicit user approval and critic verification.",
        };
      }
      if (verb === "tccutil") {
        return {
          ask: true,
          message: `[helm] TCC database modification ("tccutil") requires explicit user approval.`,
        };
      }
      if (verb === "sqlite3" && /TCC\.db/i.test(text) && SQL_WRITE_RE.test(text)) {
        return {
          ask: true,
          message: `[helm] Writing to TCC.db via sqlite3 requires explicit user approval.`,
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
            "[helm] Direct sqlite3 writes to live OpenCode/opencode-mem DBs risk WAL corruption or lock deadlocks. Prefer native tool APIs (e.g., tools.memory forget/list) or confirm explicitly.",
        };
      }
      if (verb === "gh" && tokens[1] === "repo" && tokens[2] === "delete") {
        return {
          ask: true,
          message:
            '[helm] Irreversible GitHub repository deletion ("gh repo delete") requires explicit user approval — verify repo ownership first.',
        };
      }
      if ((verb === "cp" || verb === "mv" || verb === "dd") && /TCC\.db/i.test(text)) {
        return {
          ask: true,
          message: `[helm] Modifying TCC.db files requires explicit user approval.`,
        };
      }
      if (
        (verb === "killall" || verb === "pkill") &&
        /\b(tccd|replayd|WindowServer)\b/.test(text)
      ) {
        return {
          ask: true,
          message: `[helm] Killing system daemon (${verb}) requires explicit user approval.`,
        };
      }
      if (verb === "security" && ["add-trusted-cert", "import"].includes(tokens[1] || "")) {
        return {
          ask: true,
          message: `[helm] Modifying keychain certificates ("security ${tokens[1]}") requires explicit user approval.`,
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
          message: `[helm] Modifying permissions/signatures/xattrs on system or /Applications path ("${verb}") requires explicit user approval.`,
        };
      }
      if (verb === "installer" && tokens.slice(1).includes("-pkg")) {
        return {
          ask: true,
          message: `[helm] Installing a macOS .pkg ("installer -pkg") requires explicit user approval.`,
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
          message: `[helm] Installing a macOS app/driver ("${verb} ${tokens[1]}") requires explicit user approval.`,
        };
      }
      if (verb === "systemextensionsctl" && ["reset", "developer", "uninstall"].includes(tokens[1] || "")) {
        return {
          ask: true,
          message: `[helm] System extension mutation ("systemextensionsctl ${tokens[1]}") requires explicit user approval.`,
        };
      }
      if (
        verb === "launchctl" &&
        ["bootstrap", "bootout", "disable", "enable", "load", "unload"].includes(tokens[1] || "")
      ) {
        return {
          ask: true,
          message: `[helm] launchd service mutation ("launchctl ${tokens[1]}") requires explicit user approval.`,
        };
      }
      if (verb === "osascript") {
        const source = text.includes("<<HEREDOC") && command ? command : text;
        if (GUI_OSASCRIPT_RE.test(source)) {
          return {
            ask: true,
            message: `[helm] Mutating GUI osascript requires explicit user approval.`,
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
    if (ch === ";" || ch === "|" || ch === "\n") {
      segments.push({ text: cur.trim(), sepAfter: ch });
      cur = "";
      continue;
    }
    if (
      ch === "&" &&
      command[i + 1] !== "&" &&
      command[i + 1] !== ">" &&
      command[i - 1] !== ">" &&
      command[i - 1] !== "<"
    ) {
      segments.push({ text: cur.trim(), sepAfter: "&" });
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
        "[helm] Active CGEventTap re-posting events without an eventSourceUserData self-tag causes an infinite feedback loop. Tag synthetic events and ignore tagged events, or use .listenOnly.",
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

function isDetachedBackgroundShell(stripped) {
  if (/(?:^|[\s;&|])(?:nohup|disown|setsid)\b/.test(stripped)) return true;
  if (/\bwait\b/.test(stripped)) return false;
  const cleaned = stripped
    .replace(/'[^']*'/g, "''")
    .replace(/"(?:\\.|[^"\\])*"/g, '""')
    .replace(/\d*>&[0-9-]+/g, " ")
    .replace(/&>>?/g, " ")
    .replace(/&&/g, " ");
  return /(?:^|[^&])&(?:\s*(?:$|\n|;|echo\b|printf\b))/.test(cleaned);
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
    _maxTimeoutSec = 0,
    protectedPids = [process.pid, process.ppid].filter((p) => Number.isInteger(p) && p > 1),
  } = options;
  if (typeof command !== "string" || !command.trim()) {
    return { effect: "allow", deny: false, ask: false };
  }
  const protectedPidSet = new Set(protectedPids.filter((p) => Number.isInteger(p) && p > 1));

  const stripped = stripHeredocs(command);
  const timeoutSec = Math.max(_maxTimeoutSec, extractTimeoutSeconds(stripped));
  if (
    /\b(?:while|until)\b[\s\S]{0,200}\bdo\b[\s\S]{0,200}\bsleep\s+\d+/.test(stripped) &&
    !(timeoutSec > 0 && timeoutSec <= 30)
  ) {
    return {
      effect: "deny",
      deny: true,
      ask: false,
      message:
        "[helm] Do not poll in a long or unbounded while/until sleep loop in shell (short `timeout <= 30` health checks are allowed). Run bounded commands directly or use `background: true` and end your turn to be notified automatically when it finishes.",
    };
  }
  if (/(?:^|[\s;&|])nohup\b/.test(stripped) && isTmpScriptCommand(stripped)) {
    return {
      effect: "deny",
      deny: true,
      ask: false,
      message:
        "[helm] Do not detach /tmp scratch scripts with nohup (it hides exit codes and causes polling loops). Run bounded directly with timeout (e.g. `timeout 120 python3 /tmp/probe.py`) or use `background: true`.",
    };
  }
  if (isTmpScriptCommand(stripped) && timeoutSec > 180) {
    return {
      effect: "deny",
      deny: true,
      ask: false,
      message: `[helm] Keep /tmp scratch script timeouts <= 180s (got ${timeoutSec}s). Bound the script's iterations instead of raising the timeout, or move a real long-running job into the workspace.`,
    };
  }
  const loopMult = extractLoopMultiplier(stripped);
  const effectiveTimeoutSec = timeoutSec * loopMult;
  if (loopMult >= 2 && timeoutSec > 300) {
    return {
      effect: "deny",
      deny: true,
      ask: false,
      message: `[helm] Do not wrap long timeouts (${timeoutSec}s x ${loopMult} = ${effectiveTimeoutSec}s) in a shell retry loop. Cap per-attempt timeout <= 180s and add an explicit inner iteration/room cap instead.`,
    };
  }
  const segments = splitShellSegments(stripped);

  // Group into pipelines (segments joined by `|`)
  const pipelines = [];
  let wrappedAsk = null;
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

  if (
    !LONG_BUILD_RE.test(stripped) &&
    (timeoutSec > 300 || (loopMult >= 2 && effectiveTimeoutSec > 360))
  ) {
    return {
      effect: "deny",
      deny: true,
      ask: false,
      message: `[helm] Long shell timeout (${effectiveTimeoutSec}s > 300s) is denied on non-build commands. Bound script iterations (e.g. MAX_ROOMS / RUNS=1, timeout <= 180s) instead of long sweeps.`,
    };
  }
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
              "[helm] Killing the active OpenCode host/service process aborts this session and breaks MCP/memory tools. Use native tool APIs instead of killing the daemon.",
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
            "[helm] Killing the active OpenCode host/service process aborts this session and breaks MCP/memory tools. Use native tool APIs instead of killing the daemon.",
        };
      }
      if (seg.verb === "sleep" && extractSleepSeconds(seg.tokens) >= 15) {
        return {
          effect: "deny",
          deny: true,
          ask: false,
          message:
            "[helm] Do not poll with `sleep >= 15s` in shell. Run bounded commands directly (e.g. `timeout 180 ...`) or use `background: true` and end your turn to be notified automatically when it finishes.",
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
                ? `[helm] Session is in /${sessionMode} read-only mode. Do not run mutating shell commands (${seg.verb}); run /go or reply "proceed" to unlock.`
                : `Agent "${agent}" is read-only. Do not mutate files, processes, or system state during diagnosis; report the verified fix and verification command for the build agent.`,
          };
        }
      }
    }

    if (_depth < 2) {
      for (const seg of pipe) {
        const inner = extractWrappedCommand(seg.verb, seg.tokens);
        if (inner) {
          const innerRes = evaluateShellPermission(inner, {
            ...options,
            _depth: _depth + 1,
            _maxTimeoutSec: timeoutSec,
          });
          if (innerRes.deny) return innerRes;
          if (innerRes.ask && !wrappedAsk) wrappedAsk = innerRes;
        }
      }
    }
  }

  if (_depth === 0 && !/^\s*ssh\b/.test(stripped) && isDetachedBackgroundShell(stripped)) {
    return {
      effect: "deny",
      deny: true,
      ask: false,
      message:
        "[helm] Do not detach background processes with nohup/disown/setsid or `&` (they are invisible to OpenCode's shell tracker and will not notify you when finished). Run the command directly with `background: true` (omit `timeout` for long builds/daemons).",
    };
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

export function evaluateSubagentRouting(tool, input) {
  if (tool !== "subagent" && tool !== "task") return { deny: false };
  if (!input || typeof input !== "object") return { deny: false };
  const agent = String(input.agent ?? input.subagent_type ?? "").trim().toLowerCase();
  if (agent !== "general") return { deny: false };
  const desc = String(input.description ?? "");
  const prompt = String(input.prompt ?? "");
  if (
    /\bantigravity\b/i.test(desc) ||
    /\b(?:consult|ask|use)\s+antigravity\b|\bexternal\s+second\s+opinion\b/i.test(prompt)
  ) {
    return {
      deny: true,
      reason: "antigravity_misroute",
      message:
        '[helm] Do not spawn `subagent(agent: "general")` to consult Antigravity — call the `antigravity` tool directly with `{ prompt, effort }`.',
    };
  }
  if (/\bread[- ]only\b/i.test(prompt) && /\bdo\s+not\s+(?:write|edit|modify)\b/i.test(prompt)) {
    return {
      deny: true,
      reason: "readonly_general_misroute",
      message:
        '[helm] Do not spawn mutating `subagent(agent: "general")` for a read-only task — use `analyst` (deep read-only), `explore` (fast scout), or `critic` (adversarial verification).',
    };
  }
  return { deny: false };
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
  /(?:\b(?:FAIL|FAILED|FAILURE|AssertionError|Traceback|TimeoutError|timed out|Segmentation fault|fatal error|command not found|could not compile|exit(?:ed)?(?:\s+with)?(?:\s+code)?\s*[:=]\s*[1-9]\d*|errors?:\s*[1-9]\d*)\b|\berror\[E\d+\]|\berror TS\d+\b|\brc\s*[:=]\s*[1-9]\d*\b)/i;
const ZERO_RESULT_MILESTONE_RE =
  /\b(?:gear\s*=\s*0|zero\s+(?:gear|ticks|accepts|drops|results|r0x8[3457])|no\s+(?:gear|r0x8[457]|drops|ticks|accepts)|0\s+gear|fail(?:ed)?|unwinnable|exhausted|silent|blocked|trash-only|not\s+found)\b/i;
const CHECK_PASS_CMD_RE =
  /\b(test\.sh|build\.sh|pytest|vitest|jest|mocha|cargo\s+(?:test|build|check)|go\s+test|npm\s+(?:test|run\s+(?:test|build))|bun\s+(?:run\s+)?(?:check|test|build|typecheck)|swift\s+(?:test|build)|node\s+--test)\b/i;
const BUILD_OR_TEST_CMD_RE =
  /\b(test\.sh|build\.sh|pytest|cargo|npm\s+(?:test|run\s+build)|bun\s+(?:run\s+)?(?:check|test|build|typecheck)|swift\s+(?:test|build)|go\s+test|node\s+--test|jest|vitest)\b|(?<![\w./-])(?:test|build)(?![\w.-])/i;
const SHELL_INPLACE_EDIT_RE =
  /\bperl\s+-[a-zA-Z]*i|\bsed\s+-i(?:\s|$|['"])|\bpython3?\b[\s\S]*\bopen\s*\([^)]*["'][wa]/;

function isShellInPlaceWorkspaceEdit(command) {
  if (typeof command !== "string" || !SHELL_INPLACE_EDIT_RE.test(command)) return false;
  const hasPerlOrSed = /\bperl\s+-[a-zA-Z]*i|\bsed\s+-i(?:\s|$|['"])/.test(command);
  if (hasPerlOrSed) {
    const nonTmp = command.replace(/\/tmp\/[^\s'"`),;]+/g, "");
    if (command.includes("/tmp/") && !/\.(?:[cm]?[jt]sx?|py|rs|go|swift|sh|json|toml|yaml|yml|md)\b/.test(nonTmp)) {
      return false;
    }
    return true;
  }
  const openMatches = [...command.matchAll(/\bopen\s*\(\s*([^,)]+)[^)]*["'][wa]/g)];
  if (openMatches.length === 0) return false;
  return openMatches.some((m) => !/^['"]?\/tmp\//.test(m[1].trim()));
}
const NON_EXEC_CHECK_RE =
  /\b(?:py_compile|ruff|flake8|eslint)\b|\bast\.parse\s*\(|\bnode\s+--check\b|\b(?:bash|sh|zsh)\s+-n\b|(?:^|\s)(?:--help|-h)(?:\s|$)/i;
const NON_CHECK_SHELL_VERBS = new Set([
  "cat", "head", "tail", "sed", "nl", "grep", "rg", "find", "ls", "stat", "wc",
  "diff", "file", "which", "type", "date", "echo", "printf", "ps", "pgrep",
  "lsof", "pwd", "env", "id", "uname", "awk", "sort", "uniq", "tr", "cut",
  "mdfind", "kill", "pkill", "sleep", "rm", "mv", "cp", "mkdir", "chmod",
  "touch", "true", "false", "test", "[",
  "cd", "pushd", "popd", "export", "unset", "set", "local", "declare", "typeset",
  "source", ".", "for", "done", "then", "else", "fi",
]);
const READ_ONLY_GIT_SUBCOMMANDS = new Set([
  "status", "diff", "log", "show", "branch", "rev-parse", "ls-files", "describe", "tag",
]);

function extractGitSubcommand(tokens) {
  const skipArgFlags = new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace"]);
  for (let i = 1; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (skipArgFlags.has(tok)) {
      i += 1;
      continue;
    }
    if (tok.startsWith("-")) continue;
    return tok;
  }
  return "";
}

function getRunnableCheckSegments(command) {
  if (typeof command !== "string" || !command.trim()) return [];
  if (isPlainFileInspectShell(command)) return [];
  const segments = splitShellSegments(stripHeredocs(command));
  const runnable = [];
  for (const seg of segments) {
    if (!seg.text) continue;
    const segText = seg.text.trim().replace(/^(?:do|then|else)\s+/, "");
    if (!segText) continue;
    if (NON_EXEC_CHECK_RE.test(segText)) continue;
    const { verb } = extractVerb(segText);
    if (!verb) continue;
    if (NON_CHECK_SHELL_VERBS.has(verb) || verb === "git") continue;
    runnable.push({ ...seg, text: segText, verb });
  }
  return runnable;
}

function matchesRunnableCommand(command, re) {
  return getRunnableCheckSegments(command).some((seg) => re.test(seg.text));
}

export function isNonCheckShell(command) {
  return getRunnableCheckSegments(command).length === 0;
}
const NON_RUNNER_VERBS = new Set(["git", "ls", "stat", "wc", "diff", "file", "chmod", "cp", "mv", "rm", "touch", "mkdir", "which"]);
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

function matchesDeclaredCheck(cmd, declaredCheck) {
  if (typeof cmd !== "string" || typeof declaredCheck !== "string") return false;
  const normCmd = cmd.trim().replace(/\s+/g, " ");
  const normCheck = declaredCheck.trim().replace(/\s+/g, " ");
  if (!normCmd || !normCheck) return false;
  return normCmd === normCheck || normCmd.includes(normCheck);
}

function runsEditedTarget(cmd, target) {
  if (typeof cmd !== "string" || typeof target !== "string" || !target) return false;
  const base = path.basename(target);
  if (!base || base === "__file__" || base === "__tmp_helper__" || base === "__system__") return false;
  const targetRe = new RegExp(`(?:^|[\\s/"'=])${escapeRegExp(base)}(?:$|[\\s"'():])`);
  for (const seg of getRunnableCheckSegments(cmd)) {
    if (NON_RUNNER_VERBS.has(seg.verb)) continue;
    if (seg.text.includes(target) || targetRe.test(seg.text)) return true;
  }
  return false;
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

function extractContextMessageText(msg) {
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
    const trimmedStart = raw.trimStart();
    if (trimmedStart.startsWith("[helm]") || trimmedStart.startsWith("[debug-guard]")) return false;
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

function extractCommittedCompactionKeys(messages) {
  const keys = [];
  for (const m of messages) {
    if (!m || typeof m !== "object") continue;
    if (m.type === "compaction") {
      if (m.status === "running" || m.status === "failed") continue;
      const key =
        typeof m.id === "string" && m.id
          ? m.id
          : `compaction:${m.time?.created ?? (typeof m.summary === "string" ? m.summary.slice(0, 64) : "anon")}`;
      keys.push(key);
    } else if (m.role === "user" && extractContextMessageText(m).includes("<conversation-checkpoint>")) {
      const key =
        typeof m.id === "string" && m.id
          ? m.id
          : `checkpoint:${extractContextMessageText(m).slice(0, 64)}`;
      keys.push(key);
    }
  }
  return keys;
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
  wallClockStallMs = 15 * 60_000,
  nowFn = Date.now,
  checkpointAttempts = 8,
  alertAttempts = 16,
  stopAttempts = null,
  stopMode = "ask",
  gateMode = "soft",
  maxParallelSubagents = 3,
  gitSnapshotFn = captureGitSnapshot,
  hasActiveAutomation = null,
} = {}) {
  const MAX_CHECKED_SHELL_IDS = 50;
  const WATCHER_MILESTONE_RE = /\b(?:watcher|automation|monitor(?:ing)?\s+(?:automation|timer|cron)|cron)\b/i;
  const sessions = new Map();
  const resolvedDirectivesDir = directivesPath === null ? null : (directivesDir ?? (typeof directivesPath === "string" ? directivesPath : null));
  const resolvedLedgerDir = ledgerPath === null ? null : (ledgerDir ?? (typeof ledgerPath === "string" ? ledgerPath : null));
  const normalizedGateMode = gateMode === "advisory" ? "advisory" : "soft";
  const normalizedStopMode = stopMode === "gate" ? "gate" : "ask";
  const resolvedStopAttempts = typeof stopAttempts === "number" && stopAttempts > 0 ? stopAttempts : null;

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
      disproven: s.disproven.map((d) => ({
        hypothesis: maskPrivateTags(d.hypothesis),
        evidence: maskPrivateTags(d.evidence),
        ts: d.ts,
      })),
      attemptsSinceProgress: s.attemptsSinceProgress,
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
      checkedShellIDs: [...s.checkedShellIDs].slice(-MAX_CHECKED_SHELL_IDS),
      compactionCount: s.compactionCount,
      seenCompactionIds: [...s.seenCompactionIds],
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
    const totalAttempts = Number.isFinite(l?.totalAttempts) ? l.totalAttempts : 0;
    const gatedTargets = new Set(Array.isArray(l?.gatedTargets) ? l.gatedTargets : []);
    const checkedShellIDs = new Set(
      Array.isArray(l?.checkedShellIDs)
        ? l.checkedShellIDs.filter((x) => typeof x === "string" && x).slice(-MAX_CHECKED_SHELL_IDS)
        : [],
    );
    const compactionCount = Number.isFinite(l?.compactionCount) ? l.compactionCount : 0;
    const seenCompactionIds = new Set(
      Array.isArray(l?.seenCompactionIds) ? l.seenCompactionIds.filter((x) => typeof x === "string" && x) : [],
    );
    const migratedCompaction = !Array.isArray(l?.seenCompactionIds) && compactionCount > 0;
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
      breakerTripsByTarget: new Map(),
      gatedTargets,
      checkedShellIDs,
      gateCount: gatedTargets.size,
      consecutiveCheckFailures: 0,
      failedCheckTargets: new Set(),
      tmpAttemptsSinceProgress: 0,
      awaitingCheckTarget: null,
      pendingAttemptAfterEdit: false,
      compactionCount,
      seenCompactionIds,
      migratedCompaction,
      pendingCompactionNudge: false,
      budgetCheckpointsSent: new Set(),
      editedFiles: new Set(),
      editCount: 0,
      diffTipSent: false,
      seqEditFile: null,
      seqEditCount: 0,
      toolsSinceProgress,
      progressUpdatedAt,
      lastProgressMs: nowFn(),
      wallClockStallNudgedAtMs: 0,
      missingChecklistNudged: steps.length > 0 || plan.milestones.length > 0,
      directives: loadPersistedDirectives(sessionID),
      activeCriticChildren: new Map(),
      lastNudgeByType: Object.create(null),
      hasActivity: Boolean(l?.hasActivity),
      goal,
      focus,
      steps,
      plan,
      reached,
      disproven,
      attemptsSinceProgress,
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
      s.compactionCount > 0 ||
      s.evolution.length > 0,
    );
    const openStep = s.steps.find((st) => st.status === "in_progress" || st.status === "pending");
    let checklistStale = false;
    if (openStep) {
      if (s.toolsSinceProgress >= 10) {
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
      totalAttempts: s.totalAttempts,
      checkpointAttempts,
      alertAttempts,
      stopAttempts: resolvedStopAttempts,
      lastCheck: s.lastCheck ? { ...s.lastCheck } : null,
      gatedTargets: [...s.gatedTargets],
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
    const compactionKeys = extractCommittedCompactionKeys(messages);
    for (const key of compactionKeys) {
      if (s.seenCompactionIds.has(key)) continue;
      s.seenCompactionIds.add(key);
      if (s.migratedCompaction) {
        s.migratedCompaction = false;
        notifyStateChange(sessionID, s);
      } else {
        recordCompaction(sessionID);
      }
    }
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

  function registerActiveCriticChild(sessionID, childID, kind = "critic") {
    if (!sessionID || !childID) return;
    const s = getSession(sessionID);
    s.activeCriticChildren.set(String(childID), {
      startedAt: nowFn(),
      nudged: false,
      kind: kind === "general" ? "general" : "critic",
    });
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
    s.gatedTargets.clear();
    s.breakerTripsByTarget.clear();
    s.consecutiveCheckFailures = 0;
    s.failedCheckTargets.clear();
    s.seqEditFile = null;
    s.seqEditCount = 0;
    delete s.lastNudgeByType.repeated_errors;
    delete s.lastNudgeByType.loop;
    delete s.lastNudgeByType.empty_diag;
    s.pendingAttemptAfterEdit = false;
    s.stopBudgetNudged = false;
    s.attemptsSinceProgress = 0;
    s.tmpAttemptsSinceProgress = 0;
    s.nextCheckpointAt = checkpointAttempts > 0 ? checkpointAttempts : Infinity;
    s.alertAttemptsFired = false;
    const appended = appendDirective(s, sessionID, effectiveText, id);
    if (hasSession && (hasText || appended)) {
      notifyStateChange(sessionID, s, { persist: s.hasActivity || s.totalAttempts > 0 || s.plan.milestones.length > 0 });
    }
  }

  function recordCompaction(sessionID) {
    if (!sessionID) return;
    const s = getSession(sessionID);
    s.compactionCount += 1;
    if (s.compactionCount >= 2) {
      s.pendingCompactionNudge = true;
    }
    pushEvolution(s, "compaction", `Compaction #${s.compactionCount}`);
    notifyStateChange(sessionID, s);
  }

  function buildCheckinNote(s, sessionID) {
    const lines = [
      `[helm] Progress check-in: ${s.attemptsSinceProgress} attempt(s) since last milestone (${s.totalAttempts} total; ${s.disproven.length} disproven).`,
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
    lines.push(
      'Stop iterating the same approach: invoke `critic`, `analyst`, or `antigravity` (external second opinion) with raw primary evidence to challenge your assumptions, record what was disproven via `progress({ action: "disproven", ... })`, or pivot to another requirement.',
    );
    const hasOpenStep = s.steps.some((st) => st.status === "in_progress" || st.status === "pending");
    if (hasOpenStep && s.toolsSinceProgress >= 10) {
      lines.push("Also refresh your stale checklist via progress({ focus, steps }).");
    }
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

  function applyMilestoneReached(s, sessionID, milestone, evidence, workDir, { resetCounters = true } = {}) {
    const norm = milestone.toLowerCase();
    const already = s.reached.some((r) => r.milestone.trim().toLowerCase() === norm);
    if (already) return { added: false, resetCounters: false, isZeroResult: false };
    const isZeroResult = ZERO_RESULT_MILESTONE_RE.test(`${milestone} ${evidence}`);
    const shouldReset = resetCounters && !isZeroResult;
    const snap = gitSnapshotFn(workDir);
    const entry = {
      milestone,
      evidence,
      ts: nowIso(),
      snapshotSha: snap?.snapshotSha ?? null,
      diffStat: snap?.diffStat ? maskPrivateTags(snap.diffStat) : null,
    };
    s.reached.push(entry);
    if (shouldReset) {
      s.attemptsSinceProgress = 0;
      s.tmpAttemptsSinceProgress = 0;
      s.lastProgressMs = nowFn();
      s.wallClockStallNudgedAtMs = 0;
      s.nextCheckpointAt = checkpointAttempts > 0 ? checkpointAttempts : Infinity;
      s.alertAttemptsFired = false;
      s.stopBudgetNudged = false;
      s.fixCycles.clear();
      s.breakerTripsByTarget.clear();
      s.gatedTargets.clear();
      s.consecutiveCheckFailures = 0;
      s.awaitingCheckTarget = null;
      delete s.lastNudgeByType.circuit_breaker;
    }
    pushEvolution(s, "milestone", `Reached: ${milestone}`, evidence || undefined);
    onEvent?.("progress_reached", {
      sessionID,
      milestone,
      snapshotSha: entry.snapshotSha,
      resetCounters: shouldReset,
      zeroResult: isZeroResult,
    });
    return { added: true, resetCounters: shouldReset, isZeroResult };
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
      let sawZeroResult = false;
      const unverifiedWatchers = [];
      if (Array.isArray(args.steps)) {
        const prevCount = s.steps.length;
        const prevActive = s.steps.find((st) => st.status === "in_progress")?.title ?? null;
        const nextSteps = normalizeStepsList(args.steps, s.steps);
        const watched =
          typeof hasActiveAutomation === "function" &&
          nextSteps.some((st) => st.status === "done" && WATCHER_MILESTONE_RE.test(st.title))
            ? hasActiveAutomation(sessionID)
            : null;
        if (watched === false) {
          for (let i = 0; i < nextSteps.length; i += 1) {
            const st = nextSteps[i];
            if (st.status === "done" && WATCHER_MILESTONE_RE.test(st.title)) {
              nextSteps[i] = { ...st, status: "in_progress" };
              unverifiedWatchers.push(st.title);
              onEvent?.("watcher_milestone_unverified", { sessionID, milestone: st.title });
            }
          }
        }
        const nextActive = nextSteps.find((st) => st.status === "in_progress")?.title ?? null;
        s.steps = nextSteps;
        s.plan.milestones = nextSteps.map((st) => st.title);
        s.plan.updatedAt = nowIso();
        changed = true;

        for (const st of nextSteps) {
          if (st.status === "done") {
            const res = applyMilestoneReached(s, sessionID, st.title, st.note ?? "", workDir, {
              resetCounters: s.consecutiveCheckFailures === 0,
            });
            if (res.added) reachedNew = true;
            if (res.isZeroResult) sawZeroResult = true;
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
        s.toolsSinceProgress = 0;
        s.progressUpdatedAt = nowIso();
        if (s.steps.length > 0 || s.plan.milestones.length > 0) {
          s.missingChecklistNudged = true;
        }
        s.hasActivity = true;
        notifyStateChange(sessionID, s);
      }
      let summary = formatProgressSummary(sessionID, s);
      for (const title of unverifiedWatchers) {
        summary += `\n[helm] Cannot mark "${title}" done: no active automation exists for this session. Create an active automation (10-15m cadence) first.`;
      }
      return sawZeroResult
        ? `${summary}\n[helm] Note: zero-result/failed step notes do not reset stall or circuit-breaker counters — use status: "failed" or progress({ action: "disproven", hypothesis, evidence }).`
        : summary;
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
      s.toolsSinceProgress = 0;
      s.progressUpdatedAt = tsNow;
      if (s.steps.length > 0 || s.plan.milestones.length > 0) {
        s.missingChecklistNudged = true;
      }
      s.hasActivity = true;
      pushEvolution(s, "milestone", `Plan updated (${milestones.length} milestone(s))`, check ?? undefined);
      notifyStateChange(sessionID, s);
      return formatProgressSummary(sessionID, s);
    }

    if (action === "reached") {
      const milestone = maskPrivateTags(String(args.milestone ?? "").trim());
      const evidence = maskPrivateTags(String(args.evidence ?? "").trim());
      if (!milestone) return formatProgressSummary(sessionID, s);
      if (
        WATCHER_MILESTONE_RE.test(milestone) &&
        typeof hasActiveAutomation === "function" &&
        hasActiveAutomation(sessionID) === false
      ) {
        onEvent?.("watcher_milestone_unverified", { sessionID, milestone });
        const summary = formatProgressSummary(sessionID, s);
        return `${summary}\n[helm] Cannot mark "${milestone}" done: no active automation exists for this session. Create an active automation (10-15m cadence) first.`;
      }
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
      const reachedRes = applyMilestoneReached(s, sessionID, milestone, evidence, workDir, {
        resetCounters: true,
      });
      if (reachedRes.added || stepsSynced) {
        s.toolsSinceProgress = 0;
        s.progressUpdatedAt = tsNow;
        notifyStateChange(sessionID, s);
      }
      const summary = formatProgressSummary(sessionID, s);
      return reachedRes.isZeroResult
        ? `${summary}\n[helm] Note: zero-result/failed step notes do not reset stall or circuit-breaker counters — use status: "failed" or progress({ action: "disproven", hypothesis, evidence }).`
        : summary;
    }

    if (action === "disproven") {
      const hypothesis = maskPrivateTags(String(args.hypothesis ?? "").trim());
      const evidence = maskPrivateTags(String(args.evidence ?? "").trim());
      if (hypothesis) {
        const norm = hypothesis.toLowerCase();
        if (!s.disproven.some((d) => d.hypothesis.trim().toLowerCase() === norm)) {
          s.disproven.push({ hypothesis, evidence, ts: nowIso() });
        }
        // Unlocks soft-gate without resetting attemptsSinceProgress.
        s.fixCycles.clear();
        s.breakerTripsByTarget.clear();
        s.gatedTargets.clear();
        s.consecutiveCheckFailures = 0;
        s.failedCheckTargets.clear();
        s.tmpAttemptsSinceProgress = 0;
        s.lastProgressMs = nowFn();
        s.wallClockStallNudgedAtMs = 0;
        s.awaitingCheckTarget = null;
        delete s.lastNudgeByType.circuit_breaker;
        pushEvolution(s, "disproven", `Disproven: ${hypothesis}`, evidence || undefined);
        onEvent?.("progress_disproven", { sessionID, hypothesis });
        notifyStateChange(sessionID, s);
      }
      return formatProgressSummary(sessionID, s);
    }

    return formatProgressSummary(sessionID, s);
  }

  function getDisprovenHypotheses(sessionID) {
    if (!sessionID) return [];
    const s = sessions.get(sessionID);
    const list = s ? s.disproven : (loadPersistedLedger(sessionID)?.disproven ?? []);
    if (!Array.isArray(list)) return [];
    return list.map((d) => ({
      hypothesis: maskPrivateTags(String(d?.hypothesis ?? "")),
      evidence: maskPrivateTags(String(d?.evidence ?? "")),
      ts: d?.ts ?? null,
    }));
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
        lines.push(`  - ${maskPrivateTags(d.hypothesis)}${ev}`);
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

  function recordToolAfter({ sessionID, agent = null, tool, input, status, text, errorMessage }) {
    if (!sessionID) return null;
    const s = getSession(sessionID);
    s.step += 1;
    s.runSteps += 1;

    const trimmed = typeof text === "string" ? text.trim() : "";
    const subKind = status === "completed" ? getSubagentKind(tool, input) : null;
    const isAdvisorConsult =
      status === "completed" && tool === "antigravity" && !trimmed.startsWith("Antigravity advisor failed:");
    const resetAnalysisGates = () => {
      s.fixCycles.clear();
      s.breakerTripsByTarget.clear();
      s.gatedTargets.clear();
      s.consecutiveCheckFailures = 0;
      s.failedCheckTargets.clear();
      s.tmpAttemptsSinceProgress = 0;
      s.lastProgressMs = nowFn();
      s.wallClockStallNudgedAtMs = 0;
      s.awaitingCheckTarget = null;
      delete s.lastNudgeByType.circuit_breaker;
      delete s.lastNudgeByType.micro_edit_tip;
      s.seqEditFile = null;
      s.seqEditCount = 0;
    };
    let stateMutated = false;
    if (subKind === "critic") {
      resetAnalysisGates();
      s.editedFiles.clear();
      s.editCount = 0;
      s.diffTipSent = false;
      pushEvolution(s, "critic", "Invoked critic subagent");
      stateMutated = true;
    } else if (subKind === "analyst") {
      resetAnalysisGates();
      pushEvolution(s, "analyst", "Invoked analyst subagent");
      stateMutated = true;
    } else if (isAdvisorConsult) {
      resetAnalysisGates();
      pushEvolution(s, "advisor", "Consulted Antigravity advisor");
      stateMutated = true;
    }

    let compactionNote = null;
    if (s.pendingCompactionNudge && status === "completed") {
      s.pendingCompactionNudge = false;
      compactionNote =
        `[helm] Session has auto-compacted ${s.compactionCount}x. ` +
        "Re-anchor on the LATEST user goal (not superseded earlier goals) and raw files on disk; persist critical findings via the memory tool if needed, and consider pausing for a fresh session after 2+ compactions if context is drifting.";
    }

    const sig = `${tool}:${normalizeInput(tool, input)}`;
    const isError = status === "error";
    const isEmpty = !isError && trimmed.length === 0;
    const isEmptyDiag = tool === "shell" && isEmpty && isDiagnosticShellCommand(input);
    const fixTarget = getFixTarget(tool, input);
    const isFix = fixTarget !== null;
    const errorSig = isError ? String(errorMessage ?? "").slice(0, 120) : "";

    const extraTips = [];
    const isReadOnlySubagent = READ_ONLY_AGENTS.has(agent);

    const budgetThresholds = status === "completed" ? SUBAGENT_BUDGET_CHECKPOINTS[agent] : null;
    if (budgetThresholds) {
      for (let i = 0; i < budgetThresholds.length; i += 1) {
        const threshold = budgetThresholds[i];
        if (s.runSteps >= threshold && !s.budgetCheckpointsSent.has(threshold)) {
          s.budgetCheckpointsSent.add(threshold);
          onEvent?.("budget_tip", { sessionID, agent, step: s.runSteps, threshold });
          if (i === budgetThresholds.length - 1 && budgetThresholds.length > 1) {
            extraTips.push(
              `[helm] Wrap-up checkpoint (${s.runSteps} tool calls, approaching step limit): stop chasing new branches, synthesize verified findings with exact file:line citations, and return to the parent (it can send a follow-up if needed).`,
            );
          } else {
            extraTips.push(
              `[helm] Budget checkpoint (${s.runSteps} tool calls): parallelize remaining reads/greps or use one short python3/node script for large structured files; if you already have solid findings or hit diminishing returns, synthesize and return them now.`,
            );
          }
          break;
        }
      }
    }

    const isPlainFileInspect =
      tool === "shell" && status === "completed" && !isError && isPlainFileInspectShell(input?.command);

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
          const kind = info.kind || "critic";
          onEvent?.("active_child_edit_tip", { sessionID, childID: cid, agent: kind });
          extraTips.push(
            kind === "general"
              ? `[helm] A \`general\` subagent (${cid}) is still running in the background — editing workspace files concurrently risks edit collisions.`
              : `[helm] A \`critic\` subagent (${cid}) is still running in the background — editing workspace files now will make its review stale.`,
          );
          break;
        }
      }
    }

    if (status === "completed" && !isError && !isReadOnlySubagent) {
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
            `[helm] Batch check (${s.seqEditCount} sequential edits to "${path.basename(fixTarget)}" without running a check): run a verification check before stacking more patches, or consolidate edits cleanly.`,
          );
        }
      }
    }

    const cmd = tool === "shell" ? String(input?.command ?? "") : "";
    const isCheckRun = tool === "shell" && !isNonCheckShell(cmd);
    const isBgLaunch =
      tool === "shell" &&
      (input?.background === true || /\(shell ID:\s*[^)\s]+\)/.test(trimmed));

    if (
      isCheckRun &&
      !isBgLaunch &&
      status === "completed" &&
      !isError &&
      !s.diffTipSent &&
      (s.editedFiles.size >= 3 || s.editCount >= 8) &&
      !CHECK_FAILURE_RE.test(trimmed) &&
      matchesRunnableCommand(cmd, BUILD_OR_TEST_CMD_RE)
    ) {
      s.diffTipSent = true;
      onEvent?.("diff_tip", {
        sessionID,
        files: s.editedFiles.size,
        edits: s.editCount,
      });
      extraTips.push(
        `[helm] Tip: ${s.editedFiles.size} file(s) edited (${s.editCount} edits) in this batch — before finishing, consider a quick git diff check (drop any disproven speculative edits) or a fresh-context critic review if you changed timing, state-machine, or core logic.`,
      );
    }

    const withCompaction = (msg) => {
      const parts = [msg, compactionNote, ...extraTips].filter(Boolean);
      return parts.length ? parts.join("\n\n") : null;
    };

    const isRedirectedEmpty =
      tool === "shell" &&
      trimmed.length === 0 &&
      />(?:\s*\/(?:private\/)?tmp\/|\s*[^\s;&|]+\.log\b)/.test(cmd);
    const isTmpProbe = /(?:^|\s|&&|;)(?:cd\s+\/tmp\b|\/tmp\/[^\s;]+\.py\b)/.test(cmd);
    const declaredCheck = s.plan?.check ?? null;
    const isCheckFailure =
      isError ||
      (isCheckRun &&
        !isBgLaunch &&
        CHECK_FAILURE_RE.test(trimmed) &&
        (!isTmpProbe ||
          Boolean(declaredCheck && matchesDeclaredCheck(cmd, declaredCheck)) ||
          matchesRunnableCommand(cmd, CHECK_PASS_CMD_RE)));
    const isCheckPass =
      !isCheckFailure &&
      !isBgLaunch &&
      !isRedirectedEmpty &&
      isCheckRun &&
      (declaredCheck
        ? matchesDeclaredCheck(cmd, declaredCheck) || matchesRunnableCommand(cmd, CHECK_PASS_CMD_RE)
        : matchesRunnableCommand(cmd, CHECK_PASS_CMD_RE) ||
          (s.awaitingCheckTarget && runsEditedTarget(cmd, s.awaitingCheckTarget)));

    if (isFix) {
      s.awaitingCheckTarget = fixTarget;
      s.pendingAttemptAfterEdit = true;
      if (fixTarget !== "__system__") {
        const rawEditPath =
          LOCKED_WRITE_TOOLS.has(tool) && input && typeof input === "object"
            ? input.filePath || input.path
            : null;
        const editDisplay = rawEditPath ? path.basename(String(rawEditPath)) : path.basename(fixTarget);
        pushEvolution(s, "edit", `Edited ${editDisplay}`);
      }
      stateMutated = true;
    } else {
      if (isCheckRun && !isBgLaunch && s.pendingAttemptAfterEdit) {
        s.pendingAttemptAfterEdit = false;
        s.totalAttempts += 1;
        s.attemptsSinceProgress += 1;
        if (s.awaitingCheckTarget === "__tmp_helper__") {
          s.tmpAttemptsSinceProgress += 1;
          if (
            s.tmpAttemptsSinceProgress >= 3 &&
            normalizedGateMode !== "advisory" &&
            !s.gatedTargets.has("__tmp_helper__")
          ) {
            s.gatedTargets.add("__tmp_helper__");
            s.gateCount += 1;
            pushEvolution(s, "gate", "Gated tmp probe scripts after 3 zero-progress attempts");
            stateMutated = true;
            onEvent?.("circuit_breaker_gate", {
              sessionID,
              target: "tmp probe scripts",
              trips: s.tmpAttemptsSinceProgress,
              gateMode: normalizedGateMode,
            });
            extraTips.push(
              `[helm] Temporarily gated /tmp probe scripts after ${s.tmpAttemptsSinceProgress} edit-run cycles without a reached milestone or diagnosis. Stop writing new /tmp probes — spawn read-only \`analyst\` (fresh context on primary source/logs), invoke \`critic\` (to falsify your premise), or consult \`antigravity\` (external second opinion), or record what was ruled out via \`progress({ action: "disproven", hypothesis, evidence })\` to unlock.`,
            );
          }
        }
        pushEvolution(s, "attempt", `Attempt #${s.totalAttempts}: ${cmd.trim().slice(0, 80)}`);
        stateMutated = true;
      }

      if (
        isCheckRun &&
        !isBgLaunch &&
        (isCheckPass || isCheckFailure || (declaredCheck && matchesDeclaredCheck(cmd, declaredCheck)))
      ) {
        const passed = !isCheckFailure && isCheckPass;
        s.lastCheck = {
          command: maskPrivateTags(cmd.trim()).slice(0, 200),
          passed,
          exitCode: isError ? 1 : (isCheckFailure ? 1 : 0),
          ts: nowIso(),
        };
        pushEvolution(
          s,
          passed ? "check_pass" : "check_fail",
          `${passed ? "Check passed" : "Check failed"}: ${cmd.trim().slice(0, 80)}`,
        );
        stateMutated = true;
      }

      if (declaredCheck && isCheckRun && !isCheckFailure && matchesDeclaredCheck(cmd, declaredCheck)) {
        s.attemptsSinceProgress = 0;
        s.tmpAttemptsSinceProgress = 0;
        s.lastProgressMs = nowFn();
        s.wallClockStallNudgedAtMs = 0;
        s.nextCheckpointAt = checkpointAttempts > 0 ? checkpointAttempts : Infinity;
        s.alertAttemptsFired = false;
        s.stopBudgetNudged = false;
        s.gatedTargets.clear();
        s.breakerTripsByTarget.clear();
        s.fixCycles.clear();
        s.consecutiveCheckFailures = 0;
        s.failedCheckTargets.clear();
        delete s.lastNudgeByType.circuit_breaker;
        stateMutated = true;
      }

      if (isCheckRun && isCheckFailure) {
        s.consecutiveCheckFailures += 1;
        if (s.awaitingCheckTarget) s.failedCheckTargets.add(s.awaitingCheckTarget);
      } else if (isCheckRun && !isBgLaunch && isCheckPass && !isCheckFailure) {
        s.consecutiveCheckFailures = 0;
        s.failedCheckTargets.clear();
        if (s.gatedTargets.size > 0 || s.breakerTripsByTarget.size > 0 || s.fixCycles.size > 0) {
          s.gatedTargets.clear();
          s.breakerTripsByTarget.clear();
          s.fixCycles.clear();
          delete s.lastNudgeByType.circuit_breaker;
          stateMutated = true;
        }
      }

      if (s.awaitingCheckTarget && isCheckFailure) {
        s.fixCycles.set(s.awaitingCheckTarget, (s.fixCycles.get(s.awaitingCheckTarget) ?? 0) + 1);
        s.awaitingCheckTarget = null;
      } else if (s.awaitingCheckTarget && isCheckPass) {
        s.fixCycles.delete(s.awaitingCheckTarget);
        s.awaitingCheckTarget = null;
      }
    }

    if (status === "completed" && !isError && !isReadOnlySubagent && tool !== "progress") {
      const openStep =
        s.steps.find((st) => st.status === "in_progress") ??
        s.steps.find((st) => st.status === "pending");
      if (openStep) {
        s.toolsSinceProgress += 1;
        if (s.toolsSinceProgress === 25 || (s.toolsSinceProgress > 25 && (s.toolsSinceProgress - 25) % 25 === 0)) {
          stateMutated = true;
          extraTips.push(
            `[helm] Progress checklist is stale (${s.toolsSinceProgress} tools since last update; open step: "${openStep.title}"). Call progress({ focus, steps }) to refresh your focus — do NOT mark zero-result or failed experiments "done" (use status: "failed" or action: "disproven").`,
          );
        }
      } else if (
        !s.missingChecklistNudged &&
        (isFix || isCheckRun) &&
        s.steps.length === 0 &&
        s.plan.milestones.length === 0 &&
        s.runSteps >= 10 &&
        (s.consecutiveCheckFailures >= 2 || (s.attemptsSinceProgress >= 5 && s.lastCheck?.passed !== true))
      ) {
        s.missingChecklistNudged = true;
        extraTips.push(
          `[helm] No progress checklist recorded after ${s.runSteps} tool calls. Call progress({ goal, focus, steps }) so progress and disproven hypotheses stay tracked.`,
        );
      }
    }

    const nowMsVal = nowFn();
    if (
      wallClockStallMs > 0 &&
      nowMsVal - s.lastProgressMs >= wallClockStallMs &&
      (s.consecutiveCheckFailures >= 2 || s.attemptsSinceProgress >= 3) &&
      nowMsVal - s.wallClockStallNudgedAtMs >= wallClockStallMs
    ) {
      s.wallClockStallNudgedAtMs = nowMsVal;
      const elapsedMin = Math.max(1, Math.round((nowMsVal - s.lastProgressMs) / 60_000));
      onEvent?.("wall_clock_stall", {
        sessionID,
        elapsedMin,
        attemptsSinceProgress: s.attemptsSinceProgress,
        consecutiveCheckFailures: s.consecutiveCheckFailures,
      });
      extraTips.push(
        `[helm] Wall-clock stall (${elapsedMin}m without a milestone; ${s.attemptsSinceProgress} attempts, ${s.consecutiveCheckFailures} consecutive check failures). Stop running slow live retries — invoke \`analyst\` (raw files/logs) or \`antigravity\` (external second opinion), and record ruled-out ideas via \`progress({ action: "disproven", ... })\`.`,
      );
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
      extraTips.push(
        `[helm] ${s.attemptsSinceProgress} edit-run attempts without reaching a milestone. Break the loop yourself: spawn read-only \`analyst\` in a fresh context with raw primary files/logs to find the missing invariant, invoke \`critic\` with your hypothesis and disproven list, or consult \`antigravity\` (external second opinion) before making another edit.`,
      );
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
          `[helm] Opt-in stop budget reached (${s.attemptsSinceProgress}/${resolvedStopAttempts} attempts since last milestone). Ask the user before continuing or record a reached milestone.`,
        );
      }
    }

    s.history.push({ tool, sig, isError, isEmpty, isEmptyDiag, isFix, isPlainFileInspect, errorSig, step: s.step });
    if (s.history.length > windowSize) s.history.shift();

    const finalize = (msg) => {
      if (stateMutated) notifyStateChange(sessionID, s);
      return withCompaction(msg);
    };

    const maybeArmSessionSpinGate = () => {
      const crossFileSpin = s.consecutiveCheckFailures >= 4 && s.failedCheckTargets.size >= 2;
      if (
        !isCheckFailure ||
        s.gatedTargets.has("__session__") ||
        !((crossFileSpin && s.gatedTargets.size === 0) || s.consecutiveCheckFailures >= 7)
      ) {
        return null;
      }
      s.gatedTargets.add("__session__");
      s.gateCount += 1;
      pushEvolution(s, "gate", "Gated edits after 4+ consecutive failed checks");
      stateMutated = true;
      onEvent?.("circuit_breaker_gate", {
        sessionID,
        target: "session",
        trips: s.consecutiveCheckFailures,
        gateMode: normalizedGateMode,
      });
      return normalizedGateMode === "advisory"
        ? `[helm] Advisory: ${s.consecutiveCheckFailures} consecutive check failures — pause editing and invoke \`critic\`, \`analyst\`, or \`antigravity\` (external second opinion) with raw primary evidence, or record \`progress({ action: "disproven", ... })\`.`
        : `[helm] Session edits are temporarily gated after ${s.consecutiveCheckFailures} consecutive failed checks. Invoke \`critic\`, \`analyst\`, or \`antigravity\` (external second opinion) with raw primary evidence, log \`progress\` (\`disproven\` or \`reached\`), or pass the declared check.`;
    };

    // 1. 3-Strikes circuit breaker (highest priority)
    const maxTargetCycles = Math.max(0, ...s.fixCycles.values());
    const errOrEmptyCount = s.history.filter((h) => h.isError || h.isEmptyDiag).length;
    const threeStrikesReady =
      (maxTargetCycles >= 3 && !isFix) || (s.step >= 12 && errOrEmptyCount >= 4);
    if (threeStrikesReady && canNudge(s, "circuit_breaker", 5)) {
      markNudged(s, "circuit_breaker");
      const newlyGated = [];
      let hitThirdGate = false;
      for (const [k, v] of s.fixCycles) {
        if (v >= 3) {
          s.fixCycles.delete(k);
          if (isWorkspaceEditTarget(k) || k === "__tmp_helper__") {
            const trips = (s.breakerTripsByTarget.get(k) ?? 0) + 1;
            s.breakerTripsByTarget.set(k, trips);
            if (trips >= 2) {
              if (!s.gatedTargets.has(k)) {
                s.gateCount += 1;
                if (s.gateCount >= 3) hitThirdGate = true;
              }
              s.gatedTargets.add(k);
              const label = k === "__tmp_helper__" ? "tmp probe scripts" : path.basename(k);
              newlyGated.push(label);
              pushEvolution(s, "gate", `Gated ${label} (mode: ${normalizedGateMode})`);
              stateMutated = true;
              onEvent?.("circuit_breaker_gate", {
                sessionID,
                target: label,
                trips,
                gateMode: normalizedGateMode,
              });
            }
          }
        }
      }
      const sessionNotice = maybeArmSessionSpinGate();
      const gateNotice = newlyGated.length
        ? normalizedGateMode === "advisory"
          ? ` (Advisory: "${newlyGated.join('", "')}" hit 2+ 3-strikes trips — consider \`critic\`, \`analyst\`, \`antigravity\`, or \`progress\`.)`
          : ` Edits to "${newlyGated.join('", "')}" are now temporarily gated until you invoke \`critic\`, \`analyst\`, or \`antigravity\`, log \`progress\`, or pass the declared check.`
        : "";
      const extraSession = sessionNotice ? `\n\n${sessionNotice}` : "";
      const thirdGateNote = hitThirdGate ? `\n\n${buildCheckinNote(s, sessionID)}` : "";
      return finalize(
        "[helm] 3-strikes circuit breaker: stop patching and do NOT rationalize residual symptoms. " +
          "List disproven hypotheses plus 2 competing hypotheses in a different subsystem/layer, " +
          `or hand off only (symptom + raw evidence + disproven list) to \`critic\`, \`analyst\`, or \`antigravity\` (external second opinion).${gateNotice}${extraSession}${thirdGateNote}`,
      );
    }

    const sessionGateNotice = maybeArmSessionSpinGate();
    if (sessionGateNotice) {
      return finalize(sessionGateNotice);
    }

    // 2. Repeated errors (>=3 errors in last 5 calls)
    const recent5 = s.history.slice(-5);
    const recentErrors = recent5.filter((h) => h.isError).length;
    if (recentErrors >= 3 && canNudge(s, "repeated_errors")) {
      markNudged(s, "repeated_errors");
      return finalize(
        `[helm] ${recentErrors} of the last ${recent5.length} tool calls errored. ` +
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
          "[helm] Alternating loop detected (A->B->A->B). " +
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
        `[helm] Repeated identical "${tool}" call (${sameBadCount}x) with empty/error output. ` +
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
            "[helm] 2+ consecutive empty diagnostic shell outputs. " +
              "Assume a silent failure, shell builtin collision (e.g., `type <cmd>`), or wrong predicate — verify stderr/exit code before proceeding.",
          );
        }
        return finalize(
          "[helm] Empty output from diagnostic shell command. " +
            "Do not assume 'nothing found' — check exit status, stderr, quoting, and `type <cmd>`.",
        );
      }
    }

    return finalize(null);
  }

  function evaluateGatedEdit(sessionID, tool, input) {
    if (!sessionID) return { deny: false };
    const s = sessions.get(sessionID);
    if (!s) return { deny: false };
    if (tool === "shell") {
      if (
        normalizedGateMode !== "advisory" &&
        s.gatedTargets.has("__session__") &&
        isShellInPlaceWorkspaceEdit(input?.command)
      ) {
        return {
          deny: true,
          message:
            "[helm] Session edits are temporarily gated after 4+ consecutive failed checks (including in-place shell edits). " +
            "Invoke `critic`, `analyst`, or `antigravity`, log `progress` (`disproven` or `reached`), or pass a verification check to unlock.",
        };
      }
      return { deny: false };
    }
    if (!LOCKED_WRITE_TOOLS.has(tool)) return { deny: false };
    if (
      resolvedStopAttempts !== null &&
      normalizedStopMode === "gate" &&
      s.attemptsSinceProgress >= resolvedStopAttempts
    ) {
      return {
        deny: true,
        message:
          `[helm] Opt-in stop budget reached (${s.attemptsSinceProgress}/${resolvedStopAttempts} attempts since last milestone). ` +
          "Record a `progress` milestone or get a user reply before making further edits.",
      };
    }
    if (normalizedGateMode === "advisory" || s.gatedTargets.size === 0) return { deny: false };
    const target = getFixTarget(tool, input);
    const isCodeTarget = Boolean(target && (isWorkspaceEditTarget(target) || target === "__tmp_helper__"));
    if (isCodeTarget && s.gatedTargets.has(target)) {
      const label = target === "__tmp_helper__" ? "tmp probe scripts" : path.basename(target);
      return {
        deny: true,
        message:
          `[helm] Temporarily gated edits to "${label}" after repeated failed or inconclusive edit-check cycles. ` +
          "Stop patching it blindly — invoke `critic`, `analyst`, or `antigravity` (external second opinion), log `progress` (`reached` or `disproven`), or pass the declared check.",
      };
    }
    if (isCodeTarget && s.gatedTargets.has("__session__")) {
      return {
        deny: true,
        message:
          "[helm] Session edits are temporarily gated after 4+ consecutive failed checks. " +
          "Invoke `critic`, `analyst`, or `antigravity` (external second opinion) with raw primary evidence, log `progress` (`disproven` or `reached`), or pass the declared check.",
      };
    }
    return { deny: false };
  }

  function isShellChecked(sessionID, shellID) {
    if (!sessionID || !shellID) return false;
    const inMem = sessions.get(sessionID);
    if (inMem) return inMem.checkedShellIDs.has(shellID);
    const persisted = loadPersistedLedger(sessionID);
    return Array.isArray(persisted?.checkedShellIDs) && persisted.checkedShellIDs.includes(shellID);
  }

  function markShellChecked(sessionID, shellID) {
    if (!sessionID || !shellID) return;
    const s = getSession(sessionID);
    s.checkedShellIDs.delete(shellID);
    s.checkedShellIDs.add(shellID);
    while (s.checkedShellIDs.size > MAX_CHECKED_SHELL_IDS) {
      s.checkedShellIDs.delete(s.checkedShellIDs.values().next().value);
    }
    persistLedger(sessionID, s);
  }

  return {
    resetSession,
    onUserPrompt,
    syncDirectivesFromMessages,
    getPinnedDirectives,
    getDisprovenHypotheses,
    getCompactionLedgerSection,
    getSessionState,
    recordProgress,
    registerActiveCriticChild,
    clearActiveCriticChild,
    evaluateGatedEdit,
    recordCompaction,
    recordToolAfter,
    isShellChecked,
    markShellChecked,
  };
}

/**
 * Prepend inherited parent user directives (and optional disproven hypotheses) to a subagent prompt (idempotent).
 */
export function injectDirectivesIntoSubagentInput(input, directives = [], { disproven = [] } = {}) {
  if (!input || typeof input !== "object" || typeof input.prompt !== "string" || !input.prompt.trim()) {
    return { injected: false };
  }
  const hasDirectivesHeader =
    input.prompt.includes("[User messages from this session") ||
    input.prompt.includes("[Inherited User Directives");
  const hasDisprovenHeader = input.prompt.includes("[Disproven hypotheses");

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
      disprovenLines.push(`- ${cleanHyp}${ev}`);
    }
  }

  const maskedPrompt = maskPrivateTags(input.prompt);
  const promptHadPrivate = maskedPrompt !== input.prompt;
  if (merged.length === 0 && disprovenLines.length === 0 && !promptHadPrivate) {
    return { injected: false };
  }

  const sections = [];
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
          '[helm] Session is in /debug read-only mode. Run /go or reply "fix it" to allow edits.',
      };
    }

    const targetPath = input && typeof input === "object" ? input.filePath ?? input.path : "";
    if (isInsideDir(targetPath, planDir)) {
      return { deny: false };
    }
    return {
      deny: true,
      message:
        '[helm] Session is in /plan read-only mode (only ~/.opencode/plan/* writable). Run /go or reply "proceed" to execute.',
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
const DEFAULT_SHELL_REPEAT_MS = 15 * 60_000;

/**
 * Create a read-only checker returning whether a session has an active OpenCode automation.
 * Fails open (returns null) if sqlite3 is missing, DB is unreadable/locked, or sessionID is invalid.
 */
export function createAutomationChecker({
  dbPath = path.join(os.homedir(), ".local", "share", "opencode", "opencode.db"),
} = {}) {
  return function hasActiveAutomation(sessionID) {
    if (typeof sessionID !== "string" || !/^[A-Za-z0-9_-]+$/.test(sessionID)) return null;
    if (!dbPath || !fs.existsSync(dbPath)) return null;
    try {
      const out = execFileSync(
        "sqlite3",
        [
          "-readonly",
          dbPath,
          `SELECT count(*) FROM automation WHERE session_id = '${sessionID}' AND status = 'active';`,
        ],
        { encoding: "utf8", timeout: 1000, stdio: ["ignore", "pipe", "ignore"] },
      ).trim();
      const count = Number.parseInt(out, 10);
      if (!Number.isFinite(count)) return null;
      return count > 0;
    } catch {
      return null;
    }
  };
}

/**
 * Resolve recurring fallback check-in interval in ms for unwatched shells (`0` disables; defaults to 15 min).
 */
export function resolveShellRepeatMs(options = {}, env = process.env) {
  const secOpt = options?.shellRepeatSeconds;
  if (secOpt !== undefined && secOpt !== null && secOpt !== "") {
    const n = Number(secOpt);
    if (Number.isFinite(n) && n >= 0) return Math.round(n * 1000);
  }
  const minOpt = options?.shellRepeatMinutes;
  if (minOpt !== undefined && minOpt !== null && minOpt !== "") {
    const n = Number(minOpt);
    if (Number.isFinite(n) && n >= 0) return Math.round(n * 60_000);
  }
  const envSec = env?.OPENCODE_HELM_SHELL_REPEAT_SEC;
  if (typeof envSec === "string" && envSec.trim() !== "") {
    const n = Number(envSec);
    if (Number.isFinite(n) && n >= 0) return Math.round(n * 1000);
  }
  return DEFAULT_SHELL_REPEAT_MS;
}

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
  const envSec = env?.OPENCODE_HELM_SHELL_CHECKIN_SEC ?? env?.OPENCODE_DEBUG_GUARD_SHELL_CHECKIN_SEC;
  if (typeof envSec === "string" && envSec.trim() !== "") {
    const n = Number(envSec);
    if (Number.isFinite(n) && n >= 0) return Math.round(n * 1000);
  }
  return DEFAULT_SHELL_CHECKIN_MS;
}

/**
 * Schedule a one-shot non-destructive check-in when a session stays idle on a background shell.
 */
function extractScriptTokens(command) {
  if (typeof command !== "string" || !command) return [];
  const scripts = new Set();
  const re = /(?:^|[\s/="'])([A-Za-z0-9._-]+\.(?:py|m?js|ts|sh))\b/g;
  let m;
  while ((m = re.exec(command)) !== null) {
    scripts.add(m[1]);
  }
  return [...scripts];
}

export function createShellWatchdog({
  checkinMs = DEFAULT_SHELL_CHECKIN_MS,
  repeatUnwatchedMs = DEFAULT_SHELL_REPEAT_MS,
  hasActiveAutomation = null,
  isShellChecked = null,
  markShellChecked = null,
  onCheckin = null,
  setTimer = setTimeout,
  clearTimer = clearTimeout,
} = {}) {
  const pendingBySession = new Map();
  const activeBySession = new Map();
  const checkedShellIDs = new Set();
  const persistentShellIDs = new Set();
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

  function recordActiveShell(sessionID, shellID, command, outPath = null) {
    if (!sessionID || !shellID) return;
    let map = activeBySession.get(sessionID);
    if (!map) {
      map = new Map();
      activeBySession.set(sessionID, map);
    }
    const existing = map.get(shellID);
    map.set(shellID, {
      command: String(command ?? existing?.command ?? ""),
      outPath: outPath ?? existing?.outPath ?? null,
      scripts: extractScriptTokens(String(command ?? existing?.command ?? "")),
      nudgedEdit: existing?.nudgedEdit ?? false,
    });
  }

  function recordToolAfter({ sessionID = null, tool, input = null, status, text } = {}) {
    if (tool !== "shell" || status !== "completed" || typeof text !== "string" || !text) return;
    const idMatch = text.match(/\(shell ID:\s*([^)\s]+)\)/);
    if (!idMatch) return;
    const shellID = idMatch[1];
    if (input?.persistent === true) {
      rememberBounded(persistentShellIDs, shellID);
    }
    const outMatch = text.match(/Output is streaming to:\s*(\S+)/);
    const outPath = outMatch ? outMatch[1] : null;
    if (outPath) {
      rememberBounded(shellOutPaths, shellID, outPath);
    }
    if (sessionID) {
      recordActiveShell(sessionID, shellID, input?.command ?? "", outPath);
    }
  }

  function cancelSession(sessionID) {
    if (!sessionID) return;
    const entry = pendingBySession.get(sessionID);
    if (!entry) return;
    clearTimer(entry.timer);
    pendingBySession.delete(sessionID);
  }

  function cancelShell(shellID, sessionID = null) {
    if (!shellID) return;
    persistentShellIDs.delete(shellID);
    for (const [sid, entry] of pendingBySession.entries()) {
      if (entry.shellID === shellID && (!sessionID || sid === sessionID)) {
        clearTimer(entry.timer);
        pendingBySession.delete(sid);
      }
    }
    if (sessionID) {
      const map = activeBySession.get(sessionID);
      if (map) {
        map.delete(shellID);
        if (map.size === 0) activeBySession.delete(sessionID);
      }
    } else {
      for (const [sid, map] of activeBySession.entries()) {
        map.delete(shellID);
        if (map.size === 0) activeBySession.delete(sid);
      }
    }
  }

  function getActiveShells(sessionID) {
    if (!sessionID) return [];
    const map = activeBySession.get(sessionID);
    if (!map) return [];
    return [...map.entries()].map(([shellID, info]) => ({ shellID, ...info }));
  }

  function evaluateConcurrentBgShell(sessionID, tool, input) {
    if (!sessionID || tool !== "shell" || input?.background !== true) return { deny: false };
    const map = activeBySession.get(sessionID);
    if (!map || map.size === 0) return { deny: false };
    const nextCmd = String(input?.command ?? "");
    const nextScripts = extractScriptTokens(nextCmd);
    const nextNorm = nextCmd.trim().replace(/\s+/g, " ").slice(0, 60);
    for (const [shellID, info] of map.entries()) {
      const sharesScript = nextScripts.length > 0 && info.scripts.some((s) => nextScripts.includes(s));
      const samePrefix =
        nextScripts.length === 0 &&
        nextNorm.length > 0 &&
        info.command.trim().replace(/\s+/g, " ").slice(0, 60) === nextNorm;
      if (sharesScript || samePrefix) {
        const shortCmd = info.command.trim().replace(/\s+/g, " ").slice(0, 100);
        return {
          deny: true,
          activeShellIDs: [...map.keys()],
          message: `[helm] Background shell ${shellID} is still running (${shortCmd}). Check its output or kill it before launching another background run so processes do not collide.`,
        };
      }
    }
    return { deny: false };
  }

  function checkActiveBgEditTip(sessionID, tool, input) {
    if (!sessionID || !LOCKED_WRITE_TOOLS.has(tool)) return null;
    const map = activeBySession.get(sessionID);
    if (!map || map.size === 0) return null;
    const rawPath = input && typeof input === "object" ? (input.filePath || input.path) : null;
    if (!rawPath) return null;
    const base = path.basename(String(rawPath));
    for (const [shellID, info] of map.entries()) {
      if (!info.nudgedEdit && info.scripts.includes(base)) {
        info.nudgedEdit = true;
        return `[helm] Background shell ${shellID} is still running ${base} — kill it before launching a new run so two instances do not collide.`;
      }
    }
    return null;
  }

  function onToolBefore({ sessionID, tool, input } = {}) {
    if (!sessionID || tool !== "shell") return;
    const entry = pendingBySession.get(sessionID);
    if (!entry) return;
    const cmd = typeof input?.command === "string" ? input.command : "";
    if (!cmd) return;
    const outPath = shellOutPaths.get(entry.shellID);
    if (
      /\b(?:kill|pkill|killall)\b/.test(cmd) ||
      cmd.includes(entry.shellID) ||
      (outPath && cmd.includes(outPath))
    ) {
      cancelSession(sessionID);
    }
  }

  function onIdle({ sessionID, background } = {}) {
    if (!sessionID || !Array.isArray(background)) {
      cancelSession(sessionID);
      return;
    }
    const liveOwned = background.filter(
      (b) => b && b.kind === "shell" && b.sessionID === sessionID && b.shellID,
    );
    const liveIds = new Set(liveOwned.map((b) => b.shellID));
    const existingActive = activeBySession.get(sessionID);
    if (existingActive) {
      for (const sid of [...existingActive.keys()]) {
        if (!liveIds.has(sid)) existingActive.delete(sid);
      }
      if (existingActive.size === 0) activeBySession.delete(sessionID);
    }
    for (const b of liveOwned) {
      recordActiveShell(sessionID, b.shellID, b.command ?? "", shellOutPaths.get(b.shellID) ?? null);
    }
    const existing = pendingBySession.get(sessionID);
    if (existing && !liveIds.has(existing.shellID)) {
      cancelSession(sessionID);
    }
    if (checkinMs <= 0) {
      cancelSession(sessionID);
      return;
    }
    const watched =
      typeof hasActiveAutomation === "function" ? hasActiveAutomation(sessionID) : null;
    if (watched === true) {
      cancelSession(sessionID);
      return;
    }
    const checkableOwned = liveOwned.filter(
      (b) => !(b.persistent === true || persistentShellIDs.has(b.shellID)),
    );
    const ownedShells = checkableOwned.filter(
      (b) => !(checkedShellIDs.has(b.shellID) || isShellChecked?.(sessionID, b.shellID)),
    );
    const isRepeat = ownedShells.length === 0;
    let target = null;
    let delayMs = checkinMs;
    if (!isRepeat) {
      target = ownedShells[0];
    } else if (watched === false && repeatUnwatchedMs > 0 && checkableOwned.length > 0) {
      target = checkableOwned[0];
      delayMs = repeatUnwatchedMs;
    } else {
      cancelSession(sessionID);
      return;
    }
    if (existing && existing.shellID === target.shellID && liveIds.has(existing.shellID)) return;

    cancelSession(sessionID);
    const timer = setTimer(() => {
      pendingBySession.delete(sessionID);
      rememberBounded(checkedShellIDs, target.shellID);
      markShellChecked?.(sessionID, target.shellID);
      const elapsedSec = Math.max(1, Math.round(delayMs / 1000));
      const outPath = shellOutPaths.get(target.shellID) ?? null;
      const shortCmd = String(target.command ?? "").trim().replace(/\s+/g, " ").slice(0, 120);
      const durLabel = elapsedSec >= 60 && elapsedSec % 60 === 0 ? `${elapsedSec / 60}m` : `${elapsedSec}s`;
      const outHint = outPath ? ` (${outPath})` : "";
      const missingAutoHint =
        watched === false
          ? " No active automation is monitoring this session — if this is an intentional long run, create a 15-minute automation so stalls are caught."
          : "";
      const text =
        `[helm] Background shell ${target.shellID} has been running for ${durLabel} without exiting` +
        (shortCmd ? ` (${shortCmd})` : "") +
        `. Check the tail of its output${outHint} once right now: if it is hung, looping, or misconfigured (e.g. missing explicit limits/timeout), kill it and fix the command; if it is an intentional long run making steady progress, briefly report progress and keep waiting.` +
        missingAutoHint;
      Promise.resolve(
        onCheckin?.({ sessionID, shellID: target.shellID, command: shortCmd, outPath, elapsedSec, text }),
      ).catch(() => {});
    }, delayMs);
    if (timer && typeof timer.unref === "function") timer.unref();
    pendingBySession.set(sessionID, { shellID: target.shellID, command: target.command, timer });
  }

  function dispose() {
    for (const entry of pendingBySession.values()) {
      clearTimer(entry.timer);
    }
    pendingBySession.clear();
    activeBySession.clear();
    checkedShellIDs.clear();
    persistentShellIDs.clear();
    shellOutPaths.clear();
  }

  return {
    recordToolAfter,
    onToolBefore,
    onIdle,
    evaluateConcurrentBgShell,
    checkActiveBgEditTip,
    getActiveShells,
    cancelSession,
    cancelShell,
    dispose,
  };
}
