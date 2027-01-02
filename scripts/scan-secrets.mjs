#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

export const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "coverage",
  "vendor",
]);

export const DEFAULT_MAX_FILE_BYTES = 1024 * 1024;
export const MAX_DIR_DEPTH = 64;
const BINARY_PROBE_BYTES = 8192;
const READ_CHUNK_BYTES = 64 * 1024;

// Build header pattern dynamically so this source file does not match itself.
const PRIVATE_KEY_RE = new RegExp(
  "-----" +
    "BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?" +
    "-----" +
    "|---- BEGIN SSH2 (?:ENCRYPTED )?PRIVATE KEY ----",
  "g"
);

const ENV_KEYWORDS =
  "(?:PASSWORD|PASSWD|SECRET|SECRET_KEY|SECRET_ACCESS_KEY|TOKEN|API_KEY|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY)";

// Unquoted source-code expressions (not literals) that the case-insensitive rule must ignore.
function isCodeReference(value) {
  const v = value.replace(/[,;]+$/, "");
  return (
    /^[A-Za-z_$]+$/.test(v.replace(/_/g, "")) ||
    /^[A-Za-z_$][\w$]{0,31}(?:\??\.[A-Za-z_$][\w$]{0,31})+$/.test(v) ||
    /^[A-Za-z_$][\w$.]*(?:\(.*\)|\[.*\]|\()$/.test(v)
  );
}

export const RULES = [
  {
    name: "aws-access-key",
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    name: "github-token",
    regex: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g,
  },
  {
    name: "github-fine-grained-pat",
    regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  },
  {
    name: "private-key-block",
    regex: PRIVATE_KEY_RE,
  },
  {
    name: "slack-token",
    regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  },
  {
    name: "slack-token",
    regex: /\bxapp-[A-Za-z0-9-]{10,}\b/g,
  },
  {
    name: "stripe-key",
    regex: /\b[sr]k_live_[A-Za-z0-9]{16,}\b/g,
  },
  {
    name: "npm-token",
    regex: /\bnpm_[A-Za-z0-9]{36}\b/g,
  },
  {
    name: "google-api-key",
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
  },
  {
    name: "ai-provider-sk-token",
    regex: /\bsk-(?:proj-|ant-api\d*-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    name: "url-credentials",
    regex:
      /\b[a-z][a-z0-9+.-]{1,15}:\/\/[^/\s:?#@"'`<>]{1,64}:([^/\s?#@"'`<>]{6,})@[^\s/"'`<>]+/gi,
    valueGroup: 1,
    filterPlaceholder: true,
  },
  {
    name: "generic-secret-assignment",
    regex:
      /(?:^|[^A-Za-z0-9_-])[A-Za-z0-9_-]{0,40}(?:password|passwd|secret(?:[_-]?key)?|token|api[_-]?key|private[_-]?key|access[_-]?key|auth[_-]?key)["']?\s*[:=]\s*(["'])((?:\\.|(?!\1)[^\\\r\n]){12,})\1/gi,
    valueGroup: 2,
    generic: true,
    filterPlaceholder: true,
  },
  {
    name: "env-secret-assignment",
    regex: new RegExp(
      `^\\s*(?:export\\s+)?(?:[A-Z0-9_]{0,64}_)?${ENV_KEYWORDS}\\s*=\\s*([^\\s"'#]{12,})\\s*(?:#.*)?$`,
      "gm"
    ),
    valueGroup: 1,
    generic: true,
    filterPlaceholder: true,
  },
  {
    // Any key case, INI/YAML/properties style.
    name: "env-secret-assignment",
    regex: new RegExp(
      `^\\s*(?:-\\s+)?(?:export\\s+)?(?:[A-Z0-9_.-]{0,64}[_.-])?${ENV_KEYWORDS}\\s*[=:]\\s*([^\\s"'#]{12,})\\s*(?:#.*)?$`,
      "gim"
    ),
    valueGroup: 1,
    generic: true,
    filterPlaceholder: true,
    ignoreValue: isCodeReference,
  },
];

const PLACEHOLDER_RE =
  /^(?:(?:your|example|sample|placeholder|changeme|replace)[-_].+|changeme|change[-_]?me|replace[-_]?me|example|placeholder|dummy|sample|redacted|todo|none|null|undefined|password|secret|token|pass|x{4,}|\*{4,}|<[^>]+>)$/i;

function isPlaceholderValue(value) {
  const trimmed = value.trim();
  if (!trimmed) {
    return true;
  }
  if (
    /^\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Z_][A-Z0-9_]*)$/.test(trimmed) ||
    (trimmed.startsWith("<") && trimmed.endsWith(">")) ||
    (trimmed.startsWith("{{") && trimmed.endsWith("}}"))
  ) {
    return true;
  }
  if (/^(.)\1{5,}$/.test(trimmed)) {
    return true;
  }
  return PLACEHOLDER_RE.test(trimmed);
}

export function redactSecret(value) {
  if (!value || value.length <= 8) {
    return "****";
  }
  return `****${value.slice(-4)}`;
}

export function isBinaryBuffer(buf) {
  const limit = Math.min(buf.length, BINARY_PROBE_BYTES);
  for (let i = 0; i < limit; i += 1) {
    if (buf[i] === 0) {
      return true;
    }
  }
  return false;
}

function overlapsRange(start, end, ranges) {
  for (const [rStart, rEnd] of ranges) {
    if (start < rEnd && end > rStart) {
      return true;
    }
  }
  return false;
}

export function scanText(text, displayPath = "<memory>") {
  const findings = [];
  const lines = text.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n").split("\n");

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx += 1) {
    const line = lines[lineIdx];
    const lineNumber = lineIdx + 1;
    const seenOnLine = new Set();
    const specificRanges = [];

    for (const rule of RULES) {
      const flags = rule.regex.flags.includes("d")
        ? rule.regex.flags
        : `${rule.regex.flags}d`;
      const re = new RegExp(rule.regex.source, flags);
      let match;
      while ((match = re.exec(line)) !== null) {
        const hasGroup = typeof rule.valueGroup === "number";
        const rawValue = hasGroup ? match[rule.valueGroup] : match[0];
        if (!rawValue) {
          continue;
        }
        if (
          (rule.filterPlaceholder && isPlaceholderValue(rawValue)) ||
          rule.ignoreValue?.(rawValue)
        ) {
          continue;
        }

        const span = hasGroup ? match.indices[rule.valueGroup] : match.indices[0];
        const valueOffset = span[0];
        const valueEnd = span[1];

        if (rule.generic && overlapsRange(valueOffset, valueEnd, specificRanges)) {
          continue;
        }

        const dedupeKey = `${rule.name}:${valueOffset}:${rawValue.length}`;
        if (seenOnLine.has(dedupeKey)) {
          continue;
        }
        seenOnLine.add(dedupeKey);

        if (!rule.generic) {
          specificRanges.push([valueOffset, valueEnd]);
        }

        findings.push({
          path: displayPath,
          line: lineNumber,
          rule: rule.name,
          redacted: rule.name === "private-key-block" ? "****" : redactSecret(rawValue),
        });
      }
    }
  }

  return findings;
}

// NUL bytes never hide content: scan once with NULs as separators and once with
// them removed (covers BOM-less UTF-16/32 and NUL-split tokens).
function scanContent(text, displayPath) {
  if (!text.includes("\u0000")) {
    return scanText(text, displayPath);
  }
  const unique = new Map();
  for (const replacement of [" ", ""]) {
    for (const finding of scanText(text.replaceAll("\u0000", replacement), displayPath)) {
      unique.set(`${finding.line}:${finding.rule}:${finding.redacted}`, finding);
    }
  }
  return [...unique.values()];
}

function toDisplayPath(filePath, baseDir) {
  const relPath = path.relative(baseDir, filePath);
  const isWithinBase =
    relPath !== ".." &&
    !relPath.startsWith(`..${path.sep}`) &&
    !path.isAbsolute(relPath);
  return (relPath && isWithinBase ? relPath : filePath)
    .split(path.sep)
    .join("/");
}

function resolveMaxFileBytes(raw) {
  if (raw === undefined) {
    return DEFAULT_MAX_FILE_BYTES;
  }
  if (!Number.isInteger(raw) || raw < 1) {
    throw new RangeError("maxFileBytes must be a positive integer");
  }
  return raw;
}

function readBoundedFile(filePath, maxFileBytes) {
  const openFlags =
    fs.constants.O_RDONLY |
    (process.platform !== "win32" && fs.constants.O_NOFOLLOW
      ? fs.constants.O_NOFOLLOW
      : 0);
  let fd;
  try {
    fd = fs.openSync(filePath, openFlags);
  } catch (err) {
    if (err && err.code === "ELOOP") {
      return { skipped: true };
    }
    throw err;
  }

  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) {
      return { skipped: true };
    }
    if (stat.size > maxFileBytes) {
      return { tooLarge: true };
    }
    const chunks = [];
    let total = 0;
    const limit = maxFileBytes + 1;

    while (total < limit) {
      const toRead = Math.min(READ_CHUNK_BYTES, limit - total);
      const buf = Buffer.allocUnsafe(toRead);
      const bytesRead = fs.readSync(fd, buf, 0, toRead, null);
      if (bytesRead === 0) {
        break;
      }
      chunks.push(bytesRead === toRead ? buf : buf.subarray(0, bytesRead));
      total += bytesRead;
    }

    if (total > maxFileBytes) {
      return { tooLarge: true };
    }
    return { buffer: Buffer.concat(chunks, total) };
  } finally {
    fs.closeSync(fd);
  }
}

function decodeTextBuffer(buf) {
  if (buf.length >= 2) {
    // Reject UTF-32LE BOM (FF FE 00 00) as binary rather than UTF-16LE.
    const isUtf32Le =
      buf.length >= 4 &&
      buf[0] === 0xff &&
      buf[1] === 0xfe &&
      buf[2] === 0x00 &&
      buf[3] === 0x00;
    if (buf[0] === 0xff && buf[1] === 0xfe && !isUtf32Le) {
      const body = buf.subarray(2);
      const evenLen = body.length - (body.length % 2);
      const text = body.subarray(0, evenLen).toString("utf16le");
      return text;
    }
    if (buf[0] === 0xfe && buf[1] === 0xff) {
      const body = buf.subarray(2);
      const evenLen = body.length - (body.length % 2);
      const swapped = Buffer.from(body.subarray(0, evenLen));
      swapped.swap16();
      const text = swapped.toString("utf16le");
      return text;
    }
  }
  if (isBinaryBuffer(buf)) {
    return buf.toString("latin1");
  }
  return buf.toString("utf8");
}

export function scanFile(filePath, baseDir = process.cwd(), options = {}) {
  const maxFileBytes = resolveMaxFileBytes(options.maxFileBytes);
  const warnings = options.warnings;
  const displayPath = toDisplayPath(filePath, baseDir);

  let readResult;
  try {
    readResult = readBoundedFile(filePath, maxFileBytes);
  } catch (err) {
    if (Array.isArray(warnings)) {
      warnings.push({
        path: displayPath,
        code: "read-error",
        message: `Unreadable file (${err.code || "I/O error"})`,
      });
      return [];
    }
    throw err;
  }

  if (readResult.skipped) {
    warnings?.push({
      path: displayPath,
      code: "skipped-target",
      message: "Not a regular file; nothing was scanned",
    });
    return [];
  }
  if (readResult.tooLarge) {
    if (Array.isArray(warnings)) {
      warnings.push({
        path: displayPath,
        code: "file-too-large",
        message: `Skipped file exceeding ${maxFileBytes} byte limit`,
      });
    }
    return [];
  }
  return scanContent(decodeTextBuffer(readResult.buffer), displayPath);
}

function walkPath(targetPath, baseDir, findings, options, depth = 0) {
  let stat;
  try {
    stat = fs.lstatSync(targetPath);
  } catch (err) {
    if (Array.isArray(options.warnings)) {
      options.warnings.push({
        path: toDisplayPath(targetPath, baseDir),
        code: "read-error",
        message: `Cannot stat path (${err.code || "I/O error"})`,
      });
      return;
    }
    throw err;
  }

  // Links found during traversal are skipped by design; a link or special file
  // named directly by the caller must not look like a clean scan.
  if (depth === 0 && !stat.isFile() && !stat.isDirectory()) {
    options.warnings?.push({
      path: toDisplayPath(targetPath, baseDir),
      code: "skipped-target",
      message: "Symbolic link or special file; nothing was scanned",
    });
    return;
  }
  if (stat.isSymbolicLink()) {
    return;
  }
  if (stat.isFile()) {
    findings.push(...scanFile(targetPath, baseDir, options));
    return;
  }
  if (stat.isDirectory()) {
    const maxDepth = options.maxDirDepth ?? MAX_DIR_DEPTH;
    if (depth > maxDepth) {
      if (Array.isArray(options.warnings)) {
        options.warnings.push({
          path: toDisplayPath(targetPath, baseDir),
          code: "max-depth",
          message: `Skipped directory exceeding depth limit (${maxDepth})`,
        });
      }
      return;
    }

    let entries;
    try {
      entries = fs.readdirSync(targetPath, { withFileTypes: true });
    } catch (err) {
      if (Array.isArray(options.warnings)) {
        options.warnings.push({
          path: toDisplayPath(targetPath, baseDir),
          code: "read-error",
          message: `Cannot read directory (${err.code || "I/O error"})`,
        });
        return;
      }
      throw err;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) {
        continue;
      }
      if (entry.isDirectory() && SKIP_DIRS.has(entry.name)) {
        continue;
      }
      walkPath(path.join(targetPath, entry.name), baseDir, findings, options, depth + 1);
    }
  }
}

export function scanPaths(targetPaths, baseDir = process.cwd(), options = {}) {
  resolveMaxFileBytes(options.maxFileBytes);
  const targets = targetPaths.length > 0 ? targetPaths : ["."];
  const missing = [];
  const resolvedTargets = [];

  for (const rawTarget of targets) {
    const resolved = path.resolve(baseDir, rawTarget);
    try {
      fs.lstatSync(resolved);
      resolvedTargets.push(resolved);
    } catch (err) {
      if (err && (err.code === "ENOENT" || err.code === "ENOTDIR")) {
        missing.push(rawTarget);
      } else if (Array.isArray(options.warnings)) {
        options.warnings.push({
          path: toDisplayPath(resolved, baseDir),
          code: "read-error",
          message: `Cannot stat path (${err.code || "I/O error"})`,
        });
      } else {
        throw err;
      }
    }
  }

  if (missing.length > 0) {
    const err = new Error(`Path not found: ${missing.join(", ")}`);
    err.code = "ENOENT";
    throw err;
  }

  const findings = [];
  for (const resolved of resolvedTargets) {
    walkPath(resolved, baseDir, findings, options, 0);
  }
  return findings;
}

function resolveGitExecutable() {
  const rawPath = process.env.PATH || process.env.Path || "";
  const names = process.platform === "win32" ? ["git.exe"] : ["git"];
  for (const rawDir of rawPath.split(path.delimiter)) {
    const dir = rawDir.trim().replace(/^"(.*)"$/, "$1");
    if (!dir || !path.isAbsolute(dir)) {
      continue;
    }
    for (const name of names) {
      const candidate = path.join(dir, name);
      try {
        const st = fs.statSync(candidate);
        if (!st.isFile()) {
          continue;
        }
        if (process.platform !== "win32") {
          fs.accessSync(candidate, fs.constants.X_OK);
        }
        return candidate;
      } catch {
        // Keep searching PATH entries.
      }
    }
  }
  return null;
}

function runGit(args, cwd, encoding = "utf8", maxBuffer = 16 * 1024 * 1024) {
  // Resolve git from absolute PATH entries only (never fall back to bare "git")
  // and pass -C so a repo-planted git/git.exe in cwd is never executed.
  const gitBin = resolveGitExecutable();
  if (!gitBin) {
    const err = new Error("git executable not found on absolute PATH");
    err.code = "GIT_ERROR";
    throw err;
  }
  const safeArgs = [
    "-C", cwd,
    "--no-replace-objects",
    "-c", "core.fsmonitor=false",
    "-c", "core.pager=cat",
    ...args,
  ];
  try {
    return execFileSync(gitBin, safeArgs, {
      env: {
        ...process.env,
        NoDefaultCurrentDirectoryInExePath: "1",
        GIT_NO_REPLACE_OBJECTS: "1",
        GIT_NO_LAZY_FETCH: "1",
        GIT_TERMINAL_PROMPT: "0",
      },
      encoding,
      maxBuffer,
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (err) {
    const stderr = err.stderr ? String(err.stderr).trim() : err.message;
    const wrapped = new Error(`git ${args[0]} failed: ${stderr}`);
    wrapped.code = "GIT_ERROR";
    throw wrapped;
  }
}

export function scanStaged(baseDir = process.cwd(), options = {}) {
  const maxFileBytes = resolveMaxFileBytes(options.maxFileBytes);
  const warnings = Array.isArray(options.warnings) ? options.warnings : [];
  const findings = [];

  const inside = runGit(["rev-parse", "--is-inside-work-tree"], baseDir).trim();
  if (inside !== "true") {
    const err = new Error("Not inside a git working tree");
    err.code = "GIT_ERROR";
    throw err;
  }

  // Older Git ignores GIT_NO_LAZY_FETCH. Fail closed for any promisor-related
  // configuration unless the corresponding global option is supported.
  // Read effective key names only; never echo credential-bearing config values.
  const configKeys = runGit(["config", "--null", "--list", "--name-only"], baseDir)
    .split("\0")
    .map((key) => key.toLowerCase());
  const hasPromisorConfig = configKeys.some(
    (key) => key === "extensions.partialclone" ||
      (key.startsWith("remote.") && key.endsWith(".promisor"))
  );
  if (hasPromisorConfig) {
    try {
      runGit(["--no-lazy-fetch", "--version"], baseDir);
    } catch {
      const err = new Error(
        "Staged scans with promisor configuration require Git supporting --no-lazy-fetch"
      );
      err.code = "GIT_ERROR";
      throw err;
    }
  }

  const raw = runGit(
    [
      "diff",
      "--no-ext-diff",
      "--no-textconv",
      "--no-relative",
      "--cached",
      "--raw",
      "--no-abbrev",
      "--no-renames",
      "-z",
      "--diff-filter=ACMRT",
    ],
    baseDir
  );
  if (!raw) {
    return { findings, warnings };
  }

  const tokens = raw.split("\0");
  for (let i = 0; i + 1 < tokens.length; i += 2) {
    const meta = tokens[i];
    const relPath = tokens[i + 1];
    if (!meta || !relPath) {
      continue;
    }

    const parts = meta.replace(/^:/, "").split(" ");
    const newMode = parts[1];
    const newHash = parts[3];

    // Scan regular files only; skip symlinks (120000) and submodules (160000).
    if (newMode !== "100644" && newMode !== "100755") {
      continue;
    }
    if (!/^[0-9a-f]{40,64}$/i.test(newHash) || /^0+$/.test(newHash)) {
      warnings.push({
        path: relPath,
        code: "read-error",
        message: "Unexpected or empty git blob hash in staged diff",
      });
      continue;
    }

    let sizeText;
    try {
      sizeText = runGit(["cat-file", "-s", newHash], baseDir).trim();
    } catch (err) {
      warnings.push({
        path: relPath,
        code: "read-error",
        message: err.message,
      });
      continue;
    }

    const blobSize = Number(sizeText);
    if (!Number.isFinite(blobSize) || blobSize > maxFileBytes) {
      warnings.push({
        path: relPath,
        code: "file-too-large",
        message: `Skipped staged file exceeding ${maxFileBytes} byte limit`,
      });
      continue;
    }

    let buf;
    try {
      buf = runGit(
        ["cat-file", "blob", newHash],
        baseDir,
        "buffer",
        maxFileBytes + 4096
      );
    } catch (err) {
      warnings.push({
        path: relPath,
        code: "read-error",
        message: err.message,
      });
      continue;
    }

    findings.push(...scanContent(decodeTextBuffer(buf), relPath));
  }

  return { findings, warnings };
}

function escapeOutput(value) {
  return String(value).replace(
    /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/gu,
    (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`
  );
}

export function formatFinding(finding) {
  return `${escapeOutput(finding.path)}:${finding.line}: ${finding.rule} (${escapeOutput(finding.redacted)})`;
}

export function formatWarning(warning) {
  return `Warning: ${escapeOutput(warning.path)}: ${warning.code} (${escapeOutput(warning.message)})`;
}

function printHelp() {
  console.log(`Usage: node scripts/scan-secrets.mjs [OPTIONS] [--] [PATH...]

Read-only first-pass scanner for common hardcoded secrets.
Defaults to scanning the current working directory (.).

Options:
  --staged      Scan regular files staged in the git index
  --json        Emit a single JSON report to stdout
  -h, --help    Show this help message and exit

Skipped directories (working tree): ${Array.from(SKIP_DIRS).join(", ")}
Binary files are scanned as bytes. Symbolic links found while walking, directories deeper than ${MAX_DIR_DEPTH}, and files over ${DEFAULT_MAX_FILE_BYTES} bytes are skipped.
A symbolic link or special file named as a target is reported as a warning.

Exit codes:
  0  Scan completed with no findings and no skipped unreadable/oversized files
  1  One or more potential secrets detected
  2  Invalid path, CLI/git error, or incomplete scan with no findings`);
}

function parseArgs(argv) {
  let help = false;
  let staged = false;
  let json = false;
  const paths = [];
  const unknownFlags = [];
  let afterDoubleDash = false;

  for (const arg of argv) {
    if (afterDoubleDash) {
      paths.push(arg);
      continue;
    }
    if (arg === "--") {
      afterDoubleDash = true;
      continue;
    }
    if (arg === "-h" || arg === "--help") {
      help = true;
      continue;
    }
    if (arg === "--staged") {
      staged = true;
      continue;
    }
    if (arg === "--json") {
      json = true;
      continue;
    }
    if (arg.startsWith("-")) {
      unknownFlags.push(arg);
      continue;
    }
    paths.push(arg);
  }

  return { help, staged, json, paths, unknownFlags };
}

export function main(argv = process.argv.slice(2), baseDir = process.cwd()) {
  const opts = parseArgs(argv);

  if (opts.help) {
    printHelp();
    return 0;
  }

  const mode = opts.staged ? "staged" : "paths";
  const emitError = (message) => {
    if (opts.json) {
      console.log(
        JSON.stringify({
          mode,
          findings: [],
          warnings: [],
          error: escapeOutput(message),
          exitCode: 2,
        })
      );
    } else {
      console.error(`Error: ${escapeOutput(message)}`);
    }
    return 2;
  };

  if (opts.unknownFlags.length > 0) {
    const msg = `Unknown option: ${opts.unknownFlags.join(", ")}`;
    if (opts.json) {
      return emitError(msg);
    }
    console.error(`Unknown option: ${escapeOutput(opts.unknownFlags.join(", "))}`);
    console.error("Run with --help for usage.");
    return 2;
  }

  if (opts.staged && opts.paths.length > 0) {
    return emitError("Cannot combine --staged with file paths");
  }

  const warnings = [];
  try {
    const findings = opts.staged
      ? scanStaged(baseDir, { warnings }).findings
      : scanPaths(opts.paths, baseDir, { warnings });

    const exitCode = findings.length > 0 ? 1 : warnings.length > 0 ? 2 : 0;

    if (opts.json) {
      console.log(
        JSON.stringify({
          mode,
          findings,
          warnings,
          error: null,
          exitCode,
        })
      );
    } else {
      for (const finding of findings) {
        console.log(formatFinding(finding));
      }
      for (const warning of warnings) {
        console.error(formatWarning(warning));
      }
    }
    return exitCode;
  } catch (err) {
    return emitError(err.message);
  }
}

function isSameExecutablePath(a, b) {
  let ra;
  let rb;
  try {
    ra = fs.realpathSync(a);
  } catch {
    ra = path.resolve(a);
  }
  try {
    rb = fs.realpathSync(b);
  } catch {
    rb = path.resolve(b);
  }
  return process.platform === "win32" ? ra.toLowerCase() === rb.toLowerCase() : ra === rb;
}

const isDirectRun =
  Boolean(process.argv[1]) &&
  isSameExecutablePath(process.argv[1], fileURLToPath(import.meta.url));

if (isDirectRun) {
  process.exitCode = main();
}
