#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "coverage",
  "vendor",
]);

const BINARY_PROBE_BYTES = 8192;

// Build header pattern dynamically so this source file does not match itself.
const PRIVATE_KEY_RE = new RegExp(
  "-----" + "BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY" + "-----",
  "g"
);

export const RULES = [
  {
    name: "aws-access-key",
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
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
    name: "google-api-key",
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
  },
  {
    name: "ai-provider-sk-token",
    regex: /\bsk-(?:proj-|ant-api\d*-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    name: "generic-secret-assignment",
    regex: /\b(?:password|secret|token|api[_-]?key)["']?\s*[:=]\s*["']([^"'\r\n]{12,})["']/gi,
    valueGroup: 1,
  },
];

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

export function scanText(text, displayPath = "<memory>") {
  const findings = [];
  const lines = text.replace(/\r\n/g, "\n").split("\n");

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx += 1) {
    const line = lines[lineIdx];
    const lineNumber = lineIdx + 1;
    const seenOnLine = new Set();

    for (const rule of RULES) {
      const re = new RegExp(rule.regex.source, rule.regex.flags);
      let match;
      while ((match = re.exec(line)) !== null) {
        const rawValue =
          typeof rule.valueGroup === "number" ? match[rule.valueGroup] : match[0];
        const dedupeKey = `${rule.name}:${match.index}:${rawValue.length}`;
        if (seenOnLine.has(dedupeKey)) {
          continue;
        }
        seenOnLine.add(dedupeKey);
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

export function scanFile(filePath, baseDir = process.cwd()) {
  const buf = fs.readFileSync(filePath);
  if (isBinaryBuffer(buf)) {
    return [];
  }
  const relPath = path.relative(baseDir, filePath);
  const displayPath = (relPath && !relPath.startsWith("..") ? relPath : filePath)
    .split(path.sep)
    .join("/");
  return scanText(buf.toString("utf8"), displayPath);
}

function walkPath(targetPath, baseDir, findings) {
  const stat = fs.lstatSync(targetPath);
  if (stat.isSymbolicLink()) {
    return;
  }
  if (stat.isFile()) {
    findings.push(...scanFile(targetPath, baseDir));
    return;
  }
  if (stat.isDirectory()) {
    const entries = fs.readdirSync(targetPath, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) {
        continue;
      }
      if (entry.isDirectory() && SKIP_DIRS.has(entry.name)) {
        continue;
      }
      walkPath(path.join(targetPath, entry.name), baseDir, findings);
    }
  }
}

export function scanPaths(targetPaths, baseDir = process.cwd()) {
  const targets = targetPaths.length > 0 ? targetPaths : ["."];
  const missing = [];
  const resolvedTargets = [];

  for (const rawTarget of targets) {
    const resolved = path.resolve(baseDir, rawTarget);
    if (!fs.existsSync(resolved)) {
      missing.push(rawTarget);
    } else {
      resolvedTargets.push(resolved);
    }
  }

  if (missing.length > 0) {
    const err = new Error(`Path not found: ${missing.join(", ")}`);
    err.code = "ENOENT";
    throw err;
  }

  const findings = [];
  for (const resolved of resolvedTargets) {
    walkPath(resolved, baseDir, findings);
  }
  return findings;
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

function printHelp() {
  console.log(`Usage: node scripts/scan-secrets.mjs [PATH...]

Read-only first-pass scanner for common hardcoded secrets.
Defaults to scanning the current working directory (.).

Options:
  -h, --help    Show this help message and exit

Skipped directories: ${Array.from(SKIP_DIRS).join(", ")}
Binary files (containing NUL bytes) and symbolic links are skipped.

Exit codes:
  0  No findings
  1  One or more potential secrets detected
  2  Invalid path or CLI error`);
}

export function main(argv = process.argv.slice(2)) {
  if (argv.includes("-h") || argv.includes("--help")) {
    printHelp();
    return 0;
  }

  const unknownFlags = argv.filter((arg) => arg.startsWith("-"));
  if (unknownFlags.length > 0) {
    console.error(`Unknown option: ${escapeOutput(unknownFlags.join(", "))}`);
    console.error("Run with --help for usage.");
    return 2;
  }

  try {
    const findings = scanPaths(argv);
    for (const finding of findings) {
      console.log(formatFinding(finding));
    }
    return findings.length > 0 ? 1 : 0;
  } catch (err) {
    console.error(`Error: ${escapeOutput(err.message)}`);
    return 2;
  }
}

const isDirectRun =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectRun) {
  process.exit(main());
}
