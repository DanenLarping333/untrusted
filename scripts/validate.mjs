#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const NAME_RE = /^[a-z0-9]+(-[a-z0-9]+)*$/;
const ALLOWED_KEYS = new Set(["name", "description"]);
const MAX_NAME_LEN = 64;
const MAX_DESC_LEN = 1024;
const MAX_SKILL_BODY_LINES = 300;
const MAX_REF_LINES = 250;
const MIN_SKILLS = 3;
const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", "coverage", "vendor"]);

function rel(repoRoot, filePath) {
  return path.relative(repoRoot, filePath).split(path.sep).join("/");
}

function isInsideRoot(rootReal, targetReal) {
  const relPath = path.relative(rootReal, targetReal);
  return (
    relPath !== ".." &&
    !relPath.startsWith(`..${path.sep}`) &&
    !path.isAbsolute(relPath)
  );
}

function unquoteYamlScalar(raw) {
  const trimmed = raw.trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed
      .slice(1, -1)
      .replace(/\\n/g, "\n")
      .replace(/\\"/g, '"')
      .replace(/\\\\/g, "\\");
  }
  if (trimmed.length >= 2 && trimmed.startsWith("'") && trimmed.endsWith("'")) {
    return trimmed.slice(1, -1).replace(/''/g, "'");
  }
  return trimmed;
}

export function parseFrontmatter(content) {
  const normalized = content.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  const lines = normalized.split("\n");
  if (lines[0] !== "---") {
    return { error: "Missing opening YAML frontmatter delimiter '---' on line 1" };
  }

  let endIdx = -1;
  for (let i = 1; i < lines.length; i += 1) {
    if (lines[i] === "---") {
      endIdx = i;
      break;
    }
  }
  if (endIdx === -1) {
    return { error: "Missing closing YAML frontmatter delimiter '---'" };
  }

  const fmLines = lines.slice(1, endIdx);
  const fields = {};
  let i = 0;

  while (i < fmLines.length) {
    const line = fmLines[i];
    if (line.trim() === "" || line.trim().startsWith("#")) {
      i += 1;
      continue;
    }
    const match = line.match(/^([A-Za-z0-9_-]+):(.*)$/);
    if (!match) {
      return { error: `Invalid YAML frontmatter line ${i + 2}: ${line}` };
    }
    const key = match[1];
    const rest = match[2].trim();
    if (Object.prototype.hasOwnProperty.call(fields, key)) {
      return { error: `Duplicate frontmatter field '${key}'` };
    }

    if (rest === ">" || rest === ">-" || rest === "|" || rest === "|-") {
      const blockLines = [];
      i += 1;
      while (i < fmLines.length && (fmLines[i].startsWith("  ") || fmLines[i].trim() === "")) {
        blockLines.push(fmLines[i].replace(/^  /, ""));
        i += 1;
      }
      fields[key] = rest.startsWith(">")
        ? blockLines.join(" ").replace(/\s+/g, " ").trim()
        : blockLines.join("\n").trim();
      continue;
    }

    fields[key] = unquoteYamlScalar(rest);
    i += 1;
  }

  const bodyLines = lines.slice(endIdx + 1);
  // Trim single trailing empty line from final newline.
  if (bodyLines.length > 0 && bodyLines[bodyLines.length - 1] === "") {
    bodyLines.pop();
  }
  return { fields, bodyLines };
}

function collectMarkdownFiles(dir, out = []) {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) {
        collectMarkdownFiles(full, out);
      }
    } else if (entry.isFile() && entry.name.endsWith(".md")) {
      out.push(full);
    }
  }
  return out;
}

function stripInlineCodeSpans(line) {
  let out = "";
  let i = 0;
  while (i < line.length) {
    if (line[i] !== "`") {
      out += line[i];
      i += 1;
      continue;
    }
    let tickCount = 0;
    while (i + tickCount < line.length && line[i + tickCount] === "`") {
      tickCount += 1;
    }
    const opener = "`".repeat(tickCount);
    let closeIdx = line.indexOf(opener, i + tickCount);
    while (
      closeIdx !== -1 &&
      (line[closeIdx - 1] === "`" || line[closeIdx + tickCount] === "`")
    ) {
      closeIdx = line.indexOf(opener, closeIdx + 1);
    }
    if (closeIdx === -1) {
      out += opener;
      i += tickCount;
    } else {
      i = closeIdx + tickCount;
    }
  }
  return out;
}

export function stripCodeBlocksAndInlineCode(markdown) {
  const lines = markdown.replace(/\r\n?/g, "\n").split("\n");
  const out = [];
  let inFence = false;
  let fenceChar = "";
  let fenceLen = 0;

  for (const line of lines) {
    const fenceMatch = line.match(/^\s*(`{3,}|~{3,})(.*)$/);
    if (fenceMatch) {
      const ch = fenceMatch[1][0];
      const len = fenceMatch[1].length;
      const trailing = fenceMatch[2].trim();
      if (!inFence) {
        inFence = true;
        fenceChar = ch;
        fenceLen = len;
        out.push("");
        continue;
      }
      if (ch === fenceChar && len >= fenceLen && trailing === "") {
        inFence = false;
        fenceChar = "";
        fenceLen = 0;
        out.push("");
        continue;
      }
    }
    if (inFence) {
      out.push("");
      continue;
    }
    out.push(stripInlineCodeSpans(line));
  }
  return out;
}

export function validateLinks(mdFile, errors, repoRoot = REPO_ROOT) {
  const content = fs.readFileSync(mdFile, "utf8");
  const cleanedLines = stripCodeBlocksAndInlineCode(content);
  const linkRe = /!?\[[^\]]*\]\(([^)]+)\)/g;
  const rootReal = fs.realpathSync(repoRoot);

  for (let idx = 0; idx < cleanedLines.length; idx += 1) {
    const line = cleanedLines[idx];
    let match;
    while ((match = linkRe.exec(line)) !== null) {
      let target = match[1].trim();
      if (target.startsWith("<")) {
        const end = target.indexOf(">");
        if (end === -1 || (end + 1 < target.length && !/\s/.test(target[end + 1]))) {
          errors.push(rel(repoRoot, mdFile) + ":" + (idx + 1) + ": broken relative link '" + target + "'");
          continue;
        }
        // Whitespace inside angle brackets belongs to the destination, not a title.
        target = target.slice(1, end);
      } else {
        // Strip optional title after whitespace only for bare destinations.
        target = target.split(/\s+/)[0];
      }
      if (
        !target ||
        target.startsWith("#") ||
        target.startsWith("http://") ||
        target.startsWith("https://") ||
        target.startsWith("mailto:")
      ) {
        continue;
      }
      let cleanTarget = target.split("#")[0].split("?")[0];
      if (!cleanTarget) {
        continue;
      }
      try {
        cleanTarget = decodeURIComponent(cleanTarget);
      } catch {
        // Keep raw target if percent-encoding is malformed.
      }
      const resolved = path.resolve(path.dirname(mdFile), cleanTarget);
      let resolvedReal = null;
      try {
        resolvedReal = fs.realpathSync(resolved);
      } catch {
        resolvedReal = null;
      }
      if (
        !isInsideRoot(repoRoot, resolved) ||
        !resolvedReal ||
        !isInsideRoot(rootReal, resolvedReal)
      ) {
        errors.push(`${rel(repoRoot, mdFile)}:${idx + 1}: broken relative link '${target}'`);
      }
    }
  }
}

function countLines(filePath) {
  const content = fs.readFileSync(filePath, "utf8").replace(/\r\n?/g, "\n");
  const lines = content.split("\n");
  if (lines.length > 0 && lines[lines.length - 1] === "") {
    lines.pop();
  }
  return lines.length;
}

export function validateRepo(repoRoot = REPO_ROOT) {
  const errors = [];
  const skillsDir = path.join(repoRoot, "skills");

  let hasSkillsDir = false;
  try {
    hasSkillsDir = fs.lstatSync(skillsDir).isDirectory();
  } catch {
    hasSkillsDir = false;
  }

  if (!hasSkillsDir) {
    errors.push("skills/: missing skills directory");
  }

  const skillDirs = hasSkillsDir
    ? fs
        .readdirSync(skillsDir, { withFileTypes: true })
        .filter((d) => d.isDirectory())
        .map((d) => d.name)
        .sort()
    : [];

  if (skillDirs.length < MIN_SKILLS) {
    errors.push(`skills/: expected at least ${MIN_SKILLS} skills, found ${skillDirs.length}`);
  }

  for (const dirName of skillDirs) {
    const skillDir = path.join(skillsDir, dirName);
    const skillFile = path.join(skillDir, "SKILL.md");

    let isSkillRegularFile = false;
    try {
      isSkillRegularFile = fs.lstatSync(skillFile).isFile();
    } catch {
      isSkillRegularFile = false;
    }

    if (!isSkillRegularFile) {
      errors.push(`${rel(repoRoot, skillFile)}: missing SKILL.md`);
      continue;
    }

    const content = fs.readFileSync(skillFile, "utf8");
    const parsed = parseFrontmatter(content);
    if (parsed.error) {
      errors.push(`${rel(repoRoot, skillFile)}: ${parsed.error}`);
      continue;
    }

    const { fields, bodyLines } = parsed;
    for (const key of Object.keys(fields)) {
      if (!ALLOWED_KEYS.has(key)) {
        errors.push(
          `${rel(repoRoot, skillFile)}: unexpected frontmatter field '${key}' (only 'name' and 'description' allowed)`
        );
      }
    }

    if (!fields.name) {
      errors.push(`${rel(repoRoot, skillFile)}: missing required frontmatter field 'name'`);
    } else {
      if (fields.name !== dirName) {
        errors.push(
          `${rel(repoRoot, skillFile)}: frontmatter name '${fields.name}' does not match directory '${dirName}'`
        );
      }
      if (!NAME_RE.test(fields.name)) {
        errors.push(
          `${rel(repoRoot, skillFile)}: frontmatter name '${fields.name}' must match ${NAME_RE}`
        );
      }
      if (fields.name.length > MAX_NAME_LEN) {
        errors.push(`${rel(repoRoot, skillFile)}: frontmatter name exceeds ${MAX_NAME_LEN} characters`);
      }
    }

    if (!fields.description || fields.description.trim().length === 0) {
      errors.push(`${rel(repoRoot, skillFile)}: missing or empty frontmatter field 'description'`);
    } else if (fields.description.length > MAX_DESC_LEN) {
      errors.push(
        `${rel(repoRoot, skillFile)}: description is ${fields.description.length} characters (max ${MAX_DESC_LEN})`
      );
    }

    if (bodyLines.length > MAX_SKILL_BODY_LINES) {
      errors.push(
        `${rel(repoRoot, skillFile)}: body is ${bodyLines.length} lines (max ${MAX_SKILL_BODY_LINES})`
      );
    }

    const refsDir = path.join(skillDir, "references");
    let hasRefsDir = false;
    try {
      hasRefsDir = fs.lstatSync(refsDir).isDirectory();
    } catch {
      hasRefsDir = false;
    }

    if (hasRefsDir) {
      const refFiles = fs
        .readdirSync(refsDir, { withFileTypes: true })
        .filter((e) => e.isFile() && e.name.endsWith(".md"))
        .map((e) => path.join(refsDir, e.name))
        .sort();

      for (const refFile of refFiles) {
        const lineCount = countLines(refFile);
        if (lineCount > MAX_REF_LINES) {
          errors.push(`${rel(repoRoot, refFile)}: ${lineCount} lines (max ${MAX_REF_LINES})`);
        }
      }
    }
  }

  let hasRepoDir = false;
  try {
    hasRepoDir = fs.lstatSync(repoRoot).isDirectory();
  } catch {
    hasRepoDir = false;
  }

  if (hasRepoDir) {
    const allMarkdown = collectMarkdownFiles(repoRoot).sort();
    for (const mdFile of allMarkdown) {
      validateLinks(mdFile, errors, repoRoot);
    }
  }

  return { skillCount: skillDirs.length, errors };
}

export function main(repoRoot = REPO_ROOT) {
  const { skillCount, errors } = validateRepo(repoRoot);
  if (errors.length > 0) {
    for (const err of errors) {
      console.error(`ERROR: ${err}`);
    }
    return 1;
  }

  console.log(`OK: ${skillCount} skills, all checks passed`);
  return 0;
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
