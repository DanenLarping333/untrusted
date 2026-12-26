#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SKILLS_DIR = path.join(REPO_ROOT, "skills");
const NAME_RE = /^[a-z0-9]+(-[a-z0-9]+)*$/;
const ALLOWED_KEYS = new Set(["name", "description"]);
const MAX_NAME_LEN = 64;
const MAX_DESC_LEN = 1024;
const MAX_SKILL_BODY_LINES = 300;
const MAX_REF_LINES = 250;
const MIN_SKILLS = 3;
const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", "coverage", "vendor"]);

function rel(filePath) {
  return path.relative(REPO_ROOT, filePath).split(path.sep).join("/");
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

function parseFrontmatter(content) {
  const normalized = content.replace(/\r\n/g, "\n");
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

function stripCodeBlocksAndInlineCode(markdown) {
  const lines = markdown.replace(/\r\n/g, "\n").split("\n");
  const out = [];
  let inFence = false;
  let fenceChar = "";

  for (const line of lines) {
    const fenceMatch = line.match(/^\s*(`{3,}|~{3,})/);
    if (fenceMatch) {
      if (!inFence) {
        inFence = true;
        fenceChar = fenceMatch[1][0];
      } else if (fenceMatch[1][0] === fenceChar) {
        inFence = false;
        fenceChar = "";
      }
      out.push("");
      continue;
    }
    if (inFence) {
      out.push("");
      continue;
    }
    // Remove inline code spans so link-like examples in backticks are ignored.
    out.push(line.replace(/`[^`]*`/g, ""));
  }
  return out;
}

function validateLinks(mdFile, errors) {
  const content = fs.readFileSync(mdFile, "utf8");
  const cleanedLines = stripCodeBlocksAndInlineCode(content);
  const linkRe = /!?\[[^\]]*\]\(([^)]+)\)/g;

  for (let idx = 0; idx < cleanedLines.length; idx += 1) {
    const line = cleanedLines[idx];
    let match;
    while ((match = linkRe.exec(line)) !== null) {
      let target = match[1].trim();
      if (target.startsWith("<") && target.endsWith(">")) {
        target = target.slice(1, -1).trim();
      }
      // Strip optional title after whitespace.
      target = target.split(/\s+/)[0];
      if (
        !target ||
        target.startsWith("#") ||
        target.startsWith("http://") ||
        target.startsWith("https://") ||
        target.startsWith("mailto:")
      ) {
        continue;
      }
      const cleanTarget = target.split("#")[0].split("?")[0];
      if (!cleanTarget) {
        continue;
      }
      const resolved = path.resolve(path.dirname(mdFile), cleanTarget);
      if (!fs.existsSync(resolved)) {
        errors.push(`${rel(mdFile)}:${idx + 1}: broken relative link '${target}'`);
      }
    }
  }
}

function countLines(filePath) {
  const content = fs.readFileSync(filePath, "utf8").replace(/\r\n/g, "\n");
  const lines = content.split("\n");
  if (lines.length > 0 && lines[lines.length - 1] === "") {
    lines.pop();
  }
  return lines.length;
}

function main() {
  const errors = [];

  if (!fs.existsSync(SKILLS_DIR) || !fs.statSync(SKILLS_DIR).isDirectory()) {
    errors.push("skills/: missing skills directory");
  }

  const skillDirs = fs.existsSync(SKILLS_DIR)
    ? fs
        .readdirSync(SKILLS_DIR, { withFileTypes: true })
        .filter((d) => d.isDirectory())
        .map((d) => d.name)
        .sort()
    : [];

  if (skillDirs.length < MIN_SKILLS) {
    errors.push(`skills/: expected at least ${MIN_SKILLS} skills, found ${skillDirs.length}`);
  }

  for (const dirName of skillDirs) {
    const skillDir = path.join(SKILLS_DIR, dirName);
    const skillFile = path.join(skillDir, "SKILL.md");

    if (!fs.existsSync(skillFile)) {
      errors.push(`${rel(skillFile)}: missing SKILL.md`);
      continue;
    }

    const content = fs.readFileSync(skillFile, "utf8");
    const parsed = parseFrontmatter(content);
    if (parsed.error) {
      errors.push(`${rel(skillFile)}: ${parsed.error}`);
      continue;
    }

    const { fields, bodyLines } = parsed;
    for (const key of Object.keys(fields)) {
      if (!ALLOWED_KEYS.has(key)) {
        errors.push(`${rel(skillFile)}: unexpected frontmatter field '${key}' (only 'name' and 'description' allowed)`);
      }
    }

    if (!fields.name) {
      errors.push(`${rel(skillFile)}: missing required frontmatter field 'name'`);
    } else {
      if (fields.name !== dirName) {
        errors.push(`${rel(skillFile)}: frontmatter name '${fields.name}' does not match directory '${dirName}'`);
      }
      if (!NAME_RE.test(fields.name)) {
        errors.push(`${rel(skillFile)}: frontmatter name '${fields.name}' must match ${NAME_RE}`);
      }
      if (fields.name.length > MAX_NAME_LEN) {
        errors.push(`${rel(skillFile)}: frontmatter name exceeds ${MAX_NAME_LEN} characters`);
      }
    }

    if (!fields.description || fields.description.trim().length === 0) {
      errors.push(`${rel(skillFile)}: missing or empty frontmatter field 'description'`);
    } else if (fields.description.length > MAX_DESC_LEN) {
      errors.push(
        `${rel(skillFile)}: description is ${fields.description.length} characters (max ${MAX_DESC_LEN})`
      );
    }

    if (bodyLines.length > MAX_SKILL_BODY_LINES) {
      errors.push(
        `${rel(skillFile)}: body is ${bodyLines.length} lines (max ${MAX_SKILL_BODY_LINES})`
      );
    }

    const refsDir = path.join(skillDir, "references");
    if (fs.existsSync(refsDir) && fs.statSync(refsDir).isDirectory()) {
      const refFiles = fs
        .readdirSync(refsDir, { withFileTypes: true })
        .filter((e) => e.isFile() && e.name.endsWith(".md"))
        .map((e) => path.join(refsDir, e.name))
        .sort();

      for (const refFile of refFiles) {
        const lineCount = countLines(refFile);
        if (lineCount > MAX_REF_LINES) {
          errors.push(`${rel(refFile)}: ${lineCount} lines (max ${MAX_REF_LINES})`);
        }
      }
    }
  }

  const allMarkdown = collectMarkdownFiles(REPO_ROOT).sort();
  for (const mdFile of allMarkdown) {
    validateLinks(mdFile, errors);
  }

  if (errors.length > 0) {
    for (const err of errors) {
      console.error(`ERROR: ${err}`);
    }
    process.exit(1);
  }

  console.log(`OK: ${skillDirs.length} skills, all checks passed`);
}

main();
