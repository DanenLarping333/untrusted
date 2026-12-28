import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { execFileSync } from "node:child_process";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  parseFrontmatter,
  stripCodeBlocksAndInlineCode,
  validateRepo,
} from "../scripts/validate.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function withTempRepo(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "untrusted-validate-test-"));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function writeSkill(repoDir, name, overrides = {}) {
  const skillDir = path.join(repoDir, "skills", name);
  fs.mkdirSync(skillDir, { recursive: true });
  const fmName = overrides.fmName ?? name;
  const description = overrides.description ?? `Valid description for ${name}.`;
  const extraFm = overrides.extraFm ? `${overrides.extraFm}\n` : "";
  const body = overrides.body ?? `# ${name}\n\nConcise instructions.\n`;
  const content =
    overrides.raw ??
    `---\nname: ${fmName}\ndescription: ${description}\n${extraFm}---\n\n${body}`;
  fs.writeFileSync(path.join(skillDir, "SKILL.md"), content);
}

test("validates this repository cleanly", () => {
  const result = validateRepo(REPO_ROOT);
  assert.equal(result.skillCount, 3);
  assert.deepEqual(result.errors, []);
});

test("parseFrontmatter handles quoted, folded, and literal YAML scalars", () => {
  const folded = parseFrontmatter(
    "---\nname: demo-skill\ndescription: >\n  Line one.\n  Line two.\n---\n\nBody\n"
  );
  assert.equal(folded.fields.name, "demo-skill");
  assert.equal(folded.fields.description, "Line one. Line two.");

  const quoted = parseFrontmatter(
    '---\nname: "demo-skill"\ndescription: \'Single quoted\'\n---\n\nBody\n'
  );
  assert.equal(quoted.fields.name, "demo-skill");
  assert.equal(quoted.fields.description, "Single quoted");

  const missing = parseFrontmatter("# No frontmatter\n");
  assert.match(missing.error, /Missing opening YAML/);
});

test("stripCodeBlocksAndInlineCode ignores links inside fences and multi-backtick spans", () => {
  const md = [
    "Normal [real](exists.md) link.",
    "Single `[ignored](missing1.md)` span.",
    "Double ``[ignored `x`](missing2.md)`` span.",
    "````markdown",
    "```",
    "[inside-fence](missing3.md)",
    "```",
    "````",
    "After [still-real](exists2.md).",
  ].join("\n");

  const stripped = stripCodeBlocksAndInlineCode(md).join("\n");
  assert.match(stripped, /\[real\]\(exists\.md\)/);
  assert.match(stripped, /\[still-real\]\(exists2\.md\)/);
  assert.ok(!stripped.includes("missing1.md"));
  assert.ok(!stripped.includes("missing2.md"));
  assert.ok(!stripped.includes("missing3.md"));
});

test("rejects invalid frontmatter, line-limit violations, and broken or escaping links", () => {
  withTempRepo((dir) => {
    writeSkill(dir, "skill-one", { extraFm: "version: 1" });
    writeSkill(dir, "skill-two", {
      fmName: "wrong-name",
      description: "x".repeat(1025),
      body: Array.from({ length: 305 }, (_, i) => `line ${i}`).join("\n"),
    });
    writeSkill(dir, "skill-three", {
      body: [
        "# skill-three",
        "Broken [link](references/nope.md).",
        "Escaping [outside](../../../outside.md).",
        "Code ``[ignored](references/not-a-link.md)``.",
      ].join("\n"),
    });

    const refDir = path.join(dir, "skills", "skill-three", "references");
    fs.mkdirSync(refDir, { recursive: true });
    fs.writeFileSync(
      path.join(refDir, "long.md"),
      Array.from({ length: 255 }, (_, i) => `ref ${i}`).join("\n")
    );

    const { errors } = validateRepo(dir);
    assert.ok(errors.some((e) => e.includes("unexpected frontmatter field 'version'")));
    assert.ok(errors.some((e) => e.includes("does not match directory 'skill-two'")));
    assert.ok(errors.some((e) => e.includes("max 1024")));
    assert.ok(errors.some((e) => e.includes("max 300")));
    assert.ok(errors.some((e) => e.includes("max 250")));
    assert.ok(errors.some((e) => e.includes("broken relative link 'references/nope.md'")));
    assert.ok(errors.some((e) => e.includes("broken relative link '../../../outside.md'")));
    assert.ok(!errors.some((e) => e.includes("not-a-link.md")));
  });
});

test("rejects repositories with fewer than 3 skills", () => {
  withTempRepo((dir) => {
    writeSkill(dir, "only-one");
    const { errors } = validateRepo(dir);
    assert.ok(errors.some((e) => e.includes("expected at least 3 skills")));
  });
});

test("handles non-directory skills path, BOM frontmatter, and percent-encoded links cleanly", () => {
  withTempRepo((dir) => {
    fs.writeFileSync(path.join(dir, "skills"), "not a directory\n");
    const { skillCount, errors } = validateRepo(dir);
    assert.equal(skillCount, 0);
    assert.ok(errors.some((e) => e.includes("missing skills directory")));
  });

  const bomParsed = parseFrontmatter("\uFEFF---\rname: bom-skill\rdescription: Works with BOM.\r---\rBody\r");
  assert.equal(bomParsed.fields.name, "bom-skill");
  assert.equal(bomParsed.fields.description, "Works with BOM.");

  withTempRepo((dir) => {
    writeSkill(dir, "skill-a", { body: "See [doc](my%20doc.md).\n" });
    writeSkill(dir, "skill-b");
    writeSkill(dir, "skill-c");
    fs.writeFileSync(path.join(dir, "skills", "skill-a", "my doc.md"), "# Doc\n");
    const { errors } = validateRepo(dir);
    assert.deepEqual(errors, []);
  });
});

test("accepts double-dot-prefixed names inside the repository", () => {
  withTempRepo((dir) => {
    writeSkill(dir, "skill-a", { body: "[note](../../..notes.md)\n[guide](../../..docs/guide.md)\n" });
    writeSkill(dir, "skill-b");
    writeSkill(dir, "skill-c");
    fs.writeFileSync(path.join(dir, "..notes.md"), "# Notes\n");
    fs.mkdirSync(path.join(dir, "..docs"));
    fs.writeFileSync(path.join(dir, "..docs", "guide.md"), "# Guide\n");
    assert.deepEqual(validateRepo(dir).errors, []);
  });
});

test("rejects existing parent and sibling targets and links through an outside symlink", () => {
  withTempRepo((dir) => {
    const repo = path.join(dir, "repo");
    const outside = path.join(dir, "repo-sibling");
    fs.mkdirSync(repo);
    fs.mkdirSync(outside);
    fs.writeFileSync(path.join(outside, "guide.md"), "# Outside\n");
    fs.symlinkSync(outside, path.join(repo, "linked"), process.platform === "win32" ? "junction" : "dir");
    writeSkill(repo, "skill-a", {
      body: [
        "[parent](../../../)",
        "[sibling](../../../repo-sibling/guide.md)",
        "[symlink](../../linked/guide.md)",
      ].join("\n"),
    });
    writeSkill(repo, "skill-b");
    writeSkill(repo, "skill-c");
    const { errors } = validateRepo(repo);
    assert.equal(errors.length, 3);
    for (const target of ["../../../", "../../../repo-sibling/guide.md", "../../linked/guide.md"]) {
      assert.ok(errors.some((e) => e.includes(`broken relative link '${target}'`)));
    }
  });
});

test("validator CLI drains delayed stderr before exiting with validation errors", () => {
  withTempRepo((dir) => {
    // Copy the reviewed entry point so its default repository root is this fixture.
    fs.mkdirSync(path.join(dir, "scripts"));
    const cli = path.join(dir, "scripts", "validate.mjs");
    fs.copyFileSync(path.join(REPO_ROOT, "scripts", "validate.mjs"), cli);
    writeSkill(dir, "skill-a", { body: "[broken](missing.md)\n" });
    writeSkill(dir, "skill-b");
    writeSkill(dir, "skill-c");
    const launcher = `
      import { pathToFileURL } from 'node:url';
      const write = process.stderr.write.bind(process.stderr);
      process.stderr.write = (...args) => {
        setTimeout(() => write(...args), 20);
        return true;
      };
      await import(pathToFileURL(process.argv[1]).href);
    `;
    assert.throws(() => execFileSync(process.execPath, ["--input-type=module", "--eval", launcher, cli], {
      encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 15000,
    }), (err) => {
      assert.equal(err.status, 1);
      assert.match(err.stderr, /broken relative link 'missing\.md'/);
      assert.equal(err.stdout, "");
      return true;
    });
  });
});

test("accepts complete angle-bracket destinations with spaces and optional titles", () => {
  withTempRepo((dir) => {
    writeSkill(dir, "skill-a", { body: [
      "[plain](<my doc.md>)",
      '[titled](<my doc.md> "Example title")',
      "[single](<my doc.md> 'Example title')",
      "[encoded](my%20doc.md \"Title\")",
    ].join("\n") });
    writeSkill(dir, "skill-b");
    writeSkill(dir, "skill-c");
    fs.writeFileSync(path.join(dir, "skills", "skill-a", "my doc.md"), "# Present\n");
    assert.deepEqual(validateRepo(dir).errors, []);
  });
});

test("does not accept an existing prefix instead of the full spaced link target", () => {
  withTempRepo((dir) => {
    writeSkill(dir, "skill-a", { body: "[broken](<guide missing.md>)\n" });
    writeSkill(dir, "skill-b");
    writeSkill(dir, "skill-c");
    fs.writeFileSync(path.join(dir, "skills", "skill-a", "guide"), "Prefix only\n");
    const { errors } = validateRepo(dir);
    assert.equal(errors.length, 1);
    assert.match(errors[0], /guide missing\.md/);
  });
});

test("angle destinations preserve internal whitespace and reject outside paths", () => {
  withTempRepo((dir) => {
    const repo = path.join(dir, "repo");
    fs.mkdirSync(repo);
    fs.writeFileSync(path.join(dir, "outside guide.md"), "# Outside\n");
    writeSkill(repo, "skill-a", { body: '[outside](<../../../outside guide.md> "Title")\n' });
    writeSkill(repo, "skill-b");
    writeSkill(repo, "skill-c");
    const { errors } = validateRepo(repo);
    assert.equal(errors.length, 1);
    assert.match(errors[0], /outside guide\.md/);
  });
});
