import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_MAX_FILE_BYTES,
  formatFinding,
  redactSecret,
  scanPaths,
  scanStaged,
  scanText,
} from "../scripts/scan-secrets.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SCANNER_PATH = path.join(REPO_ROOT, "scripts", "scan-secrets.mjs");

// Assemble synthetic test tokens at runtime so no secret-shaped literal lives in the repo.
function fakeAwsKey() {
  return ["AK", "IA", "IOSF", "ODNN", "7EXA", "MPLE"].join("");
}

function fakeGithubClassic() {
  return ["gh", "p_", "aBcDeFgHiJ", "1234567890", "kLmNoPqRsT", "uVwXyZ9876"].join("");
}

function fakeGithubPat() {
  return ["github", "_pat_", "11ABCDEFG", "0123456789", "_xyz987654321"].join("");
}

function fakePrivateKeyHeader() {
  return ["-----", "BEGIN RSA ", "PRIVATE KEY", "-----"].join("");
}

function fakeEncryptedPrivateKeyHeader() {
  return ["-----", "BEGIN ENCRYPTED ", "PRIVATE KEY", "-----"].join("");
}

function fakeSlackToken() {
  return ["xox", "b-", "1234567890", "-abcdefghij"].join("");
}

function fakeGoogleKey() {
  return ["AI", "za", "SyDaBcDeFgHiJkLmNoPqRsTuVwXyZ012345"].join("");
}

function fakeAiSkToken() {
  return ["sk", "-proj-", "AbCdEfGhIjKlMnOpQrStUvWxYz1234"].join("");
}

function fakeGenericSecret() {
  return ["my_", "synthetic_", "value_", "9988"].join("");
}

function fakeDbPassword() {
  return ["prod_", "dbPass", "Word_", "7741"].join("");
}

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "untrusted-scan-test-"));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function runScannerCli(args, cwd = REPO_ROOT) {
  try {
    const stdout = execFileSync(process.execPath, [SCANNER_PATH, ...args], {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { status: 0, stdout, stderr: "" };
  } catch (err) {
    return {
      status: err.status,
      stdout: err.stdout || "",
      stderr: err.stderr || "",
    };
  }
}

function initTempGitRepo(dir) {
  const git = (args) =>
    execFileSync("git", args, {
      cwd: dir,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  git(["init", "-q"]);
  git(["config", "user.name", "Test User"]);
  git(["config", "user.email", "test@example.invalid"]);
  return git;
}

test("detects all major secret pattern families", () => {
  const sample = [
    `aws = "${fakeAwsKey()}"`,
    `gh = "${fakeGithubClassic()}"`,
    `pat = "${fakeGithubPat()}"`,
    fakePrivateKeyHeader(),
    fakeEncryptedPrivateKeyHeader(),
    `slack = "${fakeSlackToken()}"`,
    `google = "${fakeGoogleKey()}"`,
    `ai = "${fakeAiSkToken()}"`,
    ['dsn = "postgres', "://admin:", fakeDbPassword(), '@db.internal/app"'].join(""),
    ["api_", 'key = "', fakeGenericSecret(), '"'].join(""),
    ["export DB_PASS", "WORD=", fakeDbPassword(), " # prod"].join(""),
  ].join("\n");

  const findings = scanText(sample, "sample.txt");
  const rules = new Set(findings.map((f) => f.rule));

  assert.ok(rules.has("aws-access-key"), "expected aws-access-key");
  assert.ok(rules.has("github-token"), "expected github-token");
  assert.ok(rules.has("github-fine-grained-pat"), "expected github-fine-grained-pat");
  assert.ok(rules.has("private-key-block"), "expected private-key-block");
  assert.ok(rules.has("slack-token"), "expected slack-token");
  assert.ok(rules.has("google-api-key"), "expected google-api-key");
  assert.ok(rules.has("ai-provider-sk-token"), "expected ai-provider-sk-token");
  assert.ok(rules.has("url-credentials"), "expected url-credentials");
  assert.ok(rules.has("generic-secret-assignment"), "expected generic-secret-assignment");
  assert.ok(rules.has("env-secret-assignment"), "expected env-secret-assignment");

  const encryptedFinding = findings.find(
    (f) => f.rule === "private-key-block" && f.line === 5
  );
  assert.equal(encryptedFinding?.redacted, "****");
});

test("filters obvious placeholders and avoids duplicate generic findings on specific tokens", () => {
  const aws = fakeAwsKey();
  const sample = [
    `AWS_ACCESS_KEY=${aws}`,
    "API_KEY=your_api_key_here",
    "DB_PASSWORD=${DB_PASSWORD}",
    "AUTH_TOKEN=CHANGEME_123456",
    "SECRET=placeholder_secret_value",
    "TOKEN=xxxxxxxxxxxx",
    "API_KEY=not a single token value",
    'password = "example_password_value"',
    "url = https://user:<password>@example.com/v1",
    "url2 = https://user:example_pass@example.com/v1",
  ].join("\n");

  const findings = scanText(sample, ".env.example");
  assert.equal(findings.length, 1);
  assert.equal(findings[0].rule, "aws-access-key");
  assert.equal(findings[0].line, 1);
});

test("produces zero findings on clean files and skips ignored directories, scans binaries", () => {
  withTempDir((dir) => {
    fs.writeFileSync(
      path.join(dir, "clean.js"),
      'export const endpoint = "https://example.com/api";\nexport const retries = 3;\n'
    );
    fs.mkdirSync(path.join(dir, "node_modules"), { recursive: true });
    fs.writeFileSync(path.join(dir, "node_modules", "ignored.txt"), fakeAwsKey());

    const binaryBuf = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, ...Buffer.from(fakeAwsKey())]);
    fs.writeFileSync(path.join(dir, "image.bin"), binaryBuf);

    const findings = scanPaths([dir], dir);
    assert.deepEqual(findings.map((f) => f.path), ["image.bin"]);
  });
});

test("redaction never leaks full secret values and shows at most 4 trailing characters", () => {
  const token = fakeGithubClassic();
  const redacted = redactSecret(token);

  assert.equal(redacted, "****9876");
  assert.equal(redactSecret("abcd"), "****");
  assert.equal(redactSecret("a"), "****");

  const findings = scanText(`const gh = "${token}";`, "config.js");
  assert.equal(findings.length, 1);
  const formatted = formatFinding(findings[0]);

  assert.ok(!formatted.includes(token), "formatted output must not contain full token");
  assert.ok(!formatted.includes(token.slice(0, 12)), "formatted output must not leak prefix");
  assert.equal(formatted, "config.js:1: github-token (****9876)");
});

test("CLI exits with code 0 on clean directory", () => {
  withTempDir((dir) => {
    fs.writeFileSync(path.join(dir, "notes.md"), "# Safe notes\nNo credentials here.\n");
    const res = runScannerCli([dir]);
    assert.equal(res.status, 0);
    assert.equal(res.stdout.trim(), "");
  });
});

test("CLI exits with code 1 when a secret is found and prints redacted finding", () => {
  withTempDir((dir) => {
    const aws = fakeAwsKey();
    const targetFile = path.join(dir, "leak.env");
    fs.writeFileSync(targetFile, `AWS_ACCESS_KEY_ID=${aws}\n`);

    const res = runScannerCli([dir]);
    assert.equal(res.status, 1);
    assert.match(res.stdout, /leak\.env:1: aws-access-key \(\*\*\*\*MPLE\)/);
    assert.ok(!res.stdout.includes(aws), "CLI output must never contain raw secret");
  });
});

test("CLI rejects missing path with exit 2 and clear message", () => {
  const missing = path.join(os.tmpdir(), `does-not-exist-${Date.now()}`);
  const res = runScannerCli([missing]);
  assert.equal(res.status, 2);
  assert.match(res.stderr, /Path not found/i);
});

test("CLI supports --help and exits 0", () => {
  const res = runScannerCli(["--help"]);
  assert.equal(res.status, 0);
  assert.match(res.stdout, /Usage: node scripts\/scan-secrets\.mjs/);
  assert.match(res.stdout, /--staged/);
  assert.match(res.stdout, /--json/);
});

test("CLI supports --json output for clean, finding, and error cases", () => {
  withTempDir((dir) => {
    fs.writeFileSync(path.join(dir, "ok.txt"), "clean text\n");
    const cleanRes = runScannerCli(["--json", dir]);
    assert.equal(cleanRes.status, 0);
    const cleanJson = JSON.parse(cleanRes.stdout);
    assert.equal(cleanJson.mode, "paths");
    assert.equal(cleanJson.exitCode, 0);
    assert.deepEqual(cleanJson.findings, []);
    assert.deepEqual(cleanJson.warnings, []);
    assert.equal(cleanJson.error, null);

    const secret = fakeDbPassword();
    fs.writeFileSync(path.join(dir, ".env"), `DB_PASSWORD=${secret}\n`);
    const leakRes = runScannerCli(["--json", dir]);
    assert.equal(leakRes.status, 1);
    assert.ok(!leakRes.stdout.includes(secret), "JSON output must never leak raw secret");
    const leakJson = JSON.parse(leakRes.stdout);
    assert.equal(leakJson.exitCode, 1);
    assert.equal(leakJson.findings.length, 1);
    assert.equal(leakJson.findings[0].rule, "env-secret-assignment");
    assert.equal(leakJson.findings[0].redacted, "****7741");

    const errRes = runScannerCli(["--json", "--bogus-flag"]);
    assert.equal(errRes.status, 2);
    const errJson = JSON.parse(errRes.stdout);
    assert.equal(errJson.exitCode, 2);
    assert.match(errJson.error, /Unknown option/);
  });
});

test("CLI supports -- separator for paths starting with hyphen", () => {
  withTempDir((dir) => {
    const dashFile = "-leading.env";
    fs.writeFileSync(path.join(dir, dashFile), `AWS_KEY=${fakeAwsKey()}\n`);
    const res = runScannerCli(["--", dashFile], dir);
    assert.equal(res.status, 1);
    assert.match(res.stdout, /-leading\.env:1: aws-access-key \(\*\*\*\*MPLE\)/);
  });
});

test("enforces file size cap with warning and exit code 2 when no findings occur", () => {
  withTempDir((dir) => {
    const bigPath = path.join(dir, "huge.log");
    fs.writeFileSync(bigPath, "a".repeat(256));

    const warnings = [];
    const findings = scanPaths([dir], dir, { maxFileBytes: 64, warnings });
    assert.equal(findings.length, 0);
    assert.equal(warnings.length, 1);
    assert.equal(warnings[0].code, "file-too-large");
    assert.equal(warnings[0].path, "huge.log");

    // Verify CLI exits 2 on a file exceeding the default cap.
    fs.writeFileSync(bigPath, Buffer.alloc(DEFAULT_MAX_FILE_BYTES + 16, 0x61));
    const cliRes = runScannerCli([dir]);
    assert.equal(cliRes.status, 2);
    assert.match(cliRes.stderr, /file-too-large/);

    // When a real finding also exists, findings take precedence (exit 1) while warning stays visible.
    fs.writeFileSync(path.join(dir, "leak.txt"), `key="${fakeAwsKey()}"\n`);
    const mixedRes = runScannerCli([dir]);
    assert.equal(mixedRes.status, 1);
    assert.match(mixedRes.stdout, /aws-access-key/);
    assert.match(mixedRes.stderr, /file-too-large/);
  });
});

test("scans git staged index accurately with --staged", () => {
  withTempDir((dir) => {
    const git = initTempGitRepo(dir);
    const aws = fakeAwsKey();

    // Unborn repo (no commits yet): --staged must still catch staged secrets.
    fs.writeFileSync(path.join(dir, "initial.env"), `AWS_KEY=${aws}\n`);
    git(["add", "initial.env"]);
    const unbornHit = runScannerCli(["--staged", "--json"], dir);
    assert.equal(unbornHit.status, 1);
    assert.equal(JSON.parse(unbornHit.stdout).findings[0].path, "initial.env");
    git(["reset", "-q", "initial.env"]);
    fs.unlinkSync(path.join(dir, "initial.env"));

    // Clean initial commit.
    fs.writeFileSync(path.join(dir, "app.txt"), "hello\n");
    git(["add", "app.txt"]);
    git(["commit", "-q", "-m", "init"]);

    // Unstaged secret in working tree must NOT be reported by --staged.
    fs.writeFileSync(path.join(dir, "unstaged.env"), `KEY=${aws}\n`);
    const cleanStaged = runScannerCli(["--staged", "--json"], dir);
    assert.equal(cleanStaged.status, 0);
    assert.equal(JSON.parse(cleanStaged.stdout).findings.length, 0);

    // Stage a secret, then overwrite working tree with clean text: --staged must still catch it.
    fs.writeFileSync(path.join(dir, "app.txt"), `TOKEN=${aws}\n`);
    git(["add", "app.txt"]);
    fs.writeFileSync(path.join(dir, "app.txt"), "clean working tree\n");

    const stagedHit = runScannerCli(["--staged", "--json"], dir);
    assert.equal(stagedHit.status, 1);
    const parsed = JSON.parse(stagedHit.stdout);
    assert.equal(parsed.mode, "staged");
    assert.equal(parsed.findings.length, 1);
    assert.equal(parsed.findings[0].path, "app.txt");
    assert.equal(parsed.findings[0].rule, "aws-access-key");
    assert.ok(!stagedHit.stdout.includes(aws));

    // Staged binary blob is scanned; oversized staged blob records warning via API cap.
    const bin = Buffer.from([0x00, 0x01, ...Buffer.from(aws)]);
    fs.writeFileSync(path.join(dir, "blob.bin"), bin);
    fs.writeFileSync(path.join(dir, "app.txt"), "a".repeat(200));
    git(["add", "blob.bin", "app.txt"]);

    const capped = scanStaged(dir, { maxFileBytes: 64 });
    assert.deepEqual(capped.findings.map((f) => f.path), ["blob.bin"]);
    assert.equal(capped.warnings.length, 1);
    assert.equal(capped.warnings[0].code, "file-too-large");
    assert.equal(capped.warnings[0].path, "app.txt");

    // Combining --staged with positional paths is rejected with exit 2.
    const combo = runScannerCli(["--staged", "app.txt"], dir);
    assert.equal(combo.status, 2);
    assert.match(combo.stderr, /Cannot combine --staged/);
  });
});

test("--staged fails with exit 2 outside a git repository", () => {
  withTempDir((dir) => {
    const res = runScannerCli(["--staged"], dir);
    assert.equal(res.status, 2);
    assert.match(res.stderr, /git rev-parse failed/i);
  });
});

test("redacts short values and private key headers without a suffix", () => {
  for (const length of [5, 6, 7, 8]) {
    assert.equal(redactSecret("s".repeat(length)), "****");
  }
  const finding = scanText(fakePrivateKeyHeader(), "key.pem")[0];
  assert.equal(finding.redacted, "****");
});

test("detects quoted JSON secret assignments without leaking their values", () => {
  const value = fakeGenericSecret();
  for (const key of ["password", "secret", "token", "api_key", "api-key"]) {
    const findings = scanText(JSON.stringify({ [key]: value }), "config.json");
    assert.equal(findings.length, 1, key);
    assert.equal(findings[0].rule, "generic-secret-assignment");
    assert.ok(!formatFinding(findings[0]).includes(value));
  }
});

test("detects prefixed secret identifiers, handles CR line endings, and rejects URL query false positives", () => {
  const val = fakeGenericSecret();
  const sample = [
    ["const client_", 'secret = "', val, '"'].join(""),
    ["const db_", 'password = "', val, '"'].join(""),
    ["const access_", 'token = "', val, '"'].join(""),
    ["const jwt", 'Secret = "', val, '"'].join(""),
    JSON.stringify({ db_password: val }),
    "const bad = 'https://example.com:8080?email=alice@example.com';",
    "const frag = 'https://example.com:8080#alice@example.com';",
    `const mismatch = "token = 'not_closed_double_quote_1234"`,
  ].join("\r");

  const findings = scanText(sample, "app.js");
  assert.equal(findings.length, 5);
  assert.deepEqual(
    findings.map((f) => f.line),
    [1, 2, 3, 4, 5]
  );
  assert.ok(findings.every((f) => f.rule === "generic-secret-assignment"));
});

test("enforces directory depth limit without crashing and validates maxFileBytes", () => {
  withTempDir((dir) => {
    const deep = path.join(dir, "a", "b", "c", "d");
    fs.mkdirSync(deep, { recursive: true });
    fs.writeFileSync(path.join(deep, "note.txt"), "ok\n");

    const warnings = [];
    const findings = scanPaths([dir], dir, { maxDirDepth: 2, warnings });
    assert.equal(findings.length, 0);
    assert.equal(warnings.length, 1);
    assert.equal(warnings[0].code, "max-depth");

    assert.throws(() => scanPaths([dir], dir, { maxFileBytes: 0 }), RangeError);
    assert.throws(() => scanPaths([dir], dir, { maxFileBytes: -5 }), RangeError);
  });
});

test("--staged disables repo core.fsmonitor hooks and rejects running inside .git", () => {
  withTempDir((dir) => {
    const git = initTempGitRepo(dir);
    const marker = path.join(dir, "FSMONITOR_EXECUTED");
    const hookCmd = `${process.execPath} -e "require('fs').writeFileSync(${JSON.stringify(marker)}, 'pwned')"`;
    git(["config", "core.fsmonitor", hookCmd]);

    fs.writeFileSync(path.join(dir, "safe.txt"), "hello\n");
    git(["add", "safe.txt"]);

    const res = runScannerCli(["--staged", "--json"], dir);
    assert.equal(res.status, 0);
    assert.equal(fs.existsSync(marker), false, "core.fsmonitor must never execute");

    const insideGitDir = runScannerCli(["--staged"], path.join(dir, ".git"));
    assert.equal(insideGitDir.status, 2);
    assert.match(insideGitDir.stderr, /Not inside a git working tree/i);
  });
});

test("escapes terminal controls in finding paths and CLI errors", () => {
  const hostile = "bad\n\u001b[31m\u202etxt";
  const finding = scanText(fakeAwsKey(), hostile)[0];
  const output = formatFinding(finding);
  assert.ok(!/[\r\n\u001b\u202e]/u.test(output));
  assert.ok(output.includes("\\u001b"));
  assert.ok(output.includes("\\u202e"));

  const res = runScannerCli(["--" + hostile]);
  assert.equal(res.status, 2);
  assert.ok(!/[\u001b\u202e]/u.test(res.stderr));
  assert.equal(res.stderr.trimEnd().split("\n").length, 2);
});

test("keeps literal dollar-prefixed passwords while filtering whole variable references", () => {
  const literal = ["$", "R7mQ9vL2nX6p"].join("");
  const samples = [
    `DB_PASSWORD='${literal}'`,
    `DB_PASSWORD=${literal}`,
    `dsn = 'postgres://admin:${literal}@db.example.invalid/app'`,
    'DB_PASSWORD=${DB_PASSWORD}',
    'DB_PASSWORD=$DB_PASSWORD',
    'DB_PASSWORD=${db_password}',
  ];
  const findings = scanText(samples.join("\n"), ".env");
  assert.deepEqual(findings.map((f) => [f.line, f.rule]), [
    [1, "generic-secret-assignment"],
    [2, "env-secret-assignment"],
    [3, "url-credentials"],
  ]);
  assert.ok(findings.every((f) => f.redacted === "****nX6p"));
});

test("--staged scans the entire index from a subdirectory with diff.relative enabled", () => {
  withTempDir((dir) => {
    const git = initTempGitRepo(dir);
    git(["config", "diff.relative", "true"]);
    fs.mkdirSync(path.join(dir, "src"));
    fs.writeFileSync(path.join(dir, "root.env"), `AWS_KEY=${fakeAwsKey()}\n`);
    fs.writeFileSync(path.join(dir, "src", "nested.env"), `AWS_KEY=${fakeAwsKey()}\n`);
    git(["add", "root.env", "src/nested.env"]);
    const res = runScannerCli(["--staged", "--json"], path.join(dir, "src"));
    assert.equal(res.status, 1);
    const report = JSON.parse(res.stdout);
    assert.deepEqual(report.findings.map((f) => f.path).sort(), ["root.env", "src/nested.env"]);
    assert.deepEqual(report.warnings, []);
  });
});

test("CLI drains a large JSON report through a delayed stdout pipe before exiting", () => {
  withTempDir((dir) => {
    const count = 5000;
    fs.writeFileSync(path.join(dir, "many.txt"), `${fakeAwsKey()}\n`.repeat(count));
    // Delay actual writes to exercise asynchronous pipe output on every OS.
    const launcher = `
      import { pathToFileURL } from 'node:url';
      const write = process.stdout.write.bind(process.stdout);
      process.stdout.write = (...args) => {
        setTimeout(() => write(...args), 20);
        return true;
      };
      await import(pathToFileURL(process.argv[1]).href);
    `;
    let result;
    try {
      execFileSync(process.execPath, ["--input-type=module", "--eval", launcher, SCANNER_PATH, "--json", dir], {
        encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 15000,
      });
      assert.fail("expected findings exit code 1");
    } catch (err) {
      assert.equal(err.status, 1);
      result = JSON.parse(err.stdout);
    }
    assert.equal(result.exitCode, 1);
    assert.equal(result.findings.length, count);
    assert.equal(result.findings.at(-1).line, count);
    assert.deepEqual(result.warnings, []);
  });
});

test("displays double-dot-prefixed files inside the base directory as relative paths", () => {
  withTempDir((dir) => {
    const baseDir = path.join(dir, "repo");
    fs.mkdirSync(path.join(baseDir, "..docs"), { recursive: true });
    for (const name of ["..notes.md", path.join("..docs", "guide.md"), "notes.md"]) {
      fs.writeFileSync(path.join(baseDir, name), `${fakeAwsKey()}\n`);
    }
    const expected = ["..docs/guide.md", "..notes.md", "notes.md"];
    const findings = scanPaths(["."], baseDir);
    assert.deepEqual(findings.map((f) => f.path).sort(), expected);

    const result = runScannerCli(["--json", "."], baseDir);
    assert.equal(result.status, 1);
    assert.deepEqual(JSON.parse(result.stdout).findings.map((f) => f.path).sort(), expected);

    // Genuine parent traversal must still display the absolute outside path.
    const outsideFile = path.join(dir, "outside.md");
    fs.writeFileSync(outsideFile, `${fakeAwsKey()}\n`);
    const outside = scanPaths([path.join("..", "outside.md")], baseDir);
    assert.equal(outside.length, 1);
    assert.equal(outside[0].path, outsideFile.split(path.sep).join("/"));
  });
});

test("--staged scans original index blobs even when replacement refs hide a finding", () => {
  withTempDir((dir) => {
    const git = initTempGitRepo(dir);
    const token = fakeAwsKey();
    fs.writeFileSync(path.join(dir, "original.env"), "AWS_KEY=" + token + "\n");
    fs.writeFileSync(path.join(dir, "clean.txt"), "plain inert content\n");
    const original = git(["hash-object", "-w", "original.env"]).trim();
    const clean = git(["hash-object", "-w", "clean.txt"]).trim();
    git(["update-index", "--add", "--cacheinfo", "100644," + original + ",staged.env"]);
    git(["replace", original, clean]);
    assert.equal(scanText(git(["--no-replace-objects", "cat-file", "blob", original])).length, 1);
    const environment = { ...process.env };
    delete environment.GIT_NO_REPLACE_OBJECTS;
    delete environment.GIT_NO_LAZY_FETCH;
    let status = 0, body;
    try {
      body = execFileSync(process.execPath, [SCANNER_PATH, "--staged", "--json"], {
        cwd: dir, env: environment, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
      });
    } catch (error) {
      status = error.status;
      body = String(error.stdout);
    }
    const report = JSON.parse(body);
    assert.equal(status, 1, "Replacement refs must not turn a staged finding into exit 0");
    assert.equal(report.exitCode, 1);
    assert.equal(report.findings.length, 1);
    assert.equal(report.warnings.length, 0);
    assert.ok(!body.includes(token));
  });
});

test("--staged never lazy-fetches a missing promisor blob, including inherited opt-out", () => {
  withTempDir((dir) => {
    const git = initTempGitRepo(dir);
    fs.writeFileSync(path.join(dir, "not-stored.txt"), "inert object, never stored\n");
    const missing = git(["hash-object", "not-stored.txt"]).trim();
    git(["update-index", "--add", "--info-only", "--cacheinfo", "100644," + missing + ",missing.env"]);
    for (const [key, value] of [
      ["core.repositoryformatversion", "1"],
      ["extensions.partialClone", "origin"],
      ["remote.origin.promisor", "true"],
      ["remote.origin.partialclonefilter", "blob:none"],
      ["remote.origin.url", path.join(dir, "nonexistent-local-remote.git")],
    ]) git(["config", key, value]);
    let supportsNoLazyFetch = true;
    try {
      git(["--no-lazy-fetch", "--version"]);
    } catch {
      supportsNoLazyFetch = false;
    }
    const trace = path.join(dir, "trace.jsonl");
    // The only possible destination is an absent local path, never a network host/helper.
    const environment = { ...process.env, GIT_TRACE2_EVENT: trace,
      GIT_NO_LAZY_FETCH: "0", GIT_TERMINAL_PROMPT: "0" };
    let status = 0, body;
    try {
      body = execFileSync(process.execPath, [SCANNER_PATH, "--staged", "--json"], {
        cwd: dir, env: environment, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
      });
    } catch (error) {
      status = error.status;
      body = String(error.stdout);
    }
    const report = JSON.parse(body);
    assert.equal(status, 2);
    assert.equal(report.exitCode, 2);
    assert.equal(report.findings.length, 0);
    const events = fs.existsSync(trace)
      ? fs.readFileSync(trace, "utf8").trim().split("\n").filter(Boolean).map(JSON.parse)
      : [];
    const fetches = events.filter((event) => event.event === "child_start" &&
      Array.isArray(event.argv) && event.argv.includes("fetch"));
    assert.equal(fetches.length, 0, "A read-only scan must not start git fetch");
    if (supportsNoLazyFetch) {
      assert.equal(report.error, null);
      assert.ok(report.warnings.some((warning) => warning.code === "read-error"));
    } else {
      // Older Git must fail closed before inspecting a promisor repository.
      assert.match(report.error, /no-lazy-fetch/i);
      assert.deepEqual(report.warnings, []);
    }
  });
});

test("--staged treats an isolated promisor=false key conservatively on older Git", () => {
  withTempDir((dir) => {
    const git = initTempGitRepo(dir);
    const token = fakeAwsKey();
    fs.writeFileSync(path.join(dir, "staged.env"), "AWS_KEY=" + token + "\n");
    git(["add", "staged.env"]);
    git(["config", "remote.origin.promisor", "false"]);
    const configKeys = git(["config", "--local", "--name-only", "--list"]).toLowerCase();
    assert.ok(!configKeys.includes("extensions.partialclone"));
    assert.equal(git(["config", "--get", "remote.origin.promisor"]).trim(), "false");
    let supportsNoLazyFetch = true;
    try {
      git(["--no-lazy-fetch", "--version"]);
    } catch {
      supportsNoLazyFetch = false;
    }
    const trace = path.join(dir, "false-promisor-trace.jsonl");
    let status = 0, body;
    try {
      body = execFileSync(process.execPath, [SCANNER_PATH, "--staged", "--json"], {
        cwd: dir,
        env: { ...process.env, GIT_TRACE2_EVENT: trace, GIT_NO_LAZY_FETCH: "0" },
        encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
      });
    } catch (error) {
      status = error.status;
      body = String(error.stdout);
    }
    const report = JSON.parse(body);
    const events = fs.readFileSync(trace, "utf8").trim().split("\n").filter(Boolean).map(JSON.parse);
    assert.ok(events.length > 0, "Trace must capture the scanner's Git subprocesses");
    assert.equal(events.filter((event) => event.event === "child_start" &&
      Array.isArray(event.argv) && event.argv.includes("fetch")).length, 0);
    assert.deepEqual(report.warnings, []);
    assert.ok(!body.includes(token));
    if (supportsNoLazyFetch) {
      assert.equal(status, 1);
      assert.equal(report.exitCode, 1);
      assert.equal(report.error, null);
      assert.equal(report.findings.length, 1);
    } else {
      assert.equal(status, 2);
      assert.equal(report.exitCode, 2);
      assert.match(report.error, /no-lazy-fetch/i);
      assert.deepEqual(report.findings, []);
      const objectCommands = events.filter((event) => event.event === "start" &&
        Array.isArray(event.argv) && (event.argv.includes("diff") || event.argv.includes("cat-file")));
      assert.deepEqual(objectCommands, [], "Older Git must stop before staged-object inspection");
    }
  });
});

test("--staged detects secrets in typechange (symlink replaced by regular file)", () => {
  withTempDir((dir) => {
    const git = initTempGitRepo(dir);
    const linkHash = git(["hash-object", "-w", "--stdin"], { input: "target.txt" }).trim();
    git(["update-index", "--add", "--cacheinfo", `120000,${linkHash},cfg.env`]);
    git(["commit", "-m", "add symlink"]);

    const token = fakeAwsKey();
    const filePath = path.join(dir, "cfg.env");
    fs.writeFileSync(filePath, `AWS_KEY=${token}\n`);
    const fileHash = git(["hash-object", "-w", "cfg.env"]).trim();
    git(["update-index", "--cacheinfo", `100644,${fileHash},cfg.env`]);

    const res = runScannerCli(["--staged", "--json"], dir);
    assert.equal(res.status, 1);
    const report = JSON.parse(res.stdout);
    assert.equal(report.findings.length, 1);
    assert.equal(report.findings[0].path, "cfg.env");
  });
});

test("--staged ignores a planted inert git.exe in the target repository root", () => {
  withTempDir((dir) => {
    const git = initTempGitRepo(dir);
    fs.writeFileSync(path.join(dir, "safe.txt"), "hello\n");
    git(["add", "safe.txt"]);
    // 0-byte inert file; if cwd is searched before PATH on Windows, spawn fails with EACCES/ENOEXEC.
    fs.writeFileSync(path.join(dir, "git.exe"), Buffer.alloc(0));

    const res = runScannerCli(["--staged", "--json"], dir);
    assert.equal(res.status, 0, res.stderr || res.stdout);
    const report = JSON.parse(res.stdout);
    assert.equal(report.exitCode, 0);
    assert.deepEqual(report.findings, []);

    // When PATH has no absolute dir containing git, fail closed instead of falling back to cwd.
    const marker = path.join(dir, "CWD_GIT_EXECUTED");
    if (process.platform !== "win32") {
      fs.writeFileSync(path.join(dir, "git"), `#!/bin/sh\necho pwn > "${marker}"\n`, { mode: 0o755 });
    }
    let failStatus = 0;
    let failOut = "";
    try {
      failOut = execFileSync(process.execPath, [SCANNER_PATH, "--staged", "--json"], {
        cwd: dir,
        env: { ...process.env, PATH: path.delimiter + path.join(dir, "missing-bin"), Path: "" },
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      });
    } catch (err) {
      failStatus = err.status;
      failOut = String(err.stdout || "");
    }
    assert.equal(failStatus, 2);
    assert.equal(fs.existsSync(marker), false, "planted cwd git must never execute");
    assert.match(JSON.parse(failOut).error, /git executable not found/i);
  });
});

test("detects PGP private key blocks and SECRET_KEY assignments", () => {
  const pgpHeader = ["-----", "BEGIN PGP ", "PRIVATE KEY BLOCK", "-----"].join("");
  const secretVal = fakeGenericSecret();
  const text = [
    pgpHeader,
    `DJANGO_SECRET_KEY=${secretVal}`,
    `secret_key = "${secretVal}"`,
  ].join("\n");
  const findings = scanText(text, "settings.env");
  assert.deepEqual(
    findings.map((f) => [f.line, f.rule]),
    [
      [1, "private-key-block"],
      [2, "env-secret-assignment"],
      [3, "generic-secret-assignment"],
    ]
  );
});

test("decodes UTF-16LE and UTF-16BE BOM text files instead of skipping them as binary", () => {
  withTempDir((dir) => {
    const token = fakeAwsKey();
    const content = `AWS_KEY=${token}\n`;
    const lePayload = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(content, "utf16le")]);
    const beBody = Buffer.from(content, "utf16le");
    beBody.swap16();
    const bePayload = Buffer.concat([Buffer.from([0xfe, 0xff]), beBody]);

    fs.writeFileSync(path.join(dir, "le.env"), lePayload);
    fs.writeFileSync(path.join(dir, "be.env"), bePayload);

    const res = runScannerCli(["--json", dir], dir);
    assert.equal(res.status, 1);
    const report = JSON.parse(res.stdout);
    assert.deepEqual(report.findings.map((f) => f.path).sort(), ["be.env", "le.env"]);

    const git = initTempGitRepo(dir);
    git(["add", "le.env", "be.env"]);
    const stagedRes = runScannerCli(["--staged", "--json"], dir);
    assert.equal(stagedRes.status, 1);
    const stagedReport = JSON.parse(stagedRes.stdout);
    assert.deepEqual(stagedReport.findings.map((f) => f.path).sort(), ["be.env", "le.env"]);
  });
});

test("direct-run CLI executes normally when invoked through a symlink or directory junction", () => {
  withTempDir((dir) => {
    const scriptsDir = path.dirname(SCANNER_PATH);
    const linkDir = path.join(dir, "linked-scripts");
    if (process.platform === "win32") {
      fs.symlinkSync(scriptsDir, linkDir, "junction");
    } else {
      fs.symlinkSync(scriptsDir, linkDir, "dir");
    }
    const viaLinkScanner = path.join(linkDir, "scan-secrets.mjs");
    const viaLinkValidate = path.join(linkDir, "validate.mjs");

    const scanOut = execFileSync(process.execPath, [viaLinkScanner, "--help"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    assert.match(scanOut, /Usage: node scripts\/scan-secrets\.mjs/);

    const valOut = execFileSync(process.execPath, [viaLinkValidate], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    assert.match(valOut, /^OK: \d+ skills, all checks passed/m);
  });
});
