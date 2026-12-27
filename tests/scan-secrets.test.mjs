import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  formatFinding,
  redactSecret,
  scanPaths,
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

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "untrusted-scan-test-"));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("detects all major secret pattern families", () => {
  const sample = [
    `aws = "${fakeAwsKey()}"`,
    `gh = "${fakeGithubClassic()}"`,
    `pat = "${fakeGithubPat()}"`,
    fakePrivateKeyHeader(),
    `slack = "${fakeSlackToken()}"`,
    `google = "${fakeGoogleKey()}"`,
    `ai = "${fakeAiSkToken()}"`,
    ["api_", 'key = "', fakeGenericSecret(), '"'].join(""),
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
  assert.ok(rules.has("generic-secret-assignment"), "expected generic-secret-assignment");
});

test("produces zero findings on clean files and skips ignored directories and binaries", () => {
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
    assert.equal(findings.length, 0);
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
    const stdout = execFileSync(process.execPath, [SCANNER_PATH, dir], {
      encoding: "utf8",
    });
    assert.equal(stdout.trim(), "");
  });
});

test("CLI exits with code 1 when a secret is found and prints redacted finding", () => {
  withTempDir((dir) => {
    const aws = fakeAwsKey();
    const targetFile = path.join(dir, "leak.env");
    fs.writeFileSync(targetFile, `AWS_ACCESS_KEY_ID=${aws}\n`);

    let exitCode = 0;
    let stdout = "";
    try {
      execFileSync(process.execPath, [SCANNER_PATH, dir], { encoding: "utf8" });
    } catch (err) {
      exitCode = err.status;
      stdout = err.stdout;
    }

    assert.equal(exitCode, 1);
    assert.match(stdout, /leak\.env:1: aws-access-key \(\*\*\*\*MPLE\)/);
    assert.ok(!stdout.includes(aws), "CLI output must never contain raw secret");
  });
});

test("CLI rejects missing path with non-zero exit and clear message", () => {
  const missing = path.join(os.tmpdir(), `does-not-exist-${Date.now()}`);
  let exitCode = 0;
  let stderr = "";
  try {
    execFileSync(process.execPath, [SCANNER_PATH, missing], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (err) {
    exitCode = err.status;
    stderr = err.stderr;
  }

  assert.notEqual(exitCode, 0);
  assert.match(stderr, /Path not found/i);
});

test("CLI supports --help and exits 0", () => {
  const stdout = execFileSync(process.execPath, [SCANNER_PATH, "--help"], {
    encoding: "utf8",
  });
  assert.match(stdout, /Usage: node scripts\/scan-secrets\.mjs/);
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

test("escapes terminal controls in finding paths and CLI errors", () => {
  const hostile = "bad\n\u001b[31m\u202etxt";
  const finding = scanText(fakeAwsKey(), hostile)[0];
  const output = formatFinding(finding);
  assert.ok(!/[\r\n\u001b\u202e]/u.test(output));
  assert.ok(output.includes("\\u001b"));
  assert.ok(output.includes("\\u202e"));
  try {
    execFileSync(process.execPath, [SCANNER_PATH, "--" + hostile], {
      encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
    });
    assert.fail("expected CLI error");
  } catch (err) {
    assert.equal(err.status, 2);
    assert.ok(!/[\u001b\u202e]/u.test(err.stderr));
    assert.equal(err.stderr.trimEnd().split("\n").length, 2);
  }
});
