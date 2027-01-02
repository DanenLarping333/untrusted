import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { scanPaths, scanStaged, scanText } from "../scripts/scan-secrets.mjs";

// Synthetic values are assembled at runtime so no secret-shaped literal lives in the repo.
const aws = ["AK", "IA", "IOSF", "ODNN", "7EXA", "MPLE"].join("");
const value = ["Zq9/", "kd83+LmPo", "29sjQxv7"].join("");
const rules = (text) => scanText(text).map((f) => f.rule);

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "untrusted-audit-"));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const ENCODINGS = {
  "leading-nul": Buffer.from(`\u0000\nkey=${aws}\n`),
  "nul-inside-key": Buffer.from(`${aws.slice(0, 8)}\u0000${aws.slice(8)}\n`),
  "utf16le-no-bom": Buffer.from(`key ${aws}\n`, "utf16le"),
  "utf16le-bom-with-nul": Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`\u0000 ${aws}\n`, "utf16le")]),
  "utf32le": Buffer.from([0xff, 0xfe, 0, 0, ...[...` ${aws}\n`].flatMap((c) => [c.charCodeAt(0), 0, 0, 0])]),
};

for (const [name, bytes] of Object.entries(ENCODINGS)) {
  test(`NUL-containing file is still scanned: ${name}`, () => {
    withTempDir((dir) => {
      fs.writeFileSync(path.join(dir, "f.bin"), bytes);
      assert.deepEqual(scanPaths([dir], dir).map((f) => f.rule), ["aws-access-key"]);
    });
  });
}

test("--staged scans NUL-containing blobs", () => {
  withTempDir((dir) => {
    execFileSync("git", ["init", "-q"], { cwd: dir });
    fs.writeFileSync(path.join(dir, "f.bin"), ENCODINGS["leading-nul"]);
    execFileSync("git", ["add", "f.bin"], { cwd: dir });
    assert.equal(scanStaged(dir).findings.length, 1);
  });
});

test("explicit symlink target produces a warning instead of a clean result", { skip: process.platform === "win32" }, () => {
  withTempDir((dir) => {
    fs.writeFileSync(path.join(dir, "real.env"), `k=${aws}\n`);
    fs.symlinkSync(path.join(dir, "real.env"), path.join(dir, "link.env"));
    const warnings = [];
    assert.equal(scanPaths(["link.env"], dir, { warnings }).length, 0);
    assert.equal(warnings[0]?.code, "skipped-target");
  });
});

test("lowercase and YAML unquoted credentials are detected", () => {
  for (const line of [
    `aws_secret_access_key = ${value}`,
    `db_password=${value}`,
    `  password: ${value}`,
    `  - client.secret: ${value} # note`,
    `x=1\u2028TOKEN=${value}`,
  ]) {
    assert.deepEqual(rules(line), ["env-secret-assignment"], line);
  }
});

test("code references are not reported by the case-insensitive rule", () => {
  for (const line of [
    "  token: process.env.GITHUB_TOKEN,",
    "password = self.credentials.password",
    "  secret: loadSecretFromVault(),",
    "api_key = configured_api_key",
    "  password: string | undefined",
    'token = os.environ["TOKEN"]',
  ]) {
    assert.deepEqual(rules(line), [], line);
  }
});

test("additional token formats and escaped quotes are detected", () => {
  const alnum = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8";
  const cases = {
    "aws-access-key": ["AS", "IA", "IOSFODNN7EXAMPLE"].join(""),
    "stripe-key": ["sk", "_live_", alnum.slice(0, 24)].join(""),
    "npm-token": ["npm", "_", alnum].join(""),
    "slack-token": ["xa", "pp-", "1-A012-345-abcdef"].join(""),
    "private-key-block": ["---- ", "BEGIN SSH2 ENCRYPTED ", "PRIVATE KEY ----"].join(""),
    "generic-secret-assignment": `{"password": "ab\\"${alnum}"}`,
  };
  for (const [rule, text] of Object.entries(cases)) {
    assert.deepEqual(rules(text), [rule], rule);
  }
});

test("brackets inside a password do not make it look like code", () => {
  const line = `db_password=pw(${value}`;
  assert.deepEqual(rules(line), ["env-secret-assignment"]);
});

test("a large unterminated quoted value does not stall or crash the scanner", () => {
  const started = Date.now();
  scanText(`password="${"a".repeat(1024 * 1024)}`);
  scanText('token="'.repeat(20000));
  assert.ok(Date.now() - started < 5000);
});
