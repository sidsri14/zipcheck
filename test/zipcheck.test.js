import test from "node:test";
import assert from "node:assert/strict";
import {
  auditText,
  countBySeverity,
  scoreOf,
  formatReport,
  ruleSummary,
} from "../src/index.js";

const ids = (text) => auditText(text).findings.map((f) => f.rule).sort();
const hit = (text, id) => ids(text).filter((r) => r === id).length;

const clean = () => `const path = require("path");
for (const name of zf.getnames()) {
  const target = path.resolve(dest, path.basename(name));
  if (!target.startsWith(path.resolve(dest))) throw new Error("zip slip");
  zf.extract(name, dest);
}`;

test("a contained per-entry extraction produces no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("W001 flags blanket extractall", () => {
  assert.equal(hit(`zf.extractall("/tmp/out")`, "W001"), 1);
  assert.equal(hit(clean(), "W001"), 0);
});

test("W002 flags tar extractall without filter", () => {
  assert.equal(hit(`tar.extractall(dest)`, "W002"), 1);
  assert.equal(hit(`tar.extractall(dest, filter="data")`, "W002"), 0);
});

test("W003 flags member paths built with join", () => {
  assert.equal(hit(`target = os.path.join(dest, info.filename)`, "W003"), 1);
  assert.equal(hit(clean(), "W003"), 0);
});

test("W004 flags request-supplied archives", () => {
  assert.equal(hit(`zf = zipfile.ZipFile(req.files["archive"])`, "W004"), 1);
  assert.equal(hit(clean(), "W004"), 0);
});

test("W005 flags shutil.unpack_archive", () => {
  assert.equal(hit(`shutil.unpack_archive(path, dest)`, "W005"), 1);
  assert.equal(hit(clean(), "W005"), 0);
});

test("W006 flags symlink members", () => {
  assert.equal(hit(`os.symlink(info.filename, target)`, "W006"), 1);
  assert.equal(hit(clean(), "W006"), 0);
});

test("W007 flags parent-directory payloads", () => {
  assert.equal(hit(`bad = "../../evil.txt"`, "W007"), 1);
  assert.equal(hit(clean(), "W007"), 0);
});

test("W008 flags self-declared examples", () => {
  assert.equal(hit(`// EXAMPLE ONLY - DO NOT USE`, "W008"), 1);
  assert.equal(hit(clean(), "W008"), 0);
});

test("commented lines stay silent", () => {
  assert.equal(hit(`# zf.extractall("/tmp/out")`, "W001"), 0);
  assert.equal(hit(`// target = os.path.join(dest, info.filename)`, "W003"), 0);
});

test("one file can raise several findings", () => {
  const bad = `zf.extractall("/tmp/out")\ntarget = os.path.join(dest, info.filename)\n// EXAMPLE ONLY - DO NOT USE`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("W001"));
  assert.ok(rules.includes("W003"));
  assert.ok(rules.includes("W008"));
  assert.equal(report.pass, false);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`zf.extractall("/tmp/out")`));
  assert.match(text, /W001/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists eight rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 8);
  assert.deepEqual(rules.map((r) => r.id), ["W001", "W002", "W003", "W004", "W005", "W006", "W007", "W008"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});
