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

const clean = () => `[project]
name = "demo"
version = "0.1.0"
license = "MIT"`;

test("a tidy project table produces no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("T001 flags duplicate keys", () => {
  assert.equal(hit(`a = 1\na = 2`, "T001"), 1);
  assert.equal(hit(clean(), "T001"), 0);
});

test("T002 flags real passwords", () => {
  assert.equal(hit(`db_password = "s3cret-value"`, "T002"), 1);
  assert.equal(hit(clean(), "T002"), 0);
});

test("T003 flags wildcard versions", () => {
  assert.equal(hit(`requests = "*"`, "T003"), 1);
  assert.equal(hit(clean(), "T003"), 0);
});

test("T004 flags escaping paths", () => {
  assert.equal(hit(`a = { path = "../shared" }`, "T004"), 1);
  assert.equal(hit(clean(), "T004"), 0);
});

test("T005 flags open binds", () => {
  assert.equal(hit(`host = "0.0.0.0"`, "T005"), 1);
  assert.equal(hit(clean(), "T005"), 0);
});

test("T006 flags Windows paths", () => {
  assert.equal(hit(`data_dir = "C:\\data"`, "T006"), 1);
  assert.equal(hit(clean(), "T006"), 0);
});

test("T007 flags unlicensed project tables", () => {
  assert.equal(hit(`[project]\nname = "x"`, "T007"), 1);
  assert.equal(hit(clean(), "T007"), 0);
});

test("T008 flags self-declared examples", () => {
  assert.equal(hit(`# EXAMPLE ONLY - DO NOT USE`, "T008"), 1);
  assert.equal(hit(clean(), "T008"), 0);
});

test("commented lines stay silent", () => {
  assert.equal(hit(`# host = "0.0.0.0"`, "T005"), 0);
  assert.equal(hit(`# requests = "*"`, "T003"), 0);
});

test("one file can raise several findings", () => {
  const bad = `a = 1\na = 2\nhost = "0.0.0.0"\n# EXAMPLE ONLY - DO NOT USE`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("T001"));
  assert.ok(rules.includes("T005"));
  assert.ok(rules.includes("T008"));
  assert.equal(report.pass, false);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`a = 1\na = 2`));
  assert.match(text, /T001/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists eight rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 8);
  assert.deepEqual(rules.map((r) => r.id), ["T001", "T002", "T003", "T004", "T005", "T006", "T007", "T008"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});
