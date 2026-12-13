// Audit TOML text — pyproject files, Cargo manifests, app configs — for
// the shapes that silently override, leak, or overexpose: duplicate keys
// (last-wins), real passwords in values, wildcard dependency versions,
// path dependencies escaping the repo, services bound to 0.0.0.0, Windows
// absolute paths, and project tables with no license metadata.
//
// It reads text with line-scoped regexes — no TOML is parsed into live
// objects, no dependency is resolved, nothing is executed. A comment
// marker or an exempt tag suppresses the finding. The README says so
// plainly: a clean report means "no obvious TOML hazard", not "this
// config is safe".
//

const WEIGHT = { high: 10, medium: 5, low: 2 };

const linesWith = (text, re) => {
  const hits = [];
  text.split(/\r?\n/).forEach((line, i) => {
    try {
      if (re.test(line)) hits.push(i + 1);
    } catch { /* ignore */ }
  });
  return hits;
};

const textLine = (text, n) => String(text).split(/\r?\n/)[n - 1] || "";
const commentLine = (line) => /^\s*(#|\/\/)/.test(line) || /tomlcheck:ignore|intentional|exempt/i.test(line);
const placeholder = (line) => /change_?me|your[_-]?password|example|placeholder|xxxx|<\w+>|secret123/i.test(line);

const keyOf = (line) => {
  const m = /^\s*([A-Za-z0-9_.-]+)\s*=/.exec(line);
  return m ? m[1].toLowerCase() : null;
};

export const RULES = [
  {
    id: "T001",
    severity: "high",
    title: "Duplicate key (last-wins override)",
    test(ctx) {
      const seen = new Map();
      const dupes = [];
      ctx.text.split(/\r?\n/).forEach((line, i) => {
        if (/^\s*\[/.test(line) || commentLine(line)) return;
        const k = keyOf(line);
        if (!k) return;
        if (seen.has(k)) dupes.push(i + 1);
        else seen.set(k, i + 1);
      });
      return dupes.length ? `line(s) ${dupes.slice(0, 6).join(", ")} (key '${keyOf(textLine(ctx.text, dupes[0]))}' repeats)` : null;
    },
    fix: "Keep one definition per key; TOML takes the last duplicate silently and the earlier value never applies.",
  },
  {
    id: "T002",
    severity: "high",
    title: "Real-looking password in value",
    test(ctx) {
      const lines = linesWith(ctx.text, /(password|passwd|secret|token|api[_-]?key)\s*=\s*"[^"]{4,}"/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)) && !placeholder(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Move the credential to a secret manager and reference it; a password in TOML ships in every clone and image layer.",
  },
  {
    id: "T003",
    severity: "medium",
    title: "Wildcard dependency version",
    test(ctx) {
      const lines = linesWith(ctx.text, /=\s*"\*"/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: 'Pin a minimum version (>=x.y) instead of *; wildcards pull breaking or malicious releases without review.',
  },
  {
    id: "T004",
    severity: "medium",
    title: "Path dependency escaping the repo",
    test(ctx) {
      const lines = linesWith(ctx.text, /path\s*=\s*"[^"]*\.\./);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Vendor or publish the dependency; ../ paths break in clean checkouts and can point at attacker-placed directories.",
  },
  {
    id: "T005",
    severity: "medium",
    title: "Service bound to all interfaces",
    test(ctx) {
      const lines = linesWith(ctx.text, /host\s*=\s*"0\.0\.0\.0"/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Bind to localhost by default and open the interface deliberately; 0.0.0.0 in a committed config is one deploy from public.",
  },
  {
    id: "T006",
    severity: "low",
    title: "Absolute Windows path in config",
    test(ctx) {
      const lines = linesWith(ctx.text, /[A-Za-z]:\\/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Use relative paths or environment variables; a C:\\ path works on exactly one machine and leaks its layout.",
  },
  {
    id: "T007",
    severity: "low",
    title: "Project table with no license metadata",
    test(ctx) {
      if (!/^\s*\[project\]/m.test(ctx.text)) return null;
      if (/license/i.test(ctx.text)) return null;
      const lines = linesWith(ctx.text, /^\s*\[project\]/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")} ([project] has no license key)` : null;
    },
    fix: "Add license = \"...\" (or License-File) so consumers and registries know the terms before vendoring.",
  },
  {
    id: "T008",
    severity: "low",
    title: "Example marker suggests fixture, not live config",
    test(ctx) {
      if (/EXAMPLE ONLY|FOR EXAMPLE|FAKE|TEST ONLY|DO NOT USE|SAMPLE (TOML|CONFIG)/i.test(ctx.text)) return "file declares itself an example";
      return null;
    },
    fix: "Confirm before ignoring: examples copy-pasted into services keep live-looking holes that tests never exercise.",
  },
];

export function auditText(text, options = {}) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const ctx = { text, files: options.files || null };
  void ctx.files;
  const findings = [];
  for (const rule of RULES) {
    let message = null;
    try {
      message = rule.test(ctx);
    } catch {
      message = null;
    }
    if (message) findings.push({ rule: rule.id, severity: rule.severity, title: rule.title, message, fix: rule.fix });
  }
  return {
    schema: "tomlcheck/report/v1",
    lines: text.split(/\r?\n/).length,
    findings,
    counts: countBySeverity(findings),
    score: scoreOf(findings),
    pass: findings.every((f) => f.severity !== "high"),
  };
}

export function countBySeverity(findings) {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  return counts;
}

export function scoreOf(findings) {
  const penalty = findings.reduce((sum, f) => sum + (WEIGHT[f.severity] ?? 0), 0);
  return Math.max(0, 100 - penalty);
}

export function formatReport(report) {
  const lines = [
    `tomlcheck ${report.schema} lines=${report.lines}`,
    `score=${report.score} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low} pass=${report.pass}`,
  ];
  for (const f of report.findings) {
    lines.push(`${f.severity.toUpperCase()} ${f.rule} ${f.title}`);
    lines.push(`  why: ${f.message}`);
    lines.push(`  fix: ${f.fix}`);
  }
  if (report.findings.length === 0) lines.push("no findings");
  return lines.join("\n");
}

export function ruleSummary() {
  return RULES.map((r) => ({ id: r.id, severity: r.severity, title: r.title }));
}
