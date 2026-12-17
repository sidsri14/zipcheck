// Audit archive extraction code text — upload handlers, import scripts,
// packaging helpers — for the shapes behind zip slip: blanket extractall(),
// tar extractall without a filter, archive member names joined into paths,
// archives taken from requests, shutil.unpack_archive, and symlink members.
//
// It reads text with line-scoped regexes — no archive is opened, nothing is
// extracted, nothing is written. A comment marker or an exempt tag
// suppresses the finding. The README says so plainly: a clean report means
// "no obvious zip-slip shape", not "extraction is safe".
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
const commentLine = (line) => /^\s*(#|\/\/|\/\*|\*)/.test(line) || /zipcheck:ignore|intentional|exempt/i.test(line);
const containment = /is_relative_to|commonpath|startswith\s*\(|realpath|resolve\s*\(/i;

export const RULES = [
  {
    id: "W001",
    severity: "high",
    title: "Blanket extractall() with no containment check",
    test(ctx) {
      if (containment.test(ctx.text)) return null;
      const lines = linesWith(ctx.text, /\.extractall\s*\(/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Validate every member path (resolve and check it stays inside the destination) or extract one entry at a time with basename(); extractall trusts names like ../../ or absolute paths.",
  },
  {
    id: "W002",
    severity: "high",
    title: "tar extractall without filter=",
    test(ctx) {
      if (!/\btar(tfile)?\b|TarFile/i.test(ctx.text)) return null;
      if (/filter\s*=/i.test(ctx.text)) return null;
      const lines = linesWith(ctx.text, /\.extractall\s*\(/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Pass filter=\"data\" (Python 3.12+) or validate members manually; tar extractall without a filter restores symlinks, permissions and ../ paths.",
  },
  {
    id: "W003",
    severity: "high",
    title: "Archive member name joined into a target path",
    test(ctx) {
      const lines = linesWith(ctx.text, /(?:join|resolve)\s*\([^)]*(?:\.filename\b|namelist\s*\(|getnames\s*\(|getmembers\s*\()/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Use basename() on the member name and verify the resolved target stays inside the destination; joining archive names lets ../ escape.",
  },
  {
    id: "W004",
    severity: "high",
    title: "Archive opened straight from request input",
    test(ctx) {
      const lines = linesWith(ctx.text, /(?:ZipFile\s*\(|tarfile\.open\s*\(|unzip\s*\(|extract\s*\()/i);
      const real = lines.filter((n) => {
        const line = textLine(ctx.text, n);
        return !commentLine(line) && /\b(req\b|request\b|params\b|query\b|body\b|upload\b|input\b)/i.test(line);
      });
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Open archives from server-controlled paths and cap size and entry count; a request-supplied archive is attacker-controlled input.",
  },
  {
    id: "W005",
    severity: "medium",
    title: "shutil.unpack_archive call",
    test(ctx) {
      const lines = linesWith(ctx.text, /shutil\.unpack_archive\s*\(/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Unpack manually with per-member path validation; shutil.unpack_archive extracts entries without path checks.",
  },
  {
    id: "W006",
    severity: "medium",
    title: "Symlink created from archive member",
    test(ctx) {
      const lines = linesWith(ctx.text, /symlink\s*\([^)]*(?:filename|member|info|name)/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Reject symlink members in archives; a symlink plus a later write lets an attacker overwrite files outside the destination.",
  },
  {
    id: "W007",
    severity: "low",
    title: "Parent-directory probe payload in file",
    test(ctx) {
      const lines = linesWith(ctx.text, /['"]\.\.\/\.\.\//);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Remove probe payloads before shipping; ../.. in an archive name is the classic zip-slip probe.",
  },
  {
    id: "W008",
    severity: "low",
    title: "Example marker suggests fixture, not live extraction",
    test(ctx) {
      if (/EXAMPLE ONLY|FOR EXAMPLE|FAKE|TEST ONLY|DO NOT USE|SAMPLE (ZIP|ARCHIVE)/i.test(ctx.text)) return "file declares itself an example";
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
    schema: "zipcheck/report/v1",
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
    `zipcheck ${report.schema} lines=${report.lines}`,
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
