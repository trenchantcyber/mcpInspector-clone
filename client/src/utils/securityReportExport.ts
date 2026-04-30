import { CheckResult, CheckStatus, Severity } from "./securityChecks";

export interface ReportMeta {
  serverLabel: string;
  transportType: string;
  timestamp: string;
  inspectorVersion: string;
}

const STATUS_EMOJI: Record<CheckStatus, string> = {
  pass: "✅",
  fail: "❌",
  warn: "⚠️",
  skip: "—",
};

const SEVERITY_ORDER: Severity[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
];

function countByStatus(results: CheckResult[]): Record<CheckStatus, number> {
  const counts: Record<CheckStatus, number> = {
    pass: 0,
    fail: 0,
    warn: 0,
    skip: 0,
  };
  for (const r of results) counts[r.status]++;
  return counts;
}

export function exportAsJson(results: CheckResult[], meta: ReportMeta): string {
  const counts = countByStatus(results);
  return JSON.stringify({ meta, summary: counts, checks: results }, null, 2);
}

export function exportAsMarkdown(
  results: CheckResult[],
  meta: ReportMeta,
): string {
  const counts = countByStatus(results);
  const lines: string[] = [];

  lines.push("# MCP Security Report");
  lines.push("");
  lines.push(`**Server:** ${meta.serverLabel}`);
  lines.push(`**Transport:** ${meta.transportType}`);
  lines.push(`**Generated:** ${meta.timestamp}`);
  lines.push(`**Inspector Version:** ${meta.inspectorVersion}`);
  lines.push("");
  lines.push("## Summary");
  lines.push("");
  lines.push("| Status | Count |");
  lines.push("|--------|-------|");
  lines.push(`| ❌ Fail | ${counts.fail} |`);
  lines.push(`| ⚠️ Warn | ${counts.warn} |`);
  lines.push(`| ✅ Pass | ${counts.pass} |`);
  lines.push(`| — Skip | ${counts.skip} |`);
  lines.push("");

  // Group by category
  const categories = [...new Set(results.map((r) => r.category))];
  for (const category of categories) {
    const categoryResults = results.filter((r) => r.category === category);
    lines.push(`## ${category}`);
    lines.push("");
    lines.push("| Status | Severity | Check | Details |");
    lines.push("|--------|----------|-------|---------|");
    for (const r of categoryResults) {
      const statusEmoji = STATUS_EMOJI[r.status];
      const severity = r.severity.charAt(0).toUpperCase() + r.severity.slice(1);
      const details = r.details.replace(/\|/g, "\\|").replace(/\n/g, " ");
      lines.push(
        `| ${statusEmoji} ${r.status} | ${severity} | **${r.name}** | ${details} |`,
      );
    }
    lines.push("");
  }

  lines.push("## Recommendations");
  lines.push("");
  const actionable = results
    .filter((r) => r.status === "fail" || r.status === "warn")
    .sort(
      (a, b) =>
        SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity),
    );

  if (actionable.length === 0) {
    lines.push("No failing or warning checks. Great work!");
  } else {
    for (const r of actionable) {
      lines.push(`### ${STATUS_EMOJI[r.status]} ${r.name} (${r.severity})`);
      lines.push("");
      lines.push(`**Finding:** ${r.details}`);
      lines.push("");
      lines.push(`**Recommendation:** ${r.recommendation}`);
      lines.push("");
      lines.push(
        `**Reference:** [MCP Security Best Practices](https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices#${r.docsSection})`,
      );
      lines.push("");
    }
  }

  return lines.join("\n");
}

export function downloadReport(
  content: string,
  filename: string,
  mimeType: string,
): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function generateFilename(format: "json" | "markdown"): string {
  const ts = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  return `mcp-security-report-${ts}.${format === "json" ? "json" : "md"}`;
}
