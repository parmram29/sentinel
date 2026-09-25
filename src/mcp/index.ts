#!/usr/bin/env node

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { apiCall, SentinelError } from "./client.js";

const server = new McpServer({
  name: "sentinel-mcp-server",
  version: "1.0.0",
});


function toolError(err: unknown) {
  const message = err instanceof Error ? err.message : String(err);
  const hint = err instanceof SentinelError && err.hint ? `\n\n${err.hint}` : "";
  return {
    isError: true,
    content: [{ type: "text" as const, text: `${message}${hint}` }],
  };
}




server.registerTool(
  "sentinel_audit_code",
  {
    title: "Audit code for security weaknesses",
    description:
      "Submit a single source file, or a fragment of one, for security " +
      "analysis and receive structured findings: severity, category, a " +
      "summary, the offending code, and remediation steps.\n\n" +
      "Costs money and counts against a spend budget, so audit one file at a " +
      "time rather than looping over a directory. If the budget is exhausted " +
      "the call is refused rather than queued.\n\n" +
      "Analyses only what is sent. It does not read the filesystem, follow " +
      "imports, or execute anything.",
    inputSchema: {
      code: z
        .string()
        .min(1)
        .max(200_000)
        .describe("The source to analyse. One file, or a fragment of one."),
      path: z
        .string()
        .optional()
        .describe(
          "Where this came from, e.g. 'src/auth/login.ts'. Labels the report; " +
            "nothing is read from disk.",
        ),
      engagement: z
        .string()
        .optional()
        .describe(
          "Engagement reference to group this with earlier audits of the same " +
            "codebase. Omit to start a new one.",
        ),
    },
    outputSchema: {
      inspectionRef: z.string().describe("Stable id, for sentinel_get_inspection"),
      secure: z.boolean(),
      complianceStatus: z.string(),
      weaknessCount: z.number(),
      criticalCount: z.number(),
      highCount: z.number(),
      findings: z.array(
        z.object({
          severity: z.string(),
          category: z.string(),
          summary: z.string(),
          remediation: z.string(),
          affectedCode: z.string().optional(),
        }),
      ),
    },
    annotations: {
      readOnlyHint: false, 
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true, 
    },
  },
  async ({ code, path, engagement }) => {
    try {
      const result = await apiCall<{
        inspectionRef: string;
        isSecure: boolean;
        managementSummary: { complianceStatus: string };
        findings: Array<{
          severity: string;
          domain: string;
          finding: string;
          remediation: string;
          affectedCode?: string;
        }>;
      }>("/api/audit", {
        method: "POST",
        body: { payload: code, filePath: path, engagementRef: engagement },
      });

      const findings = result.findings.map((f) => ({
        severity: f.severity,
        category: f.domain,
        summary: f.finding,
        remediation: f.remediation,
        affectedCode: f.affectedCode,
      }));

      const output = {
        inspectionRef: result.inspectionRef,
        secure: result.isSecure,
        complianceStatus: result.managementSummary.complianceStatus,
        weaknessCount: findings.length,
        criticalCount: findings.filter((f) => f.severity === "CRITICAL").length,
        highCount: findings.filter((f) => f.severity === "HIGH").length,
        findings,
      };

      return {
        content: [{ type: "text", text: renderReport(output, path) }],
        structuredContent: output,
      };
    } catch (err) {
      return toolError(err);
    }
  },
);




server.registerTool(
  "sentinel_scan_url",
  {
    title: "Scan a public URL's security posture",
    description:
      "Fetch a public URL and report on its security headers, TLS and " +
      "exposed surface.\n\n" +
      "Private, loopback and link-local addresses are refused by the server " +
      "as server-side request forgery. Only public hosts can be scanned; " +
      "'http://localhost' and 'http://169.254.169.254' will be rejected and " +
      "should not be retried.",
    inputSchema: {
      url: z
        .string()
        .url()
        .describe("A public http or https URL, e.g. https://example.com"),
    },
    outputSchema: {
      url: z.string(),
      findings: z.array(
        z.object({
          severity: z.string(),
          category: z.string(),
          summary: z.string(),
          remediation: z.string(),
        }),
      ),
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
  },
  async ({ url }) => {
    try {
      const result = await apiCall<{
        findings: Array<{
          severity: string;
          domain: string;
          finding: string;
          remediation: string;
        }>;
      }>("/api/url-scan", { method: "POST", body: { url } });

      const output = {
        url,
        findings: result.findings.map((f) => ({
          severity: f.severity,
          category: f.domain,
          summary: f.finding,
          remediation: f.remediation,
        })),
      };

      return {
        content: [{ type: "text", text: renderReport(output, url) }],
        structuredContent: output,
      };
    } catch (err) {
      return toolError(err);
    }
  },
);




server.registerTool(
  "sentinel_budget_status",
  {
    title: "How much audit budget remains",
    description:
      "Report the spend ceiling, what is held and charged against it, and " +
      "what remains, for the current day and month.\n\n" +
      "Worth calling before a batch of audits: if little remains, audits will " +
      "start being refused, and knowing that first is better than discovering " +
      "it halfway through.",
    inputSchema: {},
    outputSchema: {
      windows: z.array(
        z.object({
          scope: z.string(),
          period: z.string(),
          ceilingUsd: z.number(),
          availableUsd: z.number(),
          consumedPct: z.number(),
        }),
      ),
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  async () => {
    try {
      const output = await apiCall<{
        windows: Array<{
          scope: string;
          period: string;
          ceilingUsd: number;
          availableUsd: number;
          consumedPct: number;
        }>;
      }>("/api/budget");

      const lines = output.windows.map(
        (w) =>
          `${w.scope} (${w.period}): $${w.availableUsd.toFixed(4)} of ` +
          `$${w.ceilingUsd.toFixed(2)} left, ${w.consumedPct}% used`,
      );

      return {
        content: [{ type: "text", text: lines.join("\n") || "No budget windows are open." }],
        structuredContent: output,
      };
    } catch (err) {
      return toolError(err);
    }
  },
);
















server.registerTool(
  "sentinel_list_inspections",
  {
    title: "List past audits",
    description:
      "Recent completed audits, newest first, with how many weaknesses each " +
      "found and what it cost.\n\n" +
      "Free and instant - it reads stored results and calls no model. Prefer " +
      "this over re-auditing a file that has been audited before: use it to " +
      "find the inspection, then sentinel_get_inspection to read the report.",
    inputSchema: {
      limit: z
        .number()
        .int()
        .min(1)
        .max(100)
        .optional()
        .describe("How many to return. Default 20."),
      offset: z
        .number()
        .int()
        .min(0)
        .optional()
        .describe("Skip this many, for paging through a long history."),
    },
    outputSchema: {
      total: z.number(),
      hasMore: z.boolean(),
      items: z.array(
        z.object({
          ref: z.string(),
          startedAt: z.string(),
          sourceLabel: z.string().nullable(),
          weaknessCount: z.number(),
          criticalCount: z.number(),
          costUsd: z.number().nullable(),
        }),
      ),
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  async ({ limit, offset }) => {
    try {
      const params = new URLSearchParams();
      if (limit != null) params.set("limit", String(limit));
      if (offset != null) params.set("offset", String(offset));
      const qs = params.toString();

      const output = await apiCall<{
        available?: boolean;
        total: number;
        hasMore: boolean;
        items: Array<{
          ref: string;
          startedAt: string;
          sourceLabel: string | null;
          weaknessCount: number;
          criticalCount: number;
          costUsd: number | null;
        }>;
      }>(`/api/history${qs ? `?${qs}` : ""}`);

      
      
      
      if (output.available === false) {
        return {
          content: [
            {
              type: "text",
              text:
                "Server-side history is not enabled: this Sentinel is running " +
                "without a database, so audits are returned but not stored.",
            },
          ],
        };
      }

      const lines = output.items.map((i) => {
        const where = i.sourceLabel ?? "(unnamed payload)";
        const crit = i.criticalCount > 0 ? `, ${i.criticalCount} critical` : "";
        return `${i.ref}  ${i.startedAt.slice(0, 16).replace("T", " ")}  ${where}  ${i.weaknessCount} finding(s)${crit}`;
      });

      return {
        content: [
          {
            type: "text",
            text:
              lines.length === 0
                ? "No audits recorded yet."
                : `${output.total} audit(s) recorded. Showing ${lines.length}:\n\n${lines.join("\n")}`,
          },
        ],
        structuredContent: output,
      };
    } catch (err) {
      return toolError(err);
    }
  },
);




server.registerTool(
  "sentinel_get_inspection",
  {
    title: "Read a past audit report",
    description:
      "The full report for one audit, by the reference sentinel_audit_code " +
      "returned or sentinel_list_inspections showed.\n\n" +
      "Free and instant. Reads a stored report; it does not re-run the audit, " +
      "so the findings are exactly what was reported at the time.",
    inputSchema: {
      ref: z
        .string()
        .min(1)
        .describe("The inspection reference, a UUID."),
    },
    outputSchema: {
      ref: z.string(),
      isSecure: z.boolean().optional(),
      findings: z.array(
        z.object({
          severity: z.string(),
          category: z.string(),
          summary: z.string(),
          remediation: z.string(),
        }),
      ),
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  async ({ ref }) => {
    try {
      
      
      
      
      
      
      
      
      
      
      
      
      
      const raw = await apiCall<{
        ref: string;
        isSecure?: boolean;
        findings: Array<{
          severity: string;
          domain: string;
          finding: string;
          remediation: string;
        }>;
      }>(`/api/history/${encodeURIComponent(ref)}`);

      const output = {
        ref: raw.ref,
        isSecure: raw.isSecure,
        findings: (raw.findings ?? []).map((f) => ({
          severity: f.severity,
          category: f.domain,
          summary: f.finding,
          remediation: f.remediation,
        })),
      };

      return {
        content: [{ type: "text", text: renderReport(output, ref) }],
        structuredContent: output,
      };
    } catch (err) {
      return toolError(err);
    }
  },
);




server.registerTool(
  "sentinel_search_weaknesses",
  {
    title: "Search every finding ever recorded",
    description:
      "Full-text search across all stored weaknesses. Answers questions the " +
      "individual reports cannot: has this been seen before, which category " +
      "recurs most, where else does this pattern appear.\n\n" +
      "Supports quoted phrases and -exclusions, like a search box. Free and " +
      "instant.\n\n" +
      "Does NOT search the vulnerable source itself: offending code is " +
      "deliberately excluded from the index, so search cannot be used to fish " +
      "for secrets by keyword.",
    inputSchema: {
      query: z
        .string()
        .min(1)
        .max(200)
        .describe('What to look for. Phrases in quotes, exclude with -word.'),
      limit: z.number().int().min(1).max(100).optional(),
      offset: z.number().int().min(0).optional(),
    },
    outputSchema: {
      total: z.number(),
      hasMore: z.boolean(),
      items: z.array(
        z.object({
          inspectionRef: z.string(),
          sourceLabel: z.string().nullable(),
          foundAt: z.string(),
          gravity: z.string(),
          category: z.string(),
          summary: z.string(),
          highlight: z.string(),
        }),
      ),
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  async ({ query, limit, offset }) => {
    try {
      const params = new URLSearchParams({ q: query });
      if (limit != null) params.set("limit", String(limit));
      if (offset != null) params.set("offset", String(offset));

      const output = await apiCall<{
        total: number;
        hasMore: boolean;
        items: Array<{
          inspectionRef: string;
          sourceLabel: string | null;
          foundAt: string;
          gravity: string;
          category: string;
          summary: string;
          highlight: string;
        }>;
      }>(`/api/weaknesses/search?${params.toString()}`);

      const lines = output.items.map(
        (h) =>
          `[${h.gravity}] ${h.category} in ${h.sourceLabel ?? "(unnamed)"} ` +
          `(${h.inspectionRef})\n    ${h.summary}`,
      );

      return {
        content: [
          {
            type: "text",
            text:
              lines.length === 0
                ? `Nothing matched "${query}".`
                : `${output.total} match(es) for "${query}". Showing ${lines.length}:\n\n${lines.join("\n")}`,
          },
        ],
        structuredContent: output,
      };
    } catch (err) {
      return toolError(err);
    }
  },
);


function renderReport(
  output: { findings: Array<{ severity: string; category: string; summary: string; remediation: string }> },
  subject?: string,
): string {
  const rank: Record<string, number> = {
    CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4,
  };
  const sorted = [...output.findings].sort(
    (a, b) => (rank[a.severity] ?? 9) - (rank[b.severity] ?? 9),
  );

  if (sorted.length === 0) {
    return `No weaknesses found${subject ? ` in ${subject}` : ""}.`;
  }

  const head = `${sorted.length} finding${sorted.length === 1 ? "" : "s"}${
    subject ? ` in ${subject}` : ""
  }, worst first:\n`;

  return (
    head +
    sorted
      .map(
        (f, i) =>
          `\n${i + 1}. [${f.severity}] ${f.category}\n` +
          `   ${f.summary}\n` +
          `   Fix: ${f.remediation}`,
      )
      .join("\n")
  );
}

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  
  console.error("[sentinel-mcp] ready on stdio");
}

main().catch((err) => {
  console.error("[sentinel-mcp] failed to start:", err);
  process.exit(1);
});
