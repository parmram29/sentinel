#!/usr/bin/env node
/**
 * ===========================================================================
 *  M.0  sentinel-mcp-server - Sentinel as tools any agent can call
 * ===========================================================================
 *
 *  WHAT THIS IS
 *    A Model Context Protocol server. It exposes the audit engine as tools,
 *    so an assistant can audit code, scan a URL and read past findings
 *    without a browser and without anyone pasting output around.
 *
 *  WHY stdio AND NOT HTTP, FOR NOW
 *    stdio runs this as a subprocess of the client on the operator's own
 *    machine. Nothing listens on a port, so there is no new attack surface
 *    and no TLS to get wrong.
 *
 *    That does NOT skip the authentication story: this process still calls
 *    the Sentinel HTTP API with a scoped bearer token, so every request is
 *    authenticated, scoped, rate limited and budgeted exactly as any other
 *    client's would be. Phase 4 adds a streamable HTTP transport for remote
 *    use; the tools below do not change when it does.
 *
 *  THE RULE THAT SHAPES EVERY TOOL HERE
 *    NOTHING IN THIS FILE CAN REACH /api/execute.
 *
 *    Command execution has been operator-only, behind a real human login, for
 *    the life of this project. An agent holding a long-lived credential and
 *    deciding on its own to run a shell command is precisely the failure this
 *    boundary exists to prevent. No tool is offered, no scope permits it, and
 *    a CHECK constraint in db/migrations/140 refuses to mint a token that
 *    could. Three locks, because this is the one that must not fail.
 *
 *  LOGGING
 *    stderr only, never stdout. On stdio, stdout IS the protocol channel - a
 *    stray console.log corrupts the JSON-RPC stream and the client sees a
 *    parse error rather than anything that hints at the cause.
 *
 *  EDIT THIS FILE WHEN
 *    - a tool is added, removed, or its description needs sharpening
 *    - the transport changes
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { apiCall, SentinelError } from "./client.js";

const server = new McpServer({
  name: "sentinel-mcp-server",
  version: "1.0.0",
});

/**
 * Turn any failure into something the model can act on.
 *
 * Errors are reported INSIDE the result with isError, not thrown as protocol
 * errors. A protocol error aborts the exchange; a tool error is a message the
 * model reads and can respond to - which is what "the token expired" should
 * be, since the model can tell the human exactly that.
 */
function toolError(err: unknown) {
  const message = err instanceof Error ? err.message : String(err);
  const hint = err instanceof SentinelError && err.hint ? `\n\n${err.hint}` : "";
  return {
    isError: true,
    content: [{ type: "text" as const, text: `${message}${hint}` }],
  };
}

// ---------------------------------------------------------------------------
//  M.2  sentinel_audit_code
// ---------------------------------------------------------------------------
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
      readOnlyHint: false, // it records an inspection and spends budget
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true, // it calls a model provider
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

// ---------------------------------------------------------------------------
//  M.3  sentinel_scan_url
// ---------------------------------------------------------------------------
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

// ---------------------------------------------------------------------------
//  M.4  sentinel_budget_status
// ---------------------------------------------------------------------------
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

/**
 * Markdown for the human reading the transcript.
 *
 * Both formats go out on every call: `content` is prose a person can read,
 * `structuredContent` is the same data typed, for a client that wants to
 * process it. Findings are ordered worst first, because that is the only
 * order that matters in a security report - the same reason `weakness` stores
 * gravity_order alongside the severity word.
 */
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
  // stderr, never stdout - stdout carries the protocol.
  console.error("[sentinel-mcp] ready on stdio");
}

main().catch((err) => {
  console.error("[sentinel-mcp] failed to start:", err);
  process.exit(1);
});
