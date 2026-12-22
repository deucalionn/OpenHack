import { createHmac } from "node:crypto";
import { rank, type Finding, type Report, type Severity } from "./types";

export interface WebhookConfig {
  url: string;
  secret?: string;
  minSeverity?: Severity;
  timeoutMs?: number;
}

export type WebhookEvent =
  | {
      event: "finding.validated";
      timestamp: string;
      scanId: string;
      project: string;
      root: string;
      model: string;
      finding: Pick<Finding, "id" | "severity" | "cwe" | "title" | "file" | "line" | "endLine" | "summary" | "impact">;
    }
  | {
      event: "scan.completed";
      timestamp: string;
      scanId: string;
      project: string;
      root: string;
      model: string;
      state: Report["state"];
      phase: string;
      error?: string;
      usage: Report["usage"];
      counts: {
        total: number;
        validated: number;
        critical: number;
        high: number;
        medium: number;
        low: number;
      };
      topValidated: Pick<Finding, "id" | "severity" | "cwe" | "title" | "file" | "line">[];
    };

const VALID_SEVERITIES = new Set<Severity>(["critical", "high", "medium", "low"]);

/** Reads webhook configuration from environment variables; returns undefined when disabled. */
export function webhookConfigFromEnv(env: Record<string, string | undefined> = process.env): WebhookConfig | undefined {
  const url = env.OPENHACK_WEBHOOK_URL?.trim();
  if (!url) return undefined;
  const rawMin = env.OPENHACK_WEBHOOK_MIN_SEVERITY?.trim().toLowerCase() as Severity | undefined;
  const minSeverity: Severity = rawMin && VALID_SEVERITIES.has(rawMin) ? rawMin : "high";
  const secret = env.OPENHACK_WEBHOOK_SECRET?.trim() || undefined;
  return { url, secret, minSeverity };
}

/** Sends a JSON webhook event with optional HMAC-SHA256 signature and timeout. Never throws. */
export async function sendWebhook(config: WebhookConfig | undefined, payload: WebhookEvent): Promise<boolean> {
  if (!config?.url) return false;
  const body = JSON.stringify(payload);
  const headers: Record<string, string> = {
    "content-type": "application/json",
    "x-openhack-event": payload.event,
  };
  if (config.secret) {
    const sig = createHmac("sha256", config.secret).update(body).digest("hex");
    headers["x-openhack-signature-256"] = `sha256=${sig}`;
    headers["authorization"] = `Bearer ${config.secret}`;
  }
  try {
    const response = await fetch(config.url, {
      method: "POST",
      headers,
      body,
      signal: AbortSignal.timeout(config.timeoutMs ?? 5_000),
    });
    return response.ok;
  } catch {
    return false;
  }
}

export function notifyValidatedFinding(
  config: WebhookConfig | undefined,
  report: Report,
  finding: Finding,
): Promise<boolean> {
  if (!config) return Promise.resolve(false);
  const minSev = config.minSeverity ?? "high";
  if (rank(finding.severity) > rank(minSev)) return Promise.resolve(false);
  return sendWebhook(config, {
    event: "finding.validated",
    timestamp: new Date().toISOString(),
    scanId: report.id,
    project: report.project,
    root: report.root,
    model: report.model,
    finding: {
      id: finding.id,
      severity: finding.severity,
      cwe: finding.cwe,
      title: finding.title,
      file: finding.file,
      line: finding.line,
      endLine: finding.endLine,
      summary: finding.summary,
      impact: finding.impact,
    },
  });
}

export function notifyScanCompleted(config: WebhookConfig | undefined, report: Report): Promise<boolean> {
  if (!config) return Promise.resolve(false);
  const validated = report.findings.filter(f => f.validation === "validated");
  return sendWebhook(config, {
    event: "scan.completed",
    timestamp: new Date().toISOString(),
    scanId: report.id,
    project: report.project,
    root: report.root,
    model: report.model,
    state: report.state,
    phase: report.phase,
    ...(report.error ? { error: report.error } : {}),
    usage: report.usage,
    counts: {
      total: report.findings.length,
      validated: validated.length,
      critical: validated.filter(f => f.severity === "critical").length,
      high: validated.filter(f => f.severity === "high").length,
      medium: validated.filter(f => f.severity === "medium").length,
      low: validated.filter(f => f.severity === "low").length,
    },
    topValidated: validated.slice(0, 15).map(({ id, severity, cwe, title, file, line }) => ({
      id, severity, cwe, title, file, line,
    })),
  });
}
