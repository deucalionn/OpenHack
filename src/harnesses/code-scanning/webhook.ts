import { createHmac } from "node:crypto";
import { rank, type Finding, type Report, type Severity } from "./types";
import type { WebhookEventName, WebhookTestResponse } from "../../shared/webhooks";

export interface WebhookConfig {
  url: string;
  secret?: string;
  minSeverity?: Severity;
  events?: WebhookEventName[];
  enabled?: boolean;
  timeoutMs?: number;
}

export type WebhookTarget = WebhookConfig | WebhookConfig[];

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
    }
  | {
      event: "webhook.test";
      timestamp: string;
      message: string;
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

function normalizeTargets(target: WebhookTarget | undefined): WebhookConfig[] {
  if (!target) return [];
  const list = Array.isArray(target) ? target : [target];
  return list.filter(item => item.enabled !== false && !!item.url?.trim());
}

/** Sends a JSON webhook event with optional HMAC-SHA256 signature and timeout. Never throws. */
export async function sendWebhook(config: WebhookConfig | undefined, payload: WebhookEvent): Promise<boolean> {
  const result = await deliverWebhook(config, payload);
  return result.ok;
}

async function deliverWebhook(config: WebhookConfig | undefined, payload: WebhookEvent): Promise<WebhookTestResponse> {
  if (!config?.url) return { ok: false, error: "Webhook URL is missing." };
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
    return response.ok
      ? { ok: true, status: response.status }
      : { ok: false, status: response.status, error: `Endpoint returned HTTP ${response.status}.` };
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : "Request failed." };
  }
}

export function sendTestWebhook(config: WebhookConfig): Promise<WebhookTestResponse> {
  return deliverWebhook(config, {
    event: "webhook.test",
    timestamp: new Date().toISOString(),
    message: "Test event from OpenHack.",
  });
}

export async function notifyValidatedFinding(
  target: WebhookTarget | undefined,
  report: Report,
  finding: Finding,
): Promise<boolean> {
  const configs = normalizeTargets(target).filter(cfg => {
    if (cfg.events && !cfg.events.includes("finding.validated")) return false;
    return rank(finding.severity) <= rank(cfg.minSeverity ?? "high");
  });
  if (!configs.length) return false;
  const payload: WebhookEvent = {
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
  };
  const results = await Promise.all(configs.map(cfg => sendWebhook(cfg, payload)));
  return results.some(Boolean);
}

export async function notifyScanCompleted(target: WebhookTarget | undefined, report: Report): Promise<boolean> {
  const configs = normalizeTargets(target).filter(cfg => !cfg.events || cfg.events.includes("scan.completed"));
  if (!configs.length) return false;
  const validated = report.findings.filter(f => f.validation === "validated");
  const payload: WebhookEvent = {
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
  };
  const results = await Promise.all(configs.map(cfg => sendWebhook(cfg, payload)));
  return results.some(Boolean);
}
