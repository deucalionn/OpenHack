import { describe, expect, test } from "bun:test";
import { createHmac } from "node:crypto";
import { notifyScanCompleted, notifyValidatedFinding, sendTestWebhook } from "../../../src/harnesses/code-scanning/webhook";
import { newReport } from "../../../src/harnesses/code-scanning/scanner";
import type { Finding } from "../../../src/harnesses/code-scanning/types";

const sampleFinding = (severity: Finding["severity"]): Finding => ({
  id: "abc123def456",
  title: "Auth bypass in handler",
  severity,
  cwe: "CWE-287",
  file: "src/auth.ts",
  line: 10,
  endLine: 15,
  summary: "Missing token verification",
  evidence: "return allow();",
  dataFlow: "req -> handler -> allow",
  impact: "Unauthorized access",
  remediation: "Verify token before allowing access",
  validation: "validated",
  validationReason: "Confirmed by all reviewers",
});

describe("scan webhooks", () => {

  test("delivers signed finding.validated and scan.completed payloads and filters below minSeverity", async () => {
    const received: { event: string | null; sig: string | null; auth: string | null; body: string }[] = [];
    const server = Bun.serve({
      port: 0,
      async fetch(req) {
        const body = await req.text();
        received.push({
          event: req.headers.get("x-openhack-event"),
          sig: req.headers.get("x-openhack-signature-256"),
          auth: req.headers.get("authorization"),
          body,
        });
        return new Response("ok", { status: 200 });
      },
    });
    try {
      const secret = "webhook-secret-123";
      const config = { url: `http://127.0.0.1:${server.port}/hook`, secret, minSeverity: "high" as const };
      const report = newReport("/tmp/demo", "glm-5.3");
      const crit = sampleFinding("critical");
      const med = sampleFinding("medium");
      report.findings.push(crit, med);
      report.state = "complete";

      expect(await notifyValidatedFinding(config, report, med)).toBe(false);
      expect(await notifyValidatedFinding(config, report, crit)).toBe(true);
      expect(await notifyScanCompleted(config, report)).toBe(true);

      expect(received.length).toBe(2);
      expect(received[0]!.event).toBe("finding.validated");
      expect(received[0]!.auth).toBe(`Bearer ${secret}`);
      const expectedSig = `sha256=${createHmac("sha256", secret).update(received[0]!.body).digest("hex")}`;
      expect(received[0]!.sig).toBe(expectedSig);

      const completed = JSON.parse(received[1]!.body);
      expect(completed.event).toBe("scan.completed");
      expect(completed.counts).toEqual({ total: 2, validated: 2, critical: 1, high: 0, medium: 1, low: 0 });
    } finally {
      await server.stop(true);
    }
  });

  test("fans out across multiple enabled webhooks with per-endpoint event filters and supports test delivery", async () => {
    const paths: string[] = [];
    const server = Bun.serve({
      port: 0,
      async fetch(req) {
        paths.push(`${new URL(req.url).pathname}:${req.headers.get("x-openhack-event")}`);
        return new Response("ok", { status: 202 });
      },
    });
    try {
      const base = `http://127.0.0.1:${server.port}`;
      const targets = [
        { url: `${base}/a`, enabled: true, events: ["finding.validated" as const], minSeverity: "critical" as const },
        { url: `${base}/b`, enabled: true, events: ["scan.completed" as const], minSeverity: "low" as const },
        { url: `${base}/disabled`, enabled: false, events: ["finding.validated" as const, "scan.completed" as const], minSeverity: "low" as const },
      ];
      const report = newReport("/tmp/demo", "glm-5.3");
      const crit = sampleFinding("critical");
      report.findings.push(crit);
      report.state = "complete";

      expect(await notifyValidatedFinding(targets, report, crit)).toBe(true);
      expect(await notifyScanCompleted(targets, report)).toBe(true);
      const testRes = await sendTestWebhook({ url: `${base}/test` });
      expect(testRes).toEqual({ ok: true, status: 202 });
      expect(paths).toEqual(["/a:finding.validated", "/b:scan.completed", "/test:webhook.test"]);
    } finally {
      await server.stop(true);
    }
  });

  test("unreachable endpoint fails gracefully without throwing", async () => {
    const report = newReport("/tmp/demo", "glm-5.3");
    const ok = await notifyScanCompleted({ url: "http://127.0.0.1:1/unreachable", timeoutMs: 500 }, report);
    expect(ok).toBe(false);
  });

  test("signs OpenBot webhooks with x-openbot-timestamp, x-openbot-delivery-id, x-openbot-signature and envelope", async () => {
    const received: { ts: string | null; id: string | null; sig: string | null; auth: string | null; body: string }[] = [];
    const server = Bun.serve({
      port: 0,
      async fetch(req) {
        const body = await req.text();
        received.push({
          ts: req.headers.get("x-openbot-timestamp"),
          id: req.headers.get("x-openbot-delivery-id"),
          sig: req.headers.get("x-openbot-signature"),
          auth: req.headers.get("authorization"),
          body,
        });
        return new Response("ok", { status: 200 });
      },
    });
    try {
      const secret = "openbot-test-secret";
      const res = await sendTestWebhook({
        url: `http://127.0.0.1:${server.port}/v1/webhooks/test`,
        provider: "openbot",
        secret,
      });
      expect(res.ok).toBe(true);
      expect(received).toHaveLength(1);
      const req = received[0]!;
      expect(req.auth).toBeNull();
      expect(req.ts).toMatch(/^\d+$/);
      expect(req.id).toMatch(/^openhack-/);
      const expectedSig = "sha256=" + createHmac("sha256", secret).update(`${req.ts}.${req.id}.${req.body}`).digest("hex");
      expect(req.sig).toBe(expectedSig);
      const parsed = JSON.parse(req.body);
      expect(parsed.type).toBe("webhook.test");
      expect(typeof parsed.occurredAt).toBe("string");
      expect(parsed.data.message).toBe("Test event from OpenHack.");
    } finally {
      server.stop(true);
    }
  });
});
