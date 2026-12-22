import { z } from "zod";

export const webhookEventNames = ["finding.validated", "scan.completed"] as const;
export type WebhookEventName = (typeof webhookEventNames)[number];

export const webhookSeverityNames = ["critical", "high", "medium", "low"] as const;
export type WebhookSeverity = (typeof webhookSeverityNames)[number];

export const webhookProviderNames = ["openbot", "generic"] as const;
export type WebhookProvider = (typeof webhookProviderNames)[number];

export const webhookSecretKey = (id: string) => `webhook:${id}` as const;

export function isOpenBotWebhookUrl(url: string): boolean {
  try {
    const host = new URL(url).hostname.toLowerCase();
    return host === "signal.openbot.run" || host.endsWith(".openbot.run");
  } catch {
    return false;
  }
}

export const webhookEndpointSchema = z.object({
  id: z.string().uuid(),
  name: z.string().trim().min(1, "Enter a webhook name.").max(60),
  url: z.string().trim().min(1, "Enter a webhook URL.").max(2048).refine(value => {
    try {
      const parsed = new URL(value);
      return parsed.protocol === "http:" || parsed.protocol === "https:";
    } catch {
      return false;
    }
  }, "Webhook URL must start with http:// or https://."),
  provider: z.enum(webhookProviderNames).optional(),
  enabled: z.boolean(),
  events: z.array(z.enum(webhookEventNames)).min(1, "Select at least one event."),
  minSeverity: z.enum(webhookSeverityNames),
}).strict();

export const webhookEndpointsSchema = z.array(webhookEndpointSchema).max(20);
export type WebhookEndpoint = z.infer<typeof webhookEndpointSchema>;

export interface WebhookTestResponse {
  ok: boolean;
  status?: number;
  error?: string;
}
