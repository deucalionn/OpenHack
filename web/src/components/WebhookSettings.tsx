import { useState, type FormEvent } from "react";
import type { SettingsResponse, SettingsView } from "../../../src/shared/contracts";
import {
  isOpenBotWebhookUrl,
  webhookEndpointSchema,
  type WebhookEndpoint,
  type WebhookEventName,
  type WebhookProvider,
  type WebhookSeverity,
  type WebhookTestResponse,
} from "../../../src/shared/webhooks";
import { errorMessage, request } from "../api";
import { Button, Checkbox, Dialog, DialogTitle, Input, Select } from "./controls";
import { X } from "./nucleo-icons";
import { ErrorBanner, Spinner } from "./ui";

type Draft = Omit<WebhookEndpoint, "id">;

const EMPTY_DRAFT: Draft = {
  name: "",
  url: "",
  provider: "openbot",
  enabled: true,
  events: ["finding.validated", "scan.completed"],
  minSeverity: "high",
};

const PROVIDER_OPTIONS: { value: WebhookProvider; label: string }[] = [
  { value: "openbot", label: "OpenBot (x-openbot-signature)" },
  { value: "generic", label: "Generic (Bearer + x-openhack-signature-256)" },
];

const SEVERITY_OPTIONS: { value: WebhookSeverity; label: string }[] = [
  { value: "critical", label: "Critical only" },
  { value: "high", label: "High and Critical" },
  { value: "medium", label: "Medium and above" },
  { value: "low", label: "All severities" },
];

function summarizeEvents(hook: WebhookEndpoint): string {
  const parts: string[] = [];
  if (hook.events.includes("finding.validated")) {
    const label = SEVERITY_OPTIONS.find(opt => opt.value === hook.minSeverity)?.label ?? hook.minSeverity;
    parts.push(`Validated findings (${label})`);
  }
  if (hook.events.includes("scan.completed")) parts.push("Scan completed");
  return parts.join(" · ");
}

function WebhookDialog({
  settings,
  existing,
  hasSecret,
  disabled,
  triggerLabel,
  triggerClassName = "button",
  onMetadata,
}: {
  settings: SettingsView;
  existing?: WebhookEndpoint;
  hasSecret: boolean;
  disabled?: boolean;
  triggerLabel: string;
  triggerClassName?: string;
  onMetadata: (settings: SettingsView) => void;
}) {
  const [open, setOpen] = useState(false);
  const initialDraft = (hook?: WebhookEndpoint): Draft =>
    hook ? { ...hook, provider: hook.provider ?? (isOpenBotWebhookUrl(hook.url) ? "openbot" : "generic") } : EMPTY_DRAFT;
  const [draft, setDraft] = useState<Draft>(initialDraft(existing));
  const [secret, setSecret] = useState("");
  const [clearSecret, setClearSecret] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function show() {
    setDraft(existing ? { ...existing, events: [...existing.events] } : { ...EMPTY_DRAFT, events: [...EMPTY_DRAFT.events] });
    setSecret("");
    setClearSecret(false);
    setError(null);
    setOpen(true);
  }

  function toggleEvent(name: WebhookEventName, checked: boolean) {
    setDraft(current => {
      const next = checked
        ? [...new Set([...current.events, name])]
        : current.events.filter(item => item !== name);
      return { ...current, events: next };
    });
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    event.stopPropagation();
    const id = existing?.id ?? crypto.randomUUID();
    const parsed = webhookEndpointSchema.safeParse({ ...draft, id });
    if (!parsed.success) {
      setError(parsed.error.issues[0]?.message ?? "Check the webhook settings.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const current = settings.webhooks ?? [];
      const next = existing
        ? current.map(item => (item.id === id ? parsed.data : item))
        : [...current, parsed.data];
      let result = await request<SettingsResponse>("/settings", {
        method: "PATCH",
        body: JSON.stringify({ webhooks: next }),
      });
      if (secret.trim()) {
        result = await request<SettingsResponse>(`/webhooks/${id}/secret`, {
          method: "POST",
          body: JSON.stringify({ key: secret.trim() }),
        });
      } else if (clearSecret && hasSecret) {
        result = await request<SettingsResponse>(`/webhooks/${id}/secret`, {
          method: "DELETE",
          body: "{}",
        });
      }
      onMetadata(result.settings);
      setOpen(false);
    } catch (failure) {
      setError(errorMessage(failure));
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    if (!existing) return;
    setBusy(true);
    setError(null);
    try {
      const next = (settings.webhooks ?? []).filter(item => item.id !== existing.id);
      let result = await request<SettingsResponse>("/settings", {
        method: "PATCH",
        body: JSON.stringify({ webhooks: next }),
      });
      if (hasSecret) {
        result = await request<SettingsResponse>(`/webhooks/${existing.id}/secret`, {
          method: "DELETE",
          body: "{}",
        });
      }
      onMetadata(result.settings);
      setOpen(false);
    } catch (failure) {
      setError(errorMessage(failure));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <Button className={triggerClassName} disabled={disabled} onClick={show}>
        {triggerLabel}
      </Button>
      {open && (
        <Dialog open onOpenChange={next => { if (!next && !busy) setOpen(false); }} dismissible={!busy}>
          <div className="dialog-header">
            <DialogTitle>{existing ? `Edit ${existing.name}` : "Add webhook"}</DialogTitle>
            <Button className="icon-button" aria-label="Close" disabled={busy} onClick={() => setOpen(false)}>
              <X size={17} />
            </Button>
          </div>
          <div className="dialog-body">
            <form noValidate className="custom-endpoint-form" onSubmit={submit}>
          <label className="field">
            <span>Name</span>
            <Input
              value={draft.name}
              onChange={event => setDraft(current => ({ ...current, name: event.target.value }))}
              placeholder="OpenBot alerts"
              maxLength={60}
              disabled={busy}
            />
          </label>
          <label className="field">
            <span>Endpoint URL</span>
            <Input
              value={draft.url}
              onChange={event => {
                const nextUrl = event.target.value;
                setDraft(current => ({
                  ...current,
                  url: nextUrl,
                  provider: isOpenBotWebhookUrl(nextUrl) ? "openbot" : current.provider,
                }));
              }}
              placeholder="https://signal.openbot.run/v1/webhooks/..."
              spellCheck={false}
              inputMode="url"
              disabled={busy}
            />
          </label>
          <div className="field">
            <span className="field-label">Signature format</span>
            <Select
              aria-label="Signature format"
              value={draft.provider ?? "generic"}
              onValueChange={value => setDraft(current => ({ ...current, provider: value as WebhookProvider }))}
              options={PROVIDER_OPTIONS}
              disabled={busy}
            />
          </div>
          <div className="field">
            <span className="field-label">Events</span>
            <div className="settings-rows">
              <div className="settings-row">
                <div className="settings-row-text">
                  <label className="settings-row-title" htmlFor={`wh-ev-finding-${existing?.id ?? "new"}`}>Validated finding</label>
                  <span className="settings-row-desc">Sent immediately when a finding passes independent review.</span>
                </div>
                <Checkbox
                  id={`wh-ev-finding-${existing?.id ?? "new"}`}
                  checked={draft.events.includes("finding.validated")}
                  onCheckedChange={checked => toggleEvent("finding.validated", checked)}
                  disabled={busy}
                />
              </div>
              <div className="settings-row">
                <div className="settings-row-text">
                  <label className="settings-row-title" htmlFor={`wh-ev-done-${existing?.id ?? "new"}`}>Scan completed</label>
                  <span className="settings-row-desc">Sent when a scan finishes, with severity counts and top findings.</span>
                </div>
                <Checkbox
                  id={`wh-ev-done-${existing?.id ?? "new"}`}
                  checked={draft.events.includes("scan.completed")}
                  onCheckedChange={checked => toggleEvent("scan.completed", checked)}
                  disabled={busy}
                />
              </div>
            </div>
          </div>
          {draft.events.includes("finding.validated") && (
            <div className="field">
              <span className="field-label">Minimum finding severity</span>
              <Select
                aria-label="Minimum finding severity"
                value={draft.minSeverity}
                onValueChange={value => setDraft(current => ({ ...current, minSeverity: value as WebhookSeverity }))}
                options={SEVERITY_OPTIONS}
                disabled={busy}
              />
            </div>
          )}
          <label className="field">
            <span>Signing secret (optional)</span>
            <Input
              type="password"
              data-1p-ignore
              data-lpignore="true"
              data-bwignore
              data-form-type="other"
              value={secret}
              onChange={event => {
                setSecret(event.target.value);
                if (event.target.value.trim()) setClearSecret(false);
              }}
              autoComplete="new-password"
              spellCheck={false}
              maxLength={8192}
              placeholder={hasSecret && !clearSecret ? "Saved. Enter a new secret to replace it." : "Optional bearer token / HMAC secret"}
              disabled={busy}
            />
            <small>Sent as Bearer authorization and X-OpenHack-Signature-256. Stored locally in credentials.json.</small>
          </label>
          {hasSecret && !secret.trim() && (
            <div className="settings-row">
              <div className="settings-row-text">
                <label className="settings-row-title" htmlFor={`wh-clear-secret-${existing?.id ?? "new"}`}>Remove saved secret</label>
                <span className="settings-row-desc">Send requests without authentication headers.</span>
              </div>
              <Checkbox
                id={`wh-clear-secret-${existing?.id ?? "new"}`}
                checked={clearSecret}
                onCheckedChange={setClearSecret}
                disabled={busy}
              />
            </div>
          )}
          <ErrorBanner message={error} />
          <div className="custom-endpoint-actions">
            {existing && (
              <Button className="button tone-danger-text" disabled={busy} onClick={() => void remove()}>
                Remove
              </Button>
            )}
            <span className="dialog-footer-spacer" />
            <Button className="button" disabled={busy} onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" className="button primary" disabled={busy}>
              {busy ? "Saving…" : existing ? "Save changes" : "Add webhook"}
            </Button>
          </div>
            </form>
          </div>
        </Dialog>
      )}
    </>
  );
}

export function WebhookSettings({
  settings,
  onMetadata,
}: {
  settings: SettingsView;
  onMetadata: (settings: SettingsView) => void;
}) {
  const webhooks = settings.webhooks ?? [];
  const secrets = settings.webhookSecretsConfigured ?? {};
  const [testingId, setTestingId] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, WebhookTestResponse>>({});
  const [error, setError] = useState<string | null>(null);

  async function toggleEnabled(hook: WebhookEndpoint, enabled: boolean) {
    setError(null);
    try {
      const next = webhooks.map(item => (item.id === hook.id ? { ...item, enabled } : item));
      const result = await request<SettingsResponse>("/settings", {
        method: "PATCH",
        body: JSON.stringify({ webhooks: next }),
      });
      onMetadata(result.settings);
    } catch (failure) {
      setError(errorMessage(failure));
    }
  }

  async function sendTest(hook: WebhookEndpoint) {
    setTestingId(hook.id);
    setError(null);
    try {
      const result = await request<WebhookTestResponse>(`/webhooks/${hook.id}/test`, {
        method: "POST",
        body: "{}",
      });
      setTestResults(current => ({ ...current, [hook.id]: result }));
    } catch (failure) {
      setTestResults(current => ({ ...current, [hook.id]: { ok: false, error: errorMessage(failure) } }));
    } finally {
      setTestingId(null);
    }
  }

  return (
    <section className="settings-card">
      <div className="settings-card-header">
        <div>
          <h2>Webhooks</h2>
          <p>Receive HTTP POST notifications when a scan finishes or confirms a finding. Secrets are stored locally in credentials.json.</p>
        </div>
        <WebhookDialog
          settings={settings}
          hasSecret={false}
          triggerLabel="Add webhook"
          triggerClassName="button primary"
          onMetadata={onMetadata}
        />
      </div>
      <ErrorBanner message={error} />
      {webhooks.length === 0 ? (
        <div className="settings-row">
          <div className="settings-row-text">
            <span className="settings-row-title">No webhooks configured</span>
            <span className="settings-row-desc">Add one or more endpoints to forward scan results and validated findings.</span>
          </div>
        </div>
      ) : (
        <div className="settings-rows">
          {webhooks.map(hook => {
            const testResult = testResults[hook.id];
            const hasSecret = !!secrets[hook.id];
            return (
              <div className="settings-row" key={hook.id}>
                <Checkbox
                  aria-label={`Enable ${hook.name}`}
                  checked={hook.enabled}
                  onCheckedChange={checked => void toggleEnabled(hook, checked)}
                />
                <div className="settings-row-text">
                  <span className="settings-row-title">{hook.name}</span>
                  <span className="settings-row-desc mono-field">{hook.url}</span>
                  <span className="settings-row-desc">
                    {summarizeEvents(hook)}{hasSecret ? " · Secret saved" : ""}
                  </span>
                  {testResult && (
                    <span className={testResult.ok ? "success-text" : "error-text"} role="status">
                      {testResult.ok
                        ? `Test delivered (HTTP ${testResult.status ?? 200}).`
                        : testResult.error ?? "Test delivery failed."}
                    </span>
                  )}
                </div>
                <div className="credentials-control">
                  <Button
                    className="button"
                    disabled={testingId === hook.id}
                    onClick={() => void sendTest(hook)}
                  >
                    {testingId === hook.id ? <Spinner size={12} /> : null}
                    {testingId === hook.id ? "Testing…" : "Test"}
                  </Button>
                  <WebhookDialog
                    settings={settings}
                    existing={hook}
                    hasSecret={hasSecret}
                    triggerLabel="Edit"
                    onMetadata={onMetadata}
                  />
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
