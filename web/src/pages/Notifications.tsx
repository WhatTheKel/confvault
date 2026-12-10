import { Bell, Envelope, PaperPlaneTilt, PencilSimple, Plus, SlackLogo, Trash, WebhooksLogo, MicrosoftTeamsLogo } from "@phosphor-icons/react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState, type ReactNode } from "react";
import { toast } from "sonner";
import { api, call, type Schemas } from "../api/client";
import {
  Badge,
  Button,
  Checkbox,
  Confirm,
  Dialog,
  EmptyState,
  ErrorNote,
  Facts,
  Field,
  IconButton,
  Input,
  PageHeader,
  Panel,
  PanelHeader,
  Segmented,
  Select,
  Skeleton,
  Switch,
  Table,
  Td,
  Textarea,
  Th,
  cx,
} from "../components/ui";
import { useCan } from "../lib/auth";
import { ago, datetime, num } from "../lib/format";

type Channel = Schemas["Channel"];
type Kind = Schemas["ChannelKind"];
type Security = Schemas["SmtpSecurity"];

const KINDS: { value: Kind; label: string; icon: ReactNode }[] = [
  { value: "email", label: "Email", icon: <Envelope size={15} /> },
  { value: "slack", label: "Slack", icon: <SlackLogo size={15} /> },
  { value: "teams", label: "Teams", icon: <MicrosoftTeamsLogo size={15} /> },
  { value: "webhook", label: "Webhook", icon: <WebhooksLogo size={15} /> },
];
const EVENTS: { value: string; label: string; help: string }[] = [
  { value: "backup_failed", label: "Backup failing", help: "Once per outage, when a device has failed the set number of times in a row." },
  { value: "backup_recovered", label: "Backup recovered", help: "When a device that was alerted on backs up again." },
  { value: "config_changed", label: "Configuration changed", help: "Each new version, with a link to its diff." },
  { value: "compliance_failed", label: "Compliance rule broken", help: "When a device that passed a compliance rule starts failing it." },
  {
    value: "secret_unmasked",
    label: "Possible unmasked secret",
    help: "When a device's backup starts showing lines that look like a password, key or community. Line numbers only, never the value.",
  },
];
const eventLabel = (e: string) => EVENTS.find((x) => x.value === e)?.label ?? e;
const kindOf = (k: Kind) => KINDS.find((x) => x.value === k)!;

export function Notifications() {
  const can = useCan();
  const write = can("settings:write");
  const qc = useQueryClient();
  const list = useQuery({
    queryKey: ["channels"],
    queryFn: () => call(api.GET("/notifications/channels")),
    refetchInterval: 15_000,
  });
  const [selected, setSelected] = useState<number | null>(null);
  const [editing, setEditing] = useState<Channel | "new" | null>(null);
  const [deleting, setDeleting] = useState<Channel | null>(null);
  const channels = list.data;
  useEffect(() => {
    if (channels && channels.length && !channels.some((c) => c.id === selected)) setSelected(channels[0].id);
  }, [channels, selected]);
  const current = channels?.find((c) => c.id === selected);

  if (list.error) return <ErrorNote error={list.error} />;

  return (
    <>
      <PageHeader
        title="Notifications"
        description="Alerts when backups fail or recover, and when configurations change. Events are collected for 15 seconds and sent as one message per channel, so a burst of changes doesn't flood anyone."
        actions={
          write && (
            <Button variant="primary" icon={<Plus size={14} />} onClick={() => setEditing("new")}>
              Add channel
            </Button>
          )
        }
      />
      {!channels ? (
        <Panel>
          <div className="flex flex-col gap-3 p-4">
            <Skeleton className="h-8" />
            <Skeleton className="h-8" />
          </div>
        </Panel>
      ) : channels.length === 0 ? (
        <Panel>
          <EmptyState
            icon={<Bell size={18} />}
            title="No notification channels"
            action={
              write && (
                <Button variant="primary" icon={<Plus size={14} />} onClick={() => setEditing("new")}>
                  Add channel
                </Button>
              )
            }
          >
            Send alerts by email, to a Slack or Microsoft Teams channel, or to any system that accepts a webhook.
          </EmptyState>
        </Panel>
      ) : (
        <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_380px]">
          <Panel className="min-w-0 self-start">
            <Table>
              <thead>
                <tr>
                  <Th>Channel</Th>
                  <Th>Sends</Th>
                  <Th className="max-sm:hidden">Devices</Th>
                  <Th>Status</Th>
                </tr>
              </thead>
              <tbody>
                {channels.map((c) => (
                  <tr
                    key={c.id}
                    onClick={() => setSelected(c.id)}
                    className={cx("cursor-pointer transition-colors hover:bg-surface-2", c.id === selected && "bg-accent-soft/50 hover:bg-accent-soft/60")}
                  >
                    <Td>
                      <span className="flex items-center gap-2">
                        <span className="text-muted">{kindOf(c.kind).icon}</span>
                        <span className={cx("font-medium", !c.enabled && "text-muted")}>{c.name}</span>
                      </span>
                    </Td>
                    <Td>
                      <span className="flex flex-wrap gap-1">
                        {c.events.map((e) => (
                          <Badge key={e}>{eventLabel(e)}</Badge>
                        ))}
                      </span>
                    </Td>
                    <Td className="text-muted max-sm:hidden">{c.groups.length ? c.groups.join(", ") : "All groups"}</Td>
                    <Td>
                      <Status c={c} />
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          </Panel>
          {current && (
            <Detail
              key={current.id}
              channel={current}
              write={write}
              onEdit={() => setEditing(current)}
              onDelete={() => setDeleting(current)}
            />
          )}
        </div>
      )}

      {editing && (
        <ChannelForm
          channel={editing === "new" ? null : editing}
          onClose={() => setEditing(null)}
          onSaved={(c) => {
            qc.invalidateQueries({ queryKey: ["channels"] });
            qc.invalidateQueries({ queryKey: ["channel", c.id] });
            setSelected(c.id);
            setEditing(null);
          }}
        />
      )}
      <Confirm
        open={!!deleting}
        onOpenChange={(o) => !o && setDeleting(null)}
        title={`Delete ${deleting?.name}?`}
        confirmLabel="Delete channel"
        onConfirm={async () => {
          await call(api.DELETE("/notifications/channels/{id}", { params: { path: { id: deleting!.id } } }));
          toast.success("Channel deleted");
          qc.invalidateQueries({ queryKey: ["channels"] });
        }}
      >
        <p>It stops receiving alerts. Its delivery history is deleted with it.</p>
      </Confirm>
    </>
  );
}

function Status({ c }: { c: Channel }) {
  if (!c.enabled) return <Badge>Off</Badge>;
  if (c.retry_at)
    return (
      <span title={c.last_error ?? undefined}>
        <Badge tone="bad">Failing</Badge>
      </span>
    );
  if (c.last_success_at)
    return (
      <span className="text-[12.5px] text-muted" title={datetime(c.last_success_at)}>
        Sent {ago(c.last_success_at)}
      </span>
    );
  return <span className="text-[12.5px] text-faint">Nothing sent yet</span>;
}

function Detail({ channel: c, write, onEdit, onDelete }: { channel: Channel; write: boolean; onEdit: () => void; onDelete: () => void }) {
  const qc = useQueryClient();
  const detail = useQuery({
    queryKey: ["channel", c.id],
    queryFn: () => call(api.GET("/notifications/channels/{id}", { params: { path: { id: c.id } } })),
    refetchInterval: 15_000,
  });
  const [testing, setTesting] = useState(false);
  const test = async () => {
    setTesting(true);
    try {
      const r = await call(api.POST("/notifications/channels/{id}/test", { params: { path: { id: c.id } } }));
      if (r.ok) toast.success(`Test message sent to ${c.name}`);
      else toast.error(r.error ?? "The test message failed");
      qc.invalidateQueries({ queryKey: ["channel", c.id] });
    } finally {
      setTesting(false);
    }
  };
  const where =
    c.kind === "email" ? (c.email?.to ?? []).join(", ") : c.url_hint ?? "—";
  return (
    <Panel className="self-start">
      <PanelHeader
        title={
          <span className="flex items-center gap-2">
            <span className="text-muted">{kindOf(c.kind).icon}</span>
            {c.name}
          </span>
        }
        actions={
          write && (
            <span className="flex items-center gap-1">
              <Button size="sm" icon={<PaperPlaneTilt size={14} />} loading={testing} onClick={test}>
                Send test
              </Button>
              <IconButton label="Edit channel" onClick={onEdit}>
                <PencilSimple size={15} />
              </IconButton>
              <IconButton label="Delete channel" onClick={onDelete} className="hover:text-bad">
                <Trash size={15} />
              </IconButton>
            </span>
          )
        }
      />
      <div className="flex flex-col gap-4 p-4">
        {c.retry_at && c.last_error && (
          <div role="alert" className="rounded-md border border-bad/30 bg-bad-soft px-3 py-2 text-[12.5px] text-bad">
            <p className="break-words">{c.last_error}</p>
            <p className="mt-1 text-bad/80">Retrying {ago(c.retry_at).replace(" ago", "")}; saving the channel retries now.</p>
          </div>
        )}
        <Facts
          columns={2}
          items={[
            [c.kind === "email" ? "Recipients" : "Sends to", <span className="break-all">{where}</span>],
            ["Alert after", c.events.includes("backup_failed") ? `${c.failures_before_alert} failure${c.failures_before_alert === 1 ? "" : "s"} in a row` : "—"],
            ["Last sent", c.last_success_at ? <span title={datetime(c.last_success_at)}>{ago(c.last_success_at)}</span> : "—"],
            ["Changed by", c.updated_by ?? "—"],
          ]}
        />
        <div className="border-t border-line pt-3">
          <p className="mb-2 text-[12.5px] font-medium">Deliveries</p>
          {!detail.data ? (
            <Skeleton className="h-16" />
          ) : detail.data.deliveries.length === 0 ? (
            <p className="text-[12.5px] text-muted">None yet. Send a test to check the channel.</p>
          ) : (
            <ul className="flex flex-col divide-y divide-line">
              {detail.data.deliveries.slice(0, 12).map((d, i) => (
                <li key={i} className="flex items-start gap-2.5 py-1.5 text-[12.5px]">
                  <span className={cx("mt-1.5 size-1.5 shrink-0 rounded-full", d.error ? "bg-bad" : "bg-ok")} />
                  <span className="min-w-0 flex-1">
                    <span className="text-fg">
                      {d.test ? "Test message" : `${num(d.events)} event${d.events === 1 ? "" : "s"}`}
                      {d.error ? " not delivered" : ""}
                    </span>
                    {d.error && <span className="block break-words text-muted">{d.error}</span>}
                  </span>
                  <span className="shrink-0 text-faint" title={datetime(d.at)}>
                    {ago(d.at)}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </Panel>
  );
}

type Draft = {
  name: string;
  kind: Kind;
  enabled: boolean;
  events: string[];
  groups: string;
  failures: string;
  url: string;
  signing: string;
  removeSigning: boolean;
  smtp_host: string;
  smtp_port: string;
  security: Security;
  username: string;
  password: string;
  from: string;
  to: string;
};

function toDraft(c: Channel | null): Draft {
  return {
    name: c?.name ?? "",
    kind: c?.kind ?? "email",
    enabled: c?.enabled ?? true,
    events: c?.events ?? ["backup_failed", "backup_recovered"],
    groups: (c?.groups ?? []).join(", "),
    failures: String(c?.failures_before_alert ?? 3),
    url: "",
    signing: "",
    removeSigning: false,
    smtp_host: c?.email?.smtp_host ?? "",
    smtp_port: c?.email?.smtp_port != null ? String(c.email.smtp_port) : "",
    security: c?.email?.security ?? "starttls",
    username: c?.email?.username ?? "",
    password: "",
    from: c?.email?.from ?? "",
    to: (c?.email?.to ?? []).join("\n"),
  };
}

const URL_HELP: Record<Exclude<Kind, "email">, ReactNode> = {
  slack: "From a Slack app's Incoming Webhooks page. The URL is the credential: it's stored encrypted.",
  teams: (
    <>
      In the Teams channel, add the <em>Post to a channel when a webhook request is received</em> workflow and paste its URL. Stored encrypted.
    </>
  ),
  webhook: "Receives a JSON POST with every event. Stored encrypted.",
};

function ChannelForm({ channel, onClose, onSaved }: { channel: Channel | null; onClose: () => void; onSaved: (c: Channel) => void }) {
  const [d, setD] = useState<Draft>(() => toDraft(channel));
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const set = (p: Partial<Draft>) => setD((x) => ({ ...x, ...p }));
  const sameKind = channel?.kind === d.kind;
  const hasUrl = sameKind && !!channel?.url_hint;

  const save = async () => {
    setError(null);
    const failures = Number(d.failures);
    if (!/^\d+$/.test(d.failures.trim()) || failures < 1 || failures > 1000) {
      setError("Failures before an alert must be a whole number from 1 to 1000.");
      return;
    }
    const port = d.smtp_port.trim() ? Number(d.smtp_port) : null;
    if (d.kind === "email" && port != null && !(Number.isInteger(port) && port >= 1 && port <= 65535)) {
      setError("The port must be between 1 and 65535.");
      return;
    }
    const body: Schemas["ChannelInput"] = {
      name: d.name,
      kind: d.kind,
      enabled: d.enabled,
      events: d.events,
      groups: d.groups.split(",").map((g) => g.trim()).filter(Boolean),
      failures_before_alert: failures,
      ...(d.kind === "email"
        ? {
            email: {
              smtp_host: d.smtp_host,
              smtp_port: port,
              security: d.security,
              username: d.username.trim() || null,
              from: d.from,
              to: d.to.split(/[\n,;]/).map((t) => t.trim()).filter(Boolean),
            },
            smtp_password: d.password ? d.password : !d.username.trim() && channel?.has_smtp_password ? "" : undefined,
          }
        : {
            url: d.url.trim() || undefined,
            ...(d.kind === "webhook" ? { signing_secret: d.removeSigning ? "" : d.signing.trim() || undefined } : {}),
          }),
    };
    setBusy(true);
    try {
      const saved = channel
        ? await call(api.PUT("/notifications/channels/{id}", { params: { path: { id: channel.id } }, body }))
        : await call(api.POST("/notifications/channels", { body }));
      toast.success(channel ? "Channel saved" : "Channel added. Send a test to check it.");
      onSaved(saved);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open
      wide
      onOpenChange={(o) => !o && onClose()}
      title={channel ? `Edit ${channel.name}` : "Add notification channel"}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" loading={busy} disabled={!d.name.trim() || d.events.length === 0} onClick={save}>
            {channel ? "Save" : "Add channel"}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-5">
        <div className="grid gap-4 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-end">
          <Field label="Name">{(id) => <Input id={id} placeholder="NOC on-call" value={d.name} onChange={(e) => set({ name: e.target.value })} />}</Field>
          <Segmented<Kind>
            value={d.kind}
            onChange={(kind) => set({ kind })}
            options={KINDS.map((k) => ({ value: k.value, label: <span className="flex items-center gap-1.5">{k.icon}{k.label}</span> }))}
          />
        </div>

        {d.kind === "email" ? (
          <div className="grid gap-4 sm:grid-cols-6">
            <Field label="Mail server" className="sm:col-span-3">
              {(id) => <Input id={id} placeholder="smtp.example.com" value={d.smtp_host} onChange={(e) => set({ smtp_host: e.target.value })} />}
            </Field>
            <Field label="Security" className="sm:col-span-2">
              {(id) => (
                <Select id={id} value={d.security} onChange={(e) => set({ security: e.target.value as Security })}>
                  <option value="starttls">STARTTLS (587)</option>
                  <option value="tls">TLS (465)</option>
                  <option value="none">None (25)</option>
                </Select>
              )}
            </Field>
            <Field label="Port" className="sm:col-span-1">
              {(id) => <Input id={id} inputMode="numeric" placeholder={{ starttls: "587", tls: "465", none: "25" }[d.security]} value={d.smtp_port} onChange={(e) => set({ smtp_port: e.target.value })} />}
            </Field>
            <Field label="User name" className="sm:col-span-3" help="Leave empty for a relay that needs no login.">
              {(id) => <Input id={id} autoComplete="off" value={d.username} onChange={(e) => set({ username: e.target.value })} />}
            </Field>
            <Field
              label="Password"
              className="sm:col-span-3"
              help={channel?.has_smtp_password && sameKind ? "Saved. Type a new one to replace it." : "Stored encrypted."}
            >
              {(id) => (
                <Input
                  id={id}
                  type="password"
                  autoComplete="new-password"
                  placeholder={channel?.has_smtp_password && sameKind ? "••••••••" : ""}
                  value={d.password}
                  onChange={(e) => set({ password: e.target.value })}
                />
              )}
            </Field>
            <Field label="From" className="sm:col-span-3">
              {(id) => <Input id={id} type="email" placeholder="confvault@example.com" value={d.from} onChange={(e) => set({ from: e.target.value })} />}
            </Field>
            <Field label="To" className="sm:col-span-3" help="One address per line.">
              {(id) => <Textarea id={id} className="min-h-16" placeholder="noc@example.com" value={d.to} onChange={(e) => set({ to: e.target.value })} />}
            </Field>
            {d.security === "none" && (
              <p className="text-[12px] text-warn sm:col-span-6">Without encryption, alerts and the password cross the network in clear text. Use only for a relay on a trusted network.</p>
            )}
          </div>
        ) : (
          <div className="grid gap-4 sm:grid-cols-2">
            <Field
              label={d.kind === "teams" ? "Workflow URL" : "Webhook URL"}
              className="sm:col-span-2"
              help={hasUrl ? <>Saved: <span className="font-mono">{channel!.url_hint}</span>. Paste a new URL to replace it.</> : URL_HELP[d.kind]}
            >
              {(id) => (
                <Input
                  id={id}
                  type="password"
                  autoComplete="off"
                  className="font-mono text-[12.5px]"
                  placeholder={hasUrl ? "••••••••••••••••" : d.kind === "slack" ? "https://hooks.slack.com/services/…" : "https://…"}
                  value={d.url}
                  onChange={(e) => set({ url: e.target.value })}
                />
              )}
            </Field>
            {d.kind === "webhook" && (
              <Field
                label="Signing secret"
                className="sm:col-span-2"
                help={
                  d.removeSigning ? (
                    <>
                      Requests will not be signed.{" "}
                      <button type="button" className="text-accent hover:underline" onClick={() => set({ removeSigning: false })}>
                        Keep the secret
                      </button>
                    </>
                  ) : channel?.has_signing_secret && sameKind ? (
                    <>
                      Saved.{" "}
                      <button type="button" className="text-accent hover:underline" onClick={() => set({ removeSigning: true, signing: "" })}>
                        Stop signing
                      </button>
                    </>
                  ) : (
                    <>
                      Optional. Requests then carry <span className="font-mono">X-Confvault-Signature: sha256=</span>HMAC of timestamp, a dot, and the body.
                    </>
                  )
                }
              >
                {(id) => (
                  <Input
                    id={id}
                    type="password"
                    autoComplete="new-password"
                    disabled={d.removeSigning}
                    placeholder={channel?.has_signing_secret && sameKind && !d.removeSigning ? "••••••••" : ""}
                    value={d.signing}
                    onChange={(e) => set({ signing: e.target.value })}
                  />
                )}
              </Field>
            )}
          </div>
        )}

        <fieldset className="flex flex-col gap-3 border-t border-line pt-4">
          <legend className="mb-2 text-[12.5px] font-medium">Send</legend>
          {EVENTS.map((e) => (
            <div key={e.value} className="flex flex-wrap items-start justify-between gap-x-6 gap-y-2">
              <Checkbox
                checked={d.events.includes(e.value)}
                onChange={(on) => set({ events: on ? [...d.events, e.value] : d.events.filter((x) => x !== e.value) })}
                label={e.label}
                description={e.help}
              />
              {e.value === "backup_failed" && d.events.includes("backup_failed") && (
                <label className="flex items-center gap-2 pl-6 text-[12.5px] text-muted sm:pl-0">
                  After
                  <Input aria-label="failures before alert" inputMode="numeric" className="w-16! text-right tabular" value={d.failures} onChange={(x) => set({ failures: x.target.value })} />
                  failures in a row
                </label>
              )}
            </div>
          ))}
        </fieldset>

        <div className="grid gap-4 border-t border-line pt-4 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-end">
          <Field label="Device groups" help="Comma-separated. Empty: every group.">
            {(id) => <Input id={id} placeholder="All groups" value={d.groups} onChange={(e) => set({ groups: e.target.value })} />}
          </Field>
          <div className="pb-1.5">
            <Switch checked={d.enabled} onChange={(enabled) => set({ enabled })} label="Enabled" />
          </div>
        </div>
        {error && <ErrorNote error={error} />}
      </div>
    </Dialog>
  );
}
