import * as Menu from "@radix-ui/react-dropdown-menu";
import { ArrowsClockwise, Copy, Database, DotsThree, Eye, Plus } from "@phosphor-icons/react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState, type ReactNode } from "react";
import { toast } from "sonner";
import { api, call, errorMessage, type Source, type SyncReport } from "../api/client";
import { Forbidden } from "../components/Layout";
import {
  Badge,
  Button,
  Checkbox,
  Confirm,
  Dialog,
  EmptyState,
  ErrorNote,
  Field,
  Input,
  Mono,
  PageHeader,
  Panel,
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
import { copyText } from "../lib/clipboard";
import { ago, datetime, deviceUrl, duration, every, num } from "../lib/format";

type Kind = "netbox" | "librenms" | "csv" | "yaml" | "mysql";
const KINDS: { value: Kind; label: string }[] = [
  { value: "netbox", label: "NetBox" },
  { value: "librenms", label: "LibreNMS" },
  { value: "csv", label: "CSV" },
  { value: "yaml", label: "YAML" },
  { value: "mysql", label: "MySQL" },
];
const kindLabel = (k: string) => KINDS.find((x) => x.value === k)?.label ?? k;

export function Sources() {
  const can = useCan();
  const qc = useQueryClient();
  const list = useQuery({
    queryKey: ["sources"],
    queryFn: () => call(api.GET("/sources")),
    enabled: can("sources:read"),
    refetchInterval: 10_000,
  });
  const [editing, setEditing] = useState<Source | "new" | null>(null);
  const [report, setReport] = useState<{ source: Source; report?: SyncReport; preview?: boolean } | null>(null);
  const [deleting, setDeleting] = useState<Source | null>(null);

  if (!can("sources:read")) return <Forbidden />;

  async function syncNow(s: Source) {
    try {
      await call(api.POST("/sources/{id}/sync", { params: { path: { id: s.id } } }));
      toast.success(`Sync of ${s.name} queued`);
      qc.invalidateQueries({ queryKey: ["sources"] });
    } catch (e) {
      toast.error(errorMessage(e));
    }
  }

  const item = "flex h-8 cursor-default items-center gap-2 rounded-md px-2 text-[13px] outline-none data-[highlighted]:bg-surface-2";

  return (
    <>
      <PageHeader
        title="Inventory sources"
        description="Keep the device list in step with NetBox, LibreNMS, a file or a database. Workers sync each source on its schedule."
        actions={
          can("sources:write") && (
            <Button variant="primary" icon={<Plus size={14} />} onClick={() => setEditing("new")}>
              Add source
            </Button>
          )
        }
      />
      <Panel>
        {list.error ? (
          <ErrorNote error={list.error} className="m-4" />
        ) : list.data && list.data.length === 0 ? (
          <EmptyState
            icon={<Database size={20} />}
            title="No inventory sources"
            action={
              can("sources:write") && (
                <Button variant="primary" icon={<Plus size={14} />} onClick={() => setEditing("new")}>
                  Add source
                </Button>
              )
            }
          >
            Connect your source of truth. New devices are added automatically, and devices removed there are retired
            here with their history kept.
          </EmptyState>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Name</Th>
                <Th>Kind</Th>
                <Th className="text-right">Devices</Th>
                <Th>Last sync</Th>
                <Th className="max-lg:hidden">Next sync</Th>
                <Th className="w-0" />
              </tr>
            </thead>
            <tbody>
              {!list.data
                ? Array.from({ length: 3 }, (_, i) => (
                    <tr key={i}>
                      {Array.from({ length: 6 }, (_, j) => (
                        <Td key={j}>
                          <Skeleton className="h-4" />
                        </Td>
                      ))}
                    </tr>
                  ))
                : list.data.map((s) => (
                    <tr key={s.id} className="align-top">
                      <Td>
                        <button className="text-left font-medium hover:text-accent" onClick={() => setReport({ source: s, report: s.last_report ?? undefined })}>
                          {s.name}
                        </button>
                        {!s.enabled && <Badge className="ml-2">Paused</Badge>}
                      </Td>
                      <Td className="text-muted">{kindLabel(s.kind)}</Td>
                      <Td className="text-right font-mono text-[12.5px] tabular">{num(s.device_count)}</Td>
                      <Td>
                        <div className="flex items-center gap-2">
                          {s.last_status === "ok" && <Badge tone="ok">OK</Badge>}
                          {s.last_status === "failed" && <Badge tone="bad">Failed</Badge>}
                          <span className="text-muted" title={datetime(s.last_sync_at)}>
                            {ago(s.last_sync_at)}
                          </span>
                          {s.last_report && s.last_status === "ok" && (
                            <span className="font-mono text-[12px] text-muted tabular max-md:hidden">
                              +{s.last_report.added} ~{s.last_report.updated} -{s.last_report.retired}
                              {s.last_report.skipped > 0 && `, ${s.last_report.skipped} skipped`}
                            </span>
                          )}
                        </div>
                        {s.last_status === "failed" && s.last_error && (
                          <p className="mt-1 max-w-[70ch] font-mono text-[12px] break-words text-bad">{s.last_error}</p>
                        )}
                      </Td>
                      <Td className="text-muted max-lg:hidden">
                        {s.syncing ? "syncing now" : s.enabled ? ago(s.next_sync_at) : "paused"}
                        <span className="block text-[12px] text-faint">every {every(s.interval_secs)}</span>
                      </Td>
                      <Td>
                        <div className="flex justify-end gap-1.5">
                          {can("sources:write") && (
                            <Button size="sm" icon={<ArrowsClockwise size={13} />} onClick={() => syncNow(s)}>
                              Sync now
                            </Button>
                          )}
                          <Menu.Root>
                            <Menu.Trigger asChild>
                              <Button size="sm" aria-label={`More actions for ${s.name}`} className="px-1.5">
                                <DotsThree size={15} weight="bold" />
                              </Button>
                            </Menu.Trigger>
                            <Menu.Portal>
                              <Menu.Content align="end" sideOffset={6} className="animate-enter z-50 w-52 rounded-lg border border-line bg-surface p-1 shadow-panel">
                                <Menu.Item className={item} onSelect={() => setReport({ source: s, preview: true })}>
                                  <Eye size={15} /> Preview changes
                                </Menu.Item>
                                <Menu.Item className={item} disabled={!s.last_report} onSelect={() => setReport({ source: s, report: s.last_report ?? undefined })}>
                                  Last sync report
                                </Menu.Item>
                                {can("sources:write") && (
                                  <>
                                    <Menu.Item className={item} onSelect={() => setEditing(s)}>
                                      Edit
                                    </Menu.Item>
                                    <Menu.Separator className="my-1 h-px bg-line" />
                                    <Menu.Item className={cx(item, "text-bad")} onSelect={() => setDeleting(s)}>
                                      Delete
                                    </Menu.Item>
                                  </>
                                )}
                              </Menu.Content>
                            </Menu.Portal>
                          </Menu.Root>
                        </div>
                      </Td>
                    </tr>
                  ))}
            </tbody>
          </Table>
        )}
      </Panel>

      <SourceForm source={editing} onClose={() => setEditing(null)} />
      <ReportDialog state={report} onClose={() => setReport(null)} />
      <Confirm
        open={!!deleting}
        onOpenChange={(o) => !o && setDeleting(null)}
        title={`Delete ${deleting?.name}?`}
        confirmLabel="Delete source"
        onConfirm={async () => {
          await call(api.DELETE("/sources/{id}", { params: { path: { id: deleting!.id } } }));
          toast.success(`Deleted ${deleting!.name}`);
          qc.invalidateQueries({ queryKey: ["sources"] });
          qc.invalidateQueries({ queryKey: ["devices"] });
        }}
      >
        <p>
          Its {num(deleting?.device_count ?? 0)} devices are kept and become locally managed, with their history. They stop
          following the source.
        </p>
      </Confirm>
    </>
  );
}

/* ---------- report ---------- */

function ReportDialog({ state, onClose }: { state: { source: Source; report?: SyncReport; preview?: boolean } | null; onClose: () => void }) {
  const preview = useQuery({
    queryKey: ["source-preview", state?.source.id],
    queryFn: () => call(api.POST("/sources/{id}/preview", { params: { path: { id: state!.source.id } } })),
    enabled: !!state?.preview,
    staleTime: 0,
    gcTime: 0,
    retry: false,
  });
  const r = state?.preview ? preview.data : state?.report;
  const stats: [string, number, string?][] = r
    ? [
        ["Fetched", r.fetched],
        ["Added", r.added, r.added ? "text-ok" : undefined],
        ["Updated", r.updated],
        ["Restored", r.restored],
        ["Retired", r.retired, r.retired ? "text-bad" : undefined],
        ["Unchanged", r.unchanged],
        ["Skipped", r.skipped, r.skipped ? "text-warn" : undefined],
      ]
    : [];
  return (
    <Dialog
      open={!!state}
      onOpenChange={(o) => !o && onClose()}
      wide
      title={state?.preview ? `Preview: ${state.source.name}` : `Last sync: ${state?.source.name}`}
      description={
        state?.preview
          ? "What a sync would change right now. Nothing is saved."
          : state?.source.last_sync_at
            ? `${datetime(state.source.last_sync_at)}${r ? `, took ${duration(r.duration_ms)}` : ""}`
            : undefined
      }
    >
      {state?.preview && preview.isPending ? (
        <div className="flex flex-col gap-3">
          <p className="text-muted">Reading the source...</p>
          <Skeleton className="h-16" />
          <Skeleton className="h-40" />
        </div>
      ) : state?.preview && preview.error ? (
        <ErrorNote error={preview.error} />
      ) : !r ? (
        <p className="text-muted">No successful sync yet.</p>
      ) : (
        <div className="flex flex-col gap-5">
          <div className="grid grid-cols-4 gap-px overflow-hidden rounded-lg border border-line bg-line sm:grid-cols-7">
            {stats.map(([k, v, cls]) => (
              <div key={k} className="bg-surface px-3 py-2.5">
                <p className="text-[12px] text-muted">{k}</p>
                <p className={cx("font-mono text-[18px] tabular", cls)}>{num(v)}</p>
              </div>
            ))}
          </div>

          {Object.keys(r.unmapped_platforms).length > 0 && (
            <Section title="Platforms without a driver">
              <p className="mb-2 text-muted">
                Map them in the source's driver mapping, or set a default driver. Devices already backed up keep their last
                settings.
              </p>
              <div className="flex flex-wrap gap-1.5">
                {Object.entries(r.unmapped_platforms).map(([p, n]) => (
                  <Badge key={p} tone="warn">
                    <Mono className="text-[11.5px]">{p}</Mono> {num(n)}
                  </Badge>
                ))}
              </div>
            </Section>
          )}

          {r.changes.length > 0 && (
            <Section title={`Changes${r.changes.length >= 500 ? " (first 500)" : ""}`}>
              <ul className="max-h-56 overflow-y-auto rounded-md border border-line">
                {r.changes.map((c) => (
                  <li key={c.hostname} className="flex items-center justify-between gap-3 border-b border-line px-3 py-1.5 last:border-0">
                    {state?.preview && c.change === "added" ? (
                      <Mono>{c.hostname}</Mono>
                    ) : (
                      <a href={deviceUrl(c.hostname)} className="font-mono text-[12.5px] hover:text-accent">
                        {c.hostname}
                      </a>
                    )}
                    <Badge tone={c.change === "added" ? "ok" : c.change === "retired" ? "bad" : "neutral"}>{c.change}</Badge>
                  </li>
                ))}
              </ul>
            </Section>
          )}

          {r.skipped_items.length > 0 && (
            <Section title={`Skipped${r.skipped_items.length >= 500 ? " (first 500)" : ""}`}>
              <ul className="max-h-56 overflow-y-auto rounded-md border border-line">
                {r.skipped_items.map((s, i) => (
                  <li key={i} className="grid grid-cols-[minmax(0,14rem)_1fr] gap-3 border-b border-line px-3 py-1.5 last:border-0">
                    <Mono className="truncate">{s.name}</Mono>
                    <span className="text-muted">{s.reason}</span>
                  </li>
                ))}
              </ul>
            </Section>
          )}

          {r.changes.length === 0 && r.skipped === 0 && <p className="text-muted">Everything is already in step with the source.</p>}
        </div>
      )}
    </Dialog>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div>
      <h3 className="mb-2 text-[13px] font-semibold">{title}</h3>
      {children}
    </div>
  );
}

/* ---------- form ---------- */

type Config = Record<string, unknown>;

const str = (c: Config, k: string) => (typeof c[k] === "string" ? (c[k] as string) : "");
/** "key = value" lines <-> object. */
function linesToMap(text: string, sep = "="): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const i = line.indexOf(sep);
    if (i > 0) out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return out;
}
function mapToLines(m: unknown): string {
  if (!m || typeof m !== "object") return "";
  return Object.entries(m as Record<string, unknown>)
    .flatMap(([k, v]) => (Array.isArray(v) ? v.map((x) => `${k} = ${x}`) : [`${k} = ${v}`]))
    .join("\n");
}
/** NetBox filters allow repeated keys, collected into lists. */
function filtersFromLines(text: string): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (const line of text.split("\n")) {
    const i = line.indexOf("=");
    if (i <= 0) continue;
    const k = line.slice(0, i).trim();
    const v = line.slice(i + 1).trim();
    const prev = out[k];
    out[k] = prev === undefined ? v : Array.isArray(prev) ? [...prev, v] : [prev, v];
  }
  return out;
}

function clean(c: Config): Config {
  const out: Config = {};
  for (const [k, v] of Object.entries(c)) {
    if (v === "" || v === undefined || v === null) continue;
    if (typeof v === "object" && !Array.isArray(v) && Object.keys(v as object).length === 0) continue;
    out[k] = v;
  }
  return out;
}

function SourceForm({ source, onClose }: { source: Source | "new" | null; onClose: () => void }) {
  const qc = useQueryClient();
  const existing = source && source !== "new" ? source : null;
  const [name, setName] = useState("");
  const [kind, setKind] = useState<Kind>("netbox");
  const [config, setConfig] = useState<Config>({});
  const [filters, setFilters] = useState("status = active");
  const [driverMap, setDriverMap] = useState("");
  const [json, setJson] = useState<string | null>(null);
  const [secret, setSecret] = useState("");
  const [hook, setHook] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [interval, setIntervalMin] = useState("15");
  const [maxRetire, setMaxRetire] = useState("50");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const drivers = useQuery({ queryKey: ["drivers"], queryFn: () => call(api.GET("/drivers")), enabled: !!source, staleTime: 300_000 });
  const creds = useQuery({ queryKey: ["credentials"], queryFn: () => call(api.GET("/credentials")), enabled: !!source, retry: false });

  useEffect(() => {
    if (!source) return;
    const c = (existing?.config ?? (source === "new" ? {} : {})) as Config;
    setName(existing?.name ?? "");
    setKind((existing?.kind as Kind) ?? "netbox");
    setConfig(c);
    setFilters(existing ? mapToLines(c.filters) : "status = active");
    setDriverMap(mapToLines(c.driver_map));
    setJson(null);
    setSecret("");
    setHook("");
    setEnabled(existing?.enabled ?? true);
    setIntervalMin(String(Math.round((existing?.interval_secs ?? 900) / 60)));
    setMaxRetire(String(existing?.max_retire_percent ?? 50));
    setError(null);
  }, [source]); // eslint-disable-line react-hooks/exhaustive-deps

  const up = (k: string, v: unknown) => setConfig((c) => ({ ...c, [k]: v }));

  function buildConfig(): Config {
    if (json !== null) return JSON.parse(json) as Config;
    const c: Config = { ...config, driver_map: linesToMap(driverMap) };
    if (kind === "netbox") c.filters = filtersFromLines(filters);
    return clean(c);
  }

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const body = {
        name: name.trim(),
        kind,
        config: buildConfig(),
        enabled,
        interval_secs: Math.max(1, Number(interval) || 15) * 60,
        max_retire_percent: Number(maxRetire),
        ...(secret ? { secret } : {}),
        ...(hook ? { webhook_secret: hook } : {}),
      };
      if (existing) await call(api.PUT("/sources/{id}", { params: { path: { id: existing.id } }, body }));
      else await call(api.POST("/sources", { body }));
      toast.success(existing ? "Source saved" : "Source added. The first sync starts within seconds.");
      qc.invalidateQueries({ queryKey: ["sources"] });
      onClose();
    } catch (err) {
      setError(err instanceof SyntaxError ? new Error(`Settings JSON: ${err.message}`) : err);
    } finally {
      setBusy(false);
    }
  }

  const hasSecret = kind === "netbox" || kind === "librenms" || kind === "mysql";
  const secretLabel = kind === "mysql" ? "Connection URL" : "API token";
  const webhookUrl = existing ? `${location.origin}/api/v1/sources/${existing.id}/webhook` : "";

  return (
    <Dialog
      open={!!source}
      onOpenChange={(o) => !o && onClose()}
      wide
      title={existing ? `Edit ${existing.name}` : "Add inventory source"}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="source-form" loading={busy}>
            {existing ? "Save" : "Add source"}
          </Button>
        </>
      }
    >
      <form id="source-form" onSubmit={save} className="flex flex-col gap-5">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Field label="Name" help="Shown as the device source, e.g. netbox:prod.">
            {(id) => <Input id={id} required value={name} onChange={(e) => setName(e.target.value)} placeholder="prod" />}
          </Field>
          <div className="flex flex-col gap-1.5">
            <span className="text-[12.5px] font-medium">Kind</span>
            <Segmented
              value={kind}
              onChange={(k) => {
                // Settings of one kind are invalid for another; keep only the shared ones.
                const shared = ["driver_map", "default_driver", "default_group", "default_credential", "transport", "port"];
                setConfig((c) => Object.fromEntries(Object.entries(c).filter(([key]) => shared.includes(key))));
                setFilters(k === "netbox" ? "status = active" : "");
                setKind(k);
              }}
              options={KINDS}
              disabled={!!existing}
            />
          </div>
        </div>

        {json !== null ? (
          <Field label="Settings (JSON)" help="Never put secrets here; use the fields below.">
            {(id) => <Textarea id={id} className="min-h-64 font-mono text-[12px]" spellCheck={false} value={json} onChange={(e) => setJson(e.target.value)} />}
          </Field>
        ) : (
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            {(kind === "netbox" || kind === "librenms") && (
              <Field label={`${kindLabel(kind)} URL`} className="sm:col-span-2">
                {(id) => <Input id={id} required type="url" value={str(config, "url")} onChange={(e) => up("url", e.target.value)} placeholder={kind === "netbox" ? "https://netbox.example.com" : "https://librenms.example.com"} />}
              </Field>
            )}
            {kind === "netbox" && (
              <>
                <Field label="Filters" className="sm:col-span-2" help="One per line, as in the NetBox API: site = dc1, role = core-switch, tag = backup, cf_backup = true. Repeat a key for several values.">
                  {(id) => <Textarea id={id} className="font-mono text-[12px]" value={filters} onChange={(e) => setFilters(e.target.value)} spellCheck={false} />}
                </Field>
                <Field label="Address from">
                  {(id) => (
                    <Select id={id} value={str(config, "host_field") || "primary_ip"} onChange={(e) => up("host_field", e.target.value === "primary_ip" ? "" : e.target.value)}>
                      <option value="primary_ip">Primary IP</option>
                      <option value="primary_ip4">Primary IPv4</option>
                      <option value="primary_ip6">Primary IPv6</option>
                      <option value="oob_ip">Out-of-band IP</option>
                      <option value="name">Device name (DNS)</option>
                    </Select>
                  )}
                </Field>
                <Field label="Group from">
                  {(id) => (
                    <Select id={id} value={str(config, "group_field") || "site"} onChange={(e) => up("group_field", e.target.value === "site" ? "" : e.target.value)}>
                      {["site", "region", "location", "tenant", "role", "none"].map((v) => (
                        <option key={v} value={v}>
                          {v === "none" ? "Nothing (default group)" : v[0].toUpperCase() + v.slice(1)}
                        </option>
                      ))}
                    </Select>
                  )}
                </Field>
                <Field label="Credential set from custom field" help="Optional, e.g. cf:backup_credential.">
                  {(id) => <Input id={id} className="font-mono" value={str(config, "credential_field")} onChange={(e) => up("credential_field", e.target.value)} placeholder="cf:backup_credential" />}
                </Field>
                <Field label="Token type">
                  {(id) => (
                    <Select id={id} value={str(config, "token_scheme") || "Token"} onChange={(e) => up("token_scheme", e.target.value === "Token" ? "" : e.target.value)}>
                      <option value="Token">Token (classic)</option>
                      <option value="Bearer">Bearer (NetBox 4.5+ v2 tokens)</option>
                    </Select>
                  )}
                </Field>
              </>
            )}
            {kind === "librenms" && (
              <>
                <Field label="Filter type" help="Optional: os, location, type...">
                  {(id) => <Input id={id} value={str(config, "query_type")} onChange={(e) => up("query_type", e.target.value)} />}
                </Field>
                <Field label="Filter value">
                  {(id) => <Input id={id} value={str(config, "query")} onChange={(e) => up("query", e.target.value)} />}
                </Field>
                <Field label="Group from">
                  {(id) => (
                    <Select id={id} value={str(config, "group_field") || "location"} onChange={(e) => up("group_field", e.target.value === "location" ? "" : e.target.value)}>
                      <option value="location">Location</option>
                      <option value="type">Device type</option>
                      <option value="os">OS</option>
                      <option value="none">Nothing (default group)</option>
                    </Select>
                  )}
                </Field>
                <div className="flex flex-col justify-end gap-2">
                  <Checkbox checked={config.include_disabled === true} onChange={(v) => up("include_disabled", v || "")} label="Include disabled devices" />
                  <Checkbox checked={config.include_ignored === true} onChange={(v) => up("include_ignored", v || "")} label="Include ignored devices" />
                </div>
              </>
            )}
            {(kind === "csv" || kind === "yaml") && (
              <>
                <Field label="File in the sources folder" help="Relative to data/sources/, e.g. branches.csv.">
                  {(id) => <Input id={id} className="font-mono" value={str(config, "path")} onChange={(e) => { up("path", e.target.value); if (e.target.value) up("url", ""); }} />}
                </Field>
                <Field label="Or download from URL">
                  {(id) => <Input id={id} type="url" value={str(config, "url")} onChange={(e) => { up("url", e.target.value); if (e.target.value) up("path", ""); }} placeholder="https://" />}
                </Field>
                <p className="text-[12.5px] text-muted sm:col-span-2">
                  Columns or keys: <Mono>hostname, host, driver</Mono> (or <Mono>platform</Mono>), optionally <Mono>group, credential, port, transport</Mono>.
                </p>
              </>
            )}
            {kind === "mysql" && (
              <Field label="Query" className="sm:col-span-2" help="A SELECT returning hostname, host, driver or platform, and optionally device_group, credential, port, transport. Runs read-only.">
                {(id) => (
                  <Textarea
                    id={id}
                    required
                    className="min-h-28 font-mono text-[12px]"
                    spellCheck={false}
                    value={str(config, "query")}
                    onChange={(e) => up("query", e.target.value)}
                    placeholder="SELECT name AS hostname, mgmt_ip AS host, os AS platform, site AS device_group FROM assets WHERE active = 1"
                  />
                )}
              </Field>
            )}
            <Field label="Driver mapping" className="sm:col-span-2" help="Optional, one per line: platform = driver. Common names (ios, nxos, junos, eos, fortios) are mapped already.">
              {(id) => <Textarea id={id} className="font-mono text-[12px]" spellCheck={false} value={driverMap} onChange={(e) => setDriverMap(e.target.value)} placeholder="cisco-catalyst = cisco_ios" />}
            </Field>
            <Field label="Default driver" help="For devices whose platform is not mapped. Otherwise they are skipped.">
              {(id) => (
                <Select id={id} value={str(config, "default_driver")} onChange={(e) => up("default_driver", e.target.value)}>
                  <option value="">None (skip them)</option>
                  {drivers.data?.map((d) => (
                    <option key={d.name}>{d.name}</option>
                  ))}
                </Select>
              )}
            </Field>
            <Field label="Default credential set">
              {(id) =>
                creds.data ? (
                  <Select id={id} value={str(config, "default_credential")} onChange={(e) => up("default_credential", e.target.value)}>
                    <option value="">default</option>
                    {creds.data.filter((c) => c.name !== "default").map((c) => (
                      <option key={c.name}>{c.name}</option>
                    ))}
                  </Select>
                ) : (
                  <Input id={id} value={str(config, "default_credential")} onChange={(e) => up("default_credential", e.target.value)} placeholder="default" />
                )
              }
            </Field>
            {(kind === "netbox" || kind === "librenms") && (
              <div className="sm:col-span-2">
                <Checkbox
                  checked={config.verify_tls !== false}
                  onChange={(v) => up("verify_tls", v ? "" : false)}
                  label="Verify the TLS certificate"
                  description="Turn off only for lab instances with self-signed certificates."
                />
              </div>
            )}
          </div>
        )}
        <div>
          <Button
            type="button"
            size="sm"
            variant="ghost"
            onClick={() => {
              if (json === null) {
                setJson(JSON.stringify(buildConfig(), null, 2));
              } else {
                try {
                  const c = JSON.parse(json) as Config;
                  setConfig(c);
                  setFilters(mapToLines(c.filters));
                  setDriverMap(mapToLines(c.driver_map));
                  setJson(null);
                } catch (e) {
                  setError(new Error(`Settings JSON: ${errorMessage(e)}`));
                }
              }
            }}
          >
            {json === null ? "Edit settings as JSON" : "Back to the form"}
          </Button>
        </div>

        <div className="grid grid-cols-1 gap-4 border-t border-line pt-5 sm:grid-cols-2">
          {hasSecret && (
            <Field
              label={secretLabel}
              className="sm:col-span-2"
              help={
                existing?.has_secret
                  ? "Stored encrypted. Leave empty to keep it."
                  : kind === "mysql"
                    ? "mysql://user:password@host:3306/database, with a read-only account. Stored encrypted."
                    : "Stored encrypted, never shown again. A read-only token is enough."
              }
            >
              {(id) => (
                <Input id={id} type="password" autoComplete="new-password" required={!existing?.has_secret} value={secret} onChange={(e) => setSecret(e.target.value)} placeholder={existing?.has_secret ? "unchanged" : ""} />
              )}
            </Field>
          )}
          {kind === "netbox" && (
            <Field
              label="Webhook secret"
              className="sm:col-span-2"
              help={
                existing ? (
                  <span className="flex flex-col gap-1">
                    <span>Optional. In NetBox, add a webhook with this secret and an event rule for device changes, pointing at:</span>
                    <span className="flex items-center gap-1.5">
                      <Mono className="truncate text-fg">{webhookUrl}</Mono>
                      <button type="button" aria-label="Copy webhook URL" className="text-muted hover:text-fg" onClick={() => copyText(webhookUrl).then(() => toast.success("Webhook URL copied"), (e) => toast.error(e instanceof Error ? e.message : String(e)))}>
                        <Copy size={13} />
                      </button>
                    </span>
                    {existing.has_webhook_secret && <span>A secret is set; leave empty to keep it.</span>}
                  </span>
                ) : (
                  "Optional. Lets NetBox trigger a sync within seconds of a change. The webhook URL is shown after saving."
                )
              }
            >
              {(id) => <Input id={id} type="password" autoComplete="new-password" value={hook} onChange={(e) => setHook(e.target.value)} placeholder={existing?.has_webhook_secret ? "unchanged" : ""} />}
            </Field>
          )}
          <Field label="Sync every (minutes)">
            {(id) => <Input id={id} type="number" min={1} value={interval} onChange={(e) => setIntervalMin(e.target.value)} />}
          </Field>
          <Field label="Retire at most (%)" help="A sync that would retire more of this source's devices is refused, protecting against a broken filter.">
            {(id) => <Input id={id} type="number" min={0} max={100} value={maxRetire} onChange={(e) => setMaxRetire(e.target.value)} />}
          </Field>
          <div className="sm:col-span-2">
            <Switch checked={enabled} onChange={setEnabled} label="Sync on schedule" />
          </div>
        </div>
        {error != null && <ErrorNote error={error} />}
      </form>
    </Dialog>
  );
}
