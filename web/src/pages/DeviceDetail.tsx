import * as Menu from "@radix-ui/react-dropdown-menu";
import {
  ArrowClockwise,
  ArrowLeft,
  Check,
  Copy,
  DotsThree,
  DownloadSimple,
  FileText,
  MagnifyingGlass,
  PencilSimple,
  Warning,
} from "@phosphor-icons/react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { toast } from "sonner";
import { api, call, errorMessage, type Device, type Schemas } from "../api/client";
import { DeviceForm } from "../components/DeviceForm";
import {
  Badge,
  Button,
  Confirm,
  EmptyState,
  ErrorNote,
  Facts,
  Input,
  Mono,
  Panel,
  Segmented,
  Select,
  Skeleton,
  cx,
} from "../components/ui";
import { useCan } from "../lib/auth";
import { copyText } from "../lib/clipboard";
import { ago, bytes, datetime, deviceUrl, duration, every, num } from "../lib/format";
import { StatusBadge } from "./Devices";

type Version = Schemas["Version"];

export function DeviceDetail() {
  const hostname = decodeURIComponent(useParams().hostname!);
  const can = useCan();
  const qc = useQueryClient();
  const nav = useNavigate();
  const [params, setParams] = useSearchParams();
  const [editing, setEditing] = useState(false);
  const [confirm, setConfirm] = useState<"delete" | "hostkey" | null>(null);

  const dev = useQuery({
    queryKey: ["device", hostname],
    queryFn: () => call(api.GET("/devices/{hostname}", { params: { path: { hostname } } })),
    refetchInterval: 15_000,
  });
  const versions = useQuery({
    queryKey: ["versions", hostname],
    queryFn: async () => {
      const v = await call(api.GET("/devices/{hostname}/versions", { params: { path: { hostname } } }));
      return [...v].sort((a, b) => b.seq - a.seq);
    },
    enabled: can("configs:read", dev.data?.device_group) && !!dev.data,
    refetchInterval: 30_000,
  });

  if (dev.error) {
    return (
      <div className="py-16">
        <EmptyState icon={<Warning size={20} />} title="Device not found" action={<Link to="/devices"><Button>Back to devices</Button></Link>}>
          {errorMessage(dev.error)}
        </EmptyState>
      </div>
    );
  }
  const d = dev.data;
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["device", hostname] });
    qc.invalidateQueries({ queryKey: ["devices"] });
    qc.invalidateQueries({ queryKey: ["overview"] });
  };
  const synced = d?.source_id != null;
  const canWrite = d ? can("devices:write", d.device_group) : false;

  async function backupNow() {
    try {
      await call(api.POST("/devices/{hostname}/backup", { params: { path: { hostname } } }));
      toast.success("Queued. A worker will back it up within seconds.");
      refresh();
    } catch (e) {
      toast.error(errorMessage(e));
    }
  }
  async function setEnabled(enabled: boolean) {
    if (!d) return;
    try {
      await call(
        api.PUT("/devices/{hostname}", {
          params: { path: { hostname } },
          body: {
            host: d.host,
            port: d.port ?? null,
            transport: d.transport,
            driver: d.driver,
            group: d.device_group,
            credential: d.credential ?? null,
            enabled,
          },
        }),
      );
      toast.success(enabled ? "Scheduled backups resumed" : "Scheduled backups paused");
      refresh();
    } catch (e) {
      toast.error(errorMessage(e));
    }
  }

  const item = "flex h-8 cursor-default items-center gap-2 rounded-md px-2 text-[13px] outline-none data-[highlighted]:bg-surface-2 data-[disabled]:opacity-50";

  return (
    <>
      <Link to="/devices" className="mb-3 inline-flex items-center gap-1 text-[12.5px] text-muted hover:text-fg">
        <ArrowLeft size={12} /> Devices
      </Link>

      <header className="mb-5 flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="truncate font-mono text-[20px] font-semibold tracking-tight">{hostname}</h1>
            {d && <StatusBadge d={d} />}
            {synced && <Badge tone="accent">{d!.source}</Badge>}
          </div>
          {d ? (
            <p className="mt-1 text-muted">
              <Mono>
                {d.host}
                {d.port ? `:${d.port}` : ""}
              </Mono>{" "}
              over {transportLabel(["http", "https", "netconf"].includes(d.last_transport ?? "") ? d.last_transport! : d.transport)}, driver {d.driver}, group {d.device_group}
              {d.last_credential && d.last_credential !== (d.credential ?? "default") && <>. Last login with set {d.last_credential}</>}
              {d.transport === "ssh_telnet" && d.last_transport === "telnet" && <>. Last backup used Telnet: SSH could not be reached</>}
            </p>
          ) : (
            <Skeleton className="mt-2 h-4 w-80" />
          )}
        </div>
        {d && (
          <div className="flex items-center gap-2">
            {can("devices:backup", d.device_group) && !d.retired_at && (
              <Button variant="primary" icon={<ArrowClockwise size={14} />} onClick={backupNow}>
                Back up now
              </Button>
            )}
            {canWrite && !synced && (
              <Button icon={<PencilSimple size={14} />} onClick={() => setEditing(true)}>
                Edit
              </Button>
            )}
            {canWrite && (
              <Menu.Root>
                <Menu.Trigger asChild>
                  <Button aria-label="More actions" className="px-2">
                    <DotsThree size={16} weight="bold" />
                  </Button>
                </Menu.Trigger>
                <Menu.Portal>
                  <Menu.Content align="end" sideOffset={6} className="animate-enter z-50 w-56 rounded-lg border border-line bg-surface p-1 shadow-panel">
                    {!d.retired_at && (
                      <Menu.Item className={item} onSelect={() => setEnabled(!d.enabled)}>
                        {d.enabled ? "Pause scheduled backups" : "Resume scheduled backups"}
                      </Menu.Item>
                    )}
                    <Menu.Item className={item} disabled={!d.host_key} onSelect={() => setConfirm("hostkey")}>
                      Forget host key
                    </Menu.Item>
                    <Menu.Separator className="my-1 h-px bg-line" />
                    <Menu.Item
                      className={cx(item, "text-bad")}
                      disabled={synced && !d.retired_at}
                      onSelect={() => setConfirm("delete")}
                    >
                      Delete device and history
                    </Menu.Item>
                  </Menu.Content>
                </Menu.Portal>
              </Menu.Root>
            )}
          </div>
        )}
      </header>

      {d?.last_status === "failed" && !d.retired_at && (
        <div role="alert" className="mb-5 rounded-lg border border-bad/30 bg-bad-soft px-4 py-3">
          <p className="font-medium text-bad">
            Last backup failed {ago(d.last_attempt_at)}
            {d.consecutive_failures > 1 && `, ${d.consecutive_failures} attempts in a row`}
          </p>
          <p className="mt-1 font-mono text-[12.5px] break-words text-bad">{d.last_error}</p>
        </div>
      )}
      {d?.secret_warnings && d.secret_warnings.length > 0 && (
        <div role="alert" className="mb-5 rounded-lg border border-warn/30 bg-warn-soft px-4 py-3">
          <p className="font-medium text-warn">
            The latest backup may hold {d.secret_warnings.length === 1 ? "an unmasked secret" : `${d.secret_warnings.length} unmasked secrets`}
          </p>
          <p className="mt-1 text-[12.5px] text-muted">
            {d.secret_warnings
              .slice(0, 12)
              .map((w) => `line ${w.line}: ${w.kind}`)
              .join(", ")}
            {d.secret_warnings.length > 12 && ", ..."}. The driver's secret rules missed these lines. Once a rule covers them, clean
            the stored history under Passwords in backups.
          </p>
        </div>
      )}
      {d?.retired_at && (
        <div className="mb-5 rounded-lg border border-line bg-surface-2 px-4 py-3 text-muted">
          Retired {ago(d.retired_at)}: the device is no longer listed in {d.source}. Its history is kept; it is no longer
          backed up.
        </div>
      )}

      {d && (
        <Panel className="mb-5 p-4">
          <Facts
            items={[
              ["Last successful backup", <span title={d.last_success_at ?? ""}>{ago(d.last_success_at)}</span>],
              ["Last attempt", `${ago(d.last_attempt_at)}${d.last_duration_ms != null ? `, took ${duration(d.last_duration_ms)}` : ""}`],
              ["Next backup", d.retired_at || !d.enabled ? "not scheduled" : ago(d.next_run_at)],
              ["Interval", d.interval_secs ? every(d.interval_secs) : "worker default"],
              ["Credential set", d.credential ?? "default"],
              ["Managed by", synced ? `${d.source} (id ${d.source_ref ?? "?"})` : "Confvault"],
              [
                d.host_key?.startsWith("tls-sha256:") ? "TLS certificate" : "SSH host key",
                d.host_key ? <Mono className="text-muted">{keyLabel(d.host_key)}</Mono> : "not pinned yet",
              ],
              ["Versions stored", versions.data ? num(versions.data.length) : "n/a"],
            ]}
          />
        </Panel>
      )}

      {d && can("configs:read", d.device_group) && <DeviceCompliance hostname={hostname} />}

      {d && can("configs:read", d.device_group) && (
        <History hostname={hostname} canReview={can("changes:review", d.device_group)} versions={versions.data} loading={versions.isPending} error={versions.error} params={params} setParams={setParams} />
      )}

      {d && (
        <>
          <DeviceForm open={editing} onOpenChange={setEditing} device={d} />
          <Confirm
            open={confirm === "delete"}
            onOpenChange={(o) => !o && setConfirm(null)}
            title={`Delete ${hostname}?`}
            confirmLabel="Delete device"
            onConfirm={async () => {
              await call(api.DELETE("/devices/{hostname}", { params: { path: { hostname } } }));
              toast.success(`Deleted ${hostname}`);
              qc.invalidateQueries({ queryKey: ["devices"] });
              qc.invalidateQueries({ queryKey: ["overview"] });
              nav("/devices");
            }}
          >
            <p>This removes the device and all {versions.data ? num(versions.data.length) : ""} stored configuration versions. It cannot be undone.</p>
          </Confirm>
          <Confirm
            open={confirm === "hostkey"}
            onOpenChange={(o) => !o && setConfirm(null)}
            title={d.host_key?.startsWith("tls-sha256:") ? "Forget the TLS certificate?" : "Forget the SSH host key?"}
            confirmLabel="Forget host key"
            onConfirm={async () => {
              await call(api.POST("/devices/{hostname}/reset-host-key", { params: { path: { hostname } } }));
              toast.success("Host key forgotten. The next backup pins the key it sees.");
              refresh();
            }}
          >
            <p>
              Do this only when you know the device's key changed legitimately (replacement hardware, reinstalled OS, renewed certificate). The
              next connection trusts whatever key the device presents.
            </p>
          </Confirm>
        </>
      )}
    </>
  );
}

function History({
  hostname,
  canReview,
  versions,
  loading,
  error,
  params,
  setParams,
}: {
  hostname: string;
  canReview: boolean;
  versions?: Version[];
  loading: boolean;
  error: unknown;
  params: URLSearchParams;
  setParams: (p: URLSearchParams, o?: { replace?: boolean }) => void;
}) {
  const latest = versions?.[0]?.seq;
  const seq = Number(params.get("v")) || latest;
  const view = (params.get("view") === "changes" ? "changes" : "config") as "config" | "changes";
  const set = (patch: Record<string, string | null>) => {
    const p = new URLSearchParams(params);
    // The line a search result pointed at belongs to that version only.
    if ("v" in patch && patch.v !== params.get("v")) p.delete("line");
    for (const [k, v] of Object.entries(patch)) {
      if (v == null) p.delete(k);
      else p.set(k, v);
    }
    setParams(p, { replace: true });
  };

  if (error) return <ErrorNote error={error} />;
  if (!loading && versions && versions.length === 0) {
    return (
      <Panel>
        <EmptyState icon={<FileText size={20} />} title="No configuration stored yet">
          The first successful backup stores version 1. Later backups store a new version only when the configuration
          changed.
        </EmptyState>
      </Panel>
    );
  }

  return (
    <div className="grid grid-cols-1 gap-5 lg:grid-cols-[240px_minmax(0,1fr)]">
      <Panel className="self-start overflow-hidden">
        <div className="border-b border-line px-4 py-2.5 text-[13px] font-semibold">Versions</div>
        <ol className="max-h-[70vh] overflow-y-auto py-1">
          {loading || !versions
            ? Array.from({ length: 6 }, (_, i) => (
                <li key={i} className="px-4 py-2">
                  <Skeleton className="h-8" />
                </li>
              ))
            : versions.map((v) => (
                <li key={v.seq}>
                  <button
                    onClick={() => set({ v: String(v.seq), base: null })}
                    className={cx(
                      "relative flex w-full flex-col gap-0.5 px-4 py-2 text-left transition-colors hover:bg-surface-2/60",
                      v.seq === seq && "bg-accent-soft/60 before:absolute before:inset-y-1 before:left-0 before:w-0.5 before:rounded-full before:bg-accent",
                    )}
                  >
                    <span className="flex items-center justify-between gap-2">
                      <span className="font-medium tabular">Version {v.seq}</span>
                      {v.seq > 1 ? (
                        <span className="font-mono text-[11.5px] tabular">
                          <span className="text-ok">+{v.lines_added}</span> <span className="text-bad">-{v.lines_removed}</span>
                        </span>
                      ) : (
                        <span className="text-[11.5px] text-muted">first</span>
                      )}
                    </span>
                    <span className="flex items-center justify-between gap-2 text-[12px] text-muted">
                      {datetime(v.created_at)}
                      {!v.reviewed_at && <Badge tone="warn">To review</Badge>}
                    </span>
                  </button>
                </li>
              ))}
        </ol>
      </Panel>

      <Panel className="min-w-0 overflow-hidden">
        {seq == null ? (
          <div className="p-4">
            <Skeleton className="h-96" />
          </div>
        ) : (
          <>
            <div className="flex flex-wrap items-center gap-2 border-b border-line px-3 py-2">
              <Segmented
                value={view}
                onChange={(v) => set({ view: v === "config" ? null : v })}
                options={[
                  { value: "config", label: "Configuration" },
                  { value: "changes", label: "Changes" },
                ]}
              />
              <span className="text-[12.5px] text-muted">
                Version {seq}
                {seq === latest && " (latest)"}
              </span>
              <Review hostname={hostname} canReview={canReview} version={versions?.find((v) => v.seq === seq)} />
            </div>
            {view === "config" ? (
              <ConfigView
                key={`${seq}|${params.get("find") ?? ""}|${params.get("line") ?? ""}`}
                hostname={hostname}
                seq={seq}
                initialFind={params.get("find") ?? ""}
                focusLine={Number(params.get("line")) || 0}
              />
            ) : (
              <ChangesView
                hostname={hostname}
                seq={seq}
                base={Number(params.get("base")) || (versions?.find((v) => v.seq < seq)?.seq ?? 0)}
                versions={versions ?? []}
                onBase={(b) => set({ base: String(b) })}
              />
            )}
          </>
        )}
      </Panel>
    </div>
  );
}

function ConfigView({ hostname, seq, initialFind, focusLine }: { hostname: string; seq: number; initialFind: string; focusLine: number }) {
  const [find, setFind] = useState(initialFind);
  const [onlyMatches, setOnlyMatches] = useState(false);
  const q = useQuery({
    queryKey: ["version", hostname, seq],
    queryFn: () => call(api.GET("/devices/{hostname}/versions/{version}", { params: { path: { hostname, version: String(seq) } } })),
    staleTime: Infinity,
  });
  const lines = useMemo(() => q.data?.content.split("\n") ?? [], [q.data]);
  // Opened from a search result: bring the matching line into view.
  const focusRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (q.data && focusLine) focusRef.current?.scrollIntoView({ block: "center" });
  }, [q.data, focusLine]);
  const needle = find.trim().toLowerCase();
  const matches = useMemo(
    () => (needle ? lines.reduce((n, l) => n + (l.toLowerCase().includes(needle) ? 1 : 0), 0) : 0),
    [lines, needle],
  );

  if (q.error) return <ErrorNote error={q.error} className="m-4" />;
  return (
    <>
      <div className="flex flex-wrap items-center gap-2 border-b border-line px-3 py-2">
        <div className="relative w-full sm:w-64">
          <MagnifyingGlass size={13} className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-faint" />
          <Input aria-label="Find in configuration" placeholder="Find in configuration" className="h-7 pl-7" value={find} onChange={(e) => setFind(e.target.value)} />
        </div>
        {needle && (
          <>
            <span className="text-[12px] text-muted tabular">
              {num(matches)} matching line{matches === 1 ? "" : "s"}
            </span>
            <label className="flex items-center gap-1.5 text-[12.5px] text-muted">
              <input type="checkbox" className="accent-[var(--accent)]" checked={onlyMatches} onChange={(e) => setOnlyMatches(e.target.checked)} />
              Only matching lines
            </label>
          </>
        )}
        <div className="ml-auto flex gap-1.5">
          <Button
            size="sm"
            variant="ghost"
            icon={<Copy size={13} />}
            disabled={!q.data}
            onClick={async () => {
              await copyText(q.data!.content);
              toast.success("Configuration copied");
            }}
          >
            Copy
          </Button>
          <Button
            size="sm"
            variant="ghost"
            icon={<DownloadSimple size={13} />}
            disabled={!q.data}
            onClick={() => {
              const url = URL.createObjectURL(new Blob([q.data!.content], { type: "text/plain" }));
              const a = Object.assign(document.createElement("a"), { href: url, download: `${hostname}.v${seq}.cfg` });
              a.click();
              URL.revokeObjectURL(url);
            }}
          >
            Download
          </Button>
        </div>
      </div>
      {!q.data ? (
        <div className="flex flex-col gap-2 p-4">
          {Array.from({ length: 14 }, (_, i) => (
            <Skeleton key={i} className="h-3.5" />
          ))}
        </div>
      ) : (
        <div className="max-h-[70vh] overflow-auto py-2 font-mono text-[12.5px] leading-[19px]">
          {lines.map((l, i) => {
            const hit = needle && l.toLowerCase().includes(needle);
            if (onlyMatches && needle && !hit) return null;
            return (
              <div
                key={i}
                ref={i + 1 === focusLine ? focusRef : undefined}
                className={cx("flex min-w-max", hit && "bg-warn-soft", i + 1 === focusLine && "outline outline-1 -outline-offset-1 outline-accent")}
              >
                <span className="sticky left-0 w-14 shrink-0 bg-surface pr-3 text-right text-faint select-none tabular">{i + 1}</span>
                <span className="pr-6 whitespace-pre">{l || " "}</span>
              </div>
            );
          })}
          <p className="px-4 pt-3 text-[12px] text-faint">{bytes(q.data.content.length)}</p>
        </div>
      )}
    </>
  );
}

type DiffLine = { kind: "add" | "del" | "ctx" | "hunk"; text: string; old?: number; new?: number };

/** Parse a unified diff into numbered lines. */
function parseDiff(unified: string): DiffLine[] {
  const out: DiffLine[] = [];
  let o = 0;
  let n = 0;
  for (const raw of unified.split("\n")) {
    if (raw.startsWith("---") || raw.startsWith("+++")) continue;
    const h = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$/.exec(raw);
    if (h) {
      o = Number(h[1]);
      n = Number(h[2]);
      out.push({ kind: "hunk", text: raw });
    } else if (raw.startsWith("+")) out.push({ kind: "add", text: raw.slice(1), new: n++ });
    else if (raw.startsWith("-")) out.push({ kind: "del", text: raw.slice(1), old: o++ });
    else if (raw.startsWith(" ")) out.push({ kind: "ctx", text: raw.slice(1), old: o++, new: n++ });
  }
  return out;
}

function ChangesView({
  hostname,
  seq,
  base,
  versions,
  onBase,
}: {
  hostname: string;
  seq: number;
  base: number;
  versions: Version[];
  onBase: (b: number) => void;
}) {
  const q = useQuery({
    queryKey: ["diff", hostname, base, seq],
    queryFn: () => call(api.GET("/devices/{hostname}/diff", { params: { path: { hostname }, query: { from: base, to: seq } } })),
    enabled: base >= 1 && base < seq,
    staleTime: Infinity,
  });
  const lines = useMemo(() => (q.data ? parseDiff(q.data.unified) : []), [q.data]);

  if (base < 1) {
    return (
      <p className="px-4 py-10 text-muted">
        {seq <= 1
          ? "Version 1 is the first stored configuration, so there is nothing to compare it with."
          : `Earlier versions were removed by the retention policy, so there is nothing to compare version ${seq} with.`}
      </p>
    );
  }
  const rowCls: Record<DiffLine["kind"], string> = {
    add: "bg-ok-soft",
    del: "bg-bad-soft",
    ctx: "",
    hunk: "bg-surface-2 text-muted",
  };
  return (
    <>
      <div className="flex flex-wrap items-center gap-2 border-b border-line px-3 py-2 text-[12.5px] text-muted">
        Compared with
        <Select aria-label="Compare with version" className="h-7 w-auto" value={base} onChange={(e) => onBase(Number(e.target.value))}>
          {versions
            .filter((v) => v.seq < seq)
            .map((v) => (
              <option key={v.seq} value={v.seq}>
                version {v.seq}, {datetime(v.created_at)}
              </option>
            ))}
        </Select>
      </div>
      {q.error ? (
        <ErrorNote error={q.error} className="m-4" />
      ) : !q.data ? (
        <div className="flex flex-col gap-2 p-4">
          {Array.from({ length: 10 }, (_, i) => (
            <Skeleton key={i} className="h-3.5" />
          ))}
        </div>
      ) : lines.length === 0 ? (
        <p className="px-4 py-10 text-muted">These versions are identical.</p>
      ) : (
        <div className="max-h-[70vh] overflow-auto py-1 font-mono text-[12.5px] leading-[19px]">
          {lines.map((l, i) => (
            <div key={i} className={cx("flex min-w-max", rowCls[l.kind])}>
              {l.kind === "hunk" ? (
                <span className="px-4 py-0.5 whitespace-pre">{l.text}</span>
              ) : (
                <>
                  <span className="w-12 shrink-0 pr-2 text-right text-faint select-none tabular">{l.old ?? ""}</span>
                  <span className="w-12 shrink-0 pr-2 text-right text-faint select-none tabular">{l.new ?? ""}</span>
                  <span
                    className={cx(
                      "w-5 shrink-0 text-center select-none",
                      l.kind === "add" && "text-ok",
                      l.kind === "del" && "text-bad",
                    )}
                    aria-hidden
                  >
                    {l.kind === "add" ? "+" : l.kind === "del" ? "-" : ""}
                  </span>
                  <span className="sr-only">{l.kind === "add" ? "added" : l.kind === "del" ? "removed" : ""}</span>
                  <span className="pr-6 whitespace-pre">{l.text || " "}</span>
                </>
              )}
            </div>
          ))}
        </div>
      )}
    </>
  );
}

export type { Device };

function transportLabel(t: string): string {
  return t === "ssh_telnet" ? "SSH, then Telnet" : t === "netconf" ? "NETCONF" : t.toUpperCase();
}

/** A pinned key, short: the type and the end of the key or fingerprint. */
function keyLabel(k: string): string {
  if (k.startsWith("tls-sha256:")) return `SHA-256 ...${k.slice(-16)}`;
  const [type, key] = k.split(" ");
  return `${type} ${key?.slice(-16) ?? ""}`;
}

/** Who reviewed a change, or a button to mark it reviewed. */
function Review({ hostname, canReview, version }: { hostname: string; canReview: boolean; version?: Version }) {
  const qc = useQueryClient();
  const [busy, setBusy] = useState(false);
  if (!version || version.seq === 1) return null;
  if (version.reviewed_at) {
    return (
      <span className="ml-auto truncate text-[12px] text-muted" title={version.review_note ?? undefined}>
        Reviewed{version.reviewed_by ? ` by ${version.reviewed_by}` : ""} {ago(version.reviewed_at)}
        {version.review_note ? `: ${version.review_note}` : ""}
      </span>
    );
  }
  if (!canReview) return <Badge tone="warn" className="ml-auto">To review</Badge>;
  const review = async () => {
    setBusy(true);
    try {
      await call(api.POST("/changes/review", { body: { changes: [{ hostname, seq: version.seq }] } }));
      toast.success(`Version ${version.seq} marked reviewed`);
      qc.invalidateQueries({ queryKey: ["versions", hostname] });
      qc.invalidateQueries({ queryKey: ["changes"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Button size="sm" className="ml-auto" loading={busy} onClick={review}>
      <Check size={14} /> Mark reviewed
    </Button>
  );
}

/** Compliance rules this device fails, or a line saying it passes them. */
function DeviceCompliance({ hostname }: { hostname: string }) {
  const results = useQuery({
    queryKey: ["device-compliance", hostname],
    queryFn: () => call(api.GET("/devices/{hostname}/compliance", { params: { path: { hostname } } })),
  });
  const all = results.data ?? [];
  if (all.length === 0) return null;
  const failing = all.filter((r) => !r.passed);
  if (failing.length === 0) {
    return (
      <p className="mb-5 text-[12.5px] text-muted">
        Passes all {all.length} compliance rule{all.length === 1 ? "" : "s"} that apply to it.{" "}
        <Link to="/compliance" className="text-accent hover:underline">
          Rules
        </Link>
      </p>
    );
  }
  return (
    <Panel className="mb-5 border-bad/30">
      <div className="flex items-center justify-between border-b border-line px-4 py-2.5">
        <span className="text-[13px] font-semibold text-bad">
          Fails {failing.length} of {all.length} compliance rule{all.length === 1 ? "" : "s"}
        </span>
        <Link to="/compliance" className="text-[12.5px] text-muted hover:text-fg">
          Rules
        </Link>
      </div>
      <ul className="divide-y divide-line">
        {failing.map((r) => (
          <li key={r.rule_id} className="flex flex-wrap items-baseline gap-x-3 gap-y-1 px-4 py-2">
            <span className="font-medium">{r.rule_name}</span>
            {r.line != null ? (
              <Link to={deviceUrl(hostname, `?v=${r.seq}&line=${r.line_no}`)} className="min-w-0 truncate hover:underline">
                <Mono className="text-muted">
                  line {r.line_no}: {r.line}
                </Mono>
              </Link>
            ) : (
              <span className="text-[12.5px] text-muted">no matching line</span>
            )}
            <span className="ml-auto text-[12px] text-muted">since {ago(r.since)}</span>
          </li>
        ))}
      </ul>
    </Panel>
  );
}
