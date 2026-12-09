import { CaretLeft, CaretRight, FileArrowUp, HardDrives, MagnifyingGlass, Plus } from "@phosphor-icons/react";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { toast } from "sonner";
import { api, call, rawPost, type Device } from "../api/client";
import { DeviceForm } from "../components/DeviceForm";
import {
  Badge,
  Button,
  Dialog,
  EmptyState,
  ErrorNote,
  Input,
  Mono,
  PageHeader,
  Panel,
  Segmented,
  Select,
  Skeleton,
  Table,
  Td,
  Textarea,
  Th,
} from "../components/ui";
import { useCan } from "../lib/auth";
import { ago, deviceUrl, num } from "../lib/format";

const PAGE = 100;

export function StatusBadge({ d }: { d: Device }) {
  if (d.retired_at) return <Badge>Retired</Badge>;
  if (!d.enabled) return <Badge>Disabled</Badge>;
  if (d.last_status === "failed") return <Badge tone="bad">Failing</Badge>;
  if (d.last_status === "ok") return <Badge tone="ok">OK</Badge>;
  return <Badge tone="warn">Never backed up</Badge>;
}

type Status = "" | "failed" | "never" | "ok" | "disabled" | "retired" | "secrets";

function useDebounced<T>(v: T, ms: number) {
  const [d, setD] = useState(v);
  useEffect(() => {
    const t = setTimeout(() => setD(v), ms);
    return () => clearTimeout(t);
  }, [v, ms]);
  return d;
}

export function Devices() {
  const can = useCan();
  const nav = useNavigate();
  const [params, setParams] = useSearchParams();
  const status = (params.get("status") ?? "") as Status;
  const group = params.get("group") ?? "";
  const page = Number(params.get("page") ?? 0);
  const [search, setSearch] = useState(params.get("q") ?? "");
  const q = useDebounced(search, 250);
  const [adding, setAdding] = useState(params.get("add") === "1");
  const [importing, setImporting] = useState(false);

  const set = (k: string, v: string) => {
    const p = new URLSearchParams(params);
    if (v) p.set(k, v);
    else p.delete(k);
    if (k !== "page") p.delete("page");
    setParams(p, { replace: true });
  };
  useEffect(() => {
    if ((params.get("q") ?? "") !== q) set("q", q);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [q]);

  const groups = useQuery({ queryKey: ["overview"], queryFn: () => call(api.GET("/overview")) });
  const list = useQuery({
    queryKey: ["devices", { q, status, group, page }],
    queryFn: () =>
      call(
        api.GET("/devices", {
          params: { query: { q: q || undefined, status: status || undefined, group: group || undefined, limit: PAGE, offset: page * PAGE } },
        }),
      ),
    placeholderData: keepPreviousData,
    refetchInterval: 30_000,
  });

  const total = list.data?.total ?? 0;
  const filtered = Boolean(q || status || group);

  return (
    <>
      <PageHeader
        title="Devices"
        description="Everything Confvault backs up. Devices from an inventory source are managed there."
        actions={
          can("devices:write") && (
            <>
              <Button icon={<FileArrowUp size={14} />} onClick={() => setImporting(true)}>
                Import CSV
              </Button>
              <Button variant="primary" icon={<Plus size={14} />} onClick={() => setAdding(true)}>
                Add device
              </Button>
            </>
          )
        }
      />

      <Panel>
        <div className="flex flex-wrap items-center gap-2 border-b border-line p-3">
          <div className="relative w-full sm:w-72">
            <MagnifyingGlass size={14} className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-faint" />
            <Input
              aria-label="Search devices"
              placeholder="Search hostname or address"
              className="pl-8"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <Segmented<Status>
            value={status}
            onChange={(v) => set("status", v)}
            options={[
              { value: "", label: "All" },
              { value: "failed", label: "Failing" },
              { value: "never", label: "Never" },
              { value: "ok", label: "OK" },
              { value: "disabled", label: "Disabled" },
              { value: "retired", label: "Retired" },
              { value: "secrets", label: "Possible secrets" },
            ]}
          />
          <Select aria-label="Device group" className="w-auto min-w-40" value={group} onChange={(e) => set("group", e.target.value)}>
            <option value="">All groups</option>
            {groups.data?.groups.map((g) => (
              <option key={g.name} value={g.name}>
                {g.name}
              </option>
            ))}
          </Select>
          <span className="ml-auto text-[12.5px] text-muted tabular">
            {list.data && `${num(total)} device${total === 1 ? "" : "s"}`}
          </span>
        </div>

        {list.error ? (
          <ErrorNote error={list.error} className="m-4" />
        ) : list.data && list.data.items.length === 0 ? (
          <EmptyState
            icon={<HardDrives size={20} />}
            title={filtered ? "No devices match" : "No devices yet"}
            action={
              filtered ? (
                <Button
                  onClick={() => {
                    setSearch("");
                    setParams({}, { replace: true });
                  }}
                >
                  Clear filters
                </Button>
              ) : undefined
            }
          >
            {filtered ? "Try another search or status." : "Add a device, import a CSV or connect an inventory source."}
          </EmptyState>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Hostname</Th>
                <Th className="max-sm:hidden">Address</Th>
                <Th className="max-md:hidden">Group</Th>
                <Th className="max-lg:hidden">Driver</Th>
                <Th className="max-sm:hidden">Last backup</Th>
                <Th>Status</Th>
                <Th className="max-xl:hidden">Source</Th>
              </tr>
            </thead>
            <tbody className={list.isPlaceholderData ? "opacity-60" : undefined}>
              {!list.data
                ? Array.from({ length: 12 }, (_, i) => (
                    <tr key={i}>
                      {Array.from({ length: 7 }, (_, j) => (
                        <Td key={j}>
                          <Skeleton className="h-4" />
                        </Td>
                      ))}
                    </tr>
                  ))
                : list.data.items.map((d) => (
                    <tr
                      key={d.id}
                      className="cursor-pointer transition-colors hover:bg-surface-2/60"
                      onClick={() => nav(deviceUrl(d.hostname))}
                    >
                      <Td className="whitespace-nowrap">
                        <Link to={deviceUrl(d.hostname)} className="font-mono text-[12.5px] font-medium hover:text-accent">
                          {d.hostname}
                        </Link>
                      </Td>
                      <Td className="whitespace-nowrap max-sm:hidden">
                        <Mono className="text-muted">
                          {d.host}
                          {d.port ? `:${d.port}` : ""}
                        </Mono>
                      </Td>
                      <Td className="max-md:hidden">{d.device_group}</Td>
                      <Td className="text-muted max-lg:hidden">{d.driver}</Td>
                      <Td className="whitespace-nowrap text-muted max-sm:hidden">
                        <span title={d.last_success_at ?? undefined}>{ago(d.last_success_at)}</span>
                      </Td>
                      <Td>
                        <StatusBadge d={d} />
                      </Td>
                      <Td className="text-muted max-xl:hidden">{d.source}</Td>
                    </tr>
                  ))}
            </tbody>
          </Table>
        )}

        {total > PAGE && (
          <div className="flex items-center justify-between px-4 py-2.5 text-[12.5px] text-muted">
            <span className="tabular">
              {num(page * PAGE + 1)} to {num(Math.min(total, (page + 1) * PAGE))} of {num(total)}
            </span>
            <div className="flex gap-1.5">
              <Button size="sm" icon={<CaretLeft size={12} />} disabled={page === 0} onClick={() => set("page", String(page - 1))}>
                Previous
              </Button>
              <Button size="sm" disabled={(page + 1) * PAGE >= total} onClick={() => set("page", String(page + 1))}>
                Next <CaretRight size={12} />
              </Button>
            </div>
          </div>
        )}
      </Panel>

      <DeviceForm
        open={adding}
        onOpenChange={(o) => {
          setAdding(o);
          if (!o && params.get("add")) set("add", "");
        }}
        onSaved={(d) => nav(deviceUrl(d.hostname))}
      />
      <ImportDialog open={importing} onOpenChange={setImporting} />
    </>
  );
}

const SAMPLE = "hostname,host,driver,group,credential\ncore-sw1,10.0.0.1,cisco_ios,dc1,\nedge-fw1,10.0.0.2,fortinet_fortios,dc1,firewalls";

function ImportDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const qc = useQueryClient();
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setError(null);
        onOpenChange(o);
      }}
      wide
      title="Import devices from CSV"
      description="Adds new devices and updates existing local ones. Every row is checked before anything is saved."
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button
            variant="primary"
            loading={busy}
            disabled={!text.trim()}
            onClick={async () => {
              setBusy(true);
              setError(null);
              try {
                const r = (await rawPost("/devices/import", text, "text/csv")) as { imported: number };
                toast.success(`Imported ${num(r.imported)} devices`);
                qc.invalidateQueries({ queryKey: ["devices"] });
                qc.invalidateQueries({ queryKey: ["overview"] });
                setText("");
                onOpenChange(false);
              } catch (e) {
                setError(e);
              } finally {
                setBusy(false);
              }
            }}
          >
            Import
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        <p className="text-muted">
          Columns: <Mono>hostname, host, driver</Mono>, and optionally <Mono>transport, port, group, credential</Mono>.
          Passwords are never accepted in the file; use credential sets.
        </p>
        <div className="flex items-center gap-2">
          <label className="inline-flex">
            <input
              type="file"
              accept=".csv,text/csv"
              className="sr-only"
              onChange={async (e) => {
                const f = e.target.files?.[0];
                if (f) setText(await f.text());
              }}
            />
            <span className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-md border border-line-strong px-3 text-[13px] font-medium hover:bg-surface-2">
              <FileArrowUp size={14} /> Choose file
            </span>
          </label>
          <Button variant="ghost" onClick={() => setText(SAMPLE)}>
            Insert example
          </Button>
        </div>
        <Textarea
          aria-label="CSV content"
          className="min-h-56 font-mono text-[12px]"
          value={text}
          spellCheck={false}
          onChange={(e) => setText(e.target.value)}
          placeholder="hostname,host,driver"
        />
        {error != null && <ErrorNote error={error} />}
      </div>
    </Dialog>
  );
}
