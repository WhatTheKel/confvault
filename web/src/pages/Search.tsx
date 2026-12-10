import { MagnifyingGlass } from "@phosphor-icons/react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { api, call, type Schemas } from "../api/client";
import { Forbidden } from "../components/Layout";
import { Badge, Button, EmptyState, ErrorNote, Input, PageHeader, Panel, Select, Skeleton, cx } from "../components/ui";
import { useCan } from "../lib/auth";
import { ago, datetime, deviceUrl, num } from "../lib/format";

type Hit = Schemas["SearchHit"];

/** Search inside the newest configuration of every device. The query lives
 * in the URL so a search can be shared or bookmarked. */
export function Search() {
  const can = useCan();
  const [params, setParams] = useSearchParams();
  const q = params.get("q") ?? "";
  const regex = params.get("regex") === "1";
  const group = params.get("group") ?? "";
  const [text, setText] = useState(q);
  const [rx, setRx] = useState(regex);
  const [grp, setGrp] = useState(group);
  useEffect(() => {
    setText(q);
    setRx(regex);
    setGrp(group);
  }, [q, regex, group]);

  const groups = useQuery({ queryKey: ["groups"], queryFn: () => call(api.GET("/groups")), enabled: can("devices:read"), staleTime: 60_000 });
  const res = useQuery({
    queryKey: ["search", q, regex, group],
    queryFn: () => call(api.GET("/search", { params: { query: { q, regex, group: group || undefined, limit: 50 } } })),
    enabled: !!q && can("configs:read"),
    placeholderData: keepPreviousData,
    staleTime: 30_000,
    retry: false,
  });
  if (!can("configs:read")) return <Forbidden />;

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    const p = new URLSearchParams();
    if (text.trim()) p.set("q", text.trim());
    if (rx) p.set("regex", "1");
    if (grp) p.set("group", grp);
    setParams(p);
  };
  const tooShort = !rx && text.trim().length > 0 && text.trim().length < 3;

  return (
    <>
      <PageHeader
        title="Search configs"
        description="Find which devices contain some text in their newest configuration, for example an NTP server, a VLAN or an ACL name. Case is ignored and each match is within one line. Passwords hidden in backups cannot be found."
      />
      <form onSubmit={submit} className="mb-4 flex flex-wrap items-center gap-2">
        <div className="relative min-w-64 flex-1">
          <MagnifyingGlass size={14} className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-faint" />
          <Input
            aria-label="Search text"
            autoFocus
            className="pl-8 font-mono"
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder={rx ? "^interface Vlan\\d+" : "ntp server 10.1.1.1"}
          />
        </div>
        <Select aria-label="Device group" className="w-44!" value={grp} onChange={(e) => setGrp(e.target.value)}>
          <option value="">All groups</option>
          {groups.data?.map((g) => (
            <option key={g.name} value={g.name}>
              {g.name}
            </option>
          ))}
        </Select>
        <label className="flex h-8 items-center gap-1.5 px-1 text-[12.5px] text-muted">
          <input type="checkbox" className="accent-[var(--accent)]" checked={rx} onChange={(e) => setRx(e.target.checked)} />
          Regular expression
        </label>
        <Button variant="primary" type="submit" disabled={!text.trim() || tooShort} loading={res.isFetching}>
          Search
        </Button>
      </form>
      {tooShort && <p className="-mt-2 mb-4 text-[12px] text-muted">Type at least 3 characters.</p>}

      {!q ? (
        <Panel>
          <EmptyState icon={<MagnifyingGlass size={20} />} title="Search every device's configuration">
            Results show the matching lines. Open one to see it in the full configuration.
          </EmptyState>
        </Panel>
      ) : res.error ? (
        <ErrorNote error={res.error} />
      ) : !res.data ? (
        <Panel>
          <div className="flex flex-col gap-3 p-4">
            {Array.from({ length: 4 }, (_, i) => (
              <Skeleton key={i} className="h-12" />
            ))}
          </div>
        </Panel>
      ) : res.data.devices.length === 0 ? (
        <Panel>
          <EmptyState icon={<MagnifyingGlass size={20} />} title="No matches">
            No device's newest configuration contains this{group ? ` in group ${group}` : ""}.
          </EmptyState>
        </Panel>
      ) : (
        <>
          <p className="mb-2 text-[12.5px] text-muted">
            {res.data.more
              ? `More than ${num(res.data.devices.length)} devices match. Showing ${num(res.data.devices.length)}: narrow the search or pick a group to see the rest.`
              : `${num(res.data.devices.length)} device${res.data.devices.length === 1 ? "" : "s"}`}
          </p>
          <div className={cx("flex flex-col gap-3", res.isFetching && "opacity-60")}>
            {res.data.devices.map((h) => (
              <Result key={h.hostname} h={h} find={regex ? "" : q} />
            ))}
          </div>
        </>
      )}
    </>
  );
}

function Result({ h, find }: { h: Hit; find: string }) {
  const link = (line?: number) => {
    const p = new URLSearchParams({ v: String(h.seq) });
    if (line) p.set("line", String(line));
    if (find) p.set("find", find);
    return deviceUrl(h.hostname, `?${p}`);
  };
  return (
    <Panel>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-line px-4 py-2.5">
        <Link to={link()} className="font-mono text-[13px] font-medium hover:text-accent hover:underline">
          {h.hostname}
        </Link>
        <Badge>{h.device_group}</Badge>
        <span className="text-[12px] text-muted" title={datetime(h.created_at)}>
          Version {h.seq}, {ago(h.created_at)}
        </span>
        <span className="ml-auto text-[12px] text-muted tabular">
          {num(h.match_count)} matching line{h.match_count === 1 ? "" : "s"}
        </span>
      </div>
      <div className="overflow-x-auto py-1.5 font-mono text-[12.5px] leading-[19px]">
        {h.lines.map((l) => (
          <Link key={l.line} to={link(l.line)} className="flex min-w-max hover:bg-surface-2">
            <span className="w-14 shrink-0 pr-3 text-right text-faint select-none tabular">{l.line}</span>
            <span className="pr-6 whitespace-pre">
              {l.segments.map((s, i) =>
                s.hit ? (
                  <mark key={i} className="rounded-sm bg-warn-soft text-fg">
                    {s.text}
                  </mark>
                ) : (
                  <span key={i}>{s.text}</span>
                ),
              )}
            </span>
          </Link>
        ))}
        {h.match_count > h.lines.length && (
          <Link to={link()} className="block px-4 pt-1 text-[12px] text-muted hover:text-accent">
            {num(h.match_count - h.lines.length)} more in this configuration
          </Link>
        )}
      </div>
    </Panel>
  );
}
