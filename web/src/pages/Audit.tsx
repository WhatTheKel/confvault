import { ClipboardText } from "@phosphor-icons/react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { Fragment, useEffect, useState } from "react";
import { api, call } from "../api/client";
import { Forbidden } from "../components/Layout";
import { Badge, Button, EmptyState, ErrorNote, Input, Mono, PageHeader, Panel, Skeleton, Table, Td, Th, cx } from "../components/ui";
import { useCan } from "../lib/auth";
import { datetime } from "../lib/format";

const LIMIT = 100;

export function Audit() {
  const can = useCan();
  const [filters, setFilters] = useState({ actor: "", action: "", target: "" });
  const [applied, setApplied] = useState(filters);
  const [open, setOpen] = useState<number | null>(null);
  useEffect(() => {
    const t = setTimeout(() => setApplied(filters), 300);
    return () => clearTimeout(t);
  }, [filters]);

  const q = useInfiniteQuery({
    queryKey: ["audit", applied],
    enabled: can("audit:read"),
    initialPageParam: undefined as number | undefined,
    queryFn: ({ pageParam }) =>
      call(
        api.GET("/audit", {
          params: {
            query: {
              before_id: pageParam,
              limit: LIMIT,
              actor: applied.actor || undefined,
              action: applied.action || undefined,
              target: applied.target || undefined,
            },
          },
        }),
      ),
    getNextPageParam: (last) => (last.length === LIMIT ? last[last.length - 1].id : undefined),
  });
  if (!can("audit:read")) return <Forbidden />;
  const rows = q.data?.pages.flat() ?? [];

  return (
    <>
      <PageHeader title="Audit log" description="Sign-ins, changes and backups requested by people and API keys." />
      <Panel>
        <div className="grid grid-cols-1 gap-2 border-b border-line p-3 sm:grid-cols-3">
          <Input aria-label="Filter by actor" placeholder="Actor" value={filters.actor} onChange={(e) => setFilters({ ...filters, actor: e.target.value })} />
          <Input aria-label="Filter by action" placeholder="Action, e.g. device. or auth.login" value={filters.action} onChange={(e) => setFilters({ ...filters, action: e.target.value })} />
          <Input aria-label="Filter by target" placeholder="Target, e.g. a hostname" value={filters.target} onChange={(e) => setFilters({ ...filters, target: e.target.value })} />
        </div>
        {q.error ? (
          <ErrorNote error={q.error} className="m-4" />
        ) : q.data && rows.length === 0 ? (
          <EmptyState icon={<ClipboardText size={20} />} title="No entries match" />
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Time</Th>
                <Th>Actor</Th>
                <Th>Action</Th>
                <Th>Target</Th>
                <Th className="max-md:hidden">IP</Th>
              </tr>
            </thead>
            <tbody>
              {!q.data
                ? Array.from({ length: 10 }, (_, i) => (
                    <tr key={i}>
                      {Array.from({ length: 5 }, (_, j) => (
                        <Td key={j}>
                          <Skeleton className="h-4" />
                        </Td>
                      ))}
                    </tr>
                  ))
                : rows.map((r) => (
                    <Fragment key={r.id}>
                      <tr
                        className={cx("transition-colors", r.details != null && "cursor-pointer hover:bg-surface-2/60")}
                        onClick={() => r.details != null && setOpen(open === r.id ? null : r.id)}
                      >
                        <Td className="whitespace-nowrap text-muted tabular">{datetime(r.at)}</Td>
                        <Td>{r.actor}</Td>
                        <Td>
                          <span className="flex items-center gap-2">
                            <Mono>{r.action}</Mono>
                            {!r.success && <Badge tone="bad">Failed</Badge>}
                          </span>
                        </Td>
                        <Td>
                          <Mono className="text-muted">{r.target}</Mono>
                        </Td>
                        <Td className="text-muted max-md:hidden">
                          <Mono>{r.ip}</Mono>
                        </Td>
                      </tr>
                      {open === r.id && (
                        <tr>
                          <td colSpan={5} className="border-b border-line bg-surface-2 px-4 py-2">
                            <pre className="overflow-x-auto font-mono text-[12px] text-muted">{JSON.stringify(r.details, null, 2)}</pre>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
            </tbody>
          </Table>
        )}
        {q.hasNextPage && (
          <div className="flex justify-center p-3">
            <Button size="sm" loading={q.isFetchingNextPage} onClick={() => q.fetchNextPage()}>
              Load older entries
            </Button>
          </div>
        )}
      </Panel>
    </>
  );
}
