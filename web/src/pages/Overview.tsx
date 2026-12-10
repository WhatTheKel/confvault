import { ArrowRight, Database, HardDrives, Plus } from "@phosphor-icons/react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { api, call, type Schemas } from "../api/client";
import {
  Badge,
  ButtonLink,
  EmptyState,
  ErrorNote,
  Mono,
  PageHeader,
  Panel,
  PanelHeader,
  Skeleton,
  cx,
} from "../components/ui";
import { Forbidden } from "../components/Layout";
import { useCan } from "../lib/auth";
import { ago, deviceUrl, num } from "../lib/format";

function Stat({
  label,
  value,
  to,
  tone,
}: {
  label: string;
  value: number;
  to: string;
  tone?: "bad" | "warn";
}) {
  return (
    <Link
      to={to}
      className="group flex flex-col gap-1 px-5 py-4 transition-colors hover:bg-surface-2/60"
    >
      <span className="flex items-center gap-1 text-[12.5px] text-muted">
        {label}
        <ArrowRight
          size={12}
          className="opacity-0 transition-opacity group-hover:opacity-100"
        />
      </span>
      <span
        className={cx(
          "font-mono text-[26px] leading-8 font-medium tracking-tight tabular",
          tone === "bad" && value > 0 && "text-bad",
          tone === "warn" && value > 0 && "text-warn",
        )}
      >
        {num(value)}
      </span>
    </Link>
  );
}

/** Proportions of the inventory by state, as one stacked bar. */
function HealthBar({ c }: { c: Schemas["StatusCounts"] }) {
  const parts = [
    { n: c.ok, cls: "bg-ok", label: "backed up" },
    { n: c.failed, cls: "bg-bad", label: "failing" },
    { n: c.never, cls: "bg-warn", label: "not yet backed up" },
  ].filter((p) => p.n > 0);
  const total = parts.reduce((a, p) => a + p.n, 0) || 1;
  return (
    <div className="px-5 pt-1 pb-4">
      <div
        className="flex h-1.5 gap-0.5 overflow-hidden rounded-full"
        role="img"
        aria-label="Backup health"
      >
        {parts.map((p) => (
          <div
            key={p.label}
            className={cx(p.cls, "h-full")}
            style={{ width: `${(p.n / total) * 100}%` }}
          />
        ))}
      </div>
      <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[12px] text-muted">
        {parts.map((p) => (
          <span key={p.label} className="tabular">
            {((p.n / total) * 100).toFixed(1)}% {p.label}
          </span>
        ))}
      </div>
    </div>
  );
}

function ListSkeleton() {
  return (
    <div className="flex flex-col gap-3 p-4">
      {Array.from({ length: 5 }, (_, i) => (
        <Skeleton key={i} className="h-4" />
      ))}
    </div>
  );
}

export function Overview() {
  const can = useCan();
  const q = useQuery({
    queryKey: ["overview"],
    queryFn: () => call(api.GET("/overview")),
    refetchInterval: 30_000,
    enabled: can("devices:read"),
  });
  if (!can("devices:read")) {
    return (
      <Forbidden>
        Your account has no access to devices yet. If you signed in with single
        sign-on, ask an administrator to map one of your groups to a role.
      </Forbidden>
    );
  }

  if (q.error) return <ErrorNote error={q.error} />;
  const o = q.data;

  if (o && o.counts.total === 0 && o.counts.retired === 0) {
    return (
      <>
        <PageHeader title="Overview" />
        <Panel>
          <EmptyState
            icon={<HardDrives size={20} />}
            title="No devices yet"
            action={
              <div className="flex gap-2">
                {can("devices:write") && (
                  <ButtonLink
                    to="/devices?add=1"
                    variant="primary"
                    icon={<Plus size={14} />}
                  >
                    Add a device
                  </ButtonLink>
                )}
                {can("sources:write") && (
                  <ButtonLink to="/sources" icon={<Database size={14} />}>
                    Connect NetBox
                  </ButtonLink>
                )}
              </div>
            }
          >
            Add devices by hand, import a CSV, or connect an inventory source
            such as NetBox. Backups start as soon as a worker sees them.
          </EmptyState>
        </Panel>
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="Overview"
        description="Backup health across the devices you can see."
      />

      <Panel className="mb-5 overflow-hidden">
        {o ? (
          <>
            <div className="grid grid-cols-2 divide-line md:grid-cols-5 md:divide-x [&>*]:border-line max-md:[&>*:nth-child(n+3)]:border-t max-md:[&>*:last-child]:col-span-2">
              <Stat label="Devices" value={o.counts.total} to="/devices" />
              <Stat
                label="Backed up"
                value={o.counts.ok}
                to="/devices?status=ok"
              />
              <Stat
                label="Failing"
                value={o.counts.failed}
                to="/devices?status=failed"
                tone="bad"
              />
              <Stat
                label="Never backed up"
                value={o.counts.never}
                to="/devices?status=never"
                tone="warn"
              />
              <Stat
                label="Changes, last 24 h"
                value={o.counts.changes_24h}
                to="/devices"
              />
            </div>
            <HealthBar c={o.counts} />
          </>
        ) : (
          <div className="grid grid-cols-2 gap-6 p-5 md:grid-cols-5">
            {Array.from({ length: 5 }, (_, i) => (
              <div key={i} className="flex flex-col gap-2">
                <Skeleton className="h-3 w-20" />
                <Skeleton className="h-7 w-16" />
              </div>
            ))}
          </div>
        )}
      </Panel>

      {o && o.noncompliant_devices > 0 && (
        <Link
          to="/compliance"
          className="mb-5 flex items-center justify-between gap-3 rounded-lg border border-bad/30 bg-bad-soft px-4 py-3 transition-colors hover:border-bad/60"
        >
          <span>
            <span className="font-medium text-bad">
              {num(o.noncompliant_devices)} device{o.noncompliant_devices === 1 ? "" : "s"} failing a compliance rule.
            </span>{" "}
            <span className="text-muted">See which rules and the lines that break them.</span>
          </span>
          <ArrowRight size={15} className="shrink-0 text-bad" />
        </Link>
      )}

      {o && o.counts.secret_warnings > 0 && (
        <Link
          to="/devices?status=secrets"
          className="mb-5 flex items-center justify-between gap-3 rounded-lg border border-warn/30 bg-warn-soft px-4 py-3 transition-colors hover:border-warn/60"
        >
          <span>
            <span className="font-medium text-warn">
              {num(o.counts.secret_warnings)} device{o.counts.secret_warnings === 1 ? "" : "s"} may have unmasked secrets in the latest
              backup.
            </span>{" "}
            <span className="text-muted">Lines that look like a password, key or community were stored as they are.</span>
          </span>
          <ArrowRight size={15} className="shrink-0 text-warn" />
        </Link>
      )}

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-[1.15fr_1fr]">
        <Panel>
          <PanelHeader
            title="Recent configuration changes"
            actions={
              o && o.unreviewed_changes > 0 ? (
                <Link to="/changes" className="text-[12.5px] font-medium text-accent hover:underline">
                  {num(o.unreviewed_changes)} to review
                </Link>
              ) : (
                <Link to="/changes" className="text-[12.5px] text-muted hover:text-fg">
                  All changes
                </Link>
              )
            }
          />
          {!o ? (
            <ListSkeleton />
          ) : o.recent_changes.length === 0 ? (
            <p className="px-4 py-8 text-muted">
              No changes yet. Each later backup that differs from the previous
              one shows up here.
            </p>
          ) : (
            <ul className="divide-y divide-line">
              {o.recent_changes.map((c) => (
                <li key={`${c.hostname}-${c.seq}`}>
                  <Link
                    to={deviceUrl(c.hostname, `?v=${c.seq}&view=changes`)}
                    className="grid grid-cols-[1fr_auto_auto] items-center gap-4 px-4 py-2.5 transition-colors hover:bg-surface-2/60"
                  >
                    <span className="min-w-0">
                      <Mono className="block truncate text-fg">
                        {c.hostname}
                      </Mono>
                      <span className="text-[12px] text-muted">
                        {c.device_group}, version {c.seq}
                        {!c.reviewed && <span className="text-warn">, to review</span>}
                      </span>
                    </span>
                    <span className="font-mono text-[12px] tabular">
                      <span className="text-ok">+{c.lines_added}</span>{" "}
                      <span className="text-bad">-{c.lines_removed}</span>
                    </span>
                    <span className="w-24 text-right text-[12px] text-muted">
                      {ago(c.created_at)}
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <Panel>
          <PanelHeader
            title="Failing now"
            actions={
              o && o.counts.failed > 0 ? (
                <Link
                  to="/devices?status=failed"
                  className="text-[12.5px] text-accent hover:underline"
                >
                  View all {num(o.counts.failed)}
                </Link>
              ) : undefined
            }
          />
          {!o ? (
            <ListSkeleton />
          ) : o.failures.length === 0 ? (
            <p className="px-4 py-8 text-muted">
              Every enabled device backed up successfully on its last attempt.
            </p>
          ) : (
            <ul className="divide-y divide-line">
              {o.failures.map((f) => (
                <li key={f.hostname}>
                  <Link
                    to={deviceUrl(f.hostname)}
                    className="block px-4 py-2.5 transition-colors hover:bg-surface-2/60"
                  >
                    <div className="flex items-center justify-between gap-3">
                      <Mono className="truncate text-fg">{f.hostname}</Mono>
                      <span className="shrink-0 text-[12px] text-muted">
                        {f.consecutive_failures > 1 &&
                          `${f.consecutive_failures} attempts, `}
                        {ago(f.last_attempt_at)}
                      </span>
                    </div>
                    <p className="mt-0.5 truncate font-mono text-[12px] text-bad">
                      {f.last_error}
                    </p>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      {o && o.groups.length > 1 && (
        <Panel className="mt-5 overflow-hidden">
          <PanelHeader title="Device groups" />
          <div className="-mr-px -mb-px grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4">
            {o.groups.map((g) => (
              <Link
                key={g.name}
                to={`/devices?group=${encodeURIComponent(g.name)}`}
                className="flex items-center justify-between gap-3 border-r border-b border-line px-4 py-2.5 transition-colors hover:bg-surface-2/60"
              >
                <span className="truncate">{g.name}</span>
                <span className="flex shrink-0 items-center gap-2 text-[12px] text-muted tabular">
                  {g.failed > 0 && (
                    <Badge tone="bad">{num(g.failed)} failing</Badge>
                  )}
                  {num(g.devices)} device{g.devices === 1 ? "" : "s"}
                </span>
              </Link>
            ))}
          </div>
        </Panel>
      )}
    </>
  );
}
