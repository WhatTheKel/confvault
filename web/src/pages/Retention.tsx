import { ClockCounterClockwise } from "@phosphor-icons/react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { toast } from "sonner";
import { api, call, type Schemas } from "../api/client";
import { Button, Confirm, ErrorNote, Facts, Input, PageHeader, Panel, PanelHeader, Skeleton, Switch, cx } from "../components/ui";
import { useCan } from "../lib/auth";
import { ago, datetime, duration, num } from "../lib/format";

type Policy = Schemas["RetentionPolicy"];
type Draft = Record<keyof Policy, { on: boolean; value: string }>;

const DEFAULTS: Record<keyof Policy, string> = {
  max_age_days: "365",
  min_versions: "10",
  max_versions: "500",
  retired_device_days: "90",
};
const KEYS = Object.keys(DEFAULTS) as (keyof Policy)[];

function toDraft(p: Policy): Draft {
  return Object.fromEntries(
    KEYS.map((k) => [k, { on: p[k] != null, value: p[k] != null ? String(p[k]) : DEFAULTS[k] }]),
  ) as Draft;
}

/** The policy a draft describes, or an error to show. */
function toPolicy(d: Draft): { policy?: Policy; error?: string } {
  const policy: Policy = {};
  for (const k of KEYS) {
    if (!d[k].on || (k === "min_versions" && !d.max_age_days.on)) continue;
    const n = Number(d[k].value);
    if (!/^\d+$/.test(d[k].value.trim()) || n < 1) return { error: "Every limit that is on needs a whole number of at least 1." };
    policy[k] = n;
  }
  if (policy.min_versions != null && policy.max_versions != null && policy.min_versions > policy.max_versions) {
    return { error: "The versions always kept can't be more than the most kept." };
  }
  return { policy };
}

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

export function Retention() {
  const can = useCan();
  const write = can("settings:write");
  const qc = useQueryClient();
  const saved = useQuery({ queryKey: ["retention"], queryFn: () => call(api.GET("/settings/retention")) });
  const [draft, setDraft] = useState<Draft | null>(null);
  useEffect(() => {
    if (saved.data && !draft) setDraft(toDraft(saved.data.policy));
  }, [saved.data, draft]);

  const { policy, error } = useMemo(() => (draft ? toPolicy(draft) : {}), [draft]);
  const key = policy ? JSON.stringify(policy) : null;
  const dirty = !!saved.data && key != null && key !== JSON.stringify(toPolicy(toDraft(saved.data.policy)).policy);
  const previewKey = useDebounced(key, 350);
  const preview = useQuery({
    queryKey: ["retention-preview", previewKey],
    queryFn: () => call(api.POST("/settings/retention/preview", { body: JSON.parse(previewKey!) as Policy })),
    enabled: write && previewKey != null,
    staleTime: 30_000,
  });
  const [confirm, setConfirm] = useState<"save" | "run" | null>(null);

  const set = (k: keyof Policy, patch: Partial<Draft[keyof Policy]>) =>
    setDraft((d) => (d ? { ...d, [k]: { ...d[k], ...patch } } : d));

  const save = async () => {
    const r = await call(api.PUT("/settings/retention", { body: policy! }));
    qc.setQueryData(["retention"], r);
    setDraft(toDraft(r.policy));
    toast.success("Retention policy saved");
  };
  const run = async () => {
    const r = await call(api.POST("/settings/retention/run"));
    toast.success(
      `Pruned ${num(r.versions)} version${r.versions === 1 ? "" : "s"}${r.devices ? ` and ${num(r.devices)} retired device${r.devices === 1 ? "" : "s"}` : ""}`,
    );
    qc.invalidateQueries({ queryKey: ["retention"] });
    qc.invalidateQueries({ queryKey: ["retention-preview"] });
  };

  if (saved.error) return <ErrorNote error={saved.error} />;
  const p = preview.data;
  const removes = p && p.versions + p.devices > 0;
  const fresh = previewKey === key;

  return (
    <>
      <PageHeader
        title="Retention"
        description="How much configuration history to keep. Workers apply the saved policy about once an hour. The newest version of every device is always kept, whatever the limits."
      />
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_320px]">
        <div className="flex min-w-0 flex-col gap-4">
          <Panel>
            <PanelHeader title="Config versions" />
            {!draft ? (
              <div className="flex flex-col gap-3 p-4">
                <Skeleton className="h-6 w-2/3" />
                <Skeleton className="h-6 w-1/2" />
                <Skeleton className="h-6 w-3/5" />
              </div>
            ) : (
              <div className="divide-y divide-line">
                <Rule
                  on={draft.max_age_days.on}
                  onToggle={(on) => set("max_age_days", { on })}
                  label="Remove old versions"
                  disabled={!write}
                  help="Changes older than this are removed."
                >
                  Older than <Num draft={draft} k="max_age_days" set={set} disabled={!write} /> days
                </Rule>
                <Rule
                  on={draft.max_age_days.on && draft.min_versions.on}
                  onToggle={(on) => set("min_versions", { on })}
                  label="Always keep recent ones"
                  disabled={!write || !draft.max_age_days.on}
                  help={
                    draft.max_age_days.on
                      ? "A device that rarely changes keeps this many versions, however old."
                      : "Applies together with removing old versions."
                  }
                  nested
                >
                  Keep the newest <Num draft={draft} k="min_versions" set={set} disabled={!write} /> per device
                </Rule>
                <Rule
                  on={draft.max_versions.on}
                  onToggle={(on) => set("max_versions", { on })}
                  label="Limit versions per device"
                  disabled={!write}
                  help="Caps devices whose configuration changes often, such as ones with counters or timestamps a driver doesn't strip."
                >
                  At most <Num draft={draft} k="max_versions" set={set} disabled={!write} /> per device
                </Rule>
              </div>
            )}
          </Panel>

          <Panel>
            <PanelHeader title="Retired devices" />
            {draft && (
              <Rule
                on={draft.retired_device_days.on}
                onToggle={(on) => set("retired_device_days", { on })}
                label="Delete retired devices"
                disabled={!write}
                help="Devices an inventory source no longer lists are retired, not deleted, so their history stays readable. This deletes them, with their history, once they have been retired this long. Devices that come back before then keep everything."
              >
                After <Num draft={draft} k="retired_device_days" set={set} disabled={!write} /> days
              </Rule>
            )}
          </Panel>

          {write && draft && (
            <div className="flex flex-wrap items-center gap-3">
              <Button
                variant="primary"
                disabled={!dirty || !policy || !fresh || preview.isFetching || preview.isError}
                onClick={() => (removes ? setConfirm("save") : save().catch((e) => toast.error(e instanceof Error ? e.message : String(e))))}
              >
                Save policy
              </Button>
              <Button variant="ghost" disabled={!dirty} onClick={() => setDraft(toDraft(saved.data!.policy))}>
                Discard changes
              </Button>
              <p className={cx("text-[12.5px]", error ? "text-bad" : "text-muted")} aria-live="polite">
                {error ??
                  (preview.error ? null : !p || !fresh ? (
                    <span className="text-faint">Checking what this would remove…</span>
                  ) : removes ? (
                    <>
                      {dirty ? "With these limits" : "Now"}, a prune would remove{" "}
                      <strong className="font-semibold text-fg tabular">{num(p.versions)}</strong> version{p.versions === 1 ? "" : "s"}
                      {p.devices > 0 && (
                        <>
                          {" "}
                          and <strong className="font-semibold text-fg tabular">{num(p.devices)}</strong> retired device{p.devices === 1 ? "" : "s"}
                        </>
                      )}
                      .
                    </>
                  ) : (
                    "Nothing would be removed right now."
                  ))}
              </p>
              {preview.error != null && <ErrorNote error={preview.error} className="w-full" />}
            </div>
          )}
        </div>

        <Panel className="self-start">
          <PanelHeader
            title="Last prune"
            actions={
              write && (
                <Button size="sm" disabled={dirty} title={dirty ? "Save or discard your changes first" : undefined} onClick={() => setConfirm("run")}>
                  Prune now
                </Button>
              )
            }
          />
          <div className="p-4">
            {!saved.data ? (
              <Skeleton className="h-24" />
            ) : saved.data.last_run ? (
              <Facts
                columns={2}
                items={[
                  ["Finished", <span title={datetime(saved.data.last_run.finished_at)}>{ago(saved.data.last_run.finished_at)}</span>],
                  ["Took", duration(saved.data.last_run.took_ms)],
                  ["Versions removed", <span className="tabular">{num(saved.data.last_run.versions)}</span>],
                  ["Retired devices deleted", <span className="tabular">{num(saved.data.last_run.devices)}</span>],
                  ["Stored configs freed", <span className="tabular">{num(saved.data.last_run.blobs)}</span>],
                  ["Next prune from", datetime(saved.data.next_run_after)],
                ]}
              />
            ) : (
              <div className="flex items-start gap-3 text-muted">
                <ClockCounterClockwise size={18} className="mt-0.5 shrink-0 text-faint" />
                <p>No prune has run yet. A worker runs the first one a few minutes after it starts.</p>
              </div>
            )}
          </div>
        </Panel>
      </div>

      <Confirm
        open={confirm === "save"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title="Save this retention policy?"
        confirmLabel="Save policy"
        onConfirm={save}
      >
        <p>
          Within the hour, a worker will permanently remove {num(p?.versions ?? 0)} version{p?.versions === 1 ? "" : "s"}
          {p && p.devices > 0 && ` and ${num(p.devices)} retired device${p.devices === 1 ? "" : "s"} with their history`}. This can't be
          undone.
        </p>
      </Confirm>
      <Confirm open={confirm === "run"} onOpenChange={(o) => !o && setConfirm(null)} title="Prune now?" confirmLabel="Prune now" onConfirm={run}>
        <p>
          Applies the saved policy immediately
          {p && !dirty && fresh && removes
            ? `, permanently removing ${num(p.versions)} version${p.versions === 1 ? "" : "s"}${p.devices > 0 ? ` and ${num(p.devices)} retired device${p.devices === 1 ? "" : "s"}` : ""}`
            : ""}
          . This can't be undone.
        </p>
      </Confirm>
    </>
  );
}

function Rule({
  on,
  onToggle,
  label,
  help,
  disabled,
  nested,
  children,
}: {
  on: boolean;
  onToggle: (on: boolean) => void;
  label: string;
  help: ReactNode;
  disabled?: boolean;
  nested?: boolean;
  children: ReactNode;
}) {
  return (
    <div className={cx("grid gap-x-6 gap-y-2 px-4 py-3.5 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-center", nested && "sm:pl-12")}>
      <div className={cx("min-w-0", disabled && !on && "opacity-60")}>
        <fieldset disabled={disabled}>
          <Switch checked={on} onChange={onToggle} label={label} />
        </fieldset>
        <p className="mt-1 max-w-[62ch] pl-[42px] text-[12px] leading-4 text-muted">{help}</p>
      </div>
      <div className={cx("flex items-center gap-2 pl-[42px] text-[13px] whitespace-nowrap text-muted sm:pl-0", !on && "invisible max-sm:hidden")}>{children}</div>
    </div>
  );
}

function Num({
  draft,
  k,
  set,
  disabled,
}: {
  draft: Draft;
  k: keyof Policy;
  set: (k: keyof Policy, patch: { value: string }) => void;
  disabled?: boolean;
}) {
  return (
    <Input
      aria-label={k.replace(/_/g, " ")}
      inputMode="numeric"
      className="w-20! text-right tabular"
      value={draft[k].value}
      disabled={disabled}
      onChange={(e) => set(k, { value: e.target.value })}
    />
  );
}
