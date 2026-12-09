import { Key, ShieldCheck, ShieldWarning, WarningCircle } from "@phosphor-icons/react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { toast } from "sonner";
import { api, call } from "../api/client";
import { Badge, Button, Confirm, ErrorNote, Facts, PageHeader, Panel, PanelHeader, Skeleton, Switch } from "../components/ui";
import { useCan } from "../lib/auth";
import { ago, datetime, duration, num } from "../lib/format";

const plural = (n: number, one: string, many = `${one}s`) => `${num(n)} ${n === 1 ? one : many}`;

export function Secrets() {
  const can = useCan();
  const write = can("settings:write");
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["secrets"],
    queryFn: () => call(api.GET("/settings/secrets")),
    // Follow a clean-up while it runs.
    refetchInterval: (query) => (query.state.data?.last_scrub?.running ? 2000 : false),
  });
  const [confirm, setConfirm] = useState<"keep" | "scrub" | null>(null);
  const [check, setCheck] = useState<{ versions: number; devices: number } | null>(null);
  const [checking, setChecking] = useState(false);

  const setMask = async (mask: boolean) => {
    const r = await call(api.PUT("/settings/secrets", { body: { mask } }));
    qc.setQueryData(["secrets"], r);
    setCheck(null);
    toast.success(mask ? "Passwords and keys will be hidden from the next backup on" : "Backups will now keep passwords and keys");
  };
  const dryRun = async () => {
    setChecking(true);
    try {
      const r = await call(api.POST("/settings/secrets/scrub", { params: { query: { dry_run: true } } }));
      setCheck({ versions: r.versions_changed, devices: r.devices_changed });
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setChecking(false);
    }
  };
  const scrub = async () => {
    const started = await call(api.POST("/settings/secrets/scrub", { params: { query: {} } }));
    toast.success("Cleaning stored history in the background");
    setCheck(null);
    // Show the run at once; polling follows it until it finishes.
    qc.setQueryData(["secrets"], (old: typeof q.data) => (old ? { ...old, last_scrub: started } : old));
    setTimeout(() => qc.invalidateQueries({ queryKey: ["secrets"] }), 2000);
  };

  if (q.error) return <ErrorNote error={q.error} />;
  const d = q.data;
  const mask = d?.policy.mask ?? true;
  const last = d?.last_scrub;

  return (
    <>
      <PageHeader
        title="Passwords in backups"
        description="Whether backups hide passwords, keys and SNMP communities before they are stored, and cleaning secrets out of history saved before a rule existed."
      />
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_320px]">
        <div className="flex min-w-0 flex-col gap-4">
          <Panel>
            <PanelHeader title="Hide passwords and keys" />
            <div className="flex flex-col gap-3 p-4">
              {!d ? (
                <Skeleton className="h-12" />
              ) : (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    {write ? (
                      <Switch
                        checked={mask}
                        label={mask ? "Hidden in every backup" : "Kept in clear text"}
                        onChange={(on) => (on ? setMask(true).catch((e) => toast.error(String(e))) : setConfirm("keep"))}
                      />
                    ) : (
                      <Badge tone={mask ? "ok" : "warn"}>{mask ? "Hidden in every backup" : "Kept in clear text"}</Badge>
                    )}
                    {mask ? (
                      <span className="flex items-center gap-1.5 text-[12.5px] text-muted">
                        <ShieldCheck size={15} className="text-ok" /> Recommended
                      </span>
                    ) : (
                      <span className="flex items-center gap-1.5 text-[12.5px] text-warn">
                        <ShieldWarning size={15} /> Backups hold secrets
                      </span>
                    )}
                  </div>
                  <p className="text-muted">
                    {mask
                      ? "Each driver's rules replace secrets with <removed>, and a safety net catches values after words like password, secret and pre-shared-key on any device. Backups can be shared and diffed without exposing credentials, but they can't restore those secrets."
                      : "Backups keep every password and key exactly as the device shows it, so a stored configuration can be restored as it was. Anyone who can read configurations, the database or the Git export can read these secrets."}
                  </p>
                </>
              )}
            </div>
          </Panel>

          {mask && (
            <Panel>
              <PanelHeader title="Possible unmasked secrets" />
              <div className="flex items-start gap-3 p-4">
                {!d ? (
                  <Skeleton className="h-10 w-full" />
                ) : d.devices_with_warnings > 0 ? (
                  <>
                    <WarningCircle size={18} className="mt-0.5 shrink-0 text-warn" />
                    <div className="flex flex-col gap-1">
                      <p>
                        <Link to="/devices?status=secrets" className="font-medium text-accent hover:underline">
                          {plural(d.devices_with_warnings, "device")}
                        </Link>{" "}
                        {d.devices_with_warnings === 1 ? "has" : "have"} lines in the latest backup that still look like a secret: a
                        password hash, a type 7 string, a private key or an SNMP community.
                      </p>
                      <p className="text-muted">
                        Each device page shows the line numbers. Fix the driver's secret rules (or tell us which syntax was missed), then
                        clean the history below.
                      </p>
                    </div>
                  </>
                ) : (
                  <>
                    <ShieldCheck size={18} className="mt-0.5 shrink-0 text-ok" />
                    <p className="text-muted">
                      No backup has lines that look like an unmasked secret. Every backup is checked as it is stored; a notification channel
                      can alert on new ones.
                    </p>
                  </>
                )}
              </div>
            </Panel>
          )}

          {mask && write && (
            <Panel>
              <PanelHeader title="Clean stored history" />
              <div className="flex flex-col gap-3 p-4">
                <p className="text-muted">
                  Applies today's secret rules to every version already stored, for example after a driver learned a new rule. Versions keep
                  their numbers and dates; only the hidden values change. The old copies are deleted, so this can't be undone.
                </p>
                <div className="flex flex-wrap items-center gap-3">
                  <Button onClick={dryRun} loading={checking} disabled={!!last?.running}>
                    Check history
                  </Button>
                  <Button variant="primary" onClick={() => setConfirm("scrub")} disabled={!!last?.running}>
                    Clean history
                  </Button>
                  <p className="text-[12.5px] text-muted" aria-live="polite">
                    {last?.running
                      ? "Cleaning now…"
                      : check &&
                        (check.versions > 0
                          ? `${plural(check.versions, "version")} on ${plural(check.devices, "device")} would change.`
                          : "Nothing to clean: stored history already matches the current rules.")}
                  </p>
                </div>
              </div>
            </Panel>
          )}
        </div>

        <Panel className="self-start">
          <PanelHeader title="Last history clean-up" />
          <div className="p-4">
            {!d ? (
              <Skeleton className="h-24" />
            ) : last ? (
              <>
                <Facts
                  columns={2}
                  items={[
                    [
                      last.running ? "Started" : "Finished",
                      <span title={datetime((last.running ? last.started_at : last.finished_at) ?? undefined)}>
                        {ago((last.running ? last.started_at : last.finished_at) ?? undefined)}
                      </span>,
                    ],
                    ["Took", last.running ? "running" : duration(last.took_ms)],
                    ["Versions checked", <span className="tabular">{num(last.versions_checked)}</span>],
                    ["Versions cleaned", <span className="tabular">{num(last.versions_changed)}</span>],
                    ["Devices", <span className="tabular">{num(last.devices_changed)}</span>],
                    ["Old copies deleted", <span className="tabular">{num(last.blobs_freed)}</span>],
                  ]}
                />
                {last.error && <ErrorNote error={new Error(last.error)} className="mt-3" />}
              </>
            ) : (
              <div className="flex items-start gap-3 text-muted">
                <Key size={18} className="mt-0.5 shrink-0 text-faint" />
                <p>History has not been cleaned yet.</p>
              </div>
            )}
          </div>
        </Panel>
      </div>

      <Confirm
        open={confirm === "keep"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title="Keep passwords and keys in backups?"
        confirmLabel="Keep secrets in backups"
        onConfirm={() => setMask(false)}
      >
        <p>From the next backup on, every password, key and SNMP community is stored in clear text.</p>
        <ul className="mt-2 list-disc pl-5 text-muted">
          <li>Anyone with permission to read configurations can see them, and so can anyone with the database or the Git export.</li>
          <li>Every device shows one changed version as the secrets appear.</li>
          <li>The change is recorded in the audit log.</li>
        </ul>
      </Confirm>
      <Confirm
        open={confirm === "scrub"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title="Clean stored history?"
        confirmLabel="Clean history"
        onConfirm={scrub}
      >
        <p>
          Every stored version is rewritten with today's secret rules
          {check ? `: ${plural(check.versions, "version")} on ${plural(check.devices, "device")} will change` : ""}. The old copies are
          deleted and can't be recovered. A Git export keeps its own history; rebuild it to clean that too.
        </p>
      </Confirm>
    </>
  );
}
