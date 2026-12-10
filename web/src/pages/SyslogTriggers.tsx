import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { api, call } from "../api/client";
import { Button, ErrorNote, Field, Input, Mono, PageHeader, Panel, PanelHeader, Skeleton, Textarea } from "../components/ui";
import { useCan } from "../lib/auth";

/** Which syslog messages make a worker back up the device that sent them. */
export function SyslogTriggers() {
  const write = useCan()("settings:write");
  const qc = useQueryClient();
  const saved = useQuery({ queryKey: ["syslog-triggers"], queryFn: () => call(api.GET("/settings/syslog")) });
  const [patterns, setPatterns] = useState("");
  const [delay, setDelay] = useState("");
  const [gap, setGap] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (!saved.data) return;
    setPatterns(saved.data.patterns.join("\n"));
    setDelay(String(saved.data.delay_secs));
    setGap(String(saved.data.min_gap_secs));
  }, [saved.data]);

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await call(
        api.PUT("/settings/syslog", {
          body: {
            patterns: patterns
              .split("\n")
              .map((p) => p.trim())
              .filter(Boolean),
            delay_secs: Number(delay),
            min_gap_secs: Number(gap),
          },
        }),
      );
      toast.success("Saved. Workers use it within a minute.");
      qc.invalidateQueries({ queryKey: ["syslog-triggers"] });
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeader
        title="Syslog triggers"
        description="Back a device up soon after it reports a configuration change, instead of waiting for its next scheduled backup."
      />
      <Panel className="mb-4">
        <div className="flex flex-col gap-2 p-4 text-[13px] text-muted">
          <p>
            Start a worker with <Mono>CONFVAULT_SYSLOG_LISTEN=0.0.0.0:514</Mono> (UDP) and send the devices' syslog to it, or copy it there from your syslog
            server. A message is matched to the device whose address it came from, or else to the device named in the message.
          </p>
          <p>Syslog over UDP is easy to fake, so a device gets at most one triggered backup per minimum gap.</p>
        </div>
      </Panel>
      <Panel>
        <PanelHeader title="Messages that mean the configuration changed" />
        {!saved.data ? (
          <div className="p-4">
            <Skeleton className="h-40" />
          </div>
        ) : (
          <form onSubmit={save} className="flex flex-col gap-4 p-4">
            <Field label="Patterns" help="One regular expression per line. A message matching any of them triggers a backup.">
              {(id) => <Textarea id={id} className="min-h-40 font-mono text-[12.5px]" disabled={!write} value={patterns} onChange={(e) => setPatterns(e.target.value)} />}
            </Field>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Wait after a message (seconds)" help="A burst of changes then gives one backup.">
                {(id) => <Input id={id} inputMode="numeric" disabled={!write} value={delay} onChange={(e) => setDelay(e.target.value)} />}
              </Field>
              <Field label="Minimum gap per device (seconds)" help="Since its last backup attempt.">
                {(id) => <Input id={id} inputMode="numeric" disabled={!write} value={gap} onChange={(e) => setGap(e.target.value)} />}
              </Field>
            </div>
            {error != null && <ErrorNote error={error} />}
            {write && (
              <div>
                <Button variant="primary" type="submit" loading={busy}>
                  Save
                </Button>
              </div>
            )}
          </form>
        )}
      </Panel>
    </>
  );
}
