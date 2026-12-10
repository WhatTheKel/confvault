import { Plus, SquaresFour } from "@phosphor-icons/react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Link } from "react-router";
import { toast } from "sonner";
import { api, call, type Schemas } from "../api/client";
import { Forbidden } from "../components/Layout";
import { Badge, Button, Dialog, EmptyState, ErrorNote, Field, Input, Mono, PageHeader, Panel, Select, Skeleton, Switch, Table, Td, Th, cx } from "../components/ui";
import { useCan } from "../lib/auth";
import { num } from "../lib/format";

type Group = Schemas["DeviceGroup"];

export function Groups() {
  const can = useCan();
  const list = useQuery({
    queryKey: ["groups"],
    queryFn: () => call(api.GET("/groups")),
    enabled: can("devices:read"),
    refetchInterval: 5000,
  });
  const [editing, setEditing] = useState<Group | "new" | null>(null);
  if (!can("devices:read")) return <Forbidden />;
  const write = can("settings:write");

  return (
    <>
      <PageHeader
        title="Device groups"
        description="Groups come from the devices' group field. A concurrency limit caps how many devices of one group are backed up at the same time across all workers, to spare slow WAN links and small TACACS+ or RADIUS servers. A jump host sends the group's backups through an SSH bastion."
        actions={
          write && (
            <Button icon={<Plus size={14} />} onClick={() => setEditing("new")}>
              Set up another group
            </Button>
          )
        }
      />
      <Panel>
        {list.error ? (
          <ErrorNote error={list.error} className="m-4" />
        ) : list.data?.length === 0 ? (
          <EmptyState icon={<SquaresFour size={20} />} title="No device groups yet">
            Devices without a group are in the group named default. Set a device's group when adding it, in a CSV import, or through an
            inventory source.
          </EmptyState>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Group</Th>
                <Th className="text-right">Devices</Th>
                <Th className="text-right">Waiting</Th>
                <Th>Running now</Th>
                <Th>Concurrency limit</Th>
                <Th>Jump host</Th>
                <Th className="w-0" />
              </tr>
            </thead>
            <tbody>
              {(list.data ?? Array.from({ length: 4 }, () => null)).map((g, i) => (
                <tr key={g?.name ?? i}>
                  <Td>
                    {g ? (
                      <Link to={`/devices?group=${encodeURIComponent(g.name)}`} className="font-medium hover:text-accent hover:underline">
                        {g.name}
                      </Link>
                    ) : (
                      <Skeleton className="h-4 w-32" />
                    )}
                  </Td>
                  <Td className="text-right tabular">{g ? num(g.devices) : <Skeleton className="ml-auto h-4 w-10" />}</Td>
                  <Td className={cx("text-right tabular", g && g.waiting === 0 && "text-faint")}>
                    {g ? num(g.waiting) : <Skeleton className="ml-auto h-4 w-10" />}
                  </Td>
                  <Td>{g ? <Running g={g} /> : <Skeleton className="h-4 w-28" />}</Td>
                  <Td>
                    {g ? (
                      g.max_concurrent != null ? (
                        <span className="flex items-center gap-2">
                          <span className="tabular">{num(g.max_concurrent)} at a time</span>
                          {g.running >= g.max_concurrent && g.waiting > 0 && <Badge tone="warn">At limit</Badge>}
                        </span>
                      ) : (
                        <span className="text-muted">No limit</span>
                      )
                    ) : (
                      <Skeleton className="h-4 w-20" />
                    )}
                  </Td>
                  <Td>
                    {!g ? (
                      <Skeleton className="h-4 w-20" />
                    ) : g.jump_host ? (
                      <Mono className="text-muted">{g.jump_host}</Mono>
                    ) : (
                      <span className="text-muted">Direct</span>
                    )}
                  </Td>
                  <Td>
                    {g && write && (
                      <Button size="sm" onClick={() => setEditing(g)}>
                        Change
                      </Button>
                    )}
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Panel>
      <GroupForm group={editing} onClose={() => setEditing(null)} />
    </>
  );
}

/** Running count, with a bar against the limit when there is one. */
function Running({ g }: { g: Group }) {
  if (g.max_concurrent == null) {
    return <span className={cx("tabular", g.running === 0 && "text-faint")}>{num(g.running)}</span>;
  }
  const pct = Math.min(100, (g.running / g.max_concurrent) * 100);
  return (
    <span className="flex items-center gap-2.5">
      <span className="w-14 tabular">
        {num(g.running)} <span className="text-faint">/ {num(g.max_concurrent)}</span>
      </span>
      <span className="relative h-1.5 w-20 overflow-hidden rounded-full bg-surface-2" aria-hidden>
        <span className={cx("absolute inset-y-0 left-0 rounded-full", pct >= 100 ? "bg-warn" : "bg-accent")} style={{ width: `${pct}%` }} />
      </span>
    </span>
  );
}

function GroupForm({ group, onClose }: { group: Group | "new" | null; onClose: () => void }) {
  const qc = useQueryClient();
  const can = useCan();
  const jumps = useQuery({
    queryKey: ["jump-hosts"],
    queryFn: () => call(api.GET("/jump-hosts")),
    enabled: !!group && can("credentials:read"),
  });
  const [name, setName] = useState("");
  const [limited, setLimited] = useState(true);
  const [max, setMax] = useState("");
  const [jump, setJump] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (!group) return;
    setName(group === "new" ? "" : group.name);
    setLimited(group !== "new" && group.max_concurrent != null);
    setMax(group !== "new" && group.max_concurrent != null ? String(group.max_concurrent) : "10");
    setJump(group !== "new" ? (group.jump_host ?? "") : "");
    setError(null);
  }, [group]);
  const isNew = group === "new";
  const n = Number(max);
  const valid = name.trim() !== "" && (!limited || (/^\d+$/.test(max.trim()) && n >= 1 && n <= 100000));

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      await call(
        api.PUT("/groups/{name}", {
          params: { path: { name: name.trim() } },
          body: { max_concurrent: limited ? n : null, jump_host: jump || null },
        }),
      );
      toast.success(`${name.trim()} saved`);
      qc.invalidateQueries({ queryKey: ["groups"] });
      onClose();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={!!group}
      onOpenChange={(o) => !o && onClose()}
      title={isNew ? "Set up a device group" : `Settings for ${name}`}
      description="Applies to the next devices workers pick up. Backups already running finish normally."
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" loading={busy} disabled={!valid} onClick={submit}>
            Save
          </Button>
        </>
      }
    >
      <form
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault();
          if (valid) submit();
        }}
      >
        {isNew && (
          <Field label="Group" help="The name exactly as on the devices. It can have no devices yet.">
            {(id) => <Input id={id} value={name} onChange={(e) => setName(e.target.value)} autoFocus placeholder="branch-emea" />}
          </Field>
        )}
        <Switch checked={limited} onChange={setLimited} label="Limit concurrent backups" />
        {limited && (
          <Field label="At most this many at a time" help="Across all workers. Devices over the limit wait their turn and run as others finish.">
            {(id) => <Input id={id} inputMode="numeric" className="w-28! text-right tabular" value={max} onChange={(e) => setMax(e.target.value)} />}
          </Field>
        )}
        <Field label="Jump host" help="Devices of this group are reached through it, unless a device names its own.">
          {(id) =>
            jumps.data ? (
              <Select id={id} value={jump} onChange={(e) => setJump(e.target.value)}>
                <option value="">None (connect directly)</option>
                {jumps.data.map((j) => (
                  <option key={j.name} value={j.name}>
                    {j.name} ({j.host})
                  </option>
                ))}
              </Select>
            ) : (
              <Input id={id} className="font-mono" value={jump} onChange={(e) => setJump(e.target.value)} placeholder="None" />
            )
          }
        </Field>
        {error != null && <ErrorNote error={error} />}
        <button type="submit" hidden />
      </form>
    </Dialog>
  );
}
