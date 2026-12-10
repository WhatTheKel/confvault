import { CalendarBlank, Check, CheckCircle, Plus, Trash } from "@phosphor-icons/react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { toast } from "sonner";
import { api, call, errorMessage, type Schemas } from "../api/client";
import { Badge, Button, Confirm, Dialog, EmptyState, ErrorNote, Field, IconButton, Input, Mono, PageHeader, Panel, PanelHeader, Segmented, Skeleton, Table, Td, Th } from "../components/ui";
import { useCan, useMe } from "../lib/auth";
import { ago, datetime, deviceUrl, num } from "../lib/format";

type Change = Schemas["ConfigChange"];
type Window = Schemas["ChangeWindow"];

const key = (c: Change) => `${c.hostname}#${c.seq}`;

/** Configuration changes to review, and change windows for expected ones. */
export function Changes() {
  const can = useCan();
  const qc = useQueryClient();
  const [show, setShow] = useState<"open" | "all">("open");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [confirmAll, setConfirmAll] = useState(false);
  const list = useQuery({
    queryKey: ["changes", show],
    queryFn: () => call(api.GET("/changes", { params: { query: { reviewed: show === "open" ? false : undefined, limit: 200 } } })),
  });
  const changes = list.data?.changes ?? [];
  const reviewable = changes.filter((c) => !c.reviewed_at && can("changes:review", c.device_group));
  const refresh = () => {
    setSelected(new Set());
    qc.invalidateQueries({ queryKey: ["changes"] });
    qc.invalidateQueries({ queryKey: ["overview"] });
    qc.invalidateQueries({ queryKey: ["versions"] });
  };

  const review = async (body: Schemas["ReviewRequest"]) => {
    setBusy(true);
    try {
      const r = await call(api.POST("/changes/review", { body: { ...body, note: note.trim() || undefined } }));
      toast.success(r.reviewed === 1 ? "1 change marked reviewed" : `${num(r.reviewed)} changes marked reviewed`);
      setNote("");
      refresh();
    } finally {
      setBusy(false);
    }
  };
  const toggle = (k: string, on: boolean) =>
    setSelected((s) => {
      const n = new Set(s);
      if (on) n.add(k);
      else n.delete(k);
      return n;
    });

  return (
    <>
      <PageHeader
        title="Configuration changes"
        description="Mark changes reviewed once you know who made them and why. Changes made in a change window are marked reviewed for you and send no change notification."
      />
      <Panel className="mb-5">
        <PanelHeader
          title={list.data ? `${num(list.data.unreviewed)} to review` : "Changes"}
          actions={
            <Segmented
              value={show}
              onChange={(v) => {
                setShow(v);
                setSelected(new Set());
              }}
              options={[
                { value: "open", label: "To review" },
                { value: "all", label: "All" },
              ]}
            />
          }
        />
        {reviewable.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-2.5">
            <Input className="w-72" placeholder="Note, e.g. a ticket (optional)" maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} />
            <Button
              variant="primary"
              size="sm"
              disabled={selected.size === 0}
              loading={busy}
              onClick={() =>
                review({ changes: [...selected].map((k) => ({ hostname: k.slice(0, k.lastIndexOf("#")), seq: Number(k.slice(k.lastIndexOf("#") + 1)) })) }).catch((e) =>
                  toast.error(errorMessage(e)),
                )
              }
            >
              <Check size={14} /> Mark {selected.size || ""} reviewed
            </Button>
            <Button size="sm" onClick={() => setConfirmAll(true)}>
              Mark all reviewed
            </Button>
          </div>
        )}
        {list.error ? (
          <div className="p-4">
            <ErrorNote error={list.error} />
          </div>
        ) : !list.data ? (
          <div className="p-4">
            <Skeleton className="h-40" />
          </div>
        ) : changes.length === 0 ? (
          <EmptyState icon={<CheckCircle size={22} />} title={show === "open" ? "Nothing to review" : "No changes yet"}>
            {show === "open" ? "Every configuration change has been reviewed." : "Each backup that differs from the one before shows up here."}
          </EmptyState>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th className="w-8">
                  <input
                    type="checkbox"
                    aria-label="Select all"
                    className="size-3.5 accent-[var(--accent)]"
                    disabled={reviewable.length === 0}
                    checked={reviewable.length > 0 && reviewable.every((c) => selected.has(key(c)))}
                    onChange={(e) => setSelected(e.target.checked ? new Set(reviewable.map(key)) : new Set())}
                  />
                </Th>
                <Th>Device</Th>
                <Th>Lines</Th>
                <Th>Saved</Th>
                <Th>Review</Th>
              </tr>
            </thead>
            <tbody>
              {changes.map((c) => {
                const k = key(c);
                const canPick = !c.reviewed_at && can("changes:review", c.device_group);
                return (
                  <tr key={k} className="hover:bg-surface-2/40">
                    <Td>
                      {canPick && (
                        <input
                          type="checkbox"
                          aria-label={`Select ${c.hostname} version ${c.seq}`}
                          className="size-3.5 accent-[var(--accent)]"
                          checked={selected.has(k)}
                          onChange={(e) => toggle(k, e.target.checked)}
                        />
                      )}
                    </Td>
                    <Td>
                      <Link to={deviceUrl(c.hostname, `?v=${c.seq}&view=changes`)} className="hover:underline">
                        <Mono className="text-fg">{c.hostname}</Mono>
                      </Link>
                      <span className="block text-[12px] text-muted">
                        {c.device_group}, version {c.seq}
                      </span>
                    </Td>
                    <Td className="font-mono text-[12px] tabular whitespace-nowrap">
                      <span className="text-ok">+{c.lines_added}</span> <span className="text-bad">-{c.lines_removed}</span>
                    </Td>
                    <Td className="whitespace-nowrap text-muted">
                      <span title={datetime(c.created_at)}>{ago(c.created_at)}</span>
                    </Td>
                    <Td className="max-w-[40ch] text-[12.5px]">
                      {c.reviewed_at ? (
                        <span className="text-muted" title={datetime(c.reviewed_at)}>
                          {c.reviewed_by ?? "Reviewed"}
                          {c.review_note ? `: ${c.review_note}` : ""}
                        </span>
                      ) : (
                        <Badge tone="warn">To review</Badge>
                      )}
                    </Td>
                  </tr>
                );
              })}
            </tbody>
          </Table>
        )}
        {list.data?.more && <p className="px-4 py-2.5 text-[12px] text-muted">Showing the newest 200.</p>}
      </Panel>
      <Confirm
        open={confirmAll}
        onOpenChange={setConfirmAll}
        title="Mark every change reviewed?"
        confirmLabel="Mark all reviewed"
        danger={false}
        onConfirm={() => review({ all: true })}
      >
        <p>
          Every change still to review in the device groups you can review is marked reviewed{note.trim() ? <> with the note "{note.trim()}"</> : null}, including any not shown here.
        </p>
      </Confirm>
      <Windows />
    </>
  );
}

function windowState(w: Window): { label: string; tone: "accent" | "neutral" | "ok" } {
  const now = Date.now();
  if (Date.parse(w.ends_at) <= now) return { label: "Ended", tone: "neutral" };
  if (Date.parse(w.starts_at) > now) return { label: "Planned", tone: "accent" };
  return { label: "Open", tone: "ok" };
}

const list = (v?: string[] | null) => (v && v.length ? v.join(", ") : null);

function Windows() {
  const can = useCan();
  const me = useMe();
  const qc = useQueryClient();
  const windows = useQuery({ queryKey: ["change-windows"], queryFn: () => call(api.GET("/change-windows")) });
  const [creating, setCreating] = useState(false);
  const [deleting, setDeleting] = useState<Window | null>(null);
  // A window for every group needs the permission in every group.
  const everyGroup = can("changes:review") && me.rights.groups["changes:review"] == null;
  const canDelete = (w: Window) => (w.groups ? w.groups.every((g) => can("changes:review", g)) : everyGroup);
  return (
    <Panel>
      <PanelHeader
        title="Change windows"
        actions={
          can("changes:review") && (
            <Button size="sm" onClick={() => setCreating(true)}>
              <Plus size={14} /> Plan a window
            </Button>
          )
        }
      />
      {windows.error ? (
        <div className="p-4">
          <ErrorNote error={windows.error} />
        </div>
      ) : !windows.data ? (
        <div className="p-4">
          <Skeleton className="h-20" />
        </div>
      ) : windows.data.length === 0 ? (
        <EmptyState icon={<CalendarBlank size={22} />} title="No change windows">Plan one before maintenance, so the changes it makes need no review.</EmptyState>
      ) : (
        <Table>
          <thead>
            <tr>
              <Th>When</Th>
              <Th>Devices</Th>
              <Th>Note</Th>
              <Th>By</Th>
              <Th className="w-10" />
            </tr>
          </thead>
          <tbody>
            {windows.data.map((w) => {
              const st = windowState(w);
              return (
                <tr key={w.id}>
                  <Td className="whitespace-nowrap">
                    <Badge tone={st.tone}>{st.label}</Badge>{" "}
                    <span className="text-[12.5px] text-muted">
                      {datetime(w.starts_at)} to {datetime(w.ends_at)}
                    </span>
                  </Td>
                  <Td className="text-[12.5px]">
                    {list(w.hostnames) ?? "Every device"}
                    <span className="block text-muted">{list(w.groups) ? `in ${list(w.groups)}` : "in every group"}</span>
                  </Td>
                  <Td className="max-w-[40ch] text-[12.5px]">{w.note}</Td>
                  <Td className="text-[12.5px] text-muted">{w.created_by}</Td>
                  <Td>
                    {canDelete(w) && (
                      <IconButton label="Delete window" onClick={() => setDeleting(w)}>
                        <Trash size={15} />
                      </IconButton>
                    )}
                  </Td>
                </tr>
              );
            })}
          </tbody>
        </Table>
      )}
      {creating && <NewWindow open onOpenChange={setCreating} />}
      <Confirm
        open={deleting != null}
        onOpenChange={(o) => !o && setDeleting(null)}
        title="Delete this change window?"
        confirmLabel="Delete"
        onConfirm={async () => {
          await call(api.DELETE("/change-windows/{id}", { params: { path: { id: deleting!.id } } }));
          setDeleting(null);
          qc.invalidateQueries({ queryKey: ["change-windows"] });
        }}
      >
        <p>Changes it already marked reviewed stay reviewed.</p>
      </Confirm>
    </Panel>
  );
}

/** `datetime-local` value for a time, in the browser's time zone. */
function localInput(d: Date): string {
  const off = d.getTimezoneOffset() * 60_000;
  return new Date(d.getTime() - off).toISOString().slice(0, 16);
}

const split = (s: string) =>
  s
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter(Boolean);

function NewWindow({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const qc = useQueryClient();
  const now = new Date();
  const [groups, setGroups] = useState("");
  const [hosts, setHosts] = useState("");
  const [start, setStart] = useState(() => localInput(now));
  const [end, setEnd] = useState(() => localInput(new Date(now.getTime() + 2 * 3_600_000)));
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const g = split(groups);
      const h = split(hosts);
      await call(
        api.POST("/change-windows", {
          body: {
            groups: g.length ? g : null,
            hostnames: h.length ? h : null,
            starts_at: new Date(start).toISOString(),
            ends_at: new Date(end).toISOString(),
            note: note.trim(),
          },
        }),
      );
      toast.success("Change window planned");
      qc.invalidateQueries({ queryKey: ["change-windows"] });
      setNote("");
      onOpenChange(false);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Plan a change window"
      description="Changes saved between the start and the end are marked reviewed with this note, and send no change notification."
    >
      <form onSubmit={submit} className="flex flex-col gap-4">
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Starts">{(id) => <Input id={id} type="datetime-local" required value={start} onChange={(e) => setStart(e.target.value)} />}</Field>
          <Field label="Ends">{(id) => <Input id={id} type="datetime-local" required value={end} onChange={(e) => setEnd(e.target.value)} />}</Field>
        </div>
        <Field label="Device groups" help="Separated by commas. Leave empty for every group.">
          {(id) => <Input id={id} value={groups} onChange={(e) => setGroups(e.target.value)} />}
        </Field>
        <Field label="Devices" help="Hostnames, separated by commas. Leave empty for every device of those groups.">
          {(id) => <Input id={id} value={hosts} onChange={(e) => setHosts(e.target.value)} />}
        </Field>
        <Field label="Note" help="Why, for example a change ticket. Shown on each change.">
          {(id) => <Input id={id} required maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} />}
        </Field>
        {error != null && <ErrorNote error={error} />}
        <div className="flex justify-end gap-2">
          <Button type="button" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button variant="primary" type="submit" loading={busy}>
            Plan window
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
