import { ArrowsLeftRight, Plus } from "@phosphor-icons/react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Link } from "react-router";
import { toast } from "sonner";
import { api, call, type Schemas } from "../api/client";
import { Forbidden } from "../components/Layout";
import { Badge, Button, Confirm, Dialog, EmptyState, ErrorNote, Field, Input, Mono, PageHeader, Panel, Select, Skeleton, Table, Td, Th } from "../components/ui";
import { useCan } from "../lib/auth";
import { num } from "../lib/format";

type Jump = Schemas["JumpHost"];

export function JumpHosts() {
  const can = useCan();
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ["jump-hosts"], queryFn: () => call(api.GET("/jump-hosts")), enabled: can("credentials:read") });
  const [editing, setEditing] = useState<Jump | "new" | null>(null);
  const [deleting, setDeleting] = useState<Jump | null>(null);
  const [resetting, setResetting] = useState<Jump | null>(null);
  if (!can("credentials:read")) return <Forbidden />;
  const write = can("credentials:write");

  return (
    <>
      <PageHeader
        title="Jump hosts"
        description="SSH bastions that devices are reached through. Set one on a device group to use it for all its devices, or on a single device. Each worker keeps one connection per jump host and runs every backup through it, over SSH or Telnet."
        actions={
          write && (
            <Button variant="primary" icon={<Plus size={14} />} onClick={() => setEditing("new")}>
              Add jump host
            </Button>
          )
        }
      />
      <Panel>
        {list.error ? (
          <ErrorNote error={list.error} className="m-4" />
        ) : list.data?.length === 0 ? (
          <EmptyState
            icon={<ArrowsLeftRight size={20} />}
            title="No jump hosts"
            action={write && <Button variant="primary" onClick={() => setEditing("new")}>Add jump host</Button>}
          >
            Devices are reached directly. Add a jump host when some can only be reached through a bastion.
          </EmptyState>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Name</Th>
                <Th>Address</Th>
                <Th>Credential set</Th>
                <Th>Used by</Th>
                <Th>Host key</Th>
                <Th className="w-0" />
              </tr>
            </thead>
            <tbody>
              {(list.data ?? Array.from({ length: 2 }, () => null)).map((j, i) => (
                <tr key={j?.name ?? i}>
                  <Td>{j ? <Mono className="font-medium">{j.name}</Mono> : <Skeleton className="h-4 w-28" />}</Td>
                  <Td>
                    {j ? (
                      <Mono className="text-muted">
                        {j.host}
                        {j.port != null && j.port !== 22 && `:${j.port}`}
                      </Mono>
                    ) : (
                      <Skeleton className="h-4 w-28" />
                    )}
                  </Td>
                  <Td>{j ? <Mono className="text-muted">{j.credential}</Mono> : <Skeleton className="h-4 w-20" />}</Td>
                  <Td>{j ? <UsedBy j={j} /> : <Skeleton className="h-4 w-24" />}</Td>
                  <Td>
                    {!j ? (
                      <Skeleton className="h-4 w-16" />
                    ) : j.host_key ? (
                      <span title={j.host_key}>
                        <Badge>Pinned</Badge>
                      </span>
                    ) : (
                      <span className="text-muted">On first connection</span>
                    )}
                  </Td>
                  <Td>
                    {j && write && (
                      <div className="flex justify-end gap-1.5">
                        <Button size="sm" onClick={() => setEditing(j)}>
                          Change
                        </Button>
                        {j.host_key && (
                          <Button size="sm" variant="ghost" onClick={() => setResetting(j)}>
                            Reset key
                          </Button>
                        )}
                        <Button size="sm" variant="ghost" className="text-bad" onClick={() => setDeleting(j)}>
                          Delete
                        </Button>
                      </div>
                    )}
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Panel>
      <JumpForm jump={editing} onClose={() => setEditing(null)} />
      <Confirm
        open={!!deleting}
        onOpenChange={(o) => !o && setDeleting(null)}
        title={`Delete jump host ${deleting?.name}?`}
        confirmLabel="Delete"
        onConfirm={async () => {
          await call(api.DELETE("/jump-hosts/{name}", { params: { path: { name: deleting!.name } } }));
          toast.success("Jump host deleted");
          qc.invalidateQueries({ queryKey: ["jump-hosts"] });
        }}
      >
        <p>Only a jump host no device or group uses can be deleted.</p>
      </Confirm>
      <Confirm
        open={!!resetting}
        onOpenChange={(o) => !o && setResetting(null)}
        title={`Reset the host key of ${resetting?.name}?`}
        confirmLabel="Reset key"
        onConfirm={async () => {
          await call(api.POST("/jump-hosts/{name}/reset-host-key", { params: { path: { name: resetting!.name } } }));
          toast.success("Host key reset. The next connection pins the key it is shown.");
          qc.invalidateQueries({ queryKey: ["jump-hosts"] });
        }}
      >
        <p>Do this only when you know why the key changed, for example after the jump host was rebuilt. A changed key can also mean someone is intercepting the connection.</p>
      </Confirm>
    </>
  );
}

function UsedBy({ j }: { j: Jump }) {
  const parts = [];
  if (j.groups.length)
    parts.push(
      ...j.groups.map((g) => (
        <Link key={g} to={`/devices?group=${encodeURIComponent(g)}`} className="hover:text-accent hover:underline">
          {g}
        </Link>
      )),
    );
  if (j.devices) parts.push(<span key="d">{num(j.devices)} device{j.devices === 1 ? "" : "s"}</span>);
  if (!parts.length) return <span className="text-faint">Nothing yet</span>;
  return <span className="flex flex-wrap items-center gap-x-2 gap-y-1">{parts.map((p, i) => [i > 0 && <span key={`s${i}`} className="text-faint">·</span>, p])}</span>;
}

function JumpForm({ jump, onClose }: { jump: Jump | "new" | null; onClose: () => void }) {
  const qc = useQueryClient();
  const creds = useQuery({ queryKey: ["credentials"], queryFn: () => call(api.GET("/credentials")), enabled: !!jump });
  const [name, setName] = useState("");
  const [host, setHost] = useState("");
  const [port, setPort] = useState("");
  const [credential, setCredential] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const isNew = jump === "new";
  useEffect(() => {
    if (!jump) return;
    setName(jump === "new" ? "" : jump.name);
    setHost(jump === "new" ? "" : jump.host);
    setPort(jump === "new" || jump.port == null ? "" : String(jump.port));
    setCredential(jump === "new" ? "" : jump.credential);
    setError(null);
  }, [jump]);
  useEffect(() => {
    if (!credential && creds.data?.length) setCredential(creds.data[0].name);
  }, [creds.data, credential]);

  return (
    <Dialog
      open={!!jump}
      onOpenChange={(o) => !o && onClose()}
      title={isNew ? "Add jump host" : `Change ${name}`}
      description={isNew ? undefined : "A new address or port forgets the pinned host key."}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="jump-form" loading={busy}>
            Save
          </Button>
        </>
      }
    >
      <form
        id="jump-form"
        className="grid grid-cols-1 gap-4 sm:grid-cols-6"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setError(null);
          try {
            await call(
              api.PUT("/jump-hosts/{name}", {
                params: { path: { name: name.trim() } },
                body: { host: host.trim(), port: port ? Number(port) : null, credential },
              }),
            );
            toast.success("Jump host saved");
            qc.invalidateQueries({ queryKey: ["jump-hosts"] });
            onClose();
          } catch (err) {
            setError(err);
          } finally {
            setBusy(false);
          }
        }}
      >
        <Field label="Name" className="sm:col-span-6">
          {(id) => <Input id={id} className="font-mono" required disabled={!isNew} autoFocus={isNew} value={name} onChange={(e) => setName(e.target.value)} placeholder="bastion-emea" />}
        </Field>
        <Field label="Address" className="sm:col-span-4">
          {(id) => <Input id={id} className="font-mono" required value={host} onChange={(e) => setHost(e.target.value)} placeholder="10.0.0.5" />}
        </Field>
        <Field label="SSH port" className="sm:col-span-2">
          {(id) => <Input id={id} className="font-mono" inputMode="numeric" pattern="[0-9]*" value={port} onChange={(e) => setPort(e.target.value)} placeholder="22" />}
        </Field>
        <Field
          label="Credential set"
          className="sm:col-span-6"
          help={
            <>
              The login for the jump host, separate from the devices' own. A set with an SSH key suits most bastions; manage sets on the{" "}
              <Link to="/credentials" className="underline hover:text-accent">
                Credentials
              </Link>{" "}
              page.
            </>
          }
        >
          {(id) =>
            creds.data?.length ? (
              <Select id={id} value={credential} onChange={(e) => setCredential(e.target.value)}>
                {creds.data.map((c) => (
                  <option key={c.name} value={c.name}>
                    {c.name} ({c.username}
                    {c.public_key ? ", SSH key" : ""})
                  </option>
                ))}
              </Select>
            ) : (
              <Input id={id} required value={credential} onChange={(e) => setCredential(e.target.value)} placeholder="Create a credential set first" />
            )
          }
        </Field>
        {error != null && <ErrorNote error={error} className="sm:col-span-6" />}
      </form>
    </Dialog>
  );
}
