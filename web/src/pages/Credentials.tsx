import { Copy, Password, Plus } from "@phosphor-icons/react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { api, call, type Schemas } from "../api/client";
import { Forbidden } from "../components/Layout";
import { Badge, Button, Confirm, Dialog, EmptyState, ErrorNote, Field, Input, Mono, PageHeader, Panel, Select, Skeleton, Table, Td, Textarea, Th } from "../components/ui";
import { copyText } from "../lib/clipboard";
import { useCan } from "../lib/auth";

type Cred = Schemas["CredentialInfo"];

export function Credentials() {
  const can = useCan();
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ["credentials"], queryFn: () => call(api.GET("/credentials")), enabled: can("credentials:read") });
  const [editing, setEditing] = useState<Cred | "new" | null>(null);
  const [deleting, setDeleting] = useState<Cred | null>(null);
  if (!can("credentials:read")) return <Forbidden />;
  const write = can("credentials:write");

  return (
    <>
      <PageHeader
        title="Credentials"
        description="Login sets used to reach devices and jump hosts. Passwords and SSH keys are encrypted with the master key and never shown again. Devices without a set use the one named default."
        actions={
          write && (
            <Button variant="primary" icon={<Plus size={14} />} onClick={() => setEditing("new")}>
              Add credential set
            </Button>
          )
        }
      />
      <Panel>
        {list.error ? (
          <ErrorNote error={list.error} className="m-4" />
        ) : list.data?.length === 0 ? (
          <EmptyState
            icon={<Password size={20} />}
            title="No credential sets"
            action={write && <Button variant="primary" onClick={() => setEditing({ name: "default", username: "", has_enable_password: false, public_key: null, fallback: null })}>Create the default set</Button>}
          >
            Backups need a login. Create a set named default; it is used by every device that doesn't name another.
          </EmptyState>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Name</Th>
                <Th>Username</Th>
                <Th>Enable password</Th>
                <Th>SSH key</Th>
                <Th>If refused, try</Th>
                <Th className="w-0" />
              </tr>
            </thead>
            <tbody>
              {(list.data ?? Array.from({ length: 3 }, () => null)).map((c, i) => (
                <tr key={c?.name ?? i}>
                  <Td>
                    {c ? (
                      <span className="flex items-center gap-2">
                        <Mono className="font-medium">{c.name}</Mono>
                        {c.name === "default" && <Badge tone="accent">Default</Badge>}
                      </span>
                    ) : (
                      <Skeleton className="h-4 w-32" />
                    )}
                  </Td>
                  <Td>{c ? <Mono className="text-muted">{c.username}</Mono> : <Skeleton className="h-4 w-24" />}</Td>
                  <Td className="text-muted">{c ? (c.has_enable_password ? "Set" : "None") : <Skeleton className="h-4 w-12" />}</Td>
                  <Td className="text-muted">
                    {!c ? (
                      <Skeleton className="h-4 w-12" />
                    ) : c.public_key ? (
                      <Button
                        size="sm"
                        variant="ghost"
                        icon={<Copy size={13} />}
                        title={c.public_key}
                        onClick={async () => {
                          try {
                            await copyText(c.public_key!);
                            toast.success("Public key copied. Add it to authorized_keys on the devices or jump host.");
                          } catch (e) {
                            toast.error(String(e instanceof Error ? e.message : e));
                          }
                        }}
                      >
                        Copy public key
                      </Button>
                    ) : (
                      "None"
                    )}
                  </Td>
                  <Td className="text-muted">{!c ? <Skeleton className="h-4 w-16" /> : c.fallback ? <Mono>{c.fallback}</Mono> : "Nothing"}</Td>
                  <Td>
                    {c && write && (
                      <div className="flex justify-end gap-1.5">
                        <Button size="sm" onClick={() => setEditing(c)}>
                          Change
                        </Button>
                        <Button size="sm" variant="ghost" className="text-bad" onClick={() => setDeleting(c)}>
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
      <CredForm cred={editing} onClose={() => setEditing(null)} existing={!!editing && editing !== "new" && !!list.data?.some((c) => c.name === (editing as Cred).name)} />
      <Confirm
        open={!!deleting}
        onOpenChange={(o) => !o && setDeleting(null)}
        title={`Delete credential set ${deleting?.name}?`}
        confirmLabel="Delete"
        onConfirm={async () => {
          await call(api.DELETE("/credentials/{name}", { params: { path: { name: deleting!.name } } }));
          toast.success("Credential set deleted");
          qc.invalidateQueries({ queryKey: ["credentials"] });
        }}
      >
        <p>Devices using it fall back to the default set. A set used by a jump host cannot be deleted.</p>
      </Confirm>
    </>
  );
}

function CredForm({ cred, onClose, existing }: { cred: Cred | "new" | null; onClose: () => void; existing: boolean }) {
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [enable, setEnable] = useState("");
  const [key, setKey] = useState("");
  const [fallback, setFallback] = useState("");
  const [busy, setBusy] = useState(false);
  const sets = useQuery({ queryKey: ["credentials"], queryFn: () => call(api.GET("/credentials")), enabled: !!cred });
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (!cred) return;
    setName(cred === "new" ? "" : cred.name);
    setUsername(cred === "new" ? "" : cred.username);
    setPassword("");
    setEnable("");
    setKey("");
    setFallback(cred === "new" ? "" : (cred.fallback ?? ""));
    setError(null);
  }, [cred]);

  return (
    <Dialog
      open={!!cred}
      onOpenChange={(o) => !o && onClose()}
      title={existing ? `Change ${name}` : "Add credential set"}
      description={existing ? "Saving replaces the stored passwords and SSH key." : undefined}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="cred-form" loading={busy}>
            Save
          </Button>
        </>
      }
    >
      <form
        id="cred-form"
        className="flex flex-col gap-4"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setError(null);
          try {
            await call(
              api.PUT("/credentials/{name}", {
                params: { path: { name: name.trim() } },
                body: { username, password, enable_password: enable || null, private_key: key.trim() || null, fallback: fallback || null },
              }),
            );
            toast.success("Credential set saved");
            qc.invalidateQueries({ queryKey: ["credentials"] });
            onClose();
          } catch (err) {
            setError(err);
          } finally {
            setBusy(false);
          }
        }}
      >
        <Field label="Name">{(id) => <Input id={id} className="font-mono" required disabled={existing} value={name} onChange={(e) => setName(e.target.value)} placeholder="default" />}</Field>
        <Field label="Username">{(id) => <Input id={id} required autoComplete="off" value={username} onChange={(e) => setUsername(e.target.value)} />}</Field>
        <Field label="Password" help={key.trim() ? "Optional with an SSH key: tried if the key is refused." : undefined}>
          {(id) => <Input id={id} type="password" required={!key.trim()} autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />}
        </Field>
        <Field label="SSH private key" help="Optional. An unencrypted key in OpenSSH or PEM format, tried before the password. Its public half is shown in the list.">
          {(id) => (
            <Textarea
              id={id}
              rows={4}
              spellCheck={false}
              autoComplete="off"
              className="font-mono text-[12px]"
              value={key}
              onChange={(e) => setKey(e.target.value)}
              placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
            />
          )}
        </Field>
        <Field label="Enable password" help="Optional, for devices that need privileged mode (Cisco enable).">
          {(id) => <Input id={id} type="password" autoComplete="new-password" value={enable} onChange={(e) => setEnable(e.target.value)} />}
        </Field>
        <Field
          label="If the login is refused, try"
          help="Another set to try when the device refuses this one, for example while passwords are being changed. A backup tries at most 3 sets, and only after a refused login. The set that worked is tried first next time."
        >
          {(id) => (
            <Select id={id} value={fallback} onChange={(e) => setFallback(e.target.value)}>
              <option value="">Nothing</option>
              {sets.data
                ?.filter((c) => c.name !== name.trim())
                .map((c) => (
                  <option key={c.name} value={c.name}>
                    {c.name} ({c.username})
                  </option>
                ))}
            </Select>
          )}
        </Field>
        {error != null && <ErrorNote error={error} />}
      </form>
    </Dialog>
  );
}
