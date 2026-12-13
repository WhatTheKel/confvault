import { Certificate, Copy, Key, Plus, Warning } from "@phosphor-icons/react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router";
import { useState } from "react";
import { toast } from "sonner";
import { api, call, type Schemas } from "../api/client";
import {
  Badge,
  Button,
  Checkbox,
  Confirm,
  Dialog,
  EmptyState,
  ErrorNote,
  Field,
  Input,
  Mono,
  PageHeader,
  Panel,
  Segmented,
  Select,
  Skeleton,
  Table,
  Td,
  Textarea,
  Th,
} from "../components/ui";
import { useCan, useMe } from "../lib/auth";
import { copyText } from "../lib/clipboard";
import { ago, datetime } from "../lib/format";

type Key = Schemas["ApiKeyInfo"];

export function ApiKeys() {
  const can = useCan();
  const qc = useQueryClient();
  const [all, setAll] = useState(false);
  const keys = useQuery({ queryKey: ["api-keys", all], queryFn: () => call(api.GET("/api-keys", { params: { query: { all } } })) });
  const [creating, setCreating] = useState(false);
  const [token, setToken] = useState<string | null>(null);
  const [revoking, setRevoking] = useState<Key | null>(null);
  const active = keys.data?.filter((k) => !k.revoked_at) ?? [];

  return (
    <>
      <PageHeader
        title="API keys"
        description={
          <>
            For scripts and automation. Send as Authorization: Bearer &lt;key&gt;. A key can do at most what its owner can. See the{" "}
            <Link to="/api-docs" className="text-accent hover:underline">
              API reference
            </Link>{" "}
            for every endpoint.
          </>
        }
        actions={
          <>
            {can("users:manage") && (
              <Segmented
                value={all ? "all" : "mine"}
                onChange={(v) => setAll(v === "all")}
                options={[
                  { value: "mine", label: "My keys" },
                  { value: "all", label: "All users" },
                ]}
              />
            )}
            <Button variant="primary" icon={<Plus size={14} />} onClick={() => setCreating(true)}>
              Create key
            </Button>
          </>
        }
      />
      <Panel>
        {keys.error ? (
          <ErrorNote error={keys.error} className="m-4" />
        ) : keys.data && active.length === 0 ? (
          <EmptyState icon={<Key size={20} />} title="No API keys">
            Create one for your automation. The key is shown once; Confvault stores only a hash.
          </EmptyState>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Name</Th>
                <Th>Key</Th>
                {all && <Th>Owner</Th>}
                <Th className="max-md:hidden">Scope</Th>
                <Th className="max-lg:hidden">Last used</Th>
                <Th className="max-lg:hidden">Expires</Th>
                <Th className="w-0" />
              </tr>
            </thead>
            <tbody>
              {!keys.data
                ? Array.from({ length: 3 }, (_, i) => (
                    <tr key={i}>
                      {Array.from({ length: 6 }, (_, j) => (
                        <Td key={j}>
                          <Skeleton className="h-4" />
                        </Td>
                      ))}
                    </tr>
                  ))
                : active.map((k) => {
                    const expired = k.expires_at && new Date(k.expires_at) < new Date();
                    return (
                      <tr key={k.id}>
                        <Td className="font-medium">
                          <span className="inline-flex items-center gap-2">
                            {k.name}
                            {k.client_cert_sha256 && (
                              <span
                                title={`Accepted only with the client certificate ${k.client_cert_subject ?? ""}\nSHA-256 ${k.client_cert_sha256}${k.client_cert_not_after ? `\nValid until ${datetime(k.client_cert_not_after)}` : ""}`}
                              >
                                <Badge>
                                  <Certificate size={12} className="mr-1 inline" />
                                  Certificate
                                </Badge>
                              </span>
                            )}
                          </span>
                        </Td>
                        <Td>
                          <Mono className="text-muted">{k.prefix}...</Mono>
                        </Td>
                        {all && <Td>{k.username}</Td>}
                        <Td className="max-md:hidden">
                          {k.permissions ? (
                            <span title={k.permissions.join(", ")} className="text-muted">
                              {k.permissions.length} permission{k.permissions.length === 1 ? "" : "s"}
                            </span>
                          ) : (
                            <span className="text-muted">Same as owner</span>
                          )}
                        </Td>
                        <Td className="text-muted max-lg:hidden">{ago(k.last_used_at)}</Td>
                        <Td className="max-lg:hidden">
                          {expired ? <Badge tone="bad">Expired</Badge> : <span className="text-muted">{k.expires_at ? datetime(k.expires_at) : "Never"}</span>}
                        </Td>
                        <Td>
                          <div className="flex justify-end">
                            <Button size="sm" variant="ghost" className="text-bad" onClick={() => setRevoking(k)}>
                              Revoke
                            </Button>
                          </div>
                        </Td>
                      </tr>
                    );
                  })}
            </tbody>
          </Table>
        )}
      </Panel>

      <CreateKey open={creating} onOpenChange={setCreating} onCreated={setToken} />
      <Dialog
        open={!!token}
        onOpenChange={(o) => !o && setToken(null)}
        title="Copy your new key"
        footer={<Button variant="primary" onClick={() => setToken(null)}>Done</Button>}
      >
        <div className="flex flex-col gap-3">
          <p className="flex items-start gap-2 text-warn">
            <Warning size={16} className="mt-0.5 shrink-0" /> This is the only time the key is shown. Store it in your secret manager now.
          </p>
          <div className="flex items-center gap-2 rounded-md border border-line bg-surface-2 p-2">
            <Mono className="min-w-0 flex-1 break-all select-all">{token}</Mono>
            <Button
              size="sm"
              icon={<Copy size={13} />}
              onClick={async () => {
                await copyText(token!);
                toast.success("Key copied");
              }}
            >
              Copy
            </Button>
          </div>
        </div>
      </Dialog>
      <Confirm
        open={!!revoking}
        onOpenChange={(o) => !o && setRevoking(null)}
        title={`Revoke ${revoking?.name}?`}
        confirmLabel="Revoke key"
        onConfirm={async () => {
          await call(api.DELETE("/api-keys/{id}", { params: { path: { id: revoking!.id } } }));
          toast.success("Key revoked");
          qc.invalidateQueries({ queryKey: ["api-keys"] });
        }}
      >
        <p>Anything using it stops working immediately.</p>
      </Confirm>
    </>
  );
}

function CreateKey({ open, onOpenChange, onCreated }: { open: boolean; onOpenChange: (o: boolean) => void; onCreated: (t: string) => void }) {
  const me = useMe();
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [days, setDays] = useState("90");
  const [limited, setLimited] = useState(false);
  const [picked, setPicked] = useState<string[]>([]);
  const [bind, setBind] = useState(false);
  const [pem, setPem] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const mine = me.rights.permissions;
  const conn = useQuery({ queryKey: ["connection"], queryFn: () => call(api.GET("/connection")), staleTime: Infinity });

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (o) {
          setName("");
          setLimited(false);
          setPicked([]);
          setBind(false);
          setPem("");
          setError(null);
        }
        onOpenChange(o);
      }}
      title="Create API key"
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button variant="primary" type="submit" form="key-form" loading={busy}>
            Create key
          </Button>
        </>
      }
    >
      <form
        id="key-form"
        className="flex flex-col gap-4"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setError(null);
          try {
            const k = await call(
              api.POST("/api-keys", {
                body: {
                  name,
                  expires_in_days: days ? Number(days) : null,
                  permissions: limited ? picked : null,
                  client_certificate: bind ? pem : null,
                },
              }),
            );
            qc.invalidateQueries({ queryKey: ["api-keys"] });
            onOpenChange(false);
            onCreated(k.token);
          } catch (err) {
            setError(err);
          } finally {
            setBusy(false);
          }
        }}
      >
        <Field label="Name" help="What uses it, e.g. ansible-nightly.">
          {(id) => <Input id={id} required value={name} onChange={(e) => setName(e.target.value)} />}
        </Field>
        <Field label="Expires">
          {(id) => (
            <Select id={id} value={days} onChange={(e) => setDays(e.target.value)}>
              <option value="30">In 30 days</option>
              <option value="90">In 90 days</option>
              <option value="365">In a year</option>
              <option value="">Never</option>
            </Select>
          )}
        </Field>
        <Checkbox checked={limited} onChange={setLimited} label="Limit what this key can do" description="Otherwise it has all of your permissions." />
        {limited && (
          <div className="grid grid-cols-1 gap-2 rounded-md border border-line p-3 sm:grid-cols-2">
            {mine.map((p) => (
              <Checkbox
                key={p}
                checked={picked.includes(p)}
                onChange={(v) => setPicked((x) => (v ? [...x, p] : x.filter((y) => y !== p)))}
                label={<span className="font-mono text-[12.5px]">{p}</span>}
              />
            ))}
          </div>
        )}
        {conn.data?.client_certificates && (
          <>
            <Checkbox
              checked={bind}
              onChange={setBind}
              label="Only with a client certificate"
              description="The key is refused unless the request also presents this certificate, so a leaked key alone is useless."
            />
            {bind && (
              <Field label="Client certificate" help="PEM, as in the client's .crt or .pem file. Not the private key.">
                {(id) => (
                  <Textarea
                    id={id}
                    required
                    rows={6}
                    className="font-mono text-[12px]"
                    placeholder="-----BEGIN CERTIFICATE-----"
                    value={pem}
                    onChange={(e) => setPem(e.target.value)}
                  />
                )}
              </Field>
            )}
          </>
        )}
        {error != null && <ErrorNote error={error} />}
      </form>
    </Dialog>
  );
}
