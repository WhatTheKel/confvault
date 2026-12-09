import { Plus } from "@phosphor-icons/react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { api, call, type User } from "../api/client";
import { Forbidden } from "../components/Layout";
import { Badge, Button, Checkbox, Confirm, Dialog, ErrorNote, Field, Input, Mono, PageHeader, Panel, Skeleton, Switch, Table, Td, Th } from "../components/ui";
import { useCan, useMe } from "../lib/auth";
import { ago } from "../lib/format";

export function Users() {
  const can = useCan();
  const me = useMe();
  const qc = useQueryClient();
  const users = useQuery({ queryKey: ["users"], queryFn: () => call(api.GET("/users")), enabled: can("users:manage") });
  const [editing, setEditing] = useState<User | "new" | null>(null);
  const [deleting, setDeleting] = useState<User | null>(null);
  if (!can("users:manage")) return <Forbidden />;

  return (
    <>
      <PageHeader
        title="Users"
        description="Local accounts and people who signed in with single sign-on. Roles granted by SSO groups are updated at each sign-in."
        actions={
          <Button variant="primary" icon={<Plus size={14} />} onClick={() => setEditing("new")}>
            Add user
          </Button>
        }
      />
      <Panel>
        {users.error ? (
          <ErrorNote error={users.error} className="m-4" />
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>User</Th>
                <Th>Roles</Th>
                <Th className="max-md:hidden">Sign-in</Th>
                <Th className="max-lg:hidden">Last sign-in</Th>
                <Th className="w-0" />
              </tr>
            </thead>
            <tbody>
              {!users.data
                ? Array.from({ length: 4 }, (_, i) => (
                    <tr key={i}>
                      {Array.from({ length: 5 }, (_, j) => (
                        <Td key={j}>
                          <Skeleton className="h-4" />
                        </Td>
                      ))}
                    </tr>
                  ))
                : users.data.map((u) => (
                    <tr key={u.id} className={u.enabled ? undefined : "opacity-60"}>
                      <Td>
                        <p className="font-medium">
                          {u.display_name || u.username}
                          {u.id === me.user.id && <span className="ml-1.5 text-[12px] font-normal text-muted">(you)</span>}
                        </p>
                        <Mono className="text-muted">{u.username}</Mono>
                      </Td>
                      <Td>
                        <div className="flex flex-wrap gap-1">
                          {u.roles.map((r) => (
                            <Badge key={r} tone={r === "admin" ? "accent" : "neutral"}>
                              {r}
                            </Badge>
                          ))}
                          {u.sso_roles.map((r) => (
                            <Badge key={`sso-${r}`} className="border border-dashed border-line-strong bg-transparent">
                              {r} via SSO
                            </Badge>
                          ))}
                          {!u.enabled && <Badge tone="bad">Disabled</Badge>}
                        </div>
                      </Td>
                      <Td className="text-muted max-md:hidden">{u.auth_source === "local" ? "Password" : "Single sign-on"}</Td>
                      <Td className="text-muted max-lg:hidden">{ago(u.last_login_at)}</Td>
                      <Td>
                        <div className="flex justify-end gap-1.5">
                          <Button size="sm" onClick={() => setEditing(u)}>
                            Edit
                          </Button>
                          {u.id !== me.user.id && (
                            <Button size="sm" variant="ghost" className="text-bad" onClick={() => setDeleting(u)}>
                              Delete
                            </Button>
                          )}
                        </div>
                      </Td>
                    </tr>
                  ))}
            </tbody>
          </Table>
        )}
      </Panel>
      <UserForm user={editing} onClose={() => setEditing(null)} />
      <Confirm
        open={!!deleting}
        onOpenChange={(o) => !o && setDeleting(null)}
        title={`Delete ${deleting?.username}?`}
        confirmLabel="Delete user"
        onConfirm={async () => {
          await call(api.DELETE("/users/{id}", { params: { path: { id: deleting!.id } } }));
          toast.success("User deleted");
          qc.invalidateQueries({ queryKey: ["users"] });
        }}
      >
        <p>Their sessions and API keys stop working immediately. Audit entries keep their name.</p>
      </Confirm>
    </>
  );
}

function UserForm({ user, onClose }: { user: User | "new" | null; onClose: () => void }) {
  const qc = useQueryClient();
  const existing = user && user !== "new" ? user : null;
  const roles = useQuery({ queryKey: ["roles"], queryFn: () => call(api.GET("/roles")), enabled: !!user });
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [enabled, setEnabled] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (!user) return;
    setUsername(existing?.username ?? "");
    setDisplayName(existing?.display_name ?? "");
    setEmail(existing?.email ?? "");
    setPassword("");
    setPicked(existing?.roles ?? ["viewer"]);
    setEnabled(existing?.enabled ?? true);
    setError(null);
  }, [user]); // eslint-disable-line react-hooks/exhaustive-deps

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (existing) {
        await call(
          api.PATCH("/users/{id}", {
            params: { path: { id: existing.id } },
            body: { display_name: displayName, email: email || null, enabled, roles: picked, ...(password ? { password } : {}) },
          }),
        );
      } else {
        await call(api.POST("/users", { body: { username, display_name: displayName || undefined, email: email || null, password, roles: picked } }));
      }
      toast.success(existing ? "User saved" : `Created ${username}`);
      qc.invalidateQueries({ queryKey: ["users"] });
      onClose();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  const sso = existing && existing.auth_source !== "local";
  return (
    <Dialog
      open={!!user}
      onOpenChange={(o) => !o && onClose()}
      title={existing ? `Edit ${existing.username}` : "Add user"}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="user-form" loading={busy}>
            {existing ? "Save" : "Add user"}
          </Button>
        </>
      }
    >
      <form id="user-form" onSubmit={save} className="flex flex-col gap-4">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Field label="Username">{(id) => <Input id={id} required disabled={!!existing} value={username} onChange={(e) => setUsername(e.target.value)} />}</Field>
          <Field label="Display name">{(id) => <Input id={id} value={displayName} onChange={(e) => setDisplayName(e.target.value)} />}</Field>
          <Field label="Email" className="sm:col-span-2">{(id) => <Input id={id} type="email" value={email} onChange={(e) => setEmail(e.target.value)} />}</Field>
          {!sso && (
            <Field
              label={existing ? "New password" : "Password"}
              className="sm:col-span-2"
              help={existing ? "Leave empty to keep it. Changing it signs the user out everywhere." : "At least 12 characters."}
            >
              {(id) => <Input id={id} type="password" autoComplete="new-password" required={!existing} minLength={12} value={password} onChange={(e) => setPassword(e.target.value)} />}
            </Field>
          )}
        </div>
        <fieldset className="flex flex-col gap-2">
          <legend className="mb-2 text-[12.5px] font-medium">Roles</legend>
          {roles.data?.map((r) => (
            <Checkbox
              key={r.id}
              checked={picked.includes(r.name)}
              onChange={(v) => setPicked((p) => (v ? [...p, r.name] : p.filter((x) => x !== r.name)))}
              label={r.name}
              description={r.description || `${r.permissions.length} permissions${r.device_groups.length ? `, groups ${r.device_groups.join(", ")}` : ""}`}
            />
          )) ?? <Skeleton className="h-20" />}
          {existing && existing.sso_roles.length > 0 && (
            <p className="text-[12px] text-muted">Also granted by SSO groups: {existing.sso_roles.join(", ")}.</p>
          )}
        </fieldset>
        {existing && <Switch checked={enabled} onChange={setEnabled} label="Account enabled" />}
        {error != null && <ErrorNote error={error} />}
      </form>
    </Dialog>
  );
}
