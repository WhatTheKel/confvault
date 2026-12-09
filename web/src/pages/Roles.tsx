import { Plus } from "@phosphor-icons/react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { api, call, type Role } from "../api/client";
import { Forbidden } from "../components/Layout";
import { Badge, Button, Checkbox, Confirm, Dialog, ErrorNote, Field, Input, PageHeader, Panel, Skeleton, Table, Td, Th } from "../components/ui";
import { useCan } from "../lib/auth";

export function Roles() {
  const can = useCan();
  const qc = useQueryClient();
  const roles = useQuery({ queryKey: ["roles"], queryFn: () => call(api.GET("/roles")), enabled: can("users:manage") });
  const [editing, setEditing] = useState<Role | "new" | null>(null);
  const [deleting, setDeleting] = useState<Role | null>(null);
  if (!can("users:manage")) return <Forbidden />;

  return (
    <>
      <PageHeader
        title="Roles"
        description="Bundles of permissions. A custom role can be limited to device groups, so a team sees and backs up only its own devices."
        actions={
          <Button variant="primary" icon={<Plus size={14} />} onClick={() => setEditing("new")}>
            Add role
          </Button>
        }
      />
      <Panel>
        {roles.error ? (
          <ErrorNote error={roles.error} className="m-4" />
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Role</Th>
                <Th>Permissions</Th>
                <Th>Device groups</Th>
                <Th className="w-0" />
              </tr>
            </thead>
            <tbody>
              {!roles.data
                ? Array.from({ length: 3 }, (_, i) => (
                    <tr key={i}>
                      {Array.from({ length: 4 }, (_, j) => (
                        <Td key={j}>
                          <Skeleton className="h-4" />
                        </Td>
                      ))}
                    </tr>
                  ))
                : roles.data.map((r) => (
                    <tr key={r.id} className="align-top">
                      <Td>
                        <span className="flex items-center gap-2 font-medium">
                          {r.name}
                          {r.builtin && <Badge>Built-in</Badge>}
                        </span>
                        {r.description && <p className="mt-0.5 max-w-[48ch] text-[12.5px] text-muted">{r.description}</p>}
                      </Td>
                      <Td>
                        <div className="flex max-w-[52ch] flex-wrap gap-1">
                          {r.permissions.map((p) => (
                            <Badge key={p} className="font-mono text-[11px]">
                              {p}
                            </Badge>
                          ))}
                        </div>
                      </Td>
                      <Td className="text-muted">{r.device_groups.length ? r.device_groups.join(", ") : "All groups"}</Td>
                      <Td>
                        <div className="flex justify-end gap-1.5">
                          <Button size="sm" onClick={() => setEditing(r)}>
                            {r.builtin ? "View" : "Edit"}
                          </Button>
                          {!r.builtin && (
                            <Button size="sm" variant="ghost" className="text-bad" onClick={() => setDeleting(r)}>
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
      <RoleForm role={editing} onClose={() => setEditing(null)} />
      <Confirm
        open={!!deleting}
        onOpenChange={(o) => !o && setDeleting(null)}
        title={`Delete role ${deleting?.name}?`}
        confirmLabel="Delete role"
        onConfirm={async () => {
          await call(api.DELETE("/roles/{id}", { params: { path: { id: deleting!.id } } }));
          toast.success("Role deleted");
          qc.invalidateQueries({ queryKey: ["roles"] });
          qc.invalidateQueries({ queryKey: ["users"] });
        }}
      >
        <p>Users holding it lose its permissions. SSO group mappings to it are removed.</p>
      </Confirm>
    </>
  );
}

function RoleForm({ role, onClose }: { role: Role | "new" | null; onClose: () => void }) {
  const qc = useQueryClient();
  const existing = role && role !== "new" ? role : null;
  const readOnly = !!existing?.builtin;
  const perms = useQuery({ queryKey: ["permissions"], queryFn: () => call(api.GET("/permissions")), enabled: !!role, staleTime: Infinity });
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [groups, setGroups] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (!role) return;
    setName(existing?.name ?? "");
    setDescription(existing?.description ?? "");
    setPicked(existing?.permissions ?? ["devices:read", "configs:read"]);
    setGroups(existing?.device_groups.join(", ") ?? "");
    setError(null);
  }, [role]); // eslint-disable-line react-hooks/exhaustive-deps

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const body = {
      name: name.trim(),
      description,
      permissions: picked,
      device_groups: groups.split(",").map((g) => g.trim()).filter(Boolean),
    };
    try {
      if (existing) await call(api.PUT("/roles/{id}", { params: { path: { id: existing.id } }, body }));
      else await call(api.POST("/roles", { body }));
      toast.success("Role saved");
      qc.invalidateQueries({ queryKey: ["roles"] });
      onClose();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      open={!!role}
      onOpenChange={(o) => !o && onClose()}
      wide
      title={existing ? (readOnly ? `Role ${existing.name}` : `Edit ${existing.name}`) : "Add role"}
      description={readOnly ? "Built-in roles cannot be changed. Create a custom role for anything different." : undefined}
      footer={
        readOnly ? (
          <Button onClick={onClose}>Close</Button>
        ) : (
          <>
            <Button onClick={onClose}>Cancel</Button>
            <Button variant="primary" type="submit" form="role-form" loading={busy}>
              Save
            </Button>
          </>
        )
      }
    >
      <form id="role-form" onSubmit={save} className="flex flex-col gap-4">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Field label="Name">{(id) => <Input id={id} required disabled={readOnly} value={name} onChange={(e) => setName(e.target.value)} placeholder="noc-emea" />}</Field>
          <Field label="Description">{(id) => <Input id={id} disabled={readOnly} value={description} onChange={(e) => setDescription(e.target.value)} />}</Field>
          <Field
            label="Device groups"
            className="sm:col-span-2"
            help="Comma-separated. Empty means all groups. Applies to the permissions marked per group."
          >
            {(id) => <Input id={id} disabled={readOnly} value={groups} onChange={(e) => setGroups(e.target.value)} placeholder="emea-dc1, emea-branches" />}
          </Field>
        </div>
        <fieldset>
          <legend className="mb-2 text-[12.5px] font-medium">Permissions</legend>
          <div className="grid grid-cols-1 gap-x-6 gap-y-2.5 sm:grid-cols-2">
            {perms.data?.map((p) => (
              <Checkbox
                key={p.name}
                disabled={readOnly}
                checked={picked.includes(p.name)}
                onChange={(v) => setPicked((x) => (v ? [...x, p.name] : x.filter((y) => y !== p.name)))}
                label={<span className="font-mono text-[12.5px]">{p.name}</span>}
                description={`${p.description}${p.group_scoped ? " (per group)" : ""}`}
              />
            )) ?? <Skeleton className="h-40 sm:col-span-2" />}
          </div>
        </fieldset>
        {error != null && <ErrorNote error={error} />}
      </form>
    </Dialog>
  );
}
