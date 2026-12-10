import { Fingerprint, Plus, Trash } from "@phosphor-icons/react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { api, call } from "../api/client";
import { Forbidden } from "../components/Layout";
import { Badge, Button, EmptyState, ErrorNote, IconButton, Input, Mono, PageHeader, Panel, PanelHeader, Select, Skeleton } from "../components/ui";
import { useCan } from "../lib/auth";

export function Sso() {
  const can = useCan();
  const qc = useQueryClient();
  const info = useQuery({ queryKey: ["sso-info"], queryFn: () => call(api.GET("/auth/sso")) });
  const mappings = useQuery({ queryKey: ["sso-mappings"], queryFn: () => call(api.GET("/sso/group-mappings")), enabled: can("users:manage") });
  const roles = useQuery({ queryKey: ["roles"], queryFn: () => call(api.GET("/roles")), enabled: can("users:manage") });
  const [rows, setRows] = useState<{ group_name: string; role: string }[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (mappings.data) setRows(mappings.data.map((m) => ({ ...m })));
  }, [mappings.data]);
  if (!can("users:manage")) return <Forbidden />;

  const dirty = JSON.stringify(rows) !== JSON.stringify(mappings.data ?? []);
  return (
    <>
      <PageHeader
        title="Single sign-on"
        description="Sign in with Okta, Authentik or any OpenID Connect provider. Providers are set in the server environment (CONFVAULT_OIDC_*); roles come from group mappings here."
      />
      <Panel className="mb-5 p-4">
        {info.data ? (
          <div className="flex items-center gap-3">
            <Fingerprint size={20} className="text-muted" />
            {info.data.enabled ? (
              <div>
                <p>
                  <Badge tone="ok">Enabled</Badge>{" "}
                  <span className="ml-1">
                    Users see {info.data.providers.map((p) => `"Continue with ${p.display_name}"`).join(" and ")} on the sign-in page.
                  </span>
                </p>
                {info.data.providers.some((p) => p.id !== "default") && (
                  <p className="mt-1.5 text-[12.5px] text-muted">
                    Groups from {info.data.providers.filter((p) => p.id !== "default").map((p) => p.display_name).join(", ")} are mapped with the provider's
                    id in front, for example <Mono>{info.data.providers.find((p) => p.id !== "default")!.id}:netops</Mono>, so one provider cannot claim
                    another's group.
                  </p>
                )}
              </div>
            ) : (
              <p className="text-muted">
                <Badge>Not configured</Badge>{" "}
                <span className="ml-1">
                  Set <Mono>CONFVAULT_OIDC_ISSUER</Mono>, <Mono>CONFVAULT_OIDC_CLIENT_ID</Mono> and <Mono>CONFVAULT_OIDC_CLIENT_SECRET</Mono>, then restart. The
                  redirect URI is <Mono>{location.origin}/api/v1/auth/oidc/callback</Mono>.
                </span>
              </p>
            )}
          </div>
        ) : (
          <Skeleton className="h-5 w-96" />
        )}
      </Panel>

      <Panel>
        <PanelHeader
          title="Group mappings"
          actions={
            <>
              <Button size="sm" icon={<Plus size={13} />} onClick={() => setRows((r) => [...r, { group_name: "", role: roles.data?.find((x) => x.name === "viewer")?.name ?? "" }])}>
                Add mapping
              </Button>
              <Button
                size="sm"
                variant="primary"
                disabled={!dirty}
                loading={busy}
                onClick={async () => {
                  setBusy(true);
                  setError(null);
                  try {
                    await call(api.PUT("/sso/group-mappings", { body: rows.filter((r) => r.group_name.trim()) }));
                    toast.success("Mappings saved. They apply at each user's next sign-in.");
                    qc.invalidateQueries({ queryKey: ["sso-mappings"] });
                  } catch (e) {
                    setError(e);
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                Save
              </Button>
            </>
          }
        >
          <p className="mt-0.5 text-[12.5px] text-muted">A user in an IdP group gets the mapped role. Users in no mapped group can sign in but have no permissions.</p>
        </PanelHeader>
        {mappings.error && <ErrorNote error={mappings.error} className="m-4" />}
        {error != null && <ErrorNote error={error} className="m-4" />}
        {!mappings.data ? (
          <div className="p-4">
            <Skeleton className="h-16" />
          </div>
        ) : rows.length === 0 ? (
          <EmptyState icon={<Fingerprint size={20} />} title="No mappings">
            Map IdP groups such as netops-admins to Confvault roles.
          </EmptyState>
        ) : (
          <ul className="divide-y divide-line">
            {rows.map((r, i) => (
              <li key={i} className="grid grid-cols-[1fr_auto_12rem_auto] items-center gap-3 px-4 py-2">
                <Input
                  aria-label="IdP group"
                  className="font-mono"
                  placeholder="IdP group name"
                  value={r.group_name}
                  onChange={(e) => setRows((x) => x.map((y, j) => (j === i ? { ...y, group_name: e.target.value } : y)))}
                />
                <span className="text-[12.5px] text-muted">gets</span>
                <Select aria-label="Role" value={r.role} onChange={(e) => setRows((x) => x.map((y, j) => (j === i ? { ...y, role: e.target.value } : y)))}>
                  {roles.data?.map((ro) => (
                    <option key={ro.id}>{ro.name}</option>
                  ))}
                </Select>
                <IconButton label="Remove mapping" onClick={() => setRows((x) => x.filter((_, j) => j !== i))}>
                  <Trash size={14} />
                </IconButton>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </>
  );
}
