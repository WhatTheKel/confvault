import { LockKey, LockKeyOpen, ShieldCheck } from "@phosphor-icons/react";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { toast } from "sonner";
import { api, call } from "../api/client";
import { Badge, Button, ErrorNote, Facts, Field, Input, Mono, PageHeader, Panel, PanelHeader } from "../components/ui";
import { useMe } from "../lib/auth";
import { ago } from "../lib/format";

export function Account() {
  const me = useMe();
  const u = me.user;
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [repeat, setRepeat] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  return (
    <>
      <PageHeader title="Account" />
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Panel>
          <PanelHeader title="Profile" />
          <div className="flex flex-col gap-5 p-4">
            <Facts
              columns={2}
              items={[
                ["Username", <Mono>{u.username}</Mono>],
                ["Display name", u.display_name || "Not set"],
                ["Email", u.email || "Not set"],
                ["Signs in with", u.auth_source === "local" ? "Password" : "Single sign-on"],
                ["Last sign-in", ago(u.last_login_at)],
                ["Roles", [...u.roles, ...u.sso_roles.map((r) => `${r} (SSO)`)].join(", ") || "None"],
              ]}
            />
            <div>
              <p className="mb-2 text-[12px] text-muted">Permissions</p>
              <div className="flex flex-wrap gap-1">
                {me.rights.permissions.map((p) => {
                  const g = me.rights.groups[p];
                  return (
                    <Badge key={p} className="font-mono text-[11px]">
                      {p}
                      {g && g.length > 0 && <span className="font-sans text-faint"> in {g.join(", ")}</span>}
                    </Badge>
                  );
                })}
              </div>
            </div>
          </div>
        </Panel>

        {u.has_password && (
          <Panel>
            <PanelHeader title="Change password" />
            <form
              className="flex flex-col gap-4 p-4"
              onSubmit={async (e) => {
                e.preventDefault();
                setError(null);
                if (next !== repeat) {
                  setError(new Error("The new passwords don't match."));
                  return;
                }
                setBusy(true);
                try {
                  await call(api.POST("/auth/password", { body: { current_password: current, new_password: next } }));
                  toast.success("Password changed. Other sessions were signed out.");
                  setCurrent("");
                  setNext("");
                  setRepeat("");
                } catch (err) {
                  setError(err);
                } finally {
                  setBusy(false);
                }
              }}
            >
              <Field label="Current password">
                {(id) => <Input id={id} type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} />}
              </Field>
              <Field label="New password" help="At least 12 characters.">
                {(id) => <Input id={id} type="password" autoComplete="new-password" minLength={12} required value={next} onChange={(e) => setNext(e.target.value)} />}
              </Field>
              <Field label="Repeat new password">
                {(id) => <Input id={id} type="password" autoComplete="new-password" required value={repeat} onChange={(e) => setRepeat(e.target.value)} />}
              </Field>
              {error != null && <ErrorNote error={error} />}
              <div>
                <Button variant="primary" type="submit" loading={busy}>
                  Change password
                </Button>
              </div>
            </form>
          </Panel>
        )}
        <ConnectionPanel />
      </div>
    </>
  );
}

/** How the browser's connection to Confvault is protected. */
function ConnectionPanel() {
  const q = useQuery({ queryKey: ["connection"], queryFn: () => call(api.GET("/connection")), staleTime: Infinity });
  const c = q.data;
  const https = window.location.protocol === "https:";
  let icon, title, body;
  if (!c) {
    icon = <LockKey size={18} className="text-faint" />;
    title = "Checking…";
    body = null;
  } else if (c.tls && c.post_quantum) {
    icon = <ShieldCheck size={18} weight="fill" className="text-ok" />;
    title = "Encrypted, post-quantum";
    body = "Your browser and Confvault agreed on a hybrid post-quantum key exchange, so traffic recorded today stays private even against a future quantum computer.";
  } else if (c.tls) {
    icon = <LockKey size={18} weight="fill" className="text-accent" />;
    title = "Encrypted";
    body = "Your browser does not support post-quantum key exchange, so a classical one was used. Current Chrome, Edge and Firefox support X25519MLKEM768.";
  } else if (https) {
    icon = <LockKey size={18} weight="fill" className="text-accent" />;
    title = "Encrypted by a proxy";
    body = "HTTPS ends at a reverse proxy or load balancer in front of Confvault, so the key exchange it uses isn't visible here.";
  } else {
    icon = <LockKeyOpen size={18} weight="fill" className="text-warn" />;
    title = "Not encrypted";
    body = "This connection uses plain HTTP. Start Confvault with a TLS certificate, or put it behind an HTTPS proxy.";
  }
  return (
    <Panel>
      <PanelHeader title="Connection security" />
      <div className="flex flex-col gap-4 p-4">
        {q.error ? (
          <ErrorNote error={q.error} />
        ) : (
          <div className="flex items-start gap-3">
            <span className="mt-0.5 shrink-0">{icon}</span>
            <div className="min-w-0">
              <p className="font-medium">{title}</p>
              {body && <p className="mt-1 max-w-[60ch] text-[12.5px] text-muted">{body}</p>}
            </div>
          </div>
        )}
        {c?.tls && (
          <Facts
            columns={2}
            items={[
              ["Protocol", (c.version ?? "").replace("TLSv1_", "TLS 1.")],
              ["Key exchange", <Mono>{c.key_exchange}</Mono>],
            ]}
          />
        )}
      </div>
    </Panel>
  );
}
