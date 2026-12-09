import { Vault, Fingerprint } from "@phosphor-icons/react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useSearchParams } from "react-router";
import { api, call } from "../api/client";
import { Button, ErrorNote, Field, Input } from "../components/ui";
import { useVersion } from "../lib/version";

export function Login() {
  const [params] = useSearchParams();
  const qc = useQueryClient();
  const sso = useQuery({ queryKey: ["sso-info"], queryFn: () => call(api.GET("/auth/sso")) });
  const version = useVersion();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(params.get("sso_error") ? new Error(params.get("sso_error")!) : null);
  const next = params.get("next") || "/";
  const safeNext = next.startsWith("/") && !next.startsWith("//") ? next : "/";

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await call(api.POST("/auth/login", { body: { username, password } }));
      await qc.invalidateQueries({ queryKey: ["me"] });
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  }

  return (
    <div className="flex min-h-[100dvh] items-center justify-center px-4 py-12">
      <div className="w-full max-w-[360px]">
        <div className="mb-8 flex items-center gap-2.5">
          <span className="flex size-8 items-center justify-center rounded-md bg-accent text-accent-fg">
            <Vault size={18} weight="bold" />
          </span>
          <span className="text-[17px] font-semibold tracking-tight">Confvault</span>
        </div>
        <h1 className="text-[20px] font-semibold tracking-tight">Sign in</h1>
        <p className="mt-1 text-muted">Configuration history for your network.</p>

        <div className="mt-6 rounded-lg border border-line bg-surface p-5 shadow-panel">
          {sso.data?.enabled && (
            <>
              <Button
                className="w-full"
                icon={<Fingerprint size={16} />}
                onClick={() => {
                  window.location.href = `${sso.data!.login_url}?return_to=${encodeURIComponent(safeNext)}`;
                }}
              >
                Continue with {sso.data.display_name}
              </Button>
              <div className="my-4 flex items-center gap-3 text-[12px] text-faint">
                <span className="h-px flex-1 bg-line" /> or with a local account <span className="h-px flex-1 bg-line" />
              </div>
            </>
          )}
          <form onSubmit={submit} className="flex flex-col gap-4">
            <Field label="Username">
              {(id) => (
                <Input id={id} autoComplete="username" autoFocus value={username} onChange={(e) => setUsername(e.target.value)} required />
              )}
            </Field>
            <Field label="Password">
              {(id) => (
                <Input
                  id={id}
                  type="password"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
              )}
            </Field>
            {error != null && <ErrorNote error={error} />}
            <Button variant="primary" type="submit" loading={busy} className="w-full">
              Sign in
            </Button>
          </form>
        </div>
        {version && <p className="mt-6 text-center font-mono text-[11.5px] text-faint">Confvault v{version}</p>}
      </div>
    </div>
  );
}
