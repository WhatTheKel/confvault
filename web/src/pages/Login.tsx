import { Eye, EyeSlash, Fingerprint, ShieldCheck, Vault, Warning } from "@phosphor-icons/react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type KeyboardEvent } from "react";
import { useSearchParams } from "react-router";
import { api, call } from "../api/client";
import { Badge, Button, ErrorNote, Field, Input, cx } from "../components/ui";
import { useVersion } from "../lib/version";
import diffDark from "../assets/login-diff-dark.webp";
import diffLight from "../assets/login-diff-light.webp";

/** "TLSv1_3" -> "TLS 1.3". */
const tlsLabel = (v?: string | null) => (v ? v.replace(/^TLSv?/i, "TLS ").replace("_", ".") : "TLS");

/** Plain HTTP to anything but this machine sends the password in clear text. */
function insecurePage(): boolean {
  if (location.protocol !== "http:") return false;
  return !["localhost", "127.0.0.1", "[::1]"].includes(location.hostname);
}

export function Login() {
  const [params] = useSearchParams();
  const qc = useQueryClient();
  const sso = useQuery({ queryKey: ["sso-info"], queryFn: () => call(api.GET("/auth/sso")) });
  const version = useVersion();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [capsLock, setCapsLock] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(params.get("sso_error") ? new Error(params.get("sso_error")!) : null);
  const next = params.get("next") || "/";
  const safeNext = next.startsWith("/") && !next.startsWith("//") ? next : "/";
  const insecure = insecurePage();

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

  const watchCaps = (e: KeyboardEvent<HTMLInputElement>) => setCapsLock(e.getModifierState("CapsLock"));

  return (
    <div className="grid min-h-[100dvh] lg:grid-cols-[minmax(440px,5fr)_7fr]">
      <main className="flex min-w-0 flex-col bg-surface px-6 py-7 sm:px-10 lg:px-14">
        <div className="flex items-center gap-2.5">
          <span className="flex size-8 items-center justify-center rounded-md bg-accent text-accent-fg">
            <Vault size={18} weight="bold" />
          </span>
          <span className="text-[16px] font-semibold tracking-tight">Confvault</span>
        </div>

        <div className="flex flex-1 items-center py-14">
          <div className="animate-rise w-full max-w-[360px]">
            <h1 className="text-[26px] leading-tight font-semibold tracking-tight">Sign in</h1>
            <p className="mt-1.5 text-[14px] text-muted">Configuration history for your network.</p>

            {insecure && (
              <div role="alert" className="mt-6 flex gap-2.5 rounded-lg border border-warn/30 bg-warn-soft px-3.5 py-3 text-[12.5px]">
                <Warning size={16} className="mt-0.5 shrink-0 text-warn" />
                <p>
                  <span className="font-medium text-warn">This page isn't using HTTPS.</span>{" "}
                  <span className="text-muted">Your password would travel unencrypted. Ask your administrator to turn on HTTPS.</span>
                </p>
              </div>
            )}

            {sso.data?.enabled && (
              <>
                <div className="mt-7 flex flex-col gap-2.5">
                  {sso.data.providers.map((p) => (
                    <Button
                      key={p.id}
                      className="h-10 w-full"
                      icon={<Fingerprint size={16} />}
                      onClick={() => {
                        window.location.href = `${p.login_url}?return_to=${encodeURIComponent(safeNext)}`;
                      }}
                    >
                      Continue with {p.display_name}
                    </Button>
                  ))}
                </div>
                <div className="my-5 flex items-center gap-3 text-[12px] text-faint">
                  <span className="h-px flex-1 bg-line" /> or with a local account <span className="h-px flex-1 bg-line" />
                </div>
              </>
            )}

            <form onSubmit={submit} className={cx("flex flex-col gap-4", !sso.data?.enabled && "mt-7")}>
              <Field label="Username">
                {(id) => (
                  <Input
                    id={id}
                    className="h-10"
                    autoComplete="username"
                    autoCapitalize="none"
                    spellCheck={false}
                    autoFocus
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    onKeyUp={watchCaps}
                    required
                  />
                )}
              </Field>
              <Field label="Password">
                {(id) => (
                  <>
                    <div className="relative">
                      <Input
                        id={id}
                        className="h-10 pr-10"
                        type={showPassword ? "text" : "password"}
                        autoComplete="current-password"
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        onKeyUp={watchCaps}
                        onKeyDown={watchCaps}
                        onBlur={() => setCapsLock(false)}
                        aria-describedby={capsLock ? `${id}-caps` : undefined}
                        required
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword(!showPassword)}
                        aria-label={showPassword ? "Hide password" : "Show password"}
                        aria-pressed={showPassword}
                        className="absolute inset-y-0 right-0 flex w-10 items-center justify-center rounded-r-md text-faint transition-colors hover:text-fg"
                      >
                        {showPassword ? <EyeSlash size={16} /> : <Eye size={16} />}
                      </button>
                    </div>
                    {capsLock && (
                      <p id={`${id}-caps`} className="text-[12px] text-warn" aria-live="polite">
                        Caps Lock is on.
                      </p>
                    )}
                  </>
                )}
              </Field>
              {error != null && <ErrorNote error={error} />}
              <Button variant="primary" type="submit" loading={busy} className="mt-1 h-10 w-full active:scale-[0.99]">
                Sign in
              </Button>
            </form>
          </div>
        </div>

        <footer className="flex items-center justify-between gap-4 text-[12px] text-faint">
          {version ? <span className="font-mono">Confvault v{version}</span> : <span />}
          <ConnectionSummary className="lg:hidden" />
        </footer>
      </main>

      <aside className="hidden min-w-0 flex-col overflow-hidden border-l border-line bg-surface-2 lg:flex">
        <div className="animate-fade px-14 pt-[11vh]">
          <h2 className="max-w-[16ch] text-[34px] leading-[1.12] font-semibold tracking-tight text-fg">
            Every configuration change, on record.
          </h2>
          <p className="mt-4 max-w-[42ch] text-[15px] leading-relaxed text-muted">
            Confvault backs up your routers, switches and firewalls on a schedule, hides their passwords and shows exactly what
            changed.
          </p>
          <ConnectionPanel ssoName={sso.data?.enabled ? sso.data.providers.map((p) => p.display_name).join(" or ") : null} />
        </div>

        {/* A real capture of the Changes view (demo data), bleeding off the bottom right. */}
        <div className="relative mt-12 min-h-[120px] flex-1">
          <div className="animate-rise absolute top-0 -right-12 left-14 min-w-[940px] overflow-hidden rounded-tl-xl border-t border-l border-line-strong shadow-panel [--rise-delay:120ms]">
            <img src={diffLight} width={940} height={649} loading="lazy" alt={DIFF_ALT} className="block dark:hidden h-auto w-full" />
            <img src={diffDark} width={940} height={649} loading="lazy" alt={DIFF_ALT} className="hidden dark:block h-auto w-full" />
          </div>
        </div>
      </aside>
    </div>
  );
}

const DIFF_ALT = "The Changes view in Confvault, showing the lines added and removed between two versions of a router configuration";

function useConnection() {
  return useQuery({ queryKey: ["connection"], queryFn: () => call(api.GET("/connection")), staleTime: Infinity });
}

/** What protects this connection, from the server's side of the handshake. */
function ConnectionPanel({ ssoName }: { ssoName?: string | null }) {
  const c = useConnection().data;
  const https = location.protocol === "https:";
  const rows: [string, React.ReactNode][] = [];
  if (c?.tls) {
    rows.push(["Encryption", tlsLabel(c.version)]);
    rows.push([
      "Key exchange",
      <span className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-[12.5px]">{c.key_exchange ?? "unknown"}</span>
        {c.post_quantum ? <Badge tone="ok">Post-quantum</Badge> : <Badge>Classical</Badge>}
      </span>,
    ]);
  } else if (c) {
    rows.push(["Encryption", https ? "HTTPS, handled by a proxy in front of Confvault" : "None (plain HTTP)"]);
  }
  rows.push(["Sign-in", ssoName ? `Local account or ${ssoName}` : "Local account"]);

  return (
    <section aria-labelledby="conn-title" className="mt-8">
      <h3 id="conn-title" className="flex items-center gap-1.5 text-[12.5px] font-medium text-muted">
        <ShieldCheck size={15} />
        This connection
      </h3>
      <dl className="mt-2.5 flex flex-wrap gap-x-9 gap-y-3 text-[13px]">
        {rows.map(([k, v]) => (
          <div key={k}>
            <dt className="text-[12px] text-faint">{k}</dt>
            <dd className="mt-0.5 text-fg">{v}</dd>
          </div>
        ))}
      </dl>
      {c?.tls && !c.post_quantum && (
        <p className="mt-3 max-w-[48ch] text-[12px] text-faint">
          This browser didn't offer a post-quantum key exchange. Recent versions of most browsers do.
        </p>
      )}
    </section>
  );
}

/** One line for small screens, where the panel is hidden. */
function ConnectionSummary({ className }: { className?: string }) {
  const c = useConnection().data;
  if (!c?.tls) return null;
  return (
    <span className={cx("flex items-center gap-1.5", className)}>
      <ShieldCheck size={13} />
      {tlsLabel(c.version)}
      {c.post_quantum && ", post-quantum"}
    </span>
  );
}
