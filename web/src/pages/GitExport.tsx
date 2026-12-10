import { CheckCircle, Copy, GitBranch, Key, WarningCircle } from "@phosphor-icons/react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { api, call, type Schemas } from "../api/client";
import { Badge, Button, Confirm, ErrorNote, Facts, Field, Input, Mono, PageHeader, Panel, PanelHeader, Skeleton, Switch, cx } from "../components/ui";
import { useCan } from "../lib/auth";
import { copyText } from "../lib/clipboard";
import { ago, datetime, num } from "../lib/format";

type View = Schemas["GitExport"];
type Config = Schemas["GitExportConfig"];
type Draft = {
  enabled: boolean;
  remote_url: string;
  branch: string;
  author_name: string;
  author_email: string;
  https_username: string;
  /** Typed token; empty keeps the saved one. */
  token: string;
  removeToken: boolean;
};

const toDraft = (c: Config): Draft => ({
  enabled: c.enabled,
  remote_url: c.remote_url ?? "",
  branch: c.branch ?? "main",
  author_name: c.author_name ?? "Confvault",
  author_email: c.author_email ?? "confvault@localhost",
  https_username: c.https_username ?? "",
  token: "",
  removeToken: false,
});

/** Same rules as the server: ssh://, user@host:path or https://. */
function remoteKind(url: string): "ssh" | "https" | "none" | "invalid" {
  const u = url.trim();
  if (!u) return "none";
  if (/\s/.test(u) || u.startsWith("-")) return "invalid";
  if (/^https:\/\/.+/.test(u)) return "https";
  if (/^ssh:\/\/.+/.test(u)) return "ssh";
  if (!u.includes("://") && /^[^/:]+:.+/.test(u)) return "ssh";
  return "invalid";
}

export function GitExport() {
  const can = useCan();
  const write = can("settings:write");
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["git-export"],
    queryFn: () => call(api.GET("/settings/git")),
    refetchInterval: (query) => (query.state.data?.status.running_since ? 2_000 : 10_000),
  });
  const [draft, setDraft] = useState<Draft | null>(null);
  useEffect(() => {
    if (q.data && !draft) setDraft(toDraft(q.data.config));
  }, [q.data, draft]);
  const [confirm, setConfirm] = useState<"key" | "hostkey" | null>(null);
  const [saving, setSaving] = useState(false);

  const saved = q.data;
  const kind = draft ? remoteKind(draft.remote_url) : "none";
  const dirty =
    !!saved && !!draft && (JSON.stringify({ ...toDraft(saved.config), token: "", removeToken: false }) !== JSON.stringify({ ...draft, token: "", removeToken: false }) || draft.token.trim() !== "" || draft.removeToken);
  const set = (patch: Partial<Draft>) => setDraft((d) => (d ? { ...d, ...patch } : d));

  const apply = (v: View) => {
    qc.setQueryData(["git-export"], v);
    setDraft(toDraft(v.config));
  };
  const save = async () => {
    if (!draft) return;
    setSaving(true);
    try {
      const v = await call(
        api.PUT("/settings/git", {
          body: {
            enabled: draft.enabled,
            remote_url: draft.remote_url.trim() || null,
            branch: draft.branch.trim(),
            author_name: draft.author_name.trim(),
            author_email: draft.author_email.trim(),
            https_username: kind === "https" ? draft.https_username.trim() || null : saved?.config.https_username ?? null,
            https_token: draft.removeToken ? "" : draft.token.trim() || undefined,
          },
        }),
      );
      apply(v);
      toast.success(v.config.enabled ? "Git export saved; exporting now" : "Git export saved");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setSaving(false);
    }
  };
  const run = async () => {
    try {
      await call(api.POST("/settings/git/run"));
      toast.success("Export started");
      setTimeout(() => qc.invalidateQueries({ queryKey: ["git-export"] }), 800);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    }
  };

  if (q.error) return <ErrorNote error={q.error} />;

  return (
    <>
      <PageHeader
        title="Git export"
        description="Writes every configuration change as a commit to a Git repository, one file per device in a folder per group, and pushes it to your Git server. The database stays the source of truth: the repository can be rebuilt from it at any time."
      />
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className="flex min-w-0 flex-col gap-4">
          <Panel>
            <PanelHeader title="Repository" />
            {!draft ? (
              <div className="flex flex-col gap-3 p-4">
                <Skeleton className="h-6 w-1/2" />
                <Skeleton className="h-9 w-full" />
                <Skeleton className="h-9 w-2/3" />
              </div>
            ) : (
              <fieldset disabled={!write} className="flex flex-col gap-5 p-4">
                <div>
                  <Switch checked={draft.enabled} onChange={(enabled) => set({ enabled })} label="Export to Git" />
                  <p className="mt-1 max-w-[62ch] pl-[42px] text-[12px] leading-4 text-muted">
                    Checks for new versions every minute. Turning it on the first time exports the full history the database still holds.
                  </p>
                </div>
                <Field
                  label="Remote URL"
                  error={kind === "invalid" ? "Use an ssh://, user@host:path or https:// URL." : null}
                  help={
                    kind === "none"
                      ? "Optional. Without one, the repository stays on this server only."
                      : "Use an empty repository or a new branch: Confvault never force-pushes."
                  }
                >
                  {(id) => (
                    <Input
                      id={id}
                      className="font-mono text-[12.5px]"
                      placeholder="git@gitlab.example.com:netops/configs.git"
                      spellCheck={false}
                      autoComplete="off"
                      value={draft.remote_url}
                      onChange={(e) => set({ remote_url: e.target.value })}
                    />
                  )}
                </Field>
                <div className="grid gap-4 sm:grid-cols-3">
                  <Field label="Branch">
                    {(id) => <Input id={id} className="font-mono text-[12.5px]" spellCheck={false} value={draft.branch} onChange={(e) => set({ branch: e.target.value })} />}
                  </Field>
                  <Field label="Commit author">
                    {(id) => <Input id={id} value={draft.author_name} onChange={(e) => set({ author_name: e.target.value })} />}
                  </Field>
                  <Field label="Author email">
                    {(id) => <Input id={id} type="email" value={draft.author_email} onChange={(e) => set({ author_email: e.target.value })} />}
                  </Field>
                </div>
              </fieldset>
            )}
          </Panel>

          {draft && saved && kind === "ssh" && (
            <Panel>
              <PanelHeader
                title="SSH deploy key"
                actions={
                  write && (
                    <Button size="sm" icon={<Key size={14} />} onClick={() => (saved.ssh_public_key ? setConfirm("key") : newKey(apply))}>
                      {saved.ssh_public_key ? "Replace key" : "Create deploy key"}
                    </Button>
                  )
                }
              />
              <div className="flex flex-col gap-4 p-4">
                {saved.ssh_public_key ? (
                  <>
                    <p className="max-w-[70ch] text-muted">
                      Add this public key to the repository as a deploy key <strong className="font-medium text-fg">with write access</strong>. The private key is
                      encrypted in the database and never leaves Confvault.
                    </p>
                    <div className="flex items-start gap-2 rounded-md border border-line bg-surface-2 p-2.5">
                      <Mono className="min-w-0 flex-1 break-all leading-5 select-all">{saved.ssh_public_key}</Mono>
                      <Button
                        size="sm"
                        variant="ghost"
                        icon={<Copy size={14} />}
                        onClick={async () => {
                          await copyText(saved.ssh_public_key!);
                          toast.success("Public key copied");
                        }}
                      >
                        Copy
                      </Button>
                    </div>
                  </>
                ) : (
                  <p className="max-w-[70ch] text-muted">
                    Confvault pushes with its own SSH key. Create one, then add its public key to the repository as a deploy key with write access.
                  </p>
                )}
                <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line pt-3.5">
                  <div className="min-w-0">
                    <p className="text-[12.5px] font-medium">Server host key</p>
                    <p className="text-[12px] text-muted">
                      {saved.host_key_known
                        ? "Recorded on the first connection; a different key is refused."
                        : "Not connected yet. The key the server presents first is trusted from then on."}
                    </p>
                  </div>
                  {write && saved.host_key_known && (
                    <Button size="sm" variant="ghost" onClick={() => setConfirm("hostkey")}>
                      Trust new host key
                    </Button>
                  )}
                </div>
              </div>
            </Panel>
          )}

          {draft && saved && kind === "https" && (
            <Panel>
              <PanelHeader title="HTTPS token" />
              <fieldset disabled={!write} className="grid gap-4 p-4 sm:grid-cols-2">
                <Field label="User name" help="GitLab: any name for a project token. GitHub: your user name or x-access-token.">
                  {(id) => (
                    <Input id={id} placeholder="confvault" autoComplete="off" value={draft.https_username} onChange={(e) => set({ https_username: e.target.value })} />
                  )}
                </Field>
                <Field
                  label="Token"
                  help={
                    draft.removeToken ? (
                      <>
                        The saved token will be removed.{" "}
                        <button type="button" className="text-accent hover:underline" onClick={() => set({ removeToken: false })}>
                          Keep it
                        </button>
                      </>
                    ) : saved.has_https_token ? (
                      <>
                        A token is saved; type a new one to replace it.{" "}
                        <button type="button" className="text-accent hover:underline" onClick={() => set({ removeToken: true, token: "" })}>
                          Remove
                        </button>
                      </>
                    ) : (
                      "Needs permission to push to the repository. Stored encrypted."
                    )
                  }
                >
                  {(id) => (
                    <Input
                      id={id}
                      type="password"
                      autoComplete="new-password"
                      placeholder={saved.has_https_token && !draft.removeToken ? "••••••••••••" : ""}
                      disabled={draft.removeToken}
                      value={draft.token}
                      onChange={(e) => set({ token: e.target.value })}
                    />
                  )}
                </Field>
              </fieldset>
            </Panel>
          )}

          {write && draft && (
            <div className="flex flex-wrap items-center gap-3">
              <Button variant="primary" disabled={!dirty || kind === "invalid" || saving} loading={saving} onClick={save}>
                Save
              </Button>
              <Button variant="ghost" disabled={!dirty || saving} onClick={() => saved && setDraft(toDraft(saved.config))}>
                Discard changes
              </Button>
              {draft.enabled && kind === "ssh" && !saved?.ssh_public_key && (
                <p className="text-[12.5px] text-muted">Create a deploy key before the first push.</p>
              )}
            </div>
          )}
        </div>

        <StatusPanel view={saved} write={write} dirty={dirty} onRun={run} />
      </div>

      <Confirm
        open={confirm === "key"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title="Replace the deploy key?"
        confirmLabel="Replace key"
        onConfirm={() => newKey(apply)}
      >
        <p>
          Pushes fail until you add the new public key to the repository. Remove the old one from the Git server afterwards; Confvault forgets it
          right away.
        </p>
      </Confirm>
      <Confirm
        open={confirm === "hostkey"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title="Trust a new host key?"
        confirmLabel="Trust new key"
        onConfirm={async () => {
          apply(await call(api.DELETE("/settings/git/host-key")));
          toast.success("The next connection's host key will be trusted");
        }}
      >
        <p>
          Do this only if the Git server was reinstalled or moved. Confvault will accept whatever key the server presents next, so an attacker in the
          network path at that moment could intercept the push.
        </p>
      </Confirm>
    </>
  );
}

async function newKey(apply: (v: View) => void) {
  try {
    apply(await call(api.POST("/settings/git/ssh-key")));
    toast.success("Deploy key created: add it to the repository");
  } catch (e) {
    toast.error(e instanceof Error ? e.message : String(e));
  }
}

function StatusPanel({ view, write, dirty, onRun }: { view?: View; write: boolean; dirty: boolean; onRun: () => void }) {
  const s = view?.status;
  const running = !!s?.running_since;
  const enabled = !!view?.config.enabled;
  const state = !view
    ? null
    : running
      ? { tone: "accent" as const, label: "Exporting" }
      : !enabled
        ? { tone: "neutral" as const, label: "Off" }
        : s?.error
          ? { tone: "bad" as const, label: "Failing" }
          : s?.last_success
            ? { tone: "ok" as const, label: "Up to date" }
            : { tone: "neutral" as const, label: "Waiting for first run" };
  return (
    <Panel className="self-start">
      <PanelHeader
        title={
          <span className="flex items-center gap-2">
            Status {state && <Badge tone={state.tone}>{state.label}</Badge>}
          </span>
        }
        actions={
          write &&
          enabled && (
            <Button size="sm" disabled={dirty || running} title={dirty ? "Save or discard your changes first" : undefined} onClick={onRun}>
              Export now
            </Button>
          )
        }
      />
      <div className="flex flex-col gap-4 p-4">
        {!view ? (
          <Skeleton className="h-28" />
        ) : !s?.last_run && !running ? (
          <div className="flex items-start gap-3 text-muted">
            <GitBranch size={18} className="mt-0.5 shrink-0 text-faint" />
            <p>{enabled ? "The first export starts within a minute." : "Nothing exported yet. Turn the export on to start."}</p>
          </div>
        ) : (
          <>
            {s?.error && (
              <div role="alert" className="flex items-start gap-2 rounded-md border border-bad/30 bg-bad-soft px-3 py-2 text-[12.5px] text-bad">
                <WarningCircle size={16} className="mt-px shrink-0" />
                <p className="min-w-0 break-words">{s.error}</p>
              </div>
            )}
            <Facts
              columns={2}
              items={[
                ["Last run", s?.last_run ? <span title={datetime(s.last_run)}>{ago(s.last_run)}</span> : "—"],
                ["Last success", s?.last_success ? <span title={datetime(s.last_success)}>{ago(s.last_success)}</span> : "—"],
                ["Commits in last run", <span className="tabular">{num(s?.committed ?? 0)}</span>],
                [
                  "Pushed",
                  !view.config.remote_url ? (
                    <span className="text-muted">No remote</span>
                  ) : s?.pushed ? (
                    <span className="flex items-center gap-1">
                      <CheckCircle size={14} weight="fill" className="text-ok" /> Yes
                    </span>
                  ) : s?.error ? (
                    "No"
                  ) : (
                    <span className="text-muted">Nothing new</span>
                  ),
                ],
                ["Head", s?.head ? <Mono title={s.head}>{s.head.slice(0, 10)}</Mono> : "—"],
                ["Up to version", s?.exported_through != null ? <span className="tabular">#{num(s.exported_through)}</span> : "—"],
              ]}
            />
          </>
        )}
        {view?.repo_dir && (
          <p className={cx("border-t border-line pt-3 text-[12px] text-muted")}>
            Repository on this server: <Mono className="text-[12px] break-all text-fg">{view.repo_dir}</Mono>
          </p>
        )}
      </div>
    </Panel>
  );
}
