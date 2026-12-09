import {
  ArrowCounterClockwise,
  ArrowLeft,
  CheckCircle,
  Play,
  Trash,
  WarningCircle,
} from "@phosphor-icons/react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { toast } from "sonner";
import { api, call, errorMessage } from "../api/client";
import { Forbidden } from "../components/Layout";
import {
  Button,
  Confirm,
  ErrorNote,
  Facts,
  Field,
  Input,
  Mono,
  Panel,
  PanelHeader,
  Skeleton,
} from "../components/ui";
import { useCan } from "../lib/auth";
import { ago, duration, num } from "../lib/format";
import { originBadge } from "./Drivers";

const TEMPLATE = `name: my_platform
description: My platform
# Regex matching the CLI prompt (multi-line mode).
prompt: '^[\\w.@()/:-]{1,64}[#>]\\s?$'
# Prefix for the section headers Confvault adds to the snapshot.
comment: '! '
pager:
  pattern: '^\\s*--More--\\s*$'
pre_commands:
  - terminal length 0
commands:
  - show version
  - cmd: show running-config
    cleanup:
      # Lines that change on every run and would create noise in diffs.
      - pattern: '^! Last configuration change'
secrets:
  - pattern: '^(snmp-server community) \\S+'
    replace: '$1 <removed>'
exit: exit
`;

type Validation = {
  /** The text this result is for. */
  text: string;
  ok: boolean;
  error?: string | null;
  name?: string | null;
  commands: string[];
};

export function DriverEditor() {
  const { name: param } = useParams();
  const isNew = param === undefined;
  const can = useCan();
  const writable = can("drivers:write");
  const qc = useQueryClient();
  const navigate = useNavigate();

  const q = useQuery({
    queryKey: ["driver", param],
    queryFn: () =>
      call(api.GET("/drivers/{name}", { params: { path: { name: param! } } })),
    enabled: !isNew && can("drivers:read"),
  });
  const all = useQuery({
    queryKey: ["drivers"],
    queryFn: () => call(api.GET("/drivers")),
    enabled: isNew && writable,
  });
  const saved = isNew ? TEMPLATE : q.data?.yaml;

  const [yaml, setYaml] = useState<string | null>(null);
  const text = yaml ?? saved ?? "";
  const dirty = yaml !== null && yaml !== saved;
  const [check, setCheck] = useState<Validation | null>(null);
  const [saving, setSaving] = useState(false);
  const [confirm, setConfirm] = useState<"delete" | "replace" | null>(null);

  // Reset the draft when moving to another driver.
  useEffect(() => {
    setYaml(null);
    setCheck(null);
  }, [param]);

  // Check the draft as the user types.
  useEffect(() => {
    if (!text) return;
    const t = setTimeout(async () => {
      try {
        setCheck({
          ...(await call(
            api.POST("/drivers/validate", { body: { yaml: text } }),
          )),
          text,
        });
      } catch (e) {
        setCheck({ ok: false, error: errorMessage(e), commands: [], text });
      }
    }, 350);
    return () => clearTimeout(t);
  }, [text]);

  // Warn before leaving with unsaved changes.
  useEffect(() => {
    if (!dirty) return;
    const h = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", h);
    return () => window.removeEventListener("beforeunload", h);
  }, [dirty]);

  const targetName = isNew ? check?.name : param;
  const nameMismatch = !isNew && check?.ok && check.name !== param;
  // Only a check of exactly this text counts; while typing, the last result
  // stays on screen but cannot enable Save or Run.
  const valid = check?.text === text && !!check.ok;
  const canSave =
    writable && (dirty || isNew) && valid && !nameMismatch && !saving;

  const save = async () => {
    if (!canSave || !targetName) return;
    if (
      isNew &&
      confirm !== "replace" &&
      all.data?.some((d) => d.name === targetName)
    ) {
      setConfirm("replace");
      return;
    }
    setSaving(true);
    try {
      const d = await call(
        api.PUT("/drivers/{name}", {
          params: { path: { name: targetName } },
          body: { yaml: text },
        }),
      );
      qc.setQueryData(["driver", targetName], d);
      qc.invalidateQueries({ queryKey: ["drivers"] });
      setYaml(null);
      toast.success(`Saved ${targetName}. Workers use it within seconds.`);
      if (isNew)
        navigate(`/drivers/${encodeURIComponent(targetName)}`, {
          replace: true,
        });
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setSaving(false);
    }
  };
  const saveRef = useRef(save);
  saveRef.current = save;
  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === "s") {
        e.preventDefault();
        saveRef.current();
      }
    };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, []);

  if (!can("drivers:read")) return <Forbidden />;
  const d = q.data;
  const reverts = d?.origin === "database" && !!d.overrides;
  const deletable = d?.origin === "database" && !d.overrides;

  return (
    <>
      <Link
        to="/drivers"
        className="mb-2 inline-flex items-center gap-1 text-[13px] text-muted hover:text-fg"
      >
        <ArrowLeft className="size-3.5" /> Drivers
      </Link>
      <div className="mb-5 flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h1 className="flex items-center gap-2 text-[20px] font-semibold tracking-tight">
            {isNew ? "New driver" : <span className="font-mono">{param}</span>}
            {d && originBadge(d)}
            {dirty && (
              <span className="text-[12.5px] font-normal text-muted">
                Unsaved changes
              </span>
            )}
          </h1>
          {d && (
            <p className="mt-0.5 text-muted">
              {d.description || "No description"}
            </p>
          )}
        </div>
        {writable && (
          <div className="flex gap-2">
            {dirty && !isNew && (
              <Button variant="ghost" onClick={() => setYaml(null)}>
                Discard
              </Button>
            )}
            {(reverts || deletable) && (
              <Button
                icon={reverts ? <ArrowCounterClockwise /> : <Trash />}
                onClick={() => setConfirm("delete")}
              >
                {reverts
                  ? `Revert to ${d!.overrides === "builtin" ? "built-in" : "file"}`
                  : "Delete"}
              </Button>
            )}
            <Button
              variant="primary"
              disabled={!canSave}
              loading={saving}
              onClick={save}
            >
              {isNew ? "Create driver" : "Save"}
            </Button>
          </div>
        )}
      </div>

      {q.error ? (
        <ErrorNote error={q.error} />
      ) : (
        <div className="grid grid-cols-1 gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
          <div className="min-w-0">
            {writable && d && d.origin !== "database" && (
              <p className="mb-3 rounded-lg border border-line bg-surface px-4 py-2.5 text-[13px] text-muted">
                Saving creates a customized copy that replaces this{" "}
                {d.origin === "builtin" ? "built-in" : "file"} driver
                everywhere. You can revert to the original at any time.
              </p>
            )}
            <Panel className="overflow-hidden">
              {!isNew && !d ? (
                <Skeleton className="m-4 h-[480px]" />
              ) : (
                <textarea
                  aria-label="Driver definition (YAML)"
                  value={text}
                  readOnly={!writable}
                  onChange={(e) => setYaml(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Tab" && !e.shiftKey && writable) {
                      e.preventDefault();
                      const el = e.currentTarget;
                      const { selectionStart: a, selectionEnd: b } = el;
                      setYaml(text.slice(0, a) + "  " + text.slice(b));
                      requestAnimationFrame(() =>
                        el.setSelectionRange(a + 2, a + 2),
                      );
                    }
                  }}
                  spellCheck={false}
                  wrap="off"
                  autoCapitalize="off"
                  autoCorrect="off"
                  className="block h-[calc(100dvh-250px)] min-h-[380px] w-full resize-y bg-surface px-4 py-3 font-mono text-[12.5px] leading-[1.6] text-fg outline-none [tab-size:2]"
                />
              )}
              <div
                className={
                  "flex min-h-10 items-start gap-2 border-t border-line px-4 py-2.5 text-[12.5px] " +
                  (check && !check.ok ? "bg-bad-soft text-bad" : "text-muted")
                }
                aria-live="polite"
              >
                {!check ? (
                  "Checking..."
                ) : !check.ok ? (
                  <>
                    <WarningCircle
                      weight="fill"
                      className="mt-px size-4 shrink-0"
                    />
                    <span className="font-mono break-all whitespace-pre-wrap">
                      {check.error}
                    </span>
                  </>
                ) : nameMismatch ? (
                  <span className="text-warn">
                    The name in the YAML is <Mono>{check.name}</Mono>. To make a
                    new driver from this one, use New driver.
                  </span>
                ) : (
                  <>
                    <CheckCircle
                      weight="fill"
                      className="mt-px size-4 shrink-0 text-ok"
                    />
                    <span>
                      Valid. Runs {check.commands.length} command
                      {check.commands.length === 1 ? "" : "s"}:{" "}
                      <Mono>{check.commands.join(", ")}</Mono>
                    </span>
                  </>
                )}
              </div>
            </Panel>
          </div>

          <div className="flex min-w-0 flex-col gap-5">
            {d && (
              <Panel className="p-4">
                <Facts
                  columns={2}
                  items={[
                    ["Devices using it", num(d.devices)],
                    [
                      "Last changed",
                      d.updated_at
                        ? `${ago(d.updated_at)}${d.updated_by ? ` by ${d.updated_by}` : ""}`
                        : "never",
                    ],
                  ]}
                />
              </Panel>
            )}
            {writable && <TestPanel yaml={text} valid={valid} />}
            <Reference />
          </div>
        </div>
      )}

      <Confirm
        open={confirm === "delete"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title={reverts ? `Revert ${param}?` : `Delete ${param}?`}
        confirmLabel={reverts ? "Revert" : "Delete"}
        onConfirm={async () => {
          await call(
            api.DELETE("/drivers/{name}", {
              params: { path: { name: param! } },
            }),
          );
          qc.invalidateQueries({ queryKey: ["drivers"] });
          setYaml(null);
          if (reverts) {
            await qc.invalidateQueries({ queryKey: ["driver", param] });
            toast.success(`${param} reverted`);
          } else {
            navigate("/drivers");
            toast.success(`${param} deleted`);
          }
        }}
      >
        {reverts
          ? "Your customized copy is deleted and every device goes back to the original definition."
          : "The driver is deleted. Devices must not use it any more."}
      </Confirm>
      <Confirm
        open={confirm === "replace"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title={`Replace ${targetName}?`}
        confirmLabel="Replace"
        onConfirm={async () => {
          await save();
          setConfirm(null);
        }}
      >
        A driver named <Mono>{targetName}</Mono> already exists. Saving replaces
        it for every device that uses it.
      </Confirm>
    </>
  );
}

function TestPanel({ yaml, valid }: { yaml: string; valid: boolean }) {
  const [hostname, setHostname] = useState("");
  const [search, setSearch] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{
    ok: boolean;
    output?: string | null;
    error?: string | null;
    took_ms: number;
    secret_warnings?: { line: number; kind: string }[];
  } | null>(null);
  const [err, setErr] = useState<unknown>(null);

  useEffect(() => {
    const t = setTimeout(() => setSearch(hostname), 200);
    return () => clearTimeout(t);
  }, [hostname]);
  const devices = useQuery({
    queryKey: ["devices", "pick", search],
    queryFn: () =>
      call(
        api.GET("/devices", {
          params: { query: { q: search || undefined, limit: 20 } },
        }),
      ),
  });

  const run = async () => {
    setBusy(true);
    setErr(null);
    setResult(null);
    try {
      setResult(
        await call(
          api.POST("/drivers/test", {
            body: { yaml, hostname: hostname.trim() },
          }),
        ),
      );
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Panel>
      <PanelHeader title="Test against a device" />
      <div className="flex flex-col gap-3 p-4">
        <p className="text-[12.5px] text-muted">
          Runs this draft once with the device's credentials and shows what it
          would store. Nothing is saved.
        </p>
        <form
          className="flex items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            run();
          }}
        >
          <Field label="Device" className="min-w-0 flex-1">
            {(id) => (
              <Input
                id={id}
                list="driver-test-devices"
                value={hostname}
                onChange={(e) => setHostname(e.target.value)}
                placeholder="hostname"
                className="font-mono"
                autoComplete="off"
              />
            )}
          </Field>
          <datalist id="driver-test-devices">
            {devices.data?.items.map((d) => (
              <option key={d.hostname} value={d.hostname}>
                {d.driver}
              </option>
            ))}
          </datalist>
          <Button
            type="submit"
            icon={<Play />}
            loading={busy}
            disabled={!valid || !hostname.trim()}
          >
            Run
          </Button>
        </form>
        {err != null && <ErrorNote error={err} />}
        {busy && <Skeleton className="h-24" />}
        {result && (
          <div className="flex flex-col gap-2">
            <p
              className={
                "text-[12.5px] " + (result.ok ? "text-ok" : "text-bad")
              }
            >
              {result.ok ? "Captured" : "Failed"} in {duration(result.took_ms)}
              {result.ok &&
                result.output &&
                `, ${num(result.output.split("\n").length)} lines`}
            </p>
            {result.ok && result.secret_warnings && result.secret_warnings.length > 0 && (
              <p role="alert" className="rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-[12.5px] text-warn">
                Possible unmasked secret{result.secret_warnings.length === 1 ? "" : "s"}:{" "}
                {result.secret_warnings.map((w) => `line ${w.line} (${w.kind})`).join(", ")}. Add a secrets rule for{" "}
                {result.secret_warnings.length === 1 ? "it" : "them"}.
              </p>
            )}
            <pre className="max-h-[420px] overflow-auto rounded-md border border-line bg-surface-2 p-3 font-mono text-[12px] leading-[1.55] whitespace-pre">
              {result.ok ? result.output : result.error}
            </pre>
          </div>
        )}
      </div>
    </Panel>
  );
}

function Reference() {
  const rows: [string, string][] = [
    [
      "name",
      "Identifier used by devices and inventory mappings. Letters, digits, _ and -.",
    ],
    ["prompt", "Regex for the CLI prompt. Output ends when it appears."],
    ["comment", "Prefix for the section headers in the snapshot."],
    [
      "pager",
      "Answers a --More-- prompt: pattern to match, and send (a space by default).",
    ],
    [
      "enable",
      "Enters privileged mode: if the prompt matches when, sends command and answers password_prompt.",
    ],
    [
      "login_answers",
      "Questions shown before the first prompt (pattern), and the line to send in reply.",
    ],
    ["pre_commands", "Run first; their output is not stored."],
    [
      "commands",
      "Stored in order. Each may have its own cleanup rules. changes_prompt: true for a command that switches mode; save: false keeps its output out.",
    ],
    [
      "cleanup",
      "Rules for lines that change on every run. A rule without replace deletes the match.",
    ],
    [
      "secrets",
      "Rules that hide passwords and keys before anything is stored.",
    ],
    ["exit", "Sent to end the session."],
  ];
  return (
    <Panel>
      <PanelHeader title="Reference" />
      <dl className="divide-y divide-line">
        {rows.map(([k, v]) => (
          <div key={k} className="px-4 py-2">
            <dt>
              <Mono className="text-[12.5px] font-medium">{k}</Mono>
            </dt>
            <dd className="mt-0.5 text-[12.5px] text-muted">{v}</dd>
          </div>
        ))}
      </dl>
    </Panel>
  );
}
