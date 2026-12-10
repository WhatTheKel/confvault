import { CheckCircle, PencilSimple, Plus, ShieldCheck, Trash } from "@phosphor-icons/react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { toast } from "sonner";
import { api, call, type Schemas } from "../api/client";
import { Badge, Button, Checkbox, Confirm, Dialog, EmptyState, ErrorNote, Field, IconButton, Input, Mono, PageHeader, Panel, PanelHeader, Segmented, Skeleton, Table, Td, Textarea, Th } from "../components/ui";
import { useCan } from "../lib/auth";
import { ago, deviceUrl, num } from "../lib/format";

type Rule = Schemas["ComplianceRule"];
type Kind = Schemas["RuleKind"];

const KIND_LABEL: Record<Kind, string> = {
  must_contain: "Must contain",
  must_not_contain: "Must not contain",
};

/** Rules a configuration must or must not match, and who fails them. */
export function Compliance() {
  const write = useCan()("settings:write");
  const qc = useQueryClient();
  const rules = useQuery({ queryKey: ["compliance"], queryFn: () => call(api.GET("/compliance/rules")), refetchInterval: 30_000 });
  const [editing, setEditing] = useState<Rule | "new" | null>(null);
  const [deleting, setDeleting] = useState<Rule | null>(null);
  const [open, setOpen] = useState<Rule | null>(null);

  return (
    <>
      <PageHeader
        title="Compliance"
        description="Patterns each device's newest configuration must, or must not, contain. Devices are checked after each new version and within a few minutes of a rule change."
        actions={
          write && (
            <Button variant="primary" onClick={() => setEditing("new")}>
              <Plus size={14} /> Add rule
            </Button>
          )
        }
      />
      <Panel>
        <PanelHeader
          title={
            rules.data
              ? rules.data.noncompliant_devices === 0
                ? "Every device passes"
                : `${num(rules.data.noncompliant_devices)} device${rules.data.noncompliant_devices === 1 ? "" : "s"} failing a rule`
              : "Rules"
          }
        />
        {rules.error ? (
          <div className="p-4">
            <ErrorNote error={rules.error} />
          </div>
        ) : !rules.data ? (
          <div className="p-4">
            <Skeleton className="h-40" />
          </div>
        ) : rules.data.rules.length === 0 ? (
          <EmptyState icon={<ShieldCheck size={22} />} title="No rules yet">
            For example, "must not contain" <Mono>^ip http server</Mono>, or "must contain" <Mono>^aaa new-model</Mono> for the core group.
          </EmptyState>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Rule</Th>
                <Th>Pattern</Th>
                <Th>Groups</Th>
                <Th className="text-right">Failing</Th>
                <Th className="text-right">Passing</Th>
                {write && <Th className="w-20" />}
              </tr>
            </thead>
            <tbody>
              {rules.data.rules.map((r) => (
                <tr key={r.id} className="cursor-pointer hover:bg-surface-2/40" onClick={() => setOpen(r)}>
                  <Td>
                    <span className="font-medium">{r.name}</span>
                    {!r.enabled && (
                      <Badge className="ml-2" tone="neutral">
                        Off
                      </Badge>
                    )}
                    {r.description && <span className="block max-w-[40ch] truncate text-[12px] text-muted">{r.description}</span>}
                  </Td>
                  <Td className="max-w-[36ch]">
                    <span className="block text-[12px] text-muted">{KIND_LABEL[r.kind]}</span>
                    <Mono className="block truncate">{r.pattern}</Mono>
                  </Td>
                  <Td className="text-[12.5px] text-muted">{r.groups?.join(", ") ?? "Every group"}</Td>
                  <Td className="text-right tabular">{r.failing > 0 ? <span className="font-medium text-bad">{num(r.failing)}</span> : <span className="text-muted">0</span>}</Td>
                  <Td className="text-right tabular text-muted">{num(r.passing)}</Td>
                  {write && (
                    <Td>
                      <span className="flex justify-end gap-1" onClick={(e) => e.stopPropagation()}>
                        <IconButton label="Edit rule" onClick={() => setEditing(r)}>
                          <PencilSimple size={15} />
                        </IconButton>
                        <IconButton label="Delete rule" onClick={() => setDeleting(r)}>
                          <Trash size={15} />
                        </IconButton>
                      </span>
                    </Td>
                  )}
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Panel>
      {editing && <RuleForm rule={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
      {open && <RuleResults rule={open} onClose={() => setOpen(null)} />}
      <Confirm
        open={deleting != null}
        onOpenChange={(o) => !o && setDeleting(null)}
        title={`Delete the rule "${deleting?.name ?? ""}"?`}
        confirmLabel="Delete"
        onConfirm={async () => {
          await call(api.DELETE("/compliance/rules/{id}", { params: { path: { id: deleting!.id } } }));
          setDeleting(null);
          qc.invalidateQueries({ queryKey: ["compliance"] });
        }}
      >
        <p>Its results go too.</p>
      </Confirm>
    </>
  );
}

function RuleForm({ rule, onClose }: { rule: Rule | null; onClose: () => void }) {
  const qc = useQueryClient();
  const [name, setName] = useState(rule?.name ?? "");
  const [description, setDescription] = useState(rule?.description ?? "");
  const [kind, setKind] = useState<Kind>(rule?.kind ?? "must_not_contain");
  const [pattern, setPattern] = useState(rule?.pattern ?? "");
  const [groups, setGroups] = useState(rule?.groups?.join(", ") ?? "");
  const [enabled, setEnabled] = useState(rule?.enabled ?? true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const g = groups
      .split(",")
      .map((x) => x.trim())
      .filter(Boolean);
    const body = { name, description, kind, pattern, groups: g.length ? g : null, enabled };
    try {
      if (rule) await call(api.PUT("/compliance/rules/{id}", { params: { path: { id: rule.id } }, body }));
      else await call(api.POST("/compliance/rules", { body }));
      toast.success(rule ? "Rule saved. Devices are checked again within a few minutes." : "Rule added. Devices are checked within a few minutes.");
      qc.invalidateQueries({ queryKey: ["compliance"] });
      onClose();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={rule ? "Edit rule" : "Add rule"} wide>
      <form onSubmit={submit} className="flex flex-col gap-4">
        <Field label="Name">{(id) => <Input id={id} required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
        <Field label="Check">
          {() => (
            <Segmented
              value={kind}
              onChange={setKind}
              options={[
                { value: "must_not_contain", label: KIND_LABEL.must_not_contain },
                { value: "must_contain", label: KIND_LABEL.must_contain },
              ]}
            />
          )}
        </Field>
        <Field label="Pattern" help="A regular expression, checked against each line: ^ and $ mean the start and end of a line. Add (?i) at the start to ignore case.">
          {(id) => <Input id={id} required className="font-mono" value={pattern} onChange={(e) => setPattern(e.target.value)} placeholder="^ip http server" />}
        </Field>
        <Field label="Device groups" help="Separated by commas. Leave empty for every group.">
          {(id) => <Input id={id} value={groups} onChange={(e) => setGroups(e.target.value)} />}
        </Field>
        <Field label="Description" help="Why the rule exists, shown with it.">
          {(id) => <Textarea id={id} maxLength={1000} value={description} onChange={(e) => setDescription(e.target.value)} />}
        </Field>
        <Checkbox checked={enabled} onChange={setEnabled} label="Checked" description="A rule that is not checked has no results and sends no alerts." />
        {error != null && <ErrorNote error={error} />}
        <div className="flex justify-end gap-2">
          <Button type="button" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" type="submit" loading={busy}>
            {rule ? "Save" : "Add rule"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function RuleResults({ rule, onClose }: { rule: Rule; onClose: () => void }) {
  const [show, setShow] = useState<"failing" | "all">(rule.failing > 0 ? "failing" : "all");
  const results = useQuery({
    queryKey: ["compliance", rule.id, show],
    queryFn: () => call(api.GET("/compliance/rules/{id}/results", { params: { path: { id: rule.id }, query: { failing: show === "failing", limit: 500 } } })),
  });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={rule.name} description={`${KIND_LABEL[rule.kind]} ${rule.pattern}`} wide>
      <div className="mb-3">
        <Segmented
          value={show}
          onChange={setShow}
          options={[
            { value: "failing", label: `Failing (${num(rule.failing)})` },
            { value: "all", label: "All" },
          ]}
        />
      </div>
      {results.error ? (
        <ErrorNote error={results.error} />
      ) : !results.data ? (
        <Skeleton className="h-32" />
      ) : results.data.length === 0 ? (
        <EmptyState icon={<CheckCircle size={22} />} title={show === "failing" ? "No device fails this rule" : "Not checked yet"}>
          {show === "failing" ? null : "Devices are checked within a few minutes."}
        </EmptyState>
      ) : (
        <div className="max-h-[60vh] overflow-y-auto">
          <Table>
            <thead>
              <tr>
                <Th>Device</Th>
                <Th>Result</Th>
                <Th>Line</Th>
              </tr>
            </thead>
            <tbody>
              {results.data.map((r) => (
                <tr key={r.hostname}>
                  <Td>
                    <Link to={deviceUrl(r.hostname, r.line_no ? `?v=${r.seq}&line=${r.line_no}` : "")} className="hover:underline">
                      <Mono className="text-fg">{r.hostname}</Mono>
                    </Link>
                    <span className="block text-[12px] text-muted">{r.device_group}</span>
                  </Td>
                  <Td className="whitespace-nowrap">
                    <Badge tone={r.passed ? "ok" : "bad"}>{r.passed ? "Passes" : "Fails"}</Badge>
                    <span className="block text-[12px] text-muted">since {ago(r.since)}</span>
                  </Td>
                  <Td className="max-w-[48ch]">
                    {r.line != null ? (
                      <Mono className="block truncate" title={r.line}>
                        {r.line_no}: {r.line}
                      </Mono>
                    ) : (
                      <span className="text-[12.5px] text-muted">No matching line</span>
                    )}
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        </div>
      )}
    </Dialog>
  );
}
