import { BookOpen, CaretRight, Copy, DownloadSimple, Globe, Key, MagnifyingGlass } from "@phosphor-icons/react";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { toast } from "sonner";
import { Badge, Button, EmptyState, ErrorNote, Input, PageHeader, Panel, Skeleton, buttonClass, cx } from "../components/ui";
import { copyText } from "../lib/clipboard";

/* A loose view of the parts of OpenAPI 3.1 this page reads. */
type Schema = {
  $ref?: string;
  type?: string | string[];
  format?: string;
  description?: string;
  enum?: unknown[];
  items?: Schema;
  properties?: Record<string, Schema>;
  required?: string[];
  allOf?: Schema[];
  oneOf?: Schema[];
  anyOf?: Schema[];
  additionalProperties?: boolean | Schema;
  default?: unknown;
};
type Param = { name: string; in: string; description?: string; required?: boolean; schema?: Schema };
type Media = Record<string, { schema?: Schema }>;
type Operation = {
  operationId: string;
  summary?: string;
  description?: string;
  tags?: string[];
  parameters?: Param[];
  requestBody?: { content: Media; required?: boolean };
  responses: Record<string, { description?: string; content?: Media }>;
  security?: Record<string, string[]>[];
};
type Doc = {
  info: { title: string; version: string };
  tags?: { name: string; description?: string }[];
  paths: Record<string, Record<string, Operation>>;
  components: { schemas: Record<string, Schema> };
};
type Endpoint = { method: string; path: string; op: Operation; tag: string; permission?: string; text: string };

const METHODS = ["get", "post", "put", "patch", "delete"];
const TAG_LABELS: Record<string, string> = {
  auth: "Sign-in",
  devices: "Devices",
  configs: "Configurations",
  credentials: "Credentials",
  sources: "Inventory sources",
  drivers: "Drivers",
  settings: "Settings",
  notifications: "Notifications",
  admin: "Users and access",
  system: "System",
};
const tagLabel = (t: string) => TAG_LABELS[t] ?? t;

function useOpenApi() {
  return useQuery({
    queryKey: ["openapi"],
    queryFn: async () => {
      const r = await fetch("/api/v1/openapi.json");
      if (!r.ok) throw new Error(`Couldn't load the API description (HTTP ${r.status}).`);
      return (await r.json()) as Doc;
    },
    staleTime: Infinity,
  });
}

/** Split "Permission: ..." (the last paragraph of each description) from the rest. */
function splitPermission(op: Operation): { text: string; permission?: string } {
  const full = [op.summary, op.description].filter(Boolean).join("\n\n");
  const m = full.match(/(?:^|\n)\s*Permission:\s*([\s\S]+?)\s*$/);
  if (!m) return { text: full };
  return { text: full.slice(0, m.index).trim(), permission: m[1].replace(/\.$/, "") };
}

function flatten(doc: Doc): Endpoint[] {
  const out: Endpoint[] = [];
  for (const [path, item] of Object.entries(doc.paths)) {
    for (const method of METHODS) {
      const op = item[method];
      if (!op) continue;
      out.push({ method, path, op, tag: op.tags?.[0] ?? "other", ...splitPermission(op) });
    }
  }
  return out;
}

/* ----- schemas ----- */

const refName = (ref: string) => ref.split("/").pop()!;

function resolve(doc: Doc, s: Schema | undefined): Schema {
  if (!s) return {};
  if (s.$ref) return resolve(doc, doc.components.schemas[refName(s.$ref)]);
  if (s.allOf) {
    const merged: Schema = { type: "object", properties: {}, required: [] };
    for (const part of s.allOf.map((p) => resolve(doc, p))) {
      Object.assign(merged.properties!, part.properties);
      merged.required!.push(...(part.required ?? []));
      merged.description ??= part.description;
    }
    return { ...merged, description: s.description ?? merged.description };
  }
  return s;
}

function types(s: Schema): { list: string[]; nullable: boolean } {
  const t = Array.isArray(s.type) ? s.type : s.type ? [s.type] : [];
  return { list: t.filter((x) => x !== "null"), nullable: t.includes("null") };
}

/** A short type label: "string", "Device", "Device[]", "ok | failed". */
function typeLabel(doc: Doc, s: Schema | undefined): string {
  if (!s) return "any";
  if (s.$ref) return refName(s.$ref);
  if (s.enum) return s.enum.map((v) => JSON.stringify(v)).join(" | ");
  const alts = s.oneOf ?? s.anyOf;
  if (alts) {
    const parts = alts.filter((a) => a.type !== "null").map((a) => typeLabel(doc, a));
    return [...new Set(parts)].join(" | ") || "any";
  }
  if (s.allOf?.length === 1) return typeLabel(doc, s.allOf[0]);
  if (s.allOf) return "object";
  const { list } = types(s);
  if (list[0] === "array") return `${typeLabel(doc, s.items)}[]`;
  if (list[0] === "object" && s.additionalProperties && typeof s.additionalProperties === "object")
    return `map of ${typeLabel(doc, s.additionalProperties)}`;
  return (list.join(" | ") || "any") + (s.format && !["int32", "int64"].includes(s.format) ? ` (${s.format})` : "");
}

function isNullable(s: Schema | undefined): boolean {
  if (!s) return false;
  if (types(s).nullable) return true;
  return !!(s.oneOf ?? s.anyOf)?.some((a) => a.type === "null");
}

/** The object schema a field leads to, if it has fields of its own. */
function objectOf(doc: Doc, s: Schema | undefined): Schema | null {
  if (!s) return null;
  if (s.oneOf ?? s.anyOf) {
    const real = (s.oneOf ?? s.anyOf)!.filter((a) => a.type !== "null");
    return real.length === 1 ? objectOf(doc, real[0]) : null;
  }
  const r = resolve(doc, s);
  if (types(r).list[0] === "array") return objectOf(doc, r.items);
  return r.properties && Object.keys(r.properties).length ? r : null;
}

function Fields({ doc, schema, depth = 0 }: { doc: Doc; schema: Schema; depth?: number }) {
  const r = resolve(doc, schema);
  const props = Object.entries(r.properties ?? {});
  if (!props.length) {
    return <p className="text-[12.5px] text-muted">{typeLabel(doc, schema)}</p>;
  }
  const required = new Set(r.required ?? []);
  return (
    <div className={cx("overflow-hidden rounded-md border border-line", depth > 0 && "mt-2")}>
      <table className="w-full text-left text-[12.5px]">
        <tbody className="divide-y divide-line">
          {props.map(([name, s]) => (
            <FieldRow key={name} doc={doc} name={name} schema={s} required={required.has(name)} depth={depth} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

function FieldRow({ doc, name, schema, required, depth }: { doc: Doc; name: string; schema: Schema; required: boolean; depth: number }) {
  const [open, setOpen] = useState(false);
  const nested = depth < 4 ? objectOf(doc, schema) : null;
  const description = schema.description ?? (schema.$ref ? undefined : resolve(doc, schema).description);
  return (
    <tr className="align-top">
      <td className="w-[34%] px-3 py-2">
        <span className="font-mono text-fg">{name}</span>
        {required && <span className="ml-1.5 text-[11px] text-faint">required</span>}
      </td>
      <td className="px-3 py-2">
        <span className="font-mono text-muted">
          {typeLabel(doc, schema)}
          {isNullable(schema) && <span className="text-faint"> | null</span>}
        </span>
        {description && <p className="mt-0.5 text-muted">{rich(description)}</p>}
        {nested && (
          <>
            <button
              type="button"
              onClick={() => setOpen(!open)}
              className="mt-1 inline-flex items-center gap-1 text-[12px] text-accent hover:underline"
              aria-expanded={open}
            >
              <CaretRight size={11} className={cx("transition-transform", open && "rotate-90")} />
              {open ? "Hide fields" : "Show fields"}
            </button>
            {open && <Fields doc={doc} schema={nested} depth={depth + 1} />}
          </>
        )}
      </td>
    </tr>
  );
}

/* ----- text ----- */

/** Plain text with `code` spans. */
function rich(text: string): ReactNode {
  return text.split(/(`[^`]+`)/g).map((part, i) =>
    part.startsWith("`") && part.endsWith("`") && part.length > 2 ? (
      <code key={i} className="rounded bg-surface-2 px-1 py-px font-mono text-[0.92em] text-fg">
        {part.slice(1, -1)}
      </code>
    ) : (
      part
    ),
  );
}

function Paragraphs({ text }: { text: string }) {
  return (
    <>
      {text
        .split(/\n\s*\n/)
        .map((p) => p.replace(/\s*\n\s*/g, " ").trim())
        .filter(Boolean)
        .map((p, i) => (
          <p key={i} className="text-muted">
            {rich(p)}
          </p>
        ))}
    </>
  );
}

/* ----- curl ----- */

function example(doc: Doc, s: Schema | undefined, depth = 0): unknown {
  if (!s || depth > 3) return null;
  const alts = s.oneOf ?? s.anyOf;
  if (alts) return example(doc, alts.find((a) => a.type !== "null"), depth);
  const r = resolve(doc, s);
  if (r.default !== undefined) return r.default;
  if (r.enum) return r.enum[0];
  const t = types(r).list[0];
  if (t === "array") return [];
  if (t === "integer" || t === "number") return 0;
  if (t === "boolean") return false;
  if (t === "string") return "";
  if (r.properties) {
    const req = r.required?.length ? new Set(r.required) : null;
    return Object.fromEntries(
      Object.entries(r.properties)
        .filter(([k]) => !req || req.has(k))
        .map(([k, v]) => [k, example(doc, v, depth + 1)]),
    );
  }
  return {};
}

function curlFor(doc: Doc, e: Endpoint): string {
  const query = (e.op.parameters ?? []).filter((p) => p.in === "query" && p.required).map((p) => `${p.name}=...`);
  const url = `${location.origin}/api/v1${e.path}${query.length ? `?${query.join("&")}` : ""}`;
  const lines = [`curl${e.method === "get" ? "" : ` -X ${e.method.toUpperCase()}`} "${url}"`];
  const isPublic = e.op.security?.every((s) => Object.keys(s).length === 0);
  if (!isPublic) lines.push(`  -H "Authorization: Bearer $CONFVAULT_API_KEY"`);
  const content = e.op.requestBody?.content ?? {};
  if (content["application/json"]) {
    const body = JSON.stringify(example(doc, content["application/json"].schema), null, 2).replace(/'/g, "'\\''");
    lines.push(`  -H "Content-Type: application/json"`, `  -d '${body}'`);
  } else if (content["text/csv"]) {
    lines.push(`  -H "Content-Type: text/csv"`, `  --data-binary @devices.csv`);
  }
  return lines.join(" \\\n");
}

/* ----- page ----- */

const methodTone: Record<string, string> = {
  get: "text-muted",
  post: "text-accent",
  put: "text-accent",
  patch: "text-accent",
  delete: "text-bad",
};

function MethodBadge({ method }: { method: string }) {
  return (
    <span className={cx("inline-block w-14 shrink-0 font-mono text-[11.5px] font-semibold tracking-wide", methodTone[method])}>
      {method.toUpperCase()}
    </span>
  );
}

function PathText({ path }: { path: string }) {
  return (
    <span className="font-mono text-[13px] break-all text-fg">
      {path.split(/(\{[^}]+\})/g).map((part, i) =>
        part.startsWith("{") ? (
          <span key={i} className="text-accent">
            {part}
          </span>
        ) : (
          part
        ),
      )}
    </span>
  );
}

const anchor = (e: Endpoint) => `op-${e.op.operationId}`;

function EndpointRow({ doc, e, open, onToggle }: { doc: Doc; e: Endpoint; open: boolean; onToggle: () => void }) {
  const [first, ...rest] = e.text.split(/\n\s*\n/);
  const params = e.op.parameters ?? [];
  const body = e.op.requestBody;
  const bodyType = body && Object.keys(body.content)[0];
  const isPublic = e.op.security?.every((s) => Object.keys(s).length === 0);
  const copyCurl = () =>
    copyText(curlFor(doc, e)).then(
      () => toast.success("curl command copied"),
      (err) => toast.error(err instanceof Error ? err.message : String(err)),
    );

  return (
    <li id={anchor(e)} className="scroll-mt-4">
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={open}
        className="flex w-full items-start gap-3 px-4 py-2.5 text-left transition-colors hover:bg-surface-2/60"
      >
        <CaretRight size={12} className={cx("mt-1 shrink-0 text-faint transition-transform", open && "rotate-90")} />
        <MethodBadge method={e.method} />
        <span className="flex min-w-0 flex-1 flex-col gap-0.5 sm:flex-row sm:items-baseline sm:gap-4">
          <PathText path={e.path} />
          <span className="truncate text-[12.5px] text-muted sm:ml-auto sm:max-w-[45%]">{first?.replace(/\s*\n\s*/g, " ").replace(/`/g, "")}</span>
        </span>
      </button>
      {open && (
        <div className="flex flex-col gap-4 border-t border-line bg-surface-2/30 px-4 py-4 sm:pl-[5.25rem]">
          {rest.length > 0 && (
            <div className="flex flex-col gap-2">
              <Paragraphs text={rest.join("\n\n")} />
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2 text-[12.5px]">
            {isPublic ? (
              <Badge>
                <Globe size={12} /> Public
              </Badge>
            ) : (
              <Badge>
                <Key size={12} /> API key or session
              </Badge>
            )}
            {e.permission && <span className="text-muted">Permission: {rich(e.permission)}</span>}
          </div>

          {params.length > 0 && (
            <Section title="Parameters">
              <div className="overflow-hidden rounded-md border border-line">
                <table className="w-full text-left text-[12.5px]">
                  <tbody className="divide-y divide-line">
                    {params.map((p) => (
                      <tr key={`${p.in}-${p.name}`} className="align-top">
                        <td className="w-[34%] px-3 py-2">
                          <span className="font-mono text-fg">{p.name}</span>
                          {p.required && <span className="ml-1.5 text-[11px] text-faint">required</span>}
                        </td>
                        <td className="px-3 py-2">
                          <span className="font-mono text-muted">{typeLabel(doc, p.schema)}</span>
                          <span className="ml-2 text-[11px] text-faint">in {p.in}</span>
                          {p.description && <p className="mt-0.5 text-muted">{rich(p.description)}</p>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Section>
          )}

          {body && bodyType && (
            <Section title="Request body" note={bodyType}>
              {bodyType === "application/json" ? (
                <Fields doc={doc} schema={body.content[bodyType].schema ?? {}} />
              ) : (
                <p className="text-[12.5px] text-muted">{typeLabel(doc, body.content[bodyType].schema)}</p>
              )}
            </Section>
          )}

          <Section title="Responses">
            <div className="flex flex-col gap-2">
              {Object.entries(e.op.responses).map(([status, r]) => (
                <Response key={status} doc={doc} status={status} r={r} />
              ))}
            </div>
          </Section>

          <div>
            <Button size="sm" icon={<Copy size={13} />} onClick={copyCurl}>
              Copy as curl
            </Button>
          </div>
        </div>
      )}
    </li>
  );
}

function Response({ doc, status, r }: { doc: Doc; status: string; r: { description?: string; content?: Media } }) {
  const ok = status.startsWith("2");
  const [open, setOpen] = useState(false);
  const schema = r.content && Object.values(r.content)[0]?.schema;
  const fields = schema && ok ? objectOf(doc, schema) : null;
  return (
    <div className="text-[12.5px]">
      <div className="flex flex-wrap items-baseline gap-2">
        <span className={cx("font-mono font-semibold", ok ? "text-ok" : status.startsWith("4") || status.startsWith("5") ? "text-bad" : "text-muted")}>
          {status}
        </span>
        {schema && <span className="font-mono text-muted">{typeLabel(doc, schema)}</span>}
        {r.description && <span className="text-muted">{rich(r.description)}</span>}
        {fields && (
          <button
            type="button"
            onClick={() => setOpen(!open)}
            className="inline-flex items-center gap-1 text-accent hover:underline"
            aria-expanded={open}
          >
            <CaretRight size={11} className={cx("transition-transform", open && "rotate-90")} />
            {open ? "Hide fields" : "Show fields"}
          </button>
        )}
      </div>
      {open && fields && <Fields doc={doc} schema={fields} depth={1} />}
    </div>
  );
}

function Section({ title, note, children }: { title: string; note?: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-2">
      <h4 className="text-[12px] font-medium tracking-wide text-faint uppercase">
        {title}
        {note && <span className="ml-2 font-mono normal-case tracking-normal">{note}</span>}
      </h4>
      {children}
    </div>
  );
}

export function ApiDocs() {
  const q = useOpenApi();
  const [search, setSearch] = useState("");
  const [open, setOpen] = useState<Set<string>>(() => new Set());
  const doc = q.data;
  const all = useMemo(() => (doc ? flatten(doc) : []), [doc]);
  const tags = useMemo(() => {
    const order = doc?.tags?.map((t) => t.name) ?? [];
    const seen = [...new Set(all.map((e) => e.tag))];
    return [...order.filter((t) => seen.includes(t)), ...seen.filter((t) => !order.includes(t))];
  }, [doc, all]);

  const needle = search.trim().toLowerCase();
  const shown = needle
    ? all.filter((e) => `${e.method} ${e.path} ${e.text} ${e.permission ?? ""} ${tagLabel(e.tag)}`.toLowerCase().includes(needle))
    : all;

  // Open the endpoint a link points at (#op-...), on load and when the
  // address changes while the page is open.
  useEffect(() => {
    if (!doc) return;
    const go = () => {
      const id = decodeURIComponent(location.hash.slice(1));
      if (!id.startsWith("op-")) return;
      setSearch("");
      setOpen((s) => new Set(s).add(id));
      setTimeout(() => document.getElementById(id)?.scrollIntoView({ block: "start" }), 50);
    };
    go();
    window.addEventListener("hashchange", go);
    return () => window.removeEventListener("hashchange", go);
  }, [doc]);

  const toggle = (e: Endpoint) => {
    const id = anchor(e);
    setOpen((s) => {
      const n = new Set(s);
      if (n.has(id)) n.delete(id);
      else n.add(id);
      return n;
    });
    history.replaceState(null, "", `#${id}`);
  };

  if (q.error) return <ErrorNote error={q.error} />;

  return (
    <>
      <PageHeader
        title="API reference"
        description="Everything the web GUI does is available over the REST API. Use it to script backups, pull configurations into other tools or connect your own automation."
        actions={
          <a href="/api/v1/openapi.json" download="confvault-openapi.json" className={buttonClass("secondary", "md")}>
            <DownloadSimple size={14} />
            OpenAPI document
          </a>
        }
      />

      <Panel className="mb-5">
        <div className="grid gap-4 p-4 md:grid-cols-3">
          <Fact title="Base URL">
            <code className="font-mono break-all text-fg">{location.origin}/api/v1</code>
          </Fact>
          <Fact title="Authentication">
            Send an API key as <code className="font-mono text-fg">Authorization: Bearer &lt;your key&gt;</code>. Create one under{" "}
            <Link to="/admin/api-keys" className="text-accent hover:underline">
              API keys
            </Link>
            ; it can do at most what you can.
          </Fact>
          <Fact title="Format">
            JSON in and out. Errors return <code className="font-mono text-fg">{"{ \"error\": \"...\" }"}</code> with a 4xx or 5xx status.
          </Fact>
        </div>
      </Panel>

      <div className="grid gap-5 xl:grid-cols-[200px_minmax(0,1fr)]">
        <nav aria-label="API sections" className="hidden xl:block">
          <div className="sticky top-4 flex flex-col gap-0.5">
            {tags.map((t) => (
              <a
                key={t}
                href={`#tag-${t}`}
                onClick={(ev) => {
                  ev.preventDefault();
                  document.getElementById(`tag-${t}`)?.scrollIntoView({ behavior: "smooth" });
                }}
                className="flex items-center justify-between rounded-md px-2 py-1.5 text-[13px] text-muted transition-colors hover:bg-surface-2 hover:text-fg"
              >
                {tagLabel(t)}
                <span className="text-[11.5px] text-faint tabular">{shown.filter((e) => e.tag === t).length}</span>
              </a>
            ))}
          </div>
        </nav>

        <div className="flex min-w-0 flex-col gap-4">
          <div className="relative w-full sm:w-80">
            <MagnifyingGlass size={14} className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-faint" />
            <Input
              aria-label="Search the API"
              placeholder="Search endpoints, e.g. backup or diff"
              className="pl-8"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>

          {!doc ? (
            <Panel>
              <div className="flex flex-col gap-3 p-4">
                {Array.from({ length: 6 }, (_, i) => (
                  <Skeleton key={i} className="h-6" />
                ))}
              </div>
            </Panel>
          ) : shown.length === 0 ? (
            <Panel>
              <EmptyState icon={<BookOpen size={22} />} title="No endpoint matches">
                Try a shorter word, such as a path segment or what you want to do.
              </EmptyState>
            </Panel>
          ) : (
            tags.map((t) => {
              const list = shown.filter((e) => e.tag === t);
              if (!list.length) return null;
              const description = doc.tags?.find((x) => x.name === t)?.description;
              return (
                <Panel key={t} className="overflow-hidden">
                  <div id={`tag-${t}`} className="scroll-mt-4 border-b border-line px-4 py-3">
                    <h3 className="font-semibold text-fg">{tagLabel(t)}</h3>
                    {description && <p className="text-[12.5px] text-muted">{description}</p>}
                  </div>
                  <ul className="divide-y divide-line">
                    {list.map((e) => (
                      <EndpointRow key={anchor(e)} doc={doc} e={e} open={open.has(anchor(e)) || (!!needle && list.length === 1)} onToggle={() => toggle(e)} />
                    ))}
                  </ul>
                </Panel>
              );
            })
          )}
          {doc && (
            <p className="text-[12px] text-faint">
              {all.length} endpoints, {doc.info.title} {doc.info.version}.
            </p>
          )}
        </div>
      </div>
    </>
  );
}

function Fact({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-1 text-[13px]">
      <span className="text-[12px] text-faint">{title}</span>
      <span className="text-muted">{children}</span>
    </div>
  );
}
