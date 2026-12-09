import { Plus } from "@phosphor-icons/react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { api, call, type DriverInfo } from "../api/client";
import { Forbidden } from "../components/Layout";
import {
  Badge,
  ButtonLink,
  ErrorNote,
  Mono,
  PageHeader,
  Panel,
  Skeleton,
  Table,
  Td,
  Th,
} from "../components/ui";
import { useCan } from "../lib/auth";
import { ago, num } from "../lib/format";

export function originBadge(d: Pick<DriverInfo, "origin" | "overrides">) {
  if (d.origin === "database")
    return d.overrides ? (
      <Badge tone="accent">Customized</Badge>
    ) : (
      <Badge tone="accent">Custom</Badge>
    );
  return d.origin === "file" ? <Badge>File</Badge> : <Badge>Built-in</Badge>;
}

export function Drivers() {
  const can = useCan();
  const q = useQuery({
    queryKey: ["drivers"],
    queryFn: () => call(api.GET("/drivers")),
    enabled: can("drivers:read"),
  });
  if (!can("drivers:read")) return <Forbidden />;
  return (
    <>
      <PageHeader
        title="Drivers"
        description="How Confvault logs in to each platform, which commands it runs and what it strips from the output. Customize a built-in driver or write your own; workers pick up changes within seconds."
        actions={
          can("drivers:write") && (
            <ButtonLink to="/drivers/new" variant="primary" icon={<Plus />}>
              New driver
            </ButtonLink>
          )
        }
      />
      <Panel className="overflow-hidden">
        {q.error ? (
          <ErrorNote error={q.error} className="m-4" />
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Driver</Th>
                <Th className="max-md:hidden">Commands</Th>
                <Th>Source</Th>
                <Th className="text-right">Devices</Th>
              </tr>
            </thead>
            <tbody>
              {(q.data ?? Array.from({ length: 5 }, () => null)).map((d, i) => (
                <tr key={d?.name ?? i} className="group">
                  {d ? (
                    <>
                      <Td>
                        <Link
                          to={`/drivers/${encodeURIComponent(d.name)}`}
                          className="font-mono font-medium hover:text-accent"
                        >
                          {d.name}
                        </Link>
                        <p className="mt-0.5 text-muted">
                          {d.description || "No description"}
                        </p>
                      </Td>
                      <Td className="max-md:hidden">
                        <Mono className="text-muted">
                          {d.commands.slice(0, 3).join(", ")}
                          {d.commands.length > 3 &&
                            `, +${d.commands.length - 3}`}
                        </Mono>
                      </Td>
                      <Td className="whitespace-nowrap">
                        {originBadge(d)}
                        {d.updated_at && (
                          <p className="mt-1 text-[12px] text-muted">
                            {ago(d.updated_at)}
                            {d.updated_by && ` by ${d.updated_by}`}
                          </p>
                        )}
                      </Td>
                      <Td className="text-right tabular-nums">
                        {num(d.devices)}
                      </Td>
                    </>
                  ) : (
                    <Td className="py-3">
                      <Skeleton className="h-9 w-64" />
                    </Td>
                  )}
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Panel>
      <p className="mt-4 text-[12.5px] text-muted">
        Drivers can also be deployed as YAML files in <Mono>data/drivers/</Mono>
        . Check one with <Mono>confvault check-driver FILE.yaml</Mono>.
      </p>
    </>
  );
}
