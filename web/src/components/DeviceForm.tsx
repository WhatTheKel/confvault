import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { api, call, type Device } from "../api/client";
import { useCan } from "../lib/auth";
import { Button, Dialog, ErrorNote, Field, Input, Segmented, Select, Switch } from "./ui";

type Form = {
  hostname: string;
  host: string;
  port: string;
  transport: "ssh" | "telnet" | "ssh_telnet";
  driver: string;
  group: string;
  credential: string;
  jump_host: string;
  enabled: boolean;
};

const blank: Form = { hostname: "", host: "", port: "", transport: "ssh", driver: "", group: "default", credential: "", jump_host: "", enabled: true };

function fromDevice(d: Device): Form {
  return {
    hostname: d.hostname,
    host: d.host,
    port: d.port ? String(d.port) : "",
    transport: d.transport === "telnet" || d.transport === "ssh_telnet" ? d.transport : "ssh",
    driver: d.driver,
    group: d.device_group,
    credential: d.credential ?? "",
    jump_host: d.jump_host ?? "",
    enabled: d.enabled,
  };
}

/** Add a device (no `device`) or edit a locally managed one. */
export function DeviceForm({
  open,
  onOpenChange,
  device,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  device?: Device;
  onSaved?: (d: Device) => void;
}) {
  const can = useCan();
  const qc = useQueryClient();
  const [f, setF] = useState<Form>(blank);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (open) {
      setF(device ? fromDevice(device) : blank);
      setError(null);
    }
  }, [open, device]);

  const drivers = useQuery({
    queryKey: ["drivers"],
    queryFn: () => call(api.GET("/drivers")),
    enabled: open && can("drivers:read"),
    staleTime: 300_000,
  });
  const creds = useQuery({
    queryKey: ["credentials"],
    queryFn: () => call(api.GET("/credentials")),
    enabled: open && can("credentials:read"),
  });
  const jumps = useQuery({
    queryKey: ["jump-hosts"],
    queryFn: () => call(api.GET("/jump-hosts")),
    enabled: open && can("credentials:read"),
  });
  useEffect(() => {
    if (!f.driver && drivers.data?.length) setF((x) => ({ ...x, driver: drivers.data[0].name }));
  }, [drivers.data, f.driver]);

  const up = <K extends keyof Form>(k: K, v: Form[K]) => setF((x) => ({ ...x, [k]: v }));

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const body = {
      host: f.host.trim(),
      port: f.port ? Number(f.port) : null,
      transport: f.transport,
      driver: f.driver,
      group: f.group.trim() || "default",
      credential: f.credential || null,
      jump_host: f.jump_host,
      enabled: f.enabled,
    };
    try {
      const d = device
        ? await call(api.PUT("/devices/{hostname}", { params: { path: { hostname: device.hostname } }, body }))
        : await call(api.POST("/devices", { body: { ...body, hostname: f.hostname.trim() } }));
      qc.invalidateQueries({ queryKey: ["devices"] });
      qc.invalidateQueries({ queryKey: ["device", d.hostname] });
      qc.invalidateQueries({ queryKey: ["overview"] });
      toast.success(device ? "Device saved" : `Added ${d.hostname}. It will be backed up shortly.`);
      onOpenChange(false);
      onSaved?.(d);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={device ? `Edit ${device.hostname}` : "Add device"}
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button variant="primary" type="submit" form="device-form" loading={busy}>
            {device ? "Save" : "Add device"}
          </Button>
        </>
      }
    >
      <form id="device-form" onSubmit={save} className="grid grid-cols-1 gap-4 sm:grid-cols-6">
        <Field label="Hostname" className="sm:col-span-6" help={device ? "The hostname identifies the device and cannot change." : "Unique name, used in URLs and history."}>
          {(id) => (
            <Input
              id={id}
              className="font-mono"
              value={f.hostname}
              disabled={!!device}
              required
              autoFocus={!device}
              onChange={(e) => up("hostname", e.target.value)}
              placeholder="core-sw1.dc1"
            />
          )}
        </Field>
        <Field label="Address" className="sm:col-span-4">
          {(id) => (
            <Input id={id} className="font-mono" value={f.host} required onChange={(e) => up("host", e.target.value)} placeholder="10.0.0.1" />
          )}
        </Field>
        <Field label="Port" className="sm:col-span-2">
          {(id) => (
            <Input
              id={id}
              className="font-mono"
              inputMode="numeric"
              pattern="[0-9]*"
              value={f.port}
              onChange={(e) => up("port", e.target.value)}
              placeholder={f.transport === "telnet" ? "23" : "22"}
            />
          )}
        </Field>
        <div className="flex flex-col gap-1.5 sm:col-span-6">
          <span className="text-[12.5px] font-medium">Transport</span>
          <div>
            <Segmented
              value={f.transport}
              onChange={(v) => up("transport", v)}
              options={[
                { value: "ssh", label: "SSH" },
                { value: "telnet", label: "Telnet" },
                { value: "ssh_telnet", label: "SSH, then Telnet" },
              ]}
            />
          </div>
          {f.transport === "ssh_telnet" && (
            <p className="text-[12px] text-muted">
              Telnet on port 23 only when SSH cannot be reached, never after a refused SSH login. Telnet sends the password unencrypted.
            </p>
          )}
        </div>
        <Field label="Driver" className="sm:col-span-3">
          {(id) =>
            drivers.data ? (
              <Select id={id} value={f.driver} onChange={(e) => up("driver", e.target.value)}>
                {drivers.data.map((d) => (
                  <option key={d.name} value={d.name}>
                    {d.name}
                  </option>
                ))}
              </Select>
            ) : (
              <Input id={id} required value={f.driver} onChange={(e) => up("driver", e.target.value)} placeholder="cisco_ios" />
            )
          }
        </Field>
        <Field label="Group" className="sm:col-span-3" help="Roles can be limited to groups.">
          {(id) => <Input id={id} value={f.group} onChange={(e) => up("group", e.target.value)} />}
        </Field>
        <Field label="Credential set" className="sm:col-span-6" help="Leave on default to use the set named default.">
          {(id) =>
            creds.data ? (
              <Select id={id} value={f.credential} onChange={(e) => up("credential", e.target.value)}>
                <option value="">default</option>
                {creds.data
                  .filter((c) => c.name !== "default")
                  .map((c) => (
                    <option key={c.name} value={c.name}>
                      {c.name} ({c.username})
                    </option>
                  ))}
              </Select>
            ) : (
              <Input id={id} value={f.credential} onChange={(e) => up("credential", e.target.value)} placeholder="default" />
            )
          }
        </Field>
        {(jumps.data?.length || f.jump_host) && (
          <Field label="Jump host" className="sm:col-span-6" help="Reach the device through an SSH bastion. Leave on the group's setting to use the jump host set on its device group, if any.">
            {(id) =>
              jumps.data ? (
                <Select id={id} value={f.jump_host} onChange={(e) => up("jump_host", e.target.value)}>
                  <option value="">The group's setting</option>
                  {jumps.data.map((j) => (
                    <option key={j.name} value={j.name}>
                      {j.name} ({j.host})
                    </option>
                  ))}
                </Select>
              ) : (
                <Input id={id} className="font-mono" value={f.jump_host} onChange={(e) => up("jump_host", e.target.value)} placeholder="The group's setting" />
              )
            }
          </Field>
        )}
        <div className="sm:col-span-6">
          <Switch checked={f.enabled} onChange={(v) => up("enabled", v)} label="Back up on schedule" />
        </div>
        {error != null && <ErrorNote error={error} className="sm:col-span-6" />}
      </form>
    </Dialog>
  );
}
