import * as Menu from "@radix-ui/react-dropdown-menu";
import {
  ArrowsLeftRight,
  MagnifyingGlass,
  ClipboardText,
  ClockCounterClockwise,
  CaretUpDown,
  Cpu,
  Database,
  Desktop,
  Fingerprint,
  Key,
  ListChecks,
  Moon,
  Gauge,
  HardDrives,
  ShieldCheck,
  SignOut,
  Bell,
  Broadcast,
  GitBranch,
  GitDiff,
  SquaresFour,
  Sun,
  UserCircle,
  UsersThree,
  Vault,
  type Icon,
  Password,
  LockKey,
  BookOpen,
  List,
  X,
} from "@phosphor-icons/react";
import { useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { NavLink, Outlet, useLocation } from "react-router";
import { api } from "../api/client";
import { useCan, useMe } from "../lib/auth";
import { useTheme, type Theme } from "../lib/theme";
import { useVersion } from "../lib/version";
import { cx } from "./ui";

type Item = { to: string; label: string; icon: Icon; perm: string };
const INVENTORY: Item[] = [
  { to: "/", label: "Overview", icon: Gauge, perm: "devices:read" },
  { to: "/devices", label: "Devices", icon: HardDrives, perm: "devices:read" },
  { to: "/changes", label: "Changes", icon: GitDiff, perm: "configs:read" },
  { to: "/compliance", label: "Compliance", icon: ListChecks, perm: "configs:read" },
  { to: "/search", label: "Search configs", icon: MagnifyingGlass, perm: "configs:read" },
  { to: "/groups", label: "Device groups", icon: SquaresFour, perm: "devices:read" },
  { to: "/sources", label: "Inventory sources", icon: Database, perm: "sources:read" },
  { to: "/credentials", label: "Credentials", icon: Password, perm: "credentials:read" },
  { to: "/jump-hosts", label: "Jump hosts", icon: ArrowsLeftRight, perm: "credentials:read" },
];
const ADMIN: Item[] = [
  { to: "/admin/users", label: "Users", icon: UsersThree, perm: "users:manage" },
  { to: "/admin/roles", label: "Roles", icon: ShieldCheck, perm: "users:manage" },
  { to: "/admin/api-keys", label: "API keys", icon: Key, perm: "" },
  { to: "/api-docs", label: "API reference", icon: BookOpen, perm: "" },
  { to: "/admin/sso", label: "Single sign-on", icon: Fingerprint, perm: "users:manage" },
  { to: "/audit", label: "Audit log", icon: ClipboardText, perm: "audit:read" },
  { to: "/drivers", label: "Drivers", icon: Cpu, perm: "drivers:read" },
  { to: "/settings/retention", label: "Retention", icon: ClockCounterClockwise, perm: "" },
  { to: "/settings/secrets", label: "Passwords in backups", icon: LockKey, perm: "" },
  { to: "/settings/git", label: "Git export", icon: GitBranch, perm: "" },
  { to: "/settings/notifications", label: "Notifications", icon: Bell, perm: "" },
  { to: "/settings/syslog", label: "Syslog triggers", icon: Broadcast, perm: "" },
];

function NavGroup({ title, items }: { title?: string; items: Item[] }) {
  const can = useCan();
  const visible = items.filter((i) => !i.perm || can(i.perm));
  if (!visible.length) return null;
  return (
    <div className="flex flex-col gap-px">
      {title && <p className="px-2.5 pt-4 pb-1.5 text-[11.5px] font-medium text-faint">{title}</p>}
      {visible.map(({ to, label, icon: I }) => (
        <NavLink
          key={to}
          to={to}
          end={to === "/"}
          className={({ isActive }) =>
            cx(
              "flex h-8 items-center gap-2.5 rounded-md px-2.5 text-[13px] transition-colors",
              isActive ? "bg-surface-2 font-medium text-fg" : "text-muted hover:bg-surface-2/70 hover:text-fg",
            )
          }
        >
          {({ isActive }) => (
            <>
              <I size={16} weight={isActive ? "fill" : "regular"} className={isActive ? "text-accent" : ""} />
              {label}
            </>
          )}
        </NavLink>
      ))}
    </div>
  );
}

function UserMenu() {
  const me = useMe();
  const qc = useQueryClient();
  const [theme, setTheme] = useTheme();
  const item =
    "flex h-8 cursor-default items-center gap-2.5 rounded-md px-2 text-[13px] outline-none data-[highlighted]:bg-surface-2";
  const themes: [Theme, string, Icon][] = [
    ["system", "System", Desktop],
    ["light", "Light", Sun],
    ["dark", "Dark", Moon],
  ];
  return (
    <Menu.Root>
      <Menu.Trigger className="flex w-full items-center gap-2.5 rounded-md p-2 text-left transition-colors hover:bg-surface-2">
        <span className="flex size-7 shrink-0 items-center justify-center rounded-md bg-accent-soft text-[12px] font-semibold text-accent">
          {(me.user.display_name || me.user.username).slice(0, 1).toUpperCase()}
        </span>
        <span className="min-w-0 flex-1">
          <span className="block truncate text-[13px] font-medium">{me.user.display_name || me.user.username}</span>
          <span className="block truncate text-[11.5px] text-muted">{me.user.username}</span>
        </span>
        <CaretUpDown size={14} className="text-faint" />
      </Menu.Trigger>
      <Menu.Portal>
        <Menu.Content
          side="top"
          align="start"
          sideOffset={6}
          className="animate-enter z-50 w-56 rounded-lg border border-line bg-surface p-1 shadow-panel"
        >
          <Menu.Item asChild className={item}>
            <NavLink to="/account">
              <UserCircle size={16} /> Account
            </NavLink>
          </Menu.Item>
          <Menu.Separator className="my-1 h-px bg-line" />
          <Menu.Label className="px-2 py-1 text-[11.5px] text-faint">Theme</Menu.Label>
          <Menu.RadioGroup value={theme} onValueChange={(v) => setTheme(v as Theme)}>
            {themes.map(([v, label, I]) => (
              <Menu.RadioItem key={v} value={v} className={item}>
                <I size={16} /> <span className="flex-1">{label}</span>
                <Menu.ItemIndicator className="text-accent">
                  <span className="text-[11.5px]">Active</span>
                </Menu.ItemIndicator>
              </Menu.RadioItem>
            ))}
          </Menu.RadioGroup>
          <Menu.Separator className="my-1 h-px bg-line" />
          <Menu.Item
            className={item}
            onSelect={async () => {
              await api.POST("/auth/logout");
              qc.setQueryData(["me"], null);
              qc.removeQueries({ predicate: (q) => q.queryKey[0] !== "me" });
            }}
          >
            <SignOut size={16} /> Sign out
          </Menu.Item>
        </Menu.Content>
      </Menu.Portal>
    </Menu.Root>
  );
}

function Sidebar({ onNavigate }: { onNavigate?: () => void }) {
  const version = useVersion();
  return (
    <div className="flex h-full flex-col" onClick={(e) => (e.target as HTMLElement).closest("a") && onNavigate?.()}>
      <div className="flex h-14 items-center gap-2.5 px-4">
        <span className="flex size-7 items-center justify-center rounded-md bg-accent text-accent-fg">
          <Vault size={16} weight="bold" />
        </span>
        <span className="text-[15px] font-semibold tracking-tight">Confvault</span>
        {version && <span className="ml-auto font-mono text-[11.5px] text-faint">v{version}</span>}
      </div>
      <nav className="flex-1 overflow-y-auto px-2.5 pb-4">
        <NavGroup items={INVENTORY} />
        <NavGroup title="Administration" items={ADMIN} />
      </nav>
      <div className="border-t border-line p-2.5">
        <UserMenu />
      </div>
    </div>
  );
}

export function Layout() {
  const [open, setOpen] = useState(false);
  const loc = useLocation();
  return (
    <div className="min-h-[100dvh] lg:pl-60">
      <aside className="fixed inset-y-0 left-0 z-30 hidden w-60 border-r border-line bg-surface lg:block">
        <Sidebar />
      </aside>
      {/* Mobile: top bar + slide-over navigation. */}
      <div className="sticky top-0 z-20 flex h-12 items-center gap-2 border-b border-line bg-surface px-3 lg:hidden">
        <button aria-label="Open navigation" className="rounded-md p-1.5 hover:bg-surface-2" onClick={() => setOpen(true)}>
          <List size={18} />
        </button>
        <span className="font-semibold">Confvault</span>
      </div>
      {open && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div className="animate-fade absolute inset-0 bg-[rgb(10_10_20/0.45)]" onClick={() => setOpen(false)} />
          <aside className="animate-enter absolute inset-y-0 left-0 w-64 border-r border-line bg-surface">
            <button
              aria-label="Close navigation"
              className="absolute top-3.5 right-3 rounded-md p-1 hover:bg-surface-2"
              onClick={() => setOpen(false)}
            >
              <X size={16} />
            </button>
            <Sidebar onNavigate={() => setOpen(false)} />
          </aside>
        </div>
      )}
      <main key={loc.pathname.split("/")[1]} className="animate-fade mx-auto max-w-[1400px] px-4 py-6 sm:px-8">
        <Outlet />
      </main>
    </div>
  );
}

export function Forbidden({ children }: { children?: ReactNode }) {
  return (
    <div className="py-24 text-center">
      <p className="font-semibold">You don't have access to this page</p>
      <p className="mt-1 text-muted">{children ?? "Ask an administrator for the matching permission."}</p>
    </div>
  );
}
