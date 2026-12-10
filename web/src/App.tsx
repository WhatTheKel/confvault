import { useQuery } from "@tanstack/react-query";
import { Navigate, Route, Routes, useLocation } from "react-router";
import { Toaster } from "sonner";
import { ApiError, api, call, type Me } from "./api/client";
import { Layout } from "./components/Layout";
import { Skeleton } from "./components/ui";
import { MeContext } from "./lib/auth";
import { Account } from "./pages/Account";
import { ApiKeys } from "./pages/ApiKeys";
import { Audit } from "./pages/Audit";
import { Credentials } from "./pages/Credentials";
import { DeviceDetail } from "./pages/DeviceDetail";
import { Devices } from "./pages/Devices";
import { DriverEditor } from "./pages/DriverEditor";
import { Drivers } from "./pages/Drivers";
import { Login } from "./pages/Login";
import { Groups } from "./pages/Groups";
import { JumpHosts } from "./pages/JumpHosts";
import { GitExport } from "./pages/GitExport";
import { Notifications } from "./pages/Notifications";
import { Retention } from "./pages/Retention";
import { Secrets } from "./pages/Secrets";
import { ApiDocs } from "./pages/ApiDocs";
import { Overview } from "./pages/Overview";
import { Roles } from "./pages/Roles";
import { Changes } from "./pages/Changes";
import { Compliance } from "./pages/Compliance";
import { Search } from "./pages/Search";
import { SyslogTriggers } from "./pages/SyslogTriggers";
import { Sources } from "./pages/Sources";
import { Sso } from "./pages/Sso";
import { Users } from "./pages/Users";

/** Only same-site paths: never redirect to another site after sign-in. */
function safeNext(n: string | null): string {
  return n && n.startsWith("/") && !n.startsWith("//") && !n.includes("\\") ? n : "/";
}

export function App() {
  const loc = useLocation();
  const me = useQuery({
    queryKey: ["me"],
    queryFn: async (): Promise<Me | null> => {
      try {
        return await call(api.GET("/auth/me"));
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) return null;
        throw e;
      }
    },
    staleTime: 60_000,
  });

  const toaster = <Toaster position="bottom-right" toastOptions={{ className: "!font-sans !text-[13px]" }} />;

  if (me.isPending) {
    return (
      <div className="flex min-h-[100dvh] items-center justify-center">
        <Skeleton className="h-2 w-40" />
      </div>
    );
  }
  if (!me.data) {
    return (
      <>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route
            path="*"
            element={<Navigate to={`/login?next=${encodeURIComponent(loc.pathname + loc.search)}`} replace />}
          />
        </Routes>
        {toaster}
      </>
    );
  }
  return (
    <MeContext.Provider value={me.data}>
      <Routes>
        <Route path="/login" element={<Navigate to={safeNext(new URLSearchParams(loc.search).get("next"))} replace />} />
        <Route element={<Layout />}>
          <Route index element={<Overview />} />
          <Route path="devices" element={<Devices />} />
          <Route path="devices/:hostname" element={<DeviceDetail />} />
          <Route path="search" element={<Search />} />
          <Route path="groups" element={<Groups />} />
          <Route path="sources" element={<Sources />} />
          <Route path="credentials" element={<Credentials />} />
          <Route path="jump-hosts" element={<JumpHosts />} />
          <Route path="admin/users" element={<Users />} />
          <Route path="admin/roles" element={<Roles />} />
          <Route path="admin/api-keys" element={<ApiKeys />} />
          <Route path="admin/sso" element={<Sso />} />
          <Route path="audit" element={<Audit />} />
          <Route path="drivers" element={<Drivers />} />
          <Route path="drivers/new" element={<DriverEditor />} />
          <Route path="drivers/:name" element={<DriverEditor />} />
          <Route path="changes" element={<Changes />} />
          <Route path="compliance" element={<Compliance />} />
          <Route path="settings/retention" element={<Retention />} />
          <Route path="settings/syslog" element={<SyslogTriggers />} />
          <Route path="settings/secrets" element={<Secrets />} />
          <Route path="api-docs" element={<ApiDocs />} />
          <Route path="settings/git" element={<GitExport />} />
          <Route path="settings/notifications" element={<Notifications />} />
          <Route path="account" element={<Account />} />
          <Route path="*" element={<p className="py-24 text-center text-muted">Page not found.</p>} />
        </Route>
      </Routes>
      {toaster}
    </MeContext.Provider>
  );
}
