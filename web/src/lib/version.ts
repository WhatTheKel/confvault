import { useQuery } from "@tanstack/react-query";
import { api, call } from "../api/client";

/** The running Confvault version, e.g. "0.1.0" (undefined while loading). */
export function useVersion(): string | undefined {
  const q = useQuery({
    queryKey: ["version"],
    queryFn: () => call(api.GET("/version")),
    staleTime: Infinity,
  });
  return q.data?.version;
}
