import { createContext, useContext } from "react";
import type { Me } from "../api/client";

export const MeContext = createContext<Me | null>(null);

export function useMe(): Me {
  const me = useContext(MeContext);
  if (!me) throw new Error("useMe outside of a signed-in page");
  return me;
}

/** Whether the user holds `perm`, optionally for a specific device group. */
export function can(me: Me, perm: string, group?: string): boolean {
  if (!me.rights.permissions.includes(perm)) return false;
  if (group === undefined) return true;
  const groups = me.rights.groups[perm];
  return groups == null || groups.includes(group);
}

export function useCan() {
  const me = useMe();
  return (perm: string, group?: string) => can(me, perm, group);
}
