import createClient from "openapi-fetch";
import type { components, paths } from "./schema";

export type Schemas = components["schemas"];
export type Device = Schemas["Device"];
export type Me = Schemas["Me"];
export type Source = Schemas["Source"];
export type SyncReport = Schemas["SyncReport"];
export type User = Schemas["User"];
export type Role = Schemas["Role"];

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

let unauthorized: () => void = () => {};
/** Called when any request comes back 401 (session expired). */
export function onUnauthorized(f: () => void) {
  unauthorized = f;
}

export const api = createClient<paths>({ baseUrl: "/api/v1", credentials: "same-origin" });
api.use({
  onRequest({ request }) {
    // Required by the API on cookie-authenticated writes (CSRF protection).
    request.headers.set("x-confvault-csrf", "1");
    return request;
  },
});

/** Unwrap an openapi-fetch result, throwing ApiError with the server's message. */
export async function call<T>(p: Promise<{ data?: T; error?: unknown; response: Response }>): Promise<T> {
  const { data, error, response } = await p;
  if (!response.ok) {
    const msg = (error as { error?: string } | undefined)?.error ?? `${response.status} ${response.statusText}`;
    if (response.status === 401 && !response.url.endsWith("/auth/me") && !response.url.endsWith("/auth/login")) {
      unauthorized();
    }
    throw new ApiError(response.status, msg);
  }
  return data as T;
}

/** For endpoints the typed client can't describe (CSV upload). */
export async function rawPost(path: string, body: string, contentType: string): Promise<unknown> {
  const res = await fetch(`/api/v1${path}`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": contentType, "x-confvault-csrf": "1" },
    body,
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(res.status, (json as { error?: string }).error ?? res.statusText);
  return json;
}

export function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
export type DriverInfo = Schemas["DriverInfo"];
export type DriverDetail = Schemas["DriverDetail"];
