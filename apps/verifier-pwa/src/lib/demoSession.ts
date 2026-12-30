/**
 * In-memory short-lived demo session helper for TB-1 synthetic walkthroughs.
 *
 * Security invariants:
 * - Tokens live strictly in JS memory (never written to localStorage/sessionStorage/logs).
 * - Automatically refreshes once if a server-side TTL expires (HTTP 401).
 * - Production replaces this with mTLS, OIDC RBAC, and HSM-backed dual signing.
 */

export type DemoSessionRole = "officer" | "auditor";
export type DeptProxyPrefix = "/api/rev" | "/api/rti" | "/api/land";

export const DEMO_ROLE_NOTICE =
  "Demo role session for synthetic walkthrough — production enforces mTLS, OIDC RBAC, and HSM-backed dual signing.";

const tokenCache = new Map<string, string>();

function cacheKey(prefix: DeptProxyPrefix, role: DemoSessionRole): string {
  return `${prefix}:${role}`;
}

export function clearDemoSessions(): void {
  tokenCache.clear();
}

export async function acquireDemoSessionToken(
  prefix: DeptProxyPrefix,
  role: DemoSessionRole,
  forceRefresh = false
): Promise<string | null> {
  const key = cacheKey(prefix, role);
  if (!forceRefresh) {
    const cached = tokenCache.get(key);
    if (cached) return cached;
  }
  const res = await fetch(`${prefix}/dept/demo-session`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ role }),
  });
  if (!res.ok) return null;
  const data = (await res.json().catch(() => null)) as { token?: unknown } | null;
  if (data && typeof data.token === "string" && data.token.length > 0) {
    tokenCache.set(key, data.token);
    return data.token;
  }
  return null;
}

export async function demoFetch(
  prefix: DeptProxyPrefix,
  path: string,
  init: RequestInit = {},
  role: DemoSessionRole = "officer"
): Promise<Response> {
  const tok = await acquireDemoSessionToken(prefix, role);
  const buildHeaders = (token: string | null): HeadersInit => {
    const base = new Headers(init.headers);
    if (token) {
      base.set("Authorization", `Bearer ${token}`);
    }
    return base;
  };
  let res = await fetch(`${prefix}${path}`, {
    ...init,
    headers: buildHeaders(tok),
  });
  if (res.status === 401 && tok) {
    const refreshed = await acquireDemoSessionToken(prefix, role, true);
    if (refreshed) {
      res = await fetch(`${prefix}${path}`, {
        ...init,
        headers: buildHeaders(refreshed),
      });
    }
  }
  return res;
}
