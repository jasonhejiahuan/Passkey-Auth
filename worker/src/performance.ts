import type { Context } from "./types";

// Only fixed route names enter logs. URL parameters and identity data are excluded.
const routes = new Set([
  "/", "/api/me", "/auth/passkey", "/auth/passkey/flow",
  "/auth/passkey/options", "/auth/passkey/verify", "/oauth/authorize",
  "/oauth/authorize/verify", "/oauth/authorize/complete", "/oauth/token", "/oauth/userinfo",
]);

export function performanceResponse(response: Response, c: Context, started: number) {
  if (c.env.PERFORMANCE_TIMING !== "true" || !routes.has(c.url.pathname)) return response;
  const total = performance.now() - started;
  const database = c.store.databaseMilliseconds;
  const result = new Response(response.body, response);
  result.headers.set("Server-Timing",
    `app;dur=${total.toFixed(2)}, db;dur=${database.toFixed(2)}, db_calls;desc="${c.store.databaseCalls}", db_replica_reads;desc="${c.store.replicaReads}"`);
  console.log(JSON.stringify({
    event: "auth_performance",
    route: c.url.pathname,
    status: response.status,
    totalMs: Math.round(total),
    databaseMs: Math.round(database),
    databaseCalls: c.store.databaseCalls,
  }));
  return result;
}
