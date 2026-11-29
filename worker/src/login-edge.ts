import { defaultHints, hintsSQL, validHints } from "./display-hints";

interface EdgeEnv {
  DB: D1Database;
  AUTH: Fetcher;
}

async function refreshHints(cache: Cache, key: Request, db: D1Database) {
  const result = await db.withSession("first-unconstrained").prepare(hintsSQL)
    .all<{ setting_value: string }>();
  const hints = JSON.parse(result.results[0]?.setting_value || JSON.stringify(defaultHints));
  if (!validHints(hints)) return;
  await cache.put(key, Response.json({ hints, replica: result.meta.served_by_primary === false }, {
    headers: { "Cache-Control": "public, max-age=60" },
  }));
}

// Deploy at the edge in front of the placed auth Worker via a service binding.
// The regional cache contains only the public authenticator chooser preferences.
export default {
  async fetch(request: Request, env: EdgeEnv, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    const eligible = (request.method === "GET" && url.pathname === "/oauth/authorize" &&
      !url.searchParams.get("login_hint") && !url.searchParams.get("screen_hint")) ||
      (request.method === "POST" && request.headers.get("origin") === url.origin &&
        (url.pathname === "/auth/passkey/options" ||
          (url.pathname === "/auth/passkey/flow" && url.searchParams.get("options") === "1")));
    if (!eligible) return env.AUTH.fetch(request);

    let source = "miss";
    let forwarded = request;
    try {
      const cache = await caches.open("passkey-display-hints-v1");
      const key = new Request(new URL("/passkey-display-hints", url.origin));
      const hit = await cache.match(key);
      if (hit) {
        const value = await hit.json<{ hints: unknown; replica: boolean }>();
        if (validHints(value.hints)) {
          forwarded = new Request(request, { cf: { ...request.cf, passkeyDisplayHints: value.hints } });
          source = value.replica ? "replica" : "primary";
        }
      } else {
        ctx.waitUntil(refreshHints(cache, key, env.DB).catch(() => {}));
      }
    } catch {
      // The origin reads hints itself when the regional cache is unavailable.
    }
    const response = await env.AUTH.fetch(forwarded);
    if (!response.headers.has("Server-Timing")) return response;
    const result = new Response(response.body, response);
    result.headers.append("Server-Timing", `hint_cache;desc="${source}"`);
    return result;
  },
};
