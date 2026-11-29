import { build } from "esbuild";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { afterAll, beforeAll, expect, it } from "vitest";

let mf: Miniflare;
const origin = "https://auth.example";
beforeAll(async () => {
  const bundle = await build({ entryPoints: ["src/login-edge.ts"], bundle: true,
    write: false, format: "esm", platform: "browser" });
  mf = new Miniflare(convertV4MiniflareOptions({ workers: [
    { name: "edge", compatibilityDate: "2026-10-01", modules: true,
      script: bundle.outputFiles[0].text, d1Databases: ["DB"], serviceBindings: { AUTH: "provider" } },
    { name: "provider", compatibilityDate: "2026-10-01", modules: true, script: `
      export default { async fetch(r) {
        return Response.json({ hints: r.cf?.passkeyDisplayHints, body: await r.text(),
          cookie: r.headers.get("cookie"), url: r.url }, {headers: {"Server-Timing":"app;dur=1", "Set-Cookie":"session=example"}});
      }}` },
  ] }));
  const db = await mf.getD1Database("DB", "edge");
  await db.prepare("CREATE TABLE app_settings (setting_key TEXT, setting_value TEXT)").run();
  await db.prepare("INSERT INTO app_settings VALUES ('passkey_hints',?)").bind('["hybrid"]').run();
});
afterAll(async () => mf?.dispose());

it("warms only public hints, forwards login data intact, and bypasses verification", async () => {
  const path = "/auth/passkey/flow?options=1";
  const request = (path: string) => mf.dispatchFetch(origin + path, { method: "POST", headers: {
    origin, cookie: "session=existing", "content-type": "application/json",
  }, body: '{"username":"example"}' });
  const first = await request(path);
  expect(first.headers.get("server-timing")).toContain('hint_cache;desc="miss"');
  await first.text();
  await expect.poll(async () => {
    const response = await request(path);
    expect(response.headers.get("set-cookie")).toBe("session=example");
    return response.json();
  }).toEqual({ hints: ["hybrid"], body: '{"username":"example"}', cookie: "session=existing", url: origin+path });
  const verify = await request("/oauth/authorize/verify");
  expect(verify.headers.get("server-timing")).not.toContain("hint_cache");
  expect(await verify.json()).not.toHaveProperty("hints");
});
