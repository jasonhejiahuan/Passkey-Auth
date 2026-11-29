import { describe, it, expect, vi } from "vitest";
import { performanceResponse } from "../src/performance";
import { Store } from "../src/store";
import type { Context } from "../src/types";

describe("performance diagnostics", () => {
  it("records failed database calls and preserves the original error", async () => {
    const failure = new Error("database unavailable");
    const db = { prepare: () => ({ bind: () => ({ first: () => Promise.reject(failure) }) }) };
    const store = new Store(db as any);
    await expect(store.one("SELECT ?", "private")).rejects.toBe(failure);
    expect(store.databaseCalls).toBe(1);
    expect(store.databaseMilliseconds).toBeGreaterThanOrEqual(0);
  });
  it("keeps tokens and query strings out of diagnostics and preserves response headers", () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      const c = { env: { PERFORMANCE_TIMING: "true" }, url: new URL("https://auth.test/oauth/authorize?state=SECRET"), store: { databaseMilliseconds: 10, databaseCalls: 2, replicaReads: 1 } } as Context;
      const response = performanceResponse(new Response("ok", {headers: {"set-cookie":"session=SECRET; HttpOnly"}}), c, performance.now());
      expect(response.headers.get("set-cookie")).toContain("session=SECRET");
      expect(response.headers.get("server-timing")).toContain("db;dur=10.00");
      expect(response.headers.get("server-timing")).toContain('db_replica_reads;desc="1"');
      expect(log.mock.calls).toHaveLength(1);
      expect(JSON.stringify(log.mock.calls)).not.toContain("SECRET");
      c.url = new URL("https://auth.test/admin/recovery/SECRET");
      expect(performanceResponse(new Response(), c, 0).headers.has("server-timing")).toBe(false);
      c.url = new URL("https://auth.test/oauth/authorize");
      c.env.PERFORMANCE_TIMING = "false";
      expect(performanceResponse(new Response(), c, 0).headers.has("server-timing")).toBe(false);
      expect(log.mock.calls).toHaveLength(1);
    } finally { log.mockRestore(); }
  });
});
