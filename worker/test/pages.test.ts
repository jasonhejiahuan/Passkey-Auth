import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { relative as relativePath } from "node:path";
import { describe, expect, it } from "vitest";
import {
  registerClientJavaScript,
  renderPage,
  type TemplateName,
} from "../src/pages";
import { selectLocale } from "../src/i18n";
import originals from "./fixtures/original-pages.json";

// Layout whitespace between tags is immaterial; authored text/pre contents remain.
const normalize = (html: string) =>
  html.trim().replace(/<pre[\s\S]*?<\/pre>|>\s+<|[^<>]*\n[^<>]*(?=<)/g, (part) => {
    if (part.startsWith("<pre")) return part;
    if (part.startsWith(">")) return "><";
    return part.replace(/\s+/g, " ");
  });

describe("original Python page parity", () => {
  for (const fixture of originals) {
    it(fixture.name, () => {
      expect(
        normalize(
          renderPage(fixture.template as TemplateName, fixture.context),
        ),
      ).toBe(normalize(fixture.html));
    });
  }
});

describe("page boundaries", () => {
  it("keeps self-service Passkeys in the native account entry and user controls separate from global settings", () => {
    const home = renderPage("index.html", {
      home_auth_enabled: true,
      account_passkeys_enabled: true,
      account_signed_in: true,
    });
    expect(home).toContain('id="account-passkeys-dialog"');
    expect(home).toContain('id="account-passkeys-add"');
    expect(home).toContain('src="/static/account_passkeys.js"');
    expect(home).not.toMatch(/id="account-passkeys-button"[^>]* hidden/);
    const anonymous = renderPage("index.html", {
      home_auth_enabled: true,
      account_passkeys_enabled: true,
      account_signed_in: false,
    });
    expect(anonymous).toMatch(/id="account-passkeys-button"[^>]* hidden/);
    const management = renderPage("management.html", {
      csrf_token: "test-csrf",
      account_passkeys_enabled: true,
    });
    expect(management).toContain('id="account-passkeys-button"');
    expect(management).toContain("我的 Passkeys");
  });

  it("escapes user text and authorization dataset values", () => {
    const hostile = '<img src=x onerror="alert(1)"> & \' quote';
    const html = renderPage("oauth_authorize.html", {
      ok: true,
      mode: "code",
      screen_hint: "signup",
      username: hostile,
      client_id: hostile,
      redirect_uri: hostile,
      state: hostile,
      auth_flow_token: "synthetic-flow",
    });
    expect(html).not.toContain("<img src=x");
    expect(html).toContain(
      "&lt;img src=x onerror=&quot;alert(1)&quot;&gt; &amp; &#39; quote",
    );
    expect(html).toContain('data-state="&lt;img');
  });

  it("preserves debug fields but never displays credentials or bearer tokens", () => {
    const context = {
      ok: true,
      callback_params: {
        code: "secret-code",
        state: "display-state",
        result_token: "secret-result",
        challenge_result: "secret-challenge-result",
      },
      token_response: {
        access_token: "secret-access",
        refresh_token: "secret-refresh",
        token_type: "Bearer",
        nested: { client_secret: "secret-client" },
      },
      userinfo_response: { username: "Example user", sub: "public-sub" },
    };
    const html = renderPage("third_party_result.html", context);
    expect(html).not.toContain("secret-");
    expect(html).toContain("[redacted]");
    expect(html).toContain("public-sub");
    expect(html).toContain("display-state");
    expect(context.token_response.access_token).toBe("secret-access");
  });

  it("makes JSON HTML-safe while retaining its original readable representation", () => {
    const html = renderPage("third_party_result.html", {
      ok: false,
      callback_params: { value: '</pre><script>alert("x")</script> & 用户' },
      token_response: null,
      userinfo_response: null,
    });
    expect(html).not.toContain("<script>");
    expect(html).toContain("\\u003c/pre\\u003e\\u003cscript\\u003e");
    expect(html).toContain("\\u0026 \\u7528\\u6237");
  });

  it("has no filesystem template fallback or implicit telemetry injection", () => {
    expect(() => renderPage("../secret.html" as TemplateName)).toThrow(
      "Unknown page template.",
    );
    expect(
      renderPage("index.html", { home_auth_enabled: false }),
    ).not.toContain("<script");
    expect(
      renderPage("management.html", { csrf_token: "synthetic-csrf" }),
    ).not.toContain('src="/static/telemetry.js"');
  });

  it("copies common static assets and builds one script per language", () => {
    const source = fileURLToPath(
      new URL("../../jstu_passkey/static/", import.meta.url),
    );
    const output = fileURLToPath(new URL("../public/static/", import.meta.url));
    const localized = new Set(["main.js", "oauth_authorize.js", "account_passkeys.js", "admin_recovery.js", "management.js"]);
    const marker = /\bmsg\(("(?:[^"\\]|\\.)*")\)/g;
    const files = readdirSync(source, {
      recursive: true,
      withFileTypes: true,
    }).filter((entry) => entry.isFile());
    expect(files.length).toBeGreaterThan(10);
    for (const file of files) {
      const sourcePath = `${file.parentPath}/${file.name}`;
      const relative = relativePath(source, sourcePath);
      const input = readFileSync(sourcePath);
      if (localized.has(relative)) {
        const first = readFileSync(`${output}${relative}`, "utf8");
        const english = readFileSync(`${output}en/${relative}`, "utf8");
        expect(first).toBe(input.toString("utf8").replace(marker, "$1"));
        expect(english).not.toMatch(/\p{Script=Han}/u);
        expect(english).not.toMatch(marker);
      } else {
        expect(readFileSync(`${output}${relative}`)).toEqual(input);
      }
    }
  });

  it("serves each version of the gated registration script independently", () => {
    const chinese = registerClientJavaScript["zh-CN"];
    const english = registerClientJavaScript.en;
    expect(chinese).toContain("请输入用户名");
    expect(english).toContain("Enter your username");
    expect(english).not.toMatch(/\p{Script=Han}/u);
    for (const script of [chinese, english]) {
      expect(script).toContain("navigator.credentials.create");
      expect(script).not.toContain("msg(");
    }
  });
});

describe("request language", () => {
  it.each([
    [null, "zh-CN"],
    ["zh-HK,en;q=0.5", "zh-CN"],
    ["fr-CA, en-GB;q=0.8, zh;q=0.6", "en"],
    ["en;q=0.2, zh;q=0.9", "zh-CN"],
    ["en;q=0, zh;q=0.3", "zh-CN"],
    ["en;q=invalid, zh;q=0.4", "zh-CN"],
    ["ja, *;q=0.5", "zh-CN"],
    ["en-US, zh-CN", "en"],
  ] as const)("selects a single supported locale for %s", (header, expected) => {
    expect(selectLocale(header)).toBe(expected);
  });

  it("renders only the selected strings and refers only to the selected scripts", () => {
    const context = { home_auth_enabled: true, account_passkeys_enabled: true };
    const chinese = renderPage("index.html", context, "zh-CN");
    const english = renderPage("index.html", context, "en");
    expect(chinese).toContain('lang="zh-CN"');
    expect(chinese).toContain("/static/main.js");
    expect(chinese).toContain("添加 Passkey");
    expect(chinese).not.toContain("Add passkey");
    expect(english).toContain('lang="en"');
    expect(english).toContain("/static/en/main.js");
    expect(english).toContain("Add passkey");
    expect(english).not.toMatch(/\p{Script=Han}/u);
    expect(english).not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>/);
  });

  it("keeps authorization text escaped in the localized signup page", () => {
    const html = renderPage("oauth_authorize.html", {
      ok: true, mode: "code", screen_hint: "signup", username: "<example&>",
    }, "en");
    expect(html).toContain("Create a passkey for &lt;example&amp;&gt;");
    expect(html).not.toContain("<example&>");
  });
});
