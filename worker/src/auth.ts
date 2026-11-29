import { defaultHints, hintsSQL, validHints } from "./display-hints";
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from "@simplewebauthn/server";
import { languageHeaders, text } from "./i18n";
import type { Context, UserRow, SessionRow } from "./types";
import {
  now,
  random,
  hash,
  equal,
  b64,
  unb64,
  body,
  json,
  redirect,
  HTTPError,
  sameOrigin,
  username,
  usernameKey,
  safeReturn,
  saveData,
  ensureSession,
  cookie,
} from "./security";
import { renderPage, registerClientJavaScript } from "./pages";

export function page(
  c: Context,
  name: string,
  vars: Record<string, unknown> = {},
  status = 200,
) {
  return new Response(
    renderPage(name, {
      account_passkeys_enabled: true,
      account_signed_in: !!c.user,
      ...vars,
    }, c.locale),
    {
      status,
      headers: {
        ...languageHeaders(c.locale),
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
      },
    },
  );
}
export async function settings(c: Context) {
  const rows = await c.store.all<{
    setting_key: string;
    setting_value: string;
  }>(
    "SELECT setting_key,setting_value FROM app_settings WHERE setting_key LIKE ? OR setting_key IN (?,?,?)",
    "passkey_%",
    "registration_mode",
    "registration_enabled_until",
    "default_demo_allowed",
  );
  return Object.fromEntries(rows.map((r) => [r.setting_key, r.setting_value]));
}
export const registrationOpen = (s: Record<string, string>) =>
  s.registration_mode === "open" ||
  (s.registration_mode === "temporary" &&
    Number(s.registration_enabled_until) > now());
export const registrationGuard =
  "(EXISTS(SELECT 1 FROM app_settings WHERE setting_key='registration_mode' AND setting_value='open') OR (EXISTS(SELECT 1 FROM app_settings WHERE setting_key='registration_mode' AND setting_value='temporary') AND EXISTS(SELECT 1 FROM app_settings WHERE setting_key='registration_enabled_until' AND CAST(setting_value AS INTEGER)>unixepoch())))";
export async function newFlow(c: Context) {
  c.data.auth_flow_token = random();
  await saveData(c);
  return c.data.auth_flow_token as string;
}
function checkFlow(c: Context, data: any) {
  if (!data.authFlowToken || data.authFlowToken !== c.data.auth_flow_token)
    throw new HTTPError(403, "Passkey 验证页面已过期，请重新打开");
}
export function loginRecord(
  c: Context,
  u: UserRow,
  flow: string,
  result: string,
  client: string | null = null,
  hint: string | null = null,
) {
  return c.env.DB.prepare(
    "INSERT INTO login_history(user_id,username,sub_snapshot,client_id,flow,result,credential_hint,ip_address,user_agent,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
  ).bind(
    u.id,
    u.username,
    u.user_handle,
    client,
    flow,
    result,
    hint,
    c.request.headers.get("cf-connecting-ip") || "",
    c.request.headers.get("user-agent")?.slice(0, 512) || "",
    now(),
  );
}
async function ceremony(c: Context, purpose: string): Promise<any> {
  const id = c.data[`${purpose}_ceremony`];
  if (!id) throw new HTTPError(400, "验证会话已过期，请重新开始");
  const row = await c.store.one<any>(
    "SELECT * FROM ceremonies WHERE id=? AND session_hash=? AND purpose=? AND consumed_at IS NULL AND expires_at>?",
    id,
    c.session.token_hash,
    purpose,
    now(),
  );
  if (!row) throw new HTTPError(400, "验证会话已过期，请重新开始");
  return row;
}
async function rotate(
  c: Context,
  u: UserRow,
  action: string,
  guard: string,
  bindings: any[],
  statements: D1PreparedStatement[],
  reauth = false,
  userVerified = false,
) {
  const time = now(),
    old = c.session.token_hash,
    token = random(),
    next = reauth ? old : await hash(token),
    csrf = reauth ? c.session.csrf_token : random(),
    actionHash = await hash(action);
  const reauthenticatedAt = userVerified ? time : null;
  delete c.data.auth_flow_token;
  delete c.data.authentication_ceremony;
  delete c.data.registration_ceremony;
  if (!reauth) delete c.data.management_channel_id;
  const state = JSON.stringify(c.data);
  if (reauth)
    statements.push(
      c.env.DB.prepare(
        "UPDATE sessions SET reauthenticated_at=?,action_token_hash=?,data_json=json_remove(data_json,'$.auth_flow_token','$.authentication_ceremony','$.registration_ceremony') WHERE token_hash=?",
      ).bind(reauthenticatedAt, actionHash, old),
    );
  else {
    statements.push(
      c.env.DB.prepare(
        "INSERT INTO sessions(token_hash,csrf_token,user_id,user_version,reauthenticated_at,action_token_hash,data_json,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?)",
      ).bind(
        next,
        csrf,
        u.id,
        u.session_version,
        reauthenticatedAt,
        actionHash,
        state,
        time,
        time + 43200,
      ),
    );
    statements.push(
      c.env.DB.prepare(
        "UPDATE oauth_requests SET session_hash=? WHERE session_hash=?",
      ).bind(next, old),
    );
    statements.push(
      c.env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(old),
    );
  }
  await c.store.guardBatch(
    `(${guard}) AND EXISTS(SELECT 1 FROM users WHERE id=? AND session_version=? AND login=1 AND disabled_at IS NULL) AND EXISTS(SELECT 1 FROM sessions WHERE token_hash=? AND expires_at>?)`,
    [...bindings, u.id, u.session_version, old, time],
    statements,
  );
  c.user = u;
  c.session = {
    ...c.session,
    token_hash: next,
    csrf_token: csrf,
    user_id: u.id,
    user_version: u.session_version,
    reauthenticated_at: reauthenticatedAt,
    action_token_hash: actionHash,
    data_json: state,
  };
  if (!reauth) cookie(c, token);
}
async function registerOptions(c: Context, data: any, recovery: string | null) {
  const s = await settings(c),
    name = username(data.username),
    key = usernameKey(name),
    time = now();
  if (!recovery && !registrationOpen(s))
    throw new HTTPError(403, "注册功能未启用", {code: "registration_not_allowed"});
  if (!recovery && Number(c.data.registration_unlock_expires_at || 0) <= time)
    throw new HTTPError(403, "注册入口未解锁或已过期");
  const recoveryHash = recovery ? await hash(recovery) : null;
  if (
    recoveryHash &&
    !(await c.store.one(
      "SELECT token_hash FROM admin_recovery_tokens WHERE token_hash=? AND consumed_at IS NULL AND expires_at>?",
      recoveryHash,
      time,
    ))
  )
    throw new HTTPError(404, "恢复入口不存在或已使用");
  let oauth: any = null;
  if (data.oauth) {
    oauth = await c.store.one<any>(
      "SELECT * FROM oauth_requests WHERE id=? AND session_hash=? AND expires_at>? AND consumed_at IS NULL",
      c.data.oauth_request_id || "",
      c.session.token_hash,
      time,
    );
    if (!oauth || oauth.screen_hint !== "signup" || oauth.username !== name)
      throw new HTTPError(400, "OAuth 注册用户名或会话无效");
  }
  if (await c.store.one("SELECT id FROM users WHERE username_key=?", key))
    throw new HTTPError(409, "用户名已注册");
  const id = random(),
    handle = random(),
    uv = recovery ? "required" : s.passkey_user_verification || "preferred";
  const options = await generateRegistrationOptions({
    rpName: c.env.PASSKEY_RP_NAME || "JSTU Passkey",
    rpID: c.env.PASSKEY_RP_ID,
    userName: name,
    userDisplayName: name,
    userID: unb64(handle),
    timeout: 60000,
    attestationType: (s.passkey_attestation || "none") as any,
    supportedAlgorithmIDs: JSON.parse(s.passkey_algorithms || "[-7,-8,-257]"),
    authenticatorSelection: {
      residentKey: (s.passkey_resident_key || "required") as any,
      userVerification: uv as any,
      ...(s.passkey_authenticator_attachment &&
      s.passkey_authenticator_attachment !== "any"
        ? { authenticatorAttachment: s.passkey_authenticator_attachment as any }
        : {}),
    },
  });
  options.hints = JSON.parse(
    s.passkey_hints || '["client-device","security-key","hybrid"]',
  );
  const context = JSON.stringify({
    recoveryHash,
    oauthId: oauth?.id || null,
    requireUV: uv === "required",
    algorithms: JSON.parse(s.passkey_algorithms || "[-7,-8,-257]"),
  });
  await ensureSession(c);
  try {
    await c.store.batch([
      c.env.DB.prepare(
        "DELETE FROM registration_reservations WHERE expires_at<=? OR ceremony_id IN(SELECT id FROM ceremonies WHERE session_hash=? AND purpose=?)",
      ).bind(time, c.session.token_hash, "registration"),
      c.env.DB.prepare(
        "DELETE FROM ceremonies WHERE session_hash=? AND purpose=?",
      ).bind(c.session.token_hash, "registration"),
      c.env.DB.prepare(
        "INSERT INTO ceremonies(id,session_hash,purpose,challenge,user_handle,username,username_key,context_json,expires_at) VALUES(?,?,?,?,?,?,?,?,?)",
      ).bind(
        id,
        c.session.token_hash,
        "registration",
        options.challenge,
        handle,
        name,
        key,
        context,
        time + 300,
      ),
      c.env.DB.prepare(
        "INSERT INTO registration_reservations(username_key,ceremony_id,expires_at) VALUES(?,?,?)",
      ).bind(key, id, time + 300),
    ]);
  } catch (e) {
    if (String(e).includes("UNIQUE"))
      throw new HTTPError(409, "用户名已注册或正在注册");
    throw e;
  }
  c.data.registration_ceremony = id;
  await saveData(c);
  return json({ publicKey: options });
}
async function registerVerify(c: Context, data: any, recovery: string | null) {
  const r = await ceremony(c, "registration"),
    ctx = JSON.parse(r.context_json),
    s = await settings(c),
    time = now();
  if (
    recovery ? ctx.recoveryHash !== (await hash(recovery)) : !!ctx.recoveryHash
  )
    throw new HTTPError(400, "管理员注册会话已过期");
  if (!recovery && !registrationOpen(s))
    throw new HTTPError(403, "注册功能未启用", {code: "registration_not_allowed"});
  let result;
  try {
    result = await verifyRegistrationResponse({
      response: data.credential,
      expectedChallenge: r.challenge,
      expectedOrigin: c.env.PASSKEY_ORIGIN,
      expectedRPID: c.env.PASSKEY_RP_ID,
      requireUserVerification: ctx.requireUV,
      supportedAlgorithmIDs: ctx.algorithms,
    });
  } catch {
    throw new HTTPError(400, "Passkey 注册验证失败");
  }
  if (!result.verified || !result.registrationInfo)
    throw new HTTPError(400, "Passkey 注册验证失败");
  const info = result.registrationInfo,
    cred = info.credential,
    action = random(),
    sessionToken = random(),
    sessionHash = await hash(sessionToken),
    csrf = random();
  delete c.data.registration_ceremony;
  delete c.data.auth_flow_token;
  delete c.data.registration_unlock_expires_at;
  delete c.data.management_channel_id;
  const dataJSON = JSON.stringify(c.data);
  const guard = `EXISTS(SELECT 1 FROM ceremonies WHERE id=? AND session_hash=? AND consumed_at IS NULL AND expires_at>?) AND EXISTS(SELECT 1 FROM registration_reservations WHERE username_key=? AND ceremony_id=? AND expires_at>?) AND ${recovery ? "EXISTS(SELECT 1 FROM admin_recovery_tokens WHERE token_hash=? AND consumed_at IS NULL AND expires_at>?)" : registrationGuard}`;
  const binds: any[] = [
    r.id,
    c.session.token_hash,
    time,
    r.username_key,
    r.id,
    time,
  ];
  if (recovery) binds.push(ctx.recoveryHash, time);
  const stmts = [
    c.env.DB.prepare(
      "INSERT INTO users(username,username_key,user_handle,admin,demo,created_at) VALUES(?,?,?,?,?,?)",
    ).bind(
      r.username,
      r.username_key,
      r.user_handle,
      recovery ? 1 : 0,
      recovery ? 1 : s.default_demo_allowed === "false" ? 0 : 1,
      time,
    ),
    c.env.DB.prepare(
      "INSERT INTO credentials(user_id,credential_id,public_key,sign_count,transports,aaguid,credential_type,device_type,backed_up,created_at,updated_at) SELECT id,?,?,?,?,?,?,?,?,?,? FROM users WHERE user_handle=?",
    ).bind(
      cred.id,
      b64(cred.publicKey),
      cred.counter,
      JSON.stringify(cred.transports || []),
      info.aaguid,
      "public-key",
      info.credentialDeviceType,
      info.credentialBackedUp ? 1 : 0,
      time,
      time,
      r.user_handle,
    ),
    c.env.DB.prepare(
      "INSERT INTO sessions(token_hash,csrf_token,user_id,user_version,reauthenticated_at,action_token_hash,data_json,created_at,expires_at) SELECT ?,?,id,session_version,?,?,?,?,? FROM users WHERE user_handle=?",
    ).bind(
      sessionHash,
      csrf,
      info.userVerified ? time : null,
      await hash(action),
      dataJSON,
      time,
      time + 43200,
      r.user_handle,
    ),
    c.env.DB.prepare(
      "UPDATE oauth_requests SET session_hash=?,authenticated_user_id=CASE WHEN id=? THEN (SELECT id FROM users WHERE user_handle=?) ELSE authenticated_user_id END,authenticated_user_version=CASE WHEN id=? THEN 1 ELSE authenticated_user_version END WHERE session_hash=?",
    ).bind(
      sessionHash,
      ctx.oauthId || "",
      r.user_handle,
      ctx.oauthId || "",
      c.session.token_hash,
    ),
    c.env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(
      c.session.token_hash,
    ),
  ];
  if (recovery)
    stmts.push(
      c.env.DB.prepare(
        "UPDATE admin_recovery_tokens SET consumed_at=? WHERE token_hash=?",
      ).bind(time, ctx.recoveryHash),
    );
  stmts.push(
    c.env.DB.prepare(
      "INSERT INTO audit_logs(actor_user_id,actor_username,action,target_type,target_id,created_at) SELECT id,username,?,'user',CAST(id AS TEXT),? FROM users WHERE user_handle=?",
    ).bind(recovery ? "admin.recovery" : "user.register", time, r.user_handle),
  );
  try {
    await c.store.guardBatch(guard, binds, stmts);
  } catch (e) {
    if (String(e).includes("UNIQUE") || (e as Error).name === "StoreConflict")
      throw new HTTPError(409, "用户名已注册或注册会话已过期");
    throw e;
  }
  c.user = await c.store.one<UserRow>(
    "SELECT * FROM users WHERE user_handle=?",
    r.user_handle,
  );
  c.session = (await c.store.one<SessionRow>(
    "SELECT * FROM sessions WHERE token_hash=?",
    sessionHash,
  ))!;
  cookie(c, sessionToken);
  return json({
    ok: true,
    ...(recovery ? { redirectUrl: "/management" } : {}),
    action_token: action,
  });
}

function accountGuard(c: Context, u: UserRow, time: number) {
  return {
    sql: "EXISTS(SELECT 1 FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.user_id=? AND s.user_version=? AND u.session_version=s.user_version AND u.user_handle=? AND s.csrf_token=? AND s.expires_at>? AND s.reauthenticated_at BETWEEN ? AND ? AND u.login=1 AND u.disabled_at IS NULL)",
    bindings: [
      c.session.token_hash,
      u.id,
      u.session_version,
      u.user_handle,
      c.session.csrf_token,
      time,
      time - 300,
      time,
    ],
  };
}

async function accountAuthorization(c: Context, data: any) {
  sameOrigin(c);
  const u = c.user;
  if (!u) throw new HTTPError(401, "请先登录");
  if (
    typeof data.csrfToken !== "string" ||
    !(await equal(data.csrfToken, c.session.csrf_token))
  )
    throw new HTTPError(403, "请求验证失败，请刷新页面");
  const time = now(),
    verified = c.session.reauthenticated_at;
  if (verified === null || verified < time - 300 || verified > time)
    throw new HTTPError(403, "请先使用 Passkey 重新验证", {
      reauthRequired: true,
    });
  return u;
}

async function additionalPasskeyOptions(c: Context, data: any) {
  const u = await accountAuthorization(c, data),
    s = await settings(c);
  if (
    data.authenticator !== undefined &&
    data.authenticator !== "security-key"
  )
    throw new HTTPError(400, "无效的 Passkey 设备类型");
  const securityKey = data.authenticator === "security-key",
    attachment = s.passkey_authenticator_attachment || "any";
  if (securityKey && attachment !== "any" && attachment !== "cross-platform")
    throw new HTTPError(403, "当前 Passkey 策略不允许安全密钥");
  const existing = await c.store.all<{
    credential_id: string;
    transports: string;
  }>(
    "SELECT credential_id,transports FROM credentials WHERE user_id=? ORDER BY id",
    u.id,
  );
  const algorithms = JSON.parse(s.passkey_algorithms || "[-7,-8,-257]");
  const options = await generateRegistrationOptions({
    rpName: c.env.PASSKEY_RP_NAME || "JSTU Passkey",
    rpID: c.env.PASSKEY_RP_ID,
    userName: u.username,
    userDisplayName: u.username,
    userID: unb64(u.user_handle),
    timeout: 60000,
    attestationType: (s.passkey_attestation || "none") as any,
    supportedAlgorithmIDs: algorithms,
    excludeCredentials: existing.map((row) => ({
      id: row.credential_id,
      transports: JSON.parse(row.transports),
    })),
    authenticatorSelection: {
      residentKey: (s.passkey_resident_key || "required") as any,
      userVerification: "required",
      ...(securityKey
        ? { authenticatorAttachment: "cross-platform" as const }
        : attachment !== "any"
        ? { authenticatorAttachment: attachment as any }
        : {}),
    },
  });
  options.hints = securityKey
    ? ["security-key"]
    : JSON.parse(
        s.passkey_hints || '["client-device","security-key","hybrid"]',
      );
  const time = now(),
    guard = accountGuard(c, u, time);
  try {
    await c.store.guardBatch(guard.sql, guard.bindings, [
      c.env.DB.prepare(
        "DELETE FROM ceremonies WHERE session_hash=? AND purpose='additional_passkey'",
      ).bind(c.session.token_hash),
      c.env.DB.prepare(
        "INSERT INTO ceremonies(id,session_hash,purpose,challenge,user_id,user_handle,context_json,expires_at) VALUES (?,?,'additional_passkey',?,?,?,?,?)",
      ).bind(
        random(),
        c.session.token_hash,
        options.challenge,
        u.id,
        u.user_handle,
        JSON.stringify({ userVersion: u.session_version, algorithms }),
        time + 300,
      ),
    ]);
  } catch (error) {
    if ((error as Error).name === "StoreConflict")
      throw new HTTPError(403, "验证已过期或权限已变更，请重新验证", {
        reauthRequired: true,
      });
    throw error;
  }
  return json({ ok: true, publicKey: options });
}

async function additionalPasskeyVerify(c: Context, data: any) {
  const u = await accountAuthorization(c, data);
  const r = await c.store.one<{
    id: string;
    challenge: string;
    user_id: number;
    user_handle: string;
    context_json: string;
  }>(
    "SELECT id,challenge,user_id,user_handle,context_json FROM ceremonies WHERE session_hash=? AND purpose='additional_passkey' AND consumed_at IS NULL AND expires_at>?",
    c.session.token_hash,
    now(),
  );
  if (!r) throw new HTTPError(400, "Passkey 添加会话已过期，请重新开始");
  const context = JSON.parse(r.context_json);
  if (
    r.user_id !== u.id ||
    r.user_handle !== u.user_handle ||
    context.userVersion !== u.session_version
  )
    throw new HTTPError(403, "验证已过期或权限已变更，请重新验证", {
      reauthRequired: true,
    });
  let result;
  try {
    result = await verifyRegistrationResponse({
      response: data.credential,
      expectedChallenge: r.challenge,
      expectedOrigin: c.env.PASSKEY_ORIGIN,
      expectedRPID: c.env.PASSKEY_RP_ID,
      requireUserVerification: true,
      supportedAlgorithmIDs: context.algorithms,
    });
  } catch {
    throw new HTTPError(400, "Passkey 添加验证失败");
  }
  if (!result.verified || !result.registrationInfo?.userVerified)
    throw new HTTPError(400, "Passkey 添加验证失败");
  const info = result.registrationInfo,
    cred = info.credential,
    time = now(),
    guard = accountGuard(c, u, time);
  try {
    await c.store.guardBatch(
      `${guard.sql} AND EXISTS(SELECT 1 FROM ceremonies WHERE id=? AND session_hash=? AND purpose='additional_passkey' AND user_id=? AND user_handle=? AND context_json=? AND challenge=? AND consumed_at IS NULL AND expires_at>?)`,
      [
        ...guard.bindings,
        r.id,
        c.session.token_hash,
        u.id,
        u.user_handle,
        r.context_json,
        r.challenge,
        time,
      ],
      [
        c.env.DB.prepare("UPDATE ceremonies SET consumed_at=? WHERE id=?").bind(
          time,
          r.id,
        ),
        c.env.DB.prepare(
          "INSERT INTO credentials(user_id,credential_id,public_key,sign_count,transports,aaguid,credential_type,device_type,backed_up,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        ).bind(
          u.id,
          cred.id,
          b64(cred.publicKey),
          cred.counter,
          JSON.stringify(cred.transports || []),
          info.aaguid,
          "public-key",
          info.credentialDeviceType,
          info.credentialBackedUp ? 1 : 0,
          time,
          time,
        ),
        c.env.DB.prepare(
          "INSERT INTO audit_logs(actor_user_id,actor_username,action,target_type,target_id,created_at) VALUES (?,?,'credential.add','credential',(SELECT CAST(id AS TEXT) FROM credentials WHERE credential_id=?),?)",
        ).bind(u.id, u.username, cred.id, time),
      ],
    );
  } catch (error) {
    if (String(error).includes("UNIQUE"))
      throw new HTTPError(409, "这个 Passkey 已注册");
    if ((error as Error).name === "StoreConflict")
      throw new HTTPError(403, "验证已过期或权限已变更，请重新验证", {
        reauthRequired: true,
      });
    throw error;
  }
  return json({ ok: true });
}

export async function authenticationOptions(
  c: Context,
  data: any,
  initialRequest?: { id: string; insert: D1PreparedStatement },
) {
  checkFlow(c, data);
  const mode = data.mode || "login";
  if (!["login", "reauth", "code", "challenge"].includes(mode))
    throw new HTTPError(400, "无效的 Passkey 验证模式");
  let expected: UserRow | null = mode === "reauth" ? c.user : null,
    oauth: any = null;
  if (mode === "reauth" && !expected)
    throw new HTTPError(401, "登录会话已过期");
  if (mode === "code") {
    oauth = initialRequest ?? await c.store.one<any>(
      "SELECT * FROM oauth_requests WHERE id=? AND session_hash=? AND expires_at>? AND consumed_at IS NULL",
      c.data.oauth_request_id || "",
      c.session.token_hash,
      now(),
    );
    if (!oauth || (oauth.username && oauth.username !== data.username))
      throw new HTTPError(400, "OAuth 登录用户名不匹配");
  }
  if (!expected && data.username)
    expected = await c.store.one<UserRow>(
      "SELECT * FROM users WHERE username_key=?",
      usernameKey(username(data.username)),
    );
  if (data.username && !expected)
    throw new HTTPError(404, "没有找到这个用户名，请先注册 Passkey");
  if (expected && (expected.disabled_at !== null || !expected.login))
    throw new HTTPError(403, "此账户当前不允许登录");
  const creds = expected
    ? await c.store.all<any>(
        "SELECT credential_id,transports FROM credentials WHERE user_id=? AND disabled_at IS NULL",
        expected.id,
      )
    : null;
  if (creds && !creds.length)
    throw new HTTPError(404, "这个用户还没有注册 Passkey");
  const options = await generateAuthenticationOptions({
    rpID: c.env.PASSKEY_RP_ID,
    timeout: 60000,
    ...(creds
      ? {
          allowCredentials: creds.map((r) => ({
            id: r.credential_id,
            transports: JSON.parse(r.transports),
          })),
        }
      : {}),
  });
  const id = random(),
    time = now();
  const writes = [
    c.env.DB.prepare(
      "DELETE FROM ceremonies WHERE session_hash=? AND purpose=?",
    ).bind(c.session.token_hash, "authentication"),
    // Select UV on the primary inside the write. Persist the boolean used by
    // existing verifiers and return the exact same policy to the browser.
    c.env.DB.prepare(`
      INSERT INTO ceremonies(id,session_hash,purpose,challenge,user_id,context_json,expires_at)
      SELECT ?,?,'authentication',?,?,json_set(?, '$.userVerification', uv,
             '$.requireUV', json(CASE WHEN uv='required' THEN 'true' ELSE 'false' END)),?
      FROM (SELECT CASE WHEN ?='reauth' THEN 'required' ELSE COALESCE(
        (SELECT NULLIF(setting_value,'') FROM app_settings WHERE setting_key='passkey_user_verification'),
        'preferred') END AS uv)
      RETURNING json_extract(context_json,'$.userVerification') AS userVerification
    `).bind(
      id, c.session.token_hash, options.challenge, expected?.id ?? null,
      JSON.stringify({ mode, oauthId: oauth?.id ?? null, challengeId: c.data.link_challenge_id ?? null }),
      time + 300, mode,
    ),
  ];
  c.data.authentication_ceremony = id;
  const edgeHints = c.request.cf?.passkeyDisplayHints;
  const [results, hints] = await Promise.all([
    saveData(c, initialRequest ? [initialRequest.insert, ...writes] : writes),
    validHints(edgeHints) ? edgeHints : c.store.displayRows<{ setting_value: string }>(hintsSQL)
      .then(([row]) => row?.setting_value ? JSON.parse(row.setting_value) : defaultHints),
  ]);
  options.hints = hints;
  const [ceremony] = results[results.length - 1].results as Pick<typeof options, "userVerification">[];
  options.userVerification = ceremony.userVerification;
  return options;
}
export async function verifyLogin(c: Context, data: any, oauthOnly = false) {
  checkFlow(c, data);
  const response = data.credential || {};
  // Keep the ceremony row even if the selected credential is unknown.
  const u = await c.store.one<UserRow & {
    ceremony_id: string;
    ceremony_user: number | null;
    challenge: string;
    context_json: string;
    credential_row_id: number | null;
    credential_id: string;
    credential_disabled_at: number | null;
    public_key: string;
    sign_count: number;
    transports: string;
  }>(
    `SELECT u.*, r.id AS ceremony_id, r.user_id AS ceremony_user, r.challenge, r.context_json,
            k.id AS credential_row_id, k.credential_id, k.disabled_at AS credential_disabled_at,
            k.public_key, k.sign_count, k.transports
       FROM ceremonies r LEFT JOIN credentials k ON k.credential_id=?
       LEFT JOIN users u ON u.id=k.user_id
       WHERE r.id=? AND r.session_hash=? AND r.purpose='authentication'
         AND r.consumed_at IS NULL AND r.expires_at>?`,
    response.id || response.rawId || "", c.data.authentication_ceremony || "", c.session.token_hash, now(),
  );
  if (!u) throw new HTTPError(400, "验证会话已过期，请重新开始");
  const ctx = JSON.parse(u.context_json);
  if (oauthOnly && (ctx.mode !== "code" || !ctx.oauthId || ctx.oauthId !== c.data.oauth_request_id))
    throw new HTTPError(400, "OAuth 授权会话无效或已过期");
  if (u.credential_row_id === null) throw new HTTPError(404, "没有找到对应的 Passkey");
  if (u.credential_disabled_at !== null)
    throw new HTTPError(403, "这个 Passkey 已停用");
  if (
    u.disabled_at !== null ||
    !u.login ||
    (u.ceremony_user && u.ceremony_user !== u.id) ||
    (response.response?.userHandle &&
      response.response.userHandle !== u.user_handle)
  )
    throw new HTTPError(403, "Passkey 的用户句柄和凭据归属不一致");
  let result;
  try {
    result = await verifyAuthenticationResponse({
      response,
      expectedChallenge: u.challenge,
      expectedOrigin: c.env.PASSKEY_ORIGIN,
      expectedRPID: c.env.PASSKEY_RP_ID,
      requireUserVerification: ctx.requireUV,
      credential: {
        id: u.credential_id,
        publicKey: unb64(u.public_key),
        counter: u.sign_count,
        transports: JSON.parse(u.transports),
      },
    });
  } catch {
    await c.store.batch([
      c.env.DB.prepare(
        "UPDATE ceremonies SET consumed_at=? WHERE id=? AND consumed_at IS NULL",
      ).bind(now(), u.ceremony_id),
      loginRecord(
        c,
        u,
        "passkey",
        "failure",
        null,
        u.credential_id.slice(0, 16),
      ),
    ]);
    throw new HTTPError(400, "Passkey 验证失败");
  }
  if (!result.verified) throw new HTTPError(400, "Passkey 验证失败");
  const action = random(),
    time = now();
  const stmts = [
    c.env.DB.prepare("UPDATE ceremonies SET consumed_at=? WHERE id=?").bind(
      time,
      u.ceremony_id,
    ),
    c.env.DB.prepare(
      "UPDATE credentials SET sign_count=?,backed_up=?,updated_at=? WHERE id=?",
    ).bind(
      result.authenticationInfo.newCounter,
      result.authenticationInfo.credentialBackedUp ? 1 : 0,
      time,
      u.credential_row_id,
    ),
    loginRecord(
      c,
      u,
      "passkey",
      "success",
      null,
      u.credential_id.slice(0, 16),
    ),
  ];
  if (ctx.oauthId)
    stmts.push(
      c.env.DB.prepare(
        "UPDATE oauth_requests SET authenticated_user_id=?,authenticated_user_version=? WHERE id=? AND session_hash=? AND expires_at>?",
      ).bind(u.id, u.session_version, ctx.oauthId, c.session.token_hash, time),
    );
  if (ctx.mode === "challenge") c.data.link_authenticated_id = ctx.challengeId;
  await rotate(
    c,
    u,
    action,
    "EXISTS(SELECT 1 FROM ceremonies WHERE id=? AND session_hash=? AND consumed_at IS NULL AND expires_at>?) AND EXISTS(SELECT 1 FROM credentials WHERE id=? AND sign_count=? AND disabled_at IS NULL)",
    [u.ceremony_id, c.session.token_hash, time, u.credential_row_id, u.sign_count],
    stmts,
    ctx.mode === "reauth",
    result.authenticationInfo.userVerified,
  );
  return { ok: true, mode: ctx.mode || "login", action_token: action };
}
export async function auth(c: Context): Promise<Response | null> {
  const path = c.url.pathname,
    method = c.request.method;
  if (method === "GET" && path === "/")
    return page(c, "index.html", {
      home_auth_enabled: c.env.PASSKEY_HOME_AUTH_ENABLED !== "false",
    });
  if (method === "GET" && path === "/api/me")
    return json(
      c.user
        ? { authenticated: true, user: { username: c.user.username } }
        : { authenticated: false },
    );
  if (method === "GET" && path === "/api/account/passkeys") {
    if (!c.user) throw new HTTPError(401, "请先登录");
    const rows = await c.store.all<{
      id: number;
      created_at: number;
      updated_at: number;
      device_type: string | null;
      backed_up: number;
      disabled_at: number | null;
    }>(
      "SELECT id,created_at,updated_at,device_type,backed_up,disabled_at FROM credentials WHERE user_id=? ORDER BY created_at,id",
      c.user.id,
    );
    return json({
      ok: true,
      username: c.user.username,
      csrfToken: c.session.csrf_token,
      passkeys: rows.map((row) => ({
        id: row.id,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
        deviceType: row.device_type,
        backedUp: !!row.backed_up,
        disabledAt: row.disabled_at,
      })),
    });
  }
  if (
    method === "POST" &&
    ["/api/account/passkeys/options", "/api/account/passkeys/verify"].includes(
      path,
    )
  ) {
    sameOrigin(c);
    const data = await body(c);
    return path.endsWith("/options")
      ? additionalPasskeyOptions(c, data)
      : additionalPasskeyVerify(c, data);
  }
  if (method === "GET" && path === "/auth/passkey") {
    const mode =
      c.url.searchParams.get("mode") === "reauth" && c.user
        ? "reauth"
        : "login";
    return page(c, "oauth_authorize.html", {
      ok: true,
      mode,
      client_name: "",
      client_id: "",
      redirect_uri: "",
      state: "",
      challenge_id: "",
      username: "",
      return_to: safeReturn(c.url.searchParams.get("return_to")),
      auth_flow_token: await newFlow(c),
    });
  }
  if (method === "POST" && path === "/auth/passkey/flow") {
    sameOrigin(c);
    if (c.url.searchParams.get("options") === "1") {
      const { username } = await body(c);
      const authFlowToken = random();
      c.data.auth_flow_token = authFlowToken;
      const publicKey = await authenticationOptions(c, { mode: "login", username, authFlowToken });
      return json({ ok: true, authFlowToken, publicKey });
    }
    return json({ ok: true, authFlowToken: await newFlow(c) });
  }
  if (method === "POST" && path === "/api/ui/intent") {
    sameOrigin(c);
    const d = await body(c);
    if (d.intent !== "register") throw new HTTPError(400, "未知操作");
    if (!registrationOpen(await settings(c)))
      throw new HTTPError(403, "注册功能未启用", {code: "registration_not_allowed"});
    c.data.registration_unlock_expires_at = now() + 120;
    await saveData(c);
    return json({
      ok: true,
      register: {
        usernameMaxLength: 64,
        usernamePlaceholder: text(c.locale, "用户名"),
        buttonText: text(c.locale, "注册"),
        clientPath: "/api/ui/register-client.js",
      },
    });
  }
  if (method === "GET" && path === "/api/ui/register-client.js") {
    // Denied module preserves the reason if the gate closes before lazy import.
    // No ceremony code or registration authority is exposed.
    if (!registrationOpen(await settings(c)))
      return new Response(`export async function createPasskey(){throw Object.assign(new Error(${JSON.stringify(text(c.locale, "注册功能未启用"))}),{code:'registration_not_allowed'});}`, {
        headers: { ...languageHeaders(c.locale), "Content-Type": "application/javascript", "Cache-Control": "no-store" },
      });
    if (
      Number(c.data.registration_unlock_expires_at || 0) <= now()
    )
      return new Response(`throw new Error(${JSON.stringify(text(c.locale, "注册入口未解锁或已过期"))});`, {
        status: 403,
        headers: {
          "Content-Type": "application/javascript",
          "Cache-Control": "no-store",
          ...languageHeaders(c.locale),
        },
      });
    return new Response(registerClientJavaScript[c.locale], {
      headers: {
        "Content-Type": "application/javascript",
        "Cache-Control": "no-store",
        ...languageHeaders(c.locale),
      },
    });
  }
  if (
    method === "POST" &&
    [
      "/api/register/options",
      "/api/register/verify",
      "/auth/passkey/options",
      "/auth/passkey/verify",
    ].includes(path)
  ) {
    sameOrigin(c);
    const d = await body(c);
    if (path === "/api/register/options") return registerOptions(c, d, null);
    if (path === "/api/register/verify") return registerVerify(c, d, null);
    if (path === "/auth/passkey/options") return json({ publicKey: await authenticationOptions(c, d) });
    return json(await verifyLogin(c, d));
  }
  if (method === "POST" && path === "/api/logout") {
    sameOrigin(c);
    await c.store.run(
      "DELETE FROM sessions WHERE token_hash=?",
      c.session.token_hash,
    );
    c.cookies.push(
      `session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${c.url.protocol === "https:" ? "; Secure" : ""}`,
    );
    return json({ ok: true });
  }
  const match = path.match(
    /^\/([A-Za-z0-9_-]{32,128})(?:\/(options|verify))?$/,
  );
  if (match) {
    const token = match[1];
    if (method === "GET" && !match[2]) {
      if (
        !(await c.store.one(
          "SELECT token_hash FROM admin_recovery_tokens WHERE token_hash=? AND expires_at>? AND consumed_at IS NULL",
          await hash(token),
          now(),
        ))
      )
        throw new HTTPError(404, "Not found");
      return page(c, "admin_recovery.html", { recovery_token: token });
    }
    if (method === "POST" && match[2]) {
      sameOrigin(c);
      const d = await body(c);
      return match[2] === "options"
        ? registerOptions(c, d, token)
        : registerVerify(c, d, token);
    }
  }
  return null;
}
