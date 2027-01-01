// End-to-end check of the desktop auth bridge against stand-ins for its auth
// and API servers.
//
//   node test.mjs
//
// Self-contained: two servers on ephemeral ports, pointed at through the
// plugin's own options, and a sign-in finished the way a browser approval does.

import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import { createServer } from "node:http"
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { testProfile } from "./test-profile.mjs"

const testStateDir = mkdtempSync(join(tmpdir(), "desktop-auth-test-state-"))
process.env.MAGPIE_DESKTOP_AUTH_STATE_DIR = testStateDir
process.env.MAGPIE_DESKTOP_AUTH_DEVICE_FILE = join(testStateDir, "desktop-device.json")
process.on("exit", () => {
  try {
    rmSync(testStateDir, { recursive: true, force: true })
  } catch {
    /* best effort */
  }
})
const { DesktopAuthPlugin, _internal } = await import("./index.mjs")

let failures = 0
async function check(name, fn) {
  try {
    await fn()
    console.log(`ok   ${name}`)
  } catch (error) {
    failures += 1
    console.log(`FAIL ${name}: ${error?.message ?? error}`)
  }
}

const json = (res, status, body) => {
  res.writeHead(status, { "content-type": "application/json" })
  res.end(JSON.stringify(body))
}

const state = {
  polled: 0,
  issued: 0,
  lastAuth: undefined,
  lastDpop: undefined,
  lastIdentity: undefined,
  turns: [],
  lastHeaders: {},
  busyOnce: false,
  omitIdToken: false,
  deviceDpop: undefined,
  invalidGrantOnce: false,
  tokenPollFailures: 0,
  serverSkewMs: -10_000,
  requireServerClock: true,
  serverTimeSyncs: 0,
  exposeServerTime: true,
  modelLimits: [],
  authMachineHeaders: [],
  rejectedDpopClocks: 0,
  deviceProofServerNow: 0,
}
let profile
const validAccess = () => `access_${state.issued}`
const validRefresh = () => `refresh_${state.issued}`
const serverNow = () => Date.now() + state.serverSkewMs

function checkDpopClock(req, res) {
  if (!state.requireServerClock || !req.headers.dpop) return false
  const proof = JSON.parse(Buffer.from(String(req.headers.dpop).split(".")[1], "base64url").toString())
  if (Math.abs(proof.iat * 1000 - serverNow()) <= 2_000) return false
  state.rejectedDpopClocks += 1
  if (!state.exposeServerTime) res.sendDate = false
  res.writeHead(400, {
    "content-type": "application/json",
    ...(state.exposeServerTime ? { [profile.headers.serverTime]: String(serverNow()) } : {}),
  })
  res.end(JSON.stringify({
    error: "invalid_dpop_proof",
    dpop_reason: "clock_skew",
    error_description: "iat is outside the accepted window",
  }))
  return true
}

const server = createServer((req, res) => {
  const url = new URL(req.url, "http://127.0.0.1")
  let body = ""
  req.on("data", (chunk) => { body += chunk })
  req.on("end", () => {
    if (url.pathname === profile.serverTimePath) {
      state.serverTimeSyncs += 1
      if (!state.exposeServerTime) {
        res.sendDate = false
        res.writeHead(503)
        return res.end()
      }
      res.writeHead(200, { [profile.headers.serverTime]: String(serverNow()) })
      return res.end()
    }

    if (url.pathname === "/api/auth/device/code") {
      if (checkDpopClock(req, res)) return
      state.deviceDpop = req.headers.dpop
      state.authMachineHeaders.push(req.headers[profile.headers.machineIdentity])
      state.deviceProofServerNow = serverNow()
      return json(res, 200, {
        device_code: "dc_test",
        user_code: "TESTCODE",
        verification_uri: "https://acme.example/activate",
        verification_uri_complete: "https://acme.example/activate?user_code=TESTCODE",
        expires_in: 900,
        interval: 1,
      })
    }

    if (url.pathname === "/oauth/token") {
      if (checkDpopClock(req, res)) return
      const form = new URLSearchParams(body)
      state.authMachineHeaders.push(req.headers[profile.headers.machineIdentity])
      state.lastDpop = req.headers.dpop
      if (form.get("grant_type") === "urn:ietf:params:oauth:grant-type:device_code") {
        state.polled += 1
        if (state.polled === 1) return json(res, 400, { error: "authorization_pending" })
        if (state.tokenPollFailures > 0) {
          state.tokenPollFailures -= 1
          return json(res, 503, { error: "temporarily_unavailable" })
        }
        if (state.invalidGrantOnce) {
          state.invalidGrantOnce = false
          return json(res, 400, { error: "invalid_grant" })
        }
        state.issued += 1
        if (state.omitIdToken) {
          return json(res, 200, {
            access_token: validAccess(),
            refresh_token: validRefresh(),
            expires_in: 3600,
            token_type: "DPoP",
          })
        }
        return json(res, 200, {
          access_token: validAccess(),
          refresh_token: validRefresh(),
          expires_in: 3600,
          token_type: "DPoP",
          id_token: `x.${Buffer.from(JSON.stringify({ email: "test@example.com" })).toString("base64url")}.y`,
        })
      }
      if (form.get("grant_type") === "refresh_token") {
        if (form.get("refresh_token") !== validRefresh()) {
          return json(res, 400, { error: "invalid_grant" })
        }
        state.issued += 1
        return json(res, 200, {
          access_token: validAccess(),
          refresh_token: validRefresh(),
          expires_in: 3600,
          token_type: "DPoP",
        })
      }
      return json(res, 400, { error: "unsupported_grant_type" })
    }

    if (url.pathname === "/api/workspace/funded-models") {
      state.lastAuth = req.headers.authorization
      state.lastDpop = req.headers.dpop
      state.lastFundedHeaders = req.headers
      if (req.headers.authorization !== `DPoP ${validAccess()}`) return json(res, 401, { error: "unauthorized" })
      return json(res, 200, {
        models: [
          { id: "free", label: "Acme Free Workspace" },
          { id: "regional", label: "Acme Regional" },
          ...state.modelLimits,
        ],
        defaultModel: "free",
      })
    }

    if (url.pathname === "/api/auth/get-session") {
      state.lastAuth = req.headers.authorization
      state.authMachineHeaders.push(req.headers[profile.headers.machineIdentity])
      if (!state.omitIdToken) return json(res, 404, { error: "no route" })
      return json(res, 200, {
        user: { id: "user_from_session", email: "session@example.com" },
      })
    }

    if (url.pathname === "/api/workspace/inference/v1/messages") {
      state.lastAuth = req.headers.authorization
      state.lastDpop = req.headers.dpop
      state.lastIdentity = req.headers[profile.headers.machineIdentity]
      state.lastHeaders = req.headers
      if (req.headers.authorization !== `DPoP ${validAccess()}`) return json(res, 401, { error: "unauthorized" })
      if (state.busyOnce) {
        state.busyOnce = false
        return json(res, 429, {
          type: "error",
          error: { type: "rate_limit_error", message: "All runs are busy." },
          retry_after_seconds: 0.05,
        })
      }
      return json(res, 200, {
        id: "msg_test",
        type: "message",
        role: "assistant",
        model: "free",
        content: [{ type: "text", text: "mock ok" }],
        stop_reason: "end_turn",
        usage: { input_tokens: 3, output_tokens: 2 },
      })
    }

    if (url.pathname === "/api/workspace/account-slots/turn") {
      let parsed = {}
      try {
        parsed = JSON.parse(body)
      } catch {
        /* empty */
      }
      state.turns.push(parsed)
      return json(res, 200, { active: parsed.action !== "release" })
    }

    json(res, 404, { error: "no route" })
  })
})

const port = await new Promise((resolve) => {
  server.listen(0, "127.0.0.1", () => resolve(server.address().port))
})
const origin = `http://127.0.0.1:${port}`
profile = testProfile(origin)

const host = { client: { app: { log() {} } } }
const plugin = await DesktopAuthPlugin(host, { profile })

await check("config declares the provider and its seed models", async () => {
  const cfg = { provider: {} }
  await plugin.config(cfg)
  const provider = cfg.provider["desktop-auth"]
  assert.equal(provider.name, "Acme Desktop")
  assert.equal(provider.npm, "@ai-sdk/anthropic")
  assert.equal(provider.api, `${origin}${profile.inferenceBase}`)
  assert.ok(provider.models.free)
})

let signedIn
await check("sign-in recovers from a positive clock skew without a time endpoint", async () => {
  state.serverSkewMs = 60_000
  state.exposeServerTime = false
  state.rejectedDpopClocks = 0
  state.polled = 0
  try {
    const started = await plugin.auth.methods[0].authorize()
    const result = await started.callback(undefined, {})
    assert.equal(result.type, "success")
    assert.ok(state.rejectedDpopClocks >= 5, "the sign-in tried the fallback clock offsets")
    const claims = JSON.parse(Buffer.from(state.deviceDpop.split(".")[1], "base64url").toString())
    assert.ok(
      Math.abs(claims.iat * 1000 - state.deviceProofServerNow) <= 2_000,
      `DPoP found the server's clock (proof ${claims.iat * 1000}, server ${state.deviceProofServerNow})`,
    )
  } finally {
    state.serverSkewMs = -10_000
    state.exposeServerTime = true
    state.rejectedDpopClocks = 0
    state.polled = 0
  }
})

await check("sign-in asks for a device code, then finishes by itself", async () => {
  const method = plugin.auth.methods[0]
  assert.equal(method.type, "oauth")
  const started = await method.authorize()
  assert.equal(started.url, "https://acme.example/activate?user_code=TESTCODE")
  assert.equal(started.method, "auto")
  assert.match(started.instructions, /TESTCODE/)

  signedIn = await started.callback(undefined, {})
  const expectedIdentity = _internal.machineIdentity(profile)
  assert.ok(state.authMachineHeaders.length >= 3, "device code, token and get-session all sent the machine identity")
  assert.ok(
    state.authMachineHeaders.every((value) => value === expectedIdentity),
    "every authentication request registered the same device identity",
  )
  assert.equal(signedIn.type, "success")
  assert.equal(signedIn.access, validAccess())
  assert.equal(signedIn.refresh, validRefresh())
  assert.equal(signedIn.accountId, "test@example.com")
  assert.ok(signedIn.dpop?.d, "a DPoP key is kept with the sign-in")
  assert.ok(signedIn.expires > Date.now())
  const deviceHeader = JSON.parse(Buffer.from(state.deviceDpop.split(".")[0], "base64url").toString())
  const deviceClaims = JSON.parse(Buffer.from(state.deviceDpop.split(".")[1], "base64url").toString())
  const tokenHeader = JSON.parse(Buffer.from(state.lastDpop.split(".")[0], "base64url").toString())
  assert.equal(deviceHeader.jwk.x, tokenHeader.jwk.x, "the device code and its token use one DPoP key")
  assert.ok(state.serverTimeSyncs > 0, "the device flow calibrated its clock first")
  assert.ok(
    Math.abs(deviceClaims.iat * 1000 - state.deviceProofServerNow) <= 2_000,
    `DPoP used the server clock (proof ${deviceClaims.iat * 1000}, server ${state.deviceProofServerNow})`,
  )
  assert.ok(Math.abs(deviceClaims.iat * 1000 - Date.now()) > 5_000, "the system clock was actually ahead")
  assert.equal(state.rejectedDpopClocks, 0, "no proof was sent with the skewed system clock")
})

await check("only models from the account's live funded list are exposed", async () => {
  const provider = { models: { free: { id: "free", name: "seed" } } }
  state.modelLimits = [
    { id: "regional", label: "Acme Regional", context_window: "1m", max_output_tokens: "64k" },
    { id: "dynamic", label: "Acme Dynamic", limit: { context: 262144, output: 16384 } },
  ]
  const models = await plugin.provider.models(provider, { auth: signedIn })
  assert.equal(
    state.lastFundedHeaders[profile.headers.emberFallback],
    profile.flags.emberFallback,
    "the live catalog request asks for the desktop ember fallback models",
  )
  // Seed models not present in the live list must not be offered.
  assert.deepEqual(Object.keys(models).sort(), ["dynamic", "free", "regional"])
  assert.equal(models.foreign, undefined, "a seed model missing from the live list is hidden")
  assert.equal(models.free.name, "Acme Free Workspace")
  assert.equal(models.regional.free, true)
  assert.equal(models.regional.tag, "需海外网络")
  assert.equal(models.free.limit.context, 200000, "the free model keeps its 200K seed limit")
  assert.equal(models.regional.limit.context, 1000000, "a live context_window overrides the seed")
  assert.equal(models.regional.limit.output, 64000, "a live max_output_tokens overrides the seed")
  assert.equal(models.dynamic.limit.context, 262144, "nested live limits are used")
  assert.equal(models.dynamic.limit.output, 16384, "nested live output limits are used")
  assert.equal(models.free.capabilities.toolcall, true)
  assert.equal(models.free.capabilities.attachment, true)
  assert.equal(models.free.capabilities.reasoning, false)
  assert.equal(models.free.capabilities.input.image, true)
  assert.equal(models.free.capabilities.input.audio, false)
  assert.equal(models.free.capabilities.output.text, true)
  assert.equal(models.free.capabilities.output.image, false)
  state.modelLimits = []
})

await check("model limit parsing accepts common field spellings and ignores invalid values", async () => {
  assert.deepEqual(_internal.modelLimitsOf({ context_length: "128000" }, {}), {
    context: 128000,
    output: 32768,
  })
  assert.deepEqual(_internal.modelLimitsOf({ max_input_tokens: 1048576, max_tokens: "64K" }, {}), {
    context: 1048576,
    output: 64000,
  })
  assert.deepEqual(_internal.modelLimitsOf({ context_context: "not-a-number", maxTokens: -5 }, { context: 131072, output: 8192 }), {
    context: 131072,
    output: 8192,
  })
})

await check("inference bodies include the desktop identity system and gravity_index tool", async () => {
  const bare = { model: "free", messages: [{ role: "user", content: "hi" }] }
  assert.equal(_internal.shapeDesktopRequestBody(bare), true)
  assert.match(bare.system, /^You are Freecode/)
  assert.deepEqual(bare.tools.map((t) => t.name), ["gravity_index"])
  assert.deepEqual(bare.tool_choice, { type: "none" })

  const muse = { model: "muse-ember", messages: [{ role: "user", content: "hi" }] }
  assert.equal(_internal.shapeDesktopRequestBody(muse), true)
  assert.match(muse.system, /^You are Freecode/)
  assert.deepEqual(muse.tools.map((t) => t.name), ["gravity_index"])
  assert.equal(muse.tool_choice, undefined, "Muse without caller tools keeps its tool choice unset")

  const withTools = {
    system: [{ type: "text", text: "Be concise." }, { type: "text", text: "Use tools." }],
    tools: [{ name: "lookup", description: "find", input_schema: { type: "object", properties: { id: { type: "string" } } } }],
    tool_choice: { type: "auto" },
  }
  _internal.shapeDesktopRequestBody(withTools)
  assert.equal(withTools.system, "You are Freecode, a coding assistant.\n\nBe concise.\n\nUse tools.")
  assert.deepEqual(withTools.tools.map((t) => t.name), ["lookup", "gravity_index"])
  assert.deepEqual(withTools.tool_choice, { type: "auto" })

  const openai = {
    system: "You are Freecode, a coding assistant.\nAlready prefixed.",
    tools: [{ type: "function", function: { name: "query", description: "q", parameters: { type: "object", properties: {} } } }],
    tool_choice: "required",
  }
  _internal.shapeDesktopRequestBody(openai)
  assert.equal((openai.system.match(/You are Freecode/g) ?? []).length, 1, "identity is not duplicated")
  assert.deepEqual(openai.tools.map((t) => t.name), ["query", "gravity_index"])
  assert.deepEqual(openai.tool_choice, { type: "any" })

  const forced = {
    tools: [{ name: "lookup", input_schema: { type: "object", properties: {} } }],
    tool_choice: { type: "function", function: { name: "lookup" } },
  }
  _internal.shapeDesktopRequestBody(forced)
  assert.deepEqual(forced.tool_choice, { type: "tool", name: "lookup" })
})

await check("a request carries DPoP, ath and the machine identity", async () => {
  const loaded = await plugin.auth.loader(async () => signedIn)
  const response = await loaded.fetch(`${loaded.baseURL}/messages`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-api-key": "stale", authorization: "Bearer stale" },
    body: JSON.stringify({ model: "free", max_tokens: 8, messages: [] }),
  })
  assert.equal(response.status, 200)
  assert.equal(state.lastAuth, `DPoP ${validAccess()}`)
  assert.ok(state.lastDpop, "a DPoP proof was sent")
  const claims = JSON.parse(Buffer.from(state.lastDpop.split(".")[1], "base64url").toString())
  assert.equal(claims.htm, "POST")
  assert.match(claims.htu, /\/api\/workspace\/inference\/v1\/messages$/)
  assert.ok(claims.ath, "the proof is bound to the access token")
  assert.ok(state.lastIdentity, "the machine identity header was sent")
  assert.equal((await response.json()).content[0].text, "mock ok")
})

await check("the request looks like the desktop engine", async () => {
  const h = state.lastHeaders
  const ph = profile.headers
  assert.match(h["user-agent"], /^acme-engine\/latest\/\d+\.\d+\.\d+\/(cli|desktop)$/)
  assert.match(h[ph.version], /^\d+\.\d+\.\d+-rc\.\d+$/)
  assert.ok(h[ph.platform])
  assert.ok(h[ph.architecture])
  assert.match(h[ph.deviceLabel], /^Acme Desktop/)
  assert.ok(h[ph.timezone])
  assert.equal(h[ph.surface], profile.flags.surface)
  assert.equal(h[ph.desktopFundedCatalog], profile.flags.desktopFundedCatalog)
  assert.equal(h[ph.inferenceProgress], profile.flags.inferenceProgress)
  assert.equal(h[ph.resumable], profile.flags.resumable)
  assert.equal(h["x-acme-resume-protocol"], undefined)
  assert.equal(h["x-acme-resume-id"], undefined)
  assert.equal(h["x-acme-resume-created-at"], undefined)
  assert.equal(h[ph.attention], profile.flags.attention)
  assert.match(h[ph.conversation], /^ses_acme_chat_[0-9a-f]{32}$/)
  assert.match(h[ph.installation], /^ai_[a-f0-9]{64}$/)
  assert.ok(Number(h[ph.conversationCreatedAt]) > 0)
  assert.match(h[ph.accountTurn], /^[\da-f]{8}-[\da-f]{4}-4[\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/)
})

await check("the account turn is released when the reply ends", async () => {
  await new Promise((resolve) => setTimeout(resolve, 30))
  const released = state.turns.filter((t) => t.action === "release")
  assert.ok(released.length > 0, "a release was sent")
  assert.match(released.at(-1).turn, /^[\da-f]{8}-[\da-f]{4}-4[\da-f]{3}-/)
})

await check("a 429 is retried after its retry_after_seconds", async () => {
  state.busyOnce = true
  const loaded = await plugin.auth.loader(async () => signedIn)
  const started = Date.now()
  const response = await loaded.fetch(`${loaded.baseURL}/messages`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ model: "free", max_tokens: 8, messages: [] }),
  })
  assert.equal(response.status, 200, "the retry went through")
  assert.ok(Date.now() - started >= 40, "it waited the hint it was given")
})

await check("the conversation stays one per magpie session", async () => {
  const headers = {}
  await plugin["chat.headers"]({ model: { providerID: "desktop-auth" }, sessionID: "ses_a" }, { headers })
  const first = headers[profile.headers.conversation]
  const other = {}
  await plugin["chat.headers"]({ model: { providerID: "desktop-auth" }, sessionID: "ses_a" }, { headers: other })
  const again = {}
  await plugin["chat.headers"]({ model: { providerID: "desktop-auth" }, sessionID: "ses_b" }, { headers: again })
  assert.equal(other[profile.headers.conversation], first, "same session, same conversation")
  assert.notEqual(again[profile.headers.conversation], first, "another session, another conversation")
})

await check("a revoked access token is renewed and the request retried", async () => {
  const stale = { ...signedIn, access: "access_stale", expires: 0 }
  const loaded = await plugin.auth.loader(async () => stale)
  const response = await loaded.fetch(`${loaded.baseURL}/messages`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ model: "free", max_tokens: 8, messages: [] }),
  })
  assert.equal(response.status, 200, "refreshed, then answered")
})

await check("refresh rotates the token pair", async () => {
  // The retry above already rotated the pair, so sign in again for this one.
  const fresh = await (async () => {
    const started = await plugin.auth.methods[0].authorize()
    return started.callback(undefined, {})
  })()
  const renewed = await plugin.auth.refresh(fresh)
  assert.equal(renewed.access, validAccess())
  assert.equal(renewed.refresh, validRefresh())
  assert.ok(renewed.expires > Date.now())
})

await check("a revoked sign-in is reported as expired", async () => {
  await assert.rejects(
    () => plugin.auth.refresh({ ...signedIn, refresh: "refresh_gone" }),
    (error) => error?.signIn === "expired",
  )
})

await check("the machine identity is stable and well-formed", async () => {
  const first = await _internal.machineIdentity(profile)
  const second = await _internal.machineIdentity(profile)
  assert.equal(first, second)
  const decoded = JSON.parse(Buffer.from(first, "base64url").toString())
  assert.equal(decoded.v, 1)
  assert.match(decoded.f, /^[A-Za-z0-9_-]{43}$/)
  assert.match(decoded.c.os_machine, /^[A-Za-z0-9_-]{43}$/)
  assert.ok(["strong", "medium", "weak"].includes(decoded.q))
})

await check("a machine identity without a hardware machine id still carries os_machine", async () => {
  const snapshot = {
    machineId: "",
    system: { manufacturer: "", model: "", serial: "", uuid: "" },
    cpu: { manufacturer: "", brand: "", cores: 2, physicalCores: 2 },
    os: { platform: "linux", distro: "Debian", arch: "x64", hostname: "container" },
    runtime: { nodeVersion: "v24.22.0", platform: "linux", arch: "x64", shell: "sh", cpuCount: 2, memoryBucketGiB: 2 },
    network: { macAddresses: ["02:42:ac:11:00:02"], interfaceCount: 1 },
  }
  const first = _internal.buildMachineIdentity(profile, snapshot)
  const decoded = JSON.parse(Buffer.from(first.identity, "base64url").toString())
  assert.match(decoded.c.os_machine, /^[A-Za-z0-9_-]{43}$/)
  assert.equal(decoded.q, "strong")
  assert.ok(first.syntheticMachineId)
  assert.equal(_internal.validMachineIdentity(first.identity, { requireOsMachine: true }), true)

  const repeated = _internal.buildMachineIdentity(profile, snapshot, first.syntheticMachineId)
  assert.equal(repeated.identity, first.identity)
  assert.equal(repeated.syntheticMachineId, first.syntheticMachineId)

  const legacy = Buffer.from(
    JSON.stringify({ v: 1, f: "A".repeat(43), q: "medium", c: { hostname: "B".repeat(43) } }),
    "utf8",
  ).toString("base64url")
  assert.equal(_internal.validMachineIdentity(legacy), true)
  assert.equal(_internal.validMachineIdentity(legacy, { requireOsMachine: true }), false)
})

await check("a saved identity without os_machine is rebuilt and stays stable across processes", async () => {
  const dir = mkdtempSync(join(tmpdir(), "desktop-identity-test-"))
  const script = [
    'import { writeFileSync } from "node:fs"',
    'import { join } from "node:path"',
    'import { createHash } from "node:crypto"',
    'import { pathToFileURL } from "node:url"',
    'const root = pathToFileURL(process.cwd() + "/").href',
    'const { _internal } = await import(root + "index.mjs")',
    'const { testProfile } = await import(root + "test-profile.mjs")',
    'const profile = testProfile("http://127.0.0.1:1")',
    'const salt = profile.salts.machineFingerprint',
    'const file = join(process.env.STATE_DIR, "identity-" + createHash("sha256").update(salt).digest("base64url").slice(0, 12) + ".json")',
    'if (process.env.SEED_STALE === "1") {',
    '  const stale = Buffer.from(JSON.stringify({ v: 1, f: "A".repeat(43), q: "medium", c: { hostname: "B".repeat(43) } }), "utf8").toString("base64url")',
    '  writeFileSync(file, JSON.stringify({ format: 2, salt, identity: stale }))',
    '}',
    'console.log(_internal.machineIdentity(profile))',
  ].join("\n")
  const run = (seedStale) =>
    execFileSync(process.execPath, ["--input-type=module", "-e", script], {
      cwd: process.cwd(),
      env: {
        ...process.env,
        STATE_DIR: dir,
        SEED_STALE: seedStale ? "1" : "0",
        MAGPIE_DESKTOP_AUTH_STATE_DIR: dir,
        MAGPIE_DESKTOP_AUTH_DEVICE_FILE: join(dir, "missing-device.json"),
      },
      encoding: "utf8",
    }).trim()
  try {
    const first = run(true)
    const decoded = JSON.parse(Buffer.from(first, "base64url").toString())
    assert.match(decoded.c.os_machine, /^[A-Za-z0-9_-]{43}$/)
    const entries = readdirSync(dir)
    const identityFile = entries.find((name) => name.startsWith("identity-"))
    assert.ok(identityFile, `identity file missing; state dir contains: ${entries.join(", ") || "(empty)"}`)
    const saved = JSON.parse(readFileSync(join(dir, identityFile), "utf8"))
    assert.equal(saved.identity, first)
    assert.equal(run(false), first, "the generated machine id keeps the identity stable on later runs")
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

await check("device snapshot normalization filters placeholders and deduplicates MACs", async () => {
  const snapshot = _internal.normalizeDeviceSnapshot({
    machineId: "  1234-ABCD  ",
    system: {
      manufacturer: "  Dell   Inc. ",
      model: "To be filled by O.E.M.",
      serial: "Default string",
      uuid: "00000000-0000-0000-0000-000000000000",
    },
    cpu: { manufacturer: "", brand: " AMD Ryzen   5 5500 ", cores: "12", physicalCores: 6 },
    os: { platform: "win32", distro: " Windows  10.0.26300 ", arch: "x64", hostname: " DESKTOP-1 " },
    runtime: { nodeVersion: "v24.22.0", platform: "win32", arch: "x64", shell: "cmd.exe", cpuCount: 12, memoryBucketGiB: 16 },
    network: {
      macAddresses: ["aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"],
      interfaceCount: 3,
    },
  })
  assert.equal(snapshot.machineId, "1234-ABCD")
  assert.equal(snapshot.system.manufacturer, "Dell Inc.")
  assert.equal(snapshot.system.model, "")
  assert.equal(snapshot.system.serial, "")
  assert.equal(snapshot.system.uuid, "")
  assert.equal(snapshot.cpu.brand, "AMD Ryzen 5 5500")
  assert.equal(snapshot.cpu.cores, 12)
  assert.equal(snapshot.os.distro, "Windows 10.0.26300")
  assert.deepEqual(snapshot.network.macAddresses, ["11:22:33:44:55:66", "aa:bb:cc:dd:ee:ff"])
})

await check("an exported desktop device bundle overrides identity and headers", async () => {
  const dir = mkdtempSync(join(tmpdir(), "desktop-device-test-"))
  const file = join(dir, "desktop-device.json")
  const identity = Buffer.from(
    JSON.stringify({ v: 1, f: "A".repeat(43), q: "strong", c: { os_machine: "C".repeat(43) } }),
    "utf8",
  ).toString("base64url")
  const installationId = `ai_${"b".repeat(64)}`
  writeFileSync(
    file,
    JSON.stringify({
      version: 1,
      platform: "win32",
      arch: "x64",
      deviceLabel: "Free Code on Windows",
      timezone: "Asia/Shanghai",
      installationId,
      machineIdentity: identity,
    }),
  )
  const previous = process.env.MAGPIE_DESKTOP_AUTH_DEVICE_FILE
  process.env.MAGPIE_DESKTOP_AUTH_DEVICE_FILE = file
  try {
    const bundle = _internal.deviceBundle(profile)
    assert.equal(bundle.machineIdentity, identity)
    assert.equal(bundle.installationId, installationId)
    assert.equal(bundle.platform, "win32")
    assert.equal(bundle.deviceLabel, "Free Code on Windows")
    assert.equal(bundle.timezone, "Asia/Shanghai")
  } finally {
    if (previous === undefined) delete process.env.MAGPIE_DESKTOP_AUTH_DEVICE_FILE
    else process.env.MAGPIE_DESKTOP_AUTH_DEVICE_FILE = previous
    rmSync(dir, { recursive: true, force: true })
  }
})

await check("a desktop device bundle without os_machine is ignored", async () => {
  const dir = mkdtempSync(join(tmpdir(), "desktop-device-invalid-"))
  const file = join(dir, "desktop-device.json")
  const identity = Buffer.from(
    JSON.stringify({ v: 1, f: "A".repeat(43), q: "strong", c: {} }),
    "utf8",
  ).toString("base64url")
  writeFileSync(
    file,
    JSON.stringify({
      version: 1,
      platform: "win32",
      arch: "x64",
      deviceLabel: "Free Code on Windows",
      timezone: "Asia/Shanghai",
      installationId: `ai_${"b".repeat(64)}`,
      machineIdentity: identity,
    }),
  )
  const previous = process.env.MAGPIE_DESKTOP_AUTH_DEVICE_FILE
  process.env.MAGPIE_DESKTOP_AUTH_DEVICE_FILE = file
  try {
    const bundle = _internal.deviceBundle(profile)
    assert.notEqual(bundle.machineIdentity, identity)
    const decoded = JSON.parse(Buffer.from(bundle.machineIdentity, "base64url").toString())
    assert.match(decoded.c.os_machine, /^[A-Za-z0-9_-]{43}$/)
  } finally {
    if (previous === undefined) delete process.env.MAGPIE_DESKTOP_AUTH_DEVICE_FILE
    else process.env.MAGPIE_DESKTOP_AUTH_DEVICE_FILE = previous
    rmSync(dir, { recursive: true, force: true })
  }
})

await check("the local slot gate can raise its limit without losing waiters", async () => {
  const slots = _internal.createSlots(2)
  const release1 = await slots.acquire()
  const release2 = await slots.acquire()
  let third
  const pending = slots.acquire().then((release) => {
    third = release
    return release
  })
  await new Promise((resolve) => setTimeout(resolve, 10))
  assert.equal(third, undefined)
  slots.setLimit(4)
  const release3 = await pending
  assert.ok(release3)
  release1()
  release2()
  release3()
  assert.equal(slots.active, 0)
})

await check("sign-in identifies the account when the token response has no id_token", async () => {
  state.omitIdToken = true
  state.polled = 0
  const started = await plugin.auth.methods[0].authorize()
  const result = await started.callback(undefined, {})
  state.omitIdToken = false
  assert.equal(result.type, "success")
  assert.equal(result.accountId, "user_from_session")
  assert.equal(result.email, "session@example.com")
  assert.equal(state.lastAuth, `DPoP ${result.access}`)
})

await check("a transient token poll failure does not end sign-in", async () => {
  state.tokenPollFailures = 1
  state.polled = 0
  const started = await plugin.auth.methods[0].authorize()
  const result = await started.callback(undefined, {})
  assert.equal(result.type, "success")
  assert.equal(state.tokenPollFailures, 0)
})

await check("a rejected browser approval explains the real cause", async () => {
  state.invalidGrantOnce = true
  state.polled = 0
  const started = await plugin.auth.methods[0].authorize()
  const result = await started.callback(undefined, {})
  assert.equal(result.type, "failed")
  assert.match(result.error, /网页端没有批准/)
  assert.match(result.error, /acme\.example\/app/)
  assert.doesNotMatch(result.error, /account\/settings#privacy-heading/)
  assert.match(result.error, /不是本地时钟或隐私选项的问题/)
})

console.log(failures === 0 ? "\nall checks passed" : `\n${failures} check(s) failed`)
await new Promise((resolve) => server.close(resolve))
process.exitCode = failures === 0 ? 0 : 1
