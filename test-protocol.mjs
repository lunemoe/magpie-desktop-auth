// Inference framing and cancellation checks against a stand-in service API.
//
//   node test-protocol.mjs
//
// These exercise what the sign-in tests cannot: inference-progress envelopes,
// retries chosen from the unwrapped status, turn release on a broken stream,
// and prompt cancellation while a 429 backoff is pending.

import assert from "node:assert/strict"
import { mkdtempSync, rmSync } from "node:fs"
import { createServer } from "node:http"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { testProfile } from "./test-profile.mjs"

const testStateDir = mkdtempSync(join(tmpdir(), "desktop-auth-protocol-test-state-"))
process.env.MAGPIE_DESKTOP_AUTH_STATE_DIR = testStateDir
process.env.MAGPIE_DESKTOP_AUTH_DEVICE_FILE = join(testStateDir, "desktop-device.json")
process.on("exit", () => {
  try {
    rmSync(testStateDir, { recursive: true, force: true })
  } catch {
    /* best effort */
  }
})
const { DesktopAuthPlugin } = await import("./index.mjs")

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

const json = (res, status, body, headers = {}) => {
  res.writeHead(status, { "content-type": "application/json", ...headers })
  res.end(JSON.stringify(body))
}

async function waitFor(predicate, message, timeoutMs = 2_000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (predicate()) return
    await new Promise((resolve) => setTimeout(resolve, 10))
  }
  assert.fail(message)
}

const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])
const privateJwk = await crypto.subtle.exportKey("jwk", pair.privateKey)
const account = {
  type: "oauth",
  access: "access_protocol_test",
  refresh: "refresh_protocol_test",
  expires: Date.now() + 3_600_000,
  accountId: "protocol@example.com",
  dpop: { kty: privateJwk.kty, crv: privateJwk.crv, x: privateJwk.x, y: privateJwk.y, d: privateJwk.d },
}
const peerAccount = { ...account, accountId: "peer@example.com" }

const state = {
  scenario: "envelope",
  messages: 0,
  inner429Sent: false,
  first429Sent: false,
  peer429Count: 0,
  requestRetryAttempts: 0,
  emberFallbackSent: false,
  emberFallbackReason: "rate_limited",
  emberModels: [],
  emberTurnIds: [],
  neonHeaders: [],
  tokenFailure: "",
  tokenStatus: 400,
  deviceRegistered: false,
  slotHits: [],
  retry429Sent: false,
  turns: [],
  lastTurn: undefined,
  lastMethod: undefined,
  lastRequestBody: undefined,
  lastCustomHeader: undefined,
}
let profile

const ENVELOPE_TYPE = "application/x-ndjson; format=inference-progress"
const reply = {
  id: "msg_envelope",
  type: "message",
  role: "assistant",
  model: "free",
  content: [{ type: "text", text: "你好，世界" }],
  stop_reason: "end_turn",
  usage: { input_tokens: 1, output_tokens: 4 },
}

function statusLine(status, headers) {
  return `${JSON.stringify({ status, headers })}\n`
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url, "http://127.0.0.1")
  let body = ""
  for await (const chunk of req) body += chunk

  if (url.pathname === "/oauth/token") {
    if (state.tokenFailure) {
      return json(res, state.tokenStatus, { error: state.tokenFailure })
    }
    return json(res, 400, { error: "invalid_request" })
  }

  if (url.pathname === "/api/workspace/account-slots/turn") {
    const parsed = JSON.parse(body)
    state.turns.push(parsed)
    return json(res, 200, { active: parsed.action !== "release" })
  }

  if (url.pathname === "/api/auth/get-session") {
    state.deviceRegistered = true
    return json(res, 200, { user: { id: "protocol@example.com" } })
  }

  if (url.pathname !== "/api/workspace/inference/v1/messages") {
    return json(res, 404, { error: "no route" })
  }

  state.messages += 1
  state.lastTurn = req.headers[profile.headers.accountTurn]
  state.lastMethod = req.method
  state.lastRequestBody = body
  state.lastCustomHeader = req.headers["x-custom-test"]

  if (state.scenario === "ember-fallback") {
    const payload = JSON.parse(body)
    state.emberModels.push(payload.model)
    state.emberTurnIds.push(req.headers[profile.headers.emberTurnId])
    if (payload.model === "muse-ember" && !state.emberFallbackSent) {
      state.emberFallbackSent = true
      return json(
        res,
        429,
        { type: "error", error: { message: "rate limited" } },
        {
          "retry-after": "0.05",
          [profile.headers.modelFallback]: state.emberFallbackReason,
        },
      )
    }
  }

  if (state.scenario === "neon-retry") {
    state.neonHeaders.push(req.headers[profile.headers.neonStepRetry])
    const token = "mdl_11111111-2222-4333-8444-555555555555"
    if (req.headers[profile.headers.neonStepRetry] === "1") {
      return json(
        res,
        504,
        { type: "error", code: "model_gateway_timeout" },
        {
          [profile.headers.neonStepRetry]: token,
          [profile.headers.requestId]: token,
        },
      )
    }
  }

  if (state.scenario === "device-verify" && !state.deviceRegistered) {
    const head = statusLine(403, [["content-type", "application/json"]])
    res.writeHead(200, { "content-type": ENVELOPE_TYPE })
    res.end(
      head +
        JSON.stringify({
          type: "error",
          code: "device_verification_required",
          message: "couldn't verify this device right now",
        }),
    )
    return
  }

  if (state.scenario === "slot-held") {
    state.slotHits.push(req.headers.authorization)
    if (req.headers.authorization === "DPoP slot_retry" && !state.retry429Sent) {
      state.retry429Sent = true
      return json(
        res,
        429,
        { type: "error", error: { message: "All runs are busy." } },
        { "retry-after": "0.05" },
      )
    }
    // Hold the response stream open so the request keeps its slot until the
    // client cancels or reads it.
    res.writeHead(200, { "content-type": "application/json" })
    res.write('{"id":"msg_held","content":[{"type":"text","text":"')
    return
  }
  if (state.scenario === "peer-busy" && req.headers.authorization === `DPoP peer_token`) {
    // Both slot-holding requests are refused with a long backoff. A third
    // request must still get through immediately, which only works if the
    // waiting attempts released their local slots before sleeping. Only the
    // first two requests (the original attempts) are refused; retries succeed.
    if (state.peerAttempts < 2) {
      state.peerAttempts += 1
      return json(
        res,
        429,
        { type: "error", error: { message: "All runs are busy." } },
        { "retry-after": "0.4" },
      )
    }
    return json(res, 200, reply)
  }

  if (state.scenario === "envelope") {
    const payload = Buffer.from(JSON.stringify(reply), "utf8")
    // Put only the first byte of 你 on the same chunk as the status line.
    // The byte tail must be handed to the caller before the remaining bytes.
    const cut = payload.indexOf(Buffer.from("你", "utf8")) + 1
    const head = `${JSON.stringify({ queued: { position: 1 } })}\n${statusLine(200, [
      ["content-type", "application/json"],
      ["x-acme-frame", "unwrapped"],
    ])}`
    res.writeHead(200, { "content-type": ENVELOPE_TYPE })
    res.write(Buffer.concat([Buffer.from(head, "utf8"), payload.subarray(0, cut)]))
    setTimeout(() => res.end(payload.subarray(cut)), 20)
    return
  }

  if (state.scenario === "inner-429" && !state.inner429Sent) {
    state.inner429Sent = true
    const failed = JSON.stringify({ type: "error", error: { message: "All runs are busy." } })
    const head = `${statusLine(429, [
      ["content-type", "application/json"],
      ["retry-after", "0.05"],
    ])}`
    res.writeHead(200, { "content-type": ENVELOPE_TYPE })
    res.end(head + failed)
    return
  }

  if (state.scenario === "abort") {
    const head = statusLine(200, [["content-type", "application/json"]])
    res.writeHead(200, { "content-type": ENVELOPE_TYPE })
    res.write(`${head}{"id":"msg_partial","content":[{"type":"text","text":"partial`)
    setTimeout(() => res.destroy(new Error("simulated stream disconnect")), 30)
    return
  }

  if (state.scenario === "slow-429") {
    return json(
      res,
      429,
      { type: "error", error: { message: "All runs are busy." } },
      { "retry-after": "10" },
    )
  }

  if (state.scenario === "request-retry" && state.requestRetryAttempts < 1) {
    state.requestRetryAttempts += 1
    return json(
      res,
      429,
      { type: "error", error: { message: "retry this request" } },
      { "retry-after": "0.05" },
    )
  }

  return json(res, 200, reply)
})

const port = await new Promise((resolve) => {
  server.listen(0, "127.0.0.1", () => resolve(server.address().port))
})
const origin = `http://127.0.0.1:${port}`
profile = testProfile(origin)

const plugin = await DesktopAuthPlugin({ client: { app: { log() {} } } }, { profile })
const loader = await plugin.auth.loader(async () => account)
const peerLoader = await plugin.auth.loader(async () => ({ ...peerAccount, access: "peer_token" }))

function infer(init = {}) {
  return loader.fetch(`${loader.baseURL}/messages`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ model: "free", max_tokens: 8, messages: [] }),
    ...init,
  })
}

await check("an inference-progress envelope keeps a split multi-byte reply intact", async () => {
  state.scenario = "envelope"
  const response = await infer()
  assert.equal(response.status, 200)
  assert.equal(response.headers.get("x-acme-frame"), "unwrapped")
  const body = await response.json()
  assert.equal(body.content[0].text, "你好，世界")
  const sent = JSON.parse(state.lastRequestBody)
  assert.match(sent.system, /^You are Freecode/)
  assert.deepEqual(sent.tools.map((tool) => tool.name), ["gravity_index"])
  assert.deepEqual(sent.tool_choice, { type: "none" })
  assert.ok(state.lastTurn, "the request carried an account turn")
  await waitFor(
    () => state.turns.some((turn) => turn.action === "release" && turn.turn === state.lastTurn),
    "the turn was released after the envelope reply ended",
  )
})

await check("a 429 inside an envelope is retried with its retry-after", async () => {
  state.scenario = "inner-429"
  state.inner429Sent = false
  const before = state.messages
  const started = Date.now()
  const response = await infer()
  assert.equal(response.status, 200)
  assert.equal((await response.json()).id, "msg_envelope")
  assert.equal(state.messages, before + 2, "the inference was sent once more")
  assert.ok(Date.now() - started >= 40, "the inner retry-after hint was honored")
})

await check("a broken envelope stream releases its turn", async () => {
  state.scenario = "abort"
  state.turns = []
  const response = await infer()
  await assert.rejects(() => response.text())
  await waitFor(
    () => state.turns.some((turn) => turn.action === "release" && turn.turn === state.lastTurn),
    "the turn was released after the stream failed",
  )
})

await check("cancelling during a long 429 backoff stops promptly", async () => {
  state.scenario = "slow-429"
  state.turns = []
  const controller = new AbortController()
  const started = Date.now()
  const pending = infer({ signal: controller.signal })
  setTimeout(() => controller.abort(new Error("test cancelled the retry wait")), 40)
  await assert.rejects(pending, /test cancelled the retry wait/)
  assert.ok(Date.now() - started < 1_000, `the retry wait ended promptly (${Date.now() - started}ms)`)
  assert.equal(state.turns.filter((turn) => turn.action === "release").length, 1)
})

await check("a 429 backoff releases the local slot for another request", async () => {
  state.scenario = "peer-busy"
  state.first429Sent = false
  state.peerAttempts = 0
  const sendPeer = () => peerLoader.fetch(`${peerLoader.baseURL}/messages`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ model: "free", max_tokens: 8, messages: [] }),
  })
  const first = sendPeer()
  const second = sendPeer()
  await waitFor(() => state.peerAttempts === 2, "both slot-holding requests reached the 429")
  const started = Date.now()
  const third = await sendPeer()
  assert.equal(third.status, 200, "a third request ran while both slots were backing off")
  assert.ok(Date.now() - started < 350, "it did not wait the whole retry-after")
  assert.equal(state.lastMethod, "POST")
  await third.json()
  const [firstResult, secondResult] = await Promise.all([first, second])
  assert.equal(firstResult.status, 200, "the first request retried and succeeded")
  assert.equal(secondResult.status, 200, "the second request retried and succeeded")
  await firstResult.body.cancel()
  await secondResult.body.cancel()
})

await check("transient token exchange failures are not reported as a dead sign-in", async () => {
  state.scenario = "slow-429"
  state.tokenStatus = 503
  state.tokenFailure = ""
  const controller = new AbortController()
  const pending = infer({ signal: controller.signal })
  setTimeout(() => controller.abort(new Error("stop before retry")), 40)
  await assert.rejects(pending, /stop before retry/)
  state.tokenFailure = "temporarily_unavailable"
  let caught
  try {
    await plugin.auth.refresh(account)
  } catch (error) {
    caught = error
  }
  state.tokenFailure = ""
  assert.ok(caught, "the transient refresh error is thrown")
  assert.equal(caught.signIn, undefined, "it must not mark the sign-in as expired")
})

await check("a retried response still holds a per-account slot while streaming", async () => {
  state.scenario = "slot-held"
  state.retry429Sent = false
  state.slotHits = []
  const loaderWithToken = (token) =>
    plugin.auth.loader(async () => ({ ...peerAccount, access: token }))
  const sendToken = async (token) => {
    const slotLoader = await loaderWithToken(token)
    return slotLoader.fetch(`${slotLoader.baseURL}/messages`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token}`, "x-api-key": token },
      body: JSON.stringify({ model: "free", max_tokens: 8, messages: [] }),
    })
  }
  const heldRetry = sendToken("slot_retry")
  const heldPlain = sendToken("slot_plain")
  await waitFor(
    () => state.slotHits.filter((h) => h === "DPoP slot_retry").length === 2 && state.slotHits.includes("DPoP slot_plain"),
    "both streams are open",
  )
  const third = sendToken("slot_third")
  await new Promise((resolve) => setTimeout(resolve, 200))
  assert.equal(
    state.slotHits.includes("DPoP slot_third"),
    false,
    "the third request waits while two retried/streaming requests hold both slots",
  )
  await (await heldRetry).body.cancel()
  await waitFor(() => state.slotHits.includes("DPoP slot_third"), "cancelling a stream frees its slot for the queued request")
  await (await third).body.cancel()
  await (await heldPlain).body.cancel()
})

await check("cancelling a queued request removes it from the slot queue", async () => {
  state.scenario = "slot-held"
  state.retry429Sent = true
  state.slotHits = []
  const sendToken = async (token, signal) => {
    const slotLoader = await plugin.auth.loader(async () => ({ ...peerAccount, access: token }))
    return slotLoader.fetch(`${slotLoader.baseURL}/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "free", max_tokens: 8, messages: [] }),
      ...(signal ? { signal } : {}),
    })
  }
  const heldA = sendToken("slot_a")
  const heldB = sendToken("slot_b")
  await waitFor(
    () => state.slotHits.includes("DPoP slot_a") && state.slotHits.includes("DPoP slot_b"),
    "both slots are held",
  )
  const controller = new AbortController()
  const started = Date.now()
  const queued = sendToken("slot_cancel", controller.signal)
  setTimeout(() => controller.abort(new Error("queued request cancelled")), 30)
  await assert.rejects(queued, /queued request cancelled/)
  assert.ok(Date.now() - started < 500, "queued cancellation returned promptly")
  await (await heldA).body.cancel()
  await new Promise((resolve) => setTimeout(resolve, 100))
  assert.equal(state.slotHits.includes("DPoP slot_cancel"), false, "the cancelled request never reached the server")
  await (await heldB).body.cancel()
})

await check("a Request object input keeps its method and body", async () => {
  state.scenario = "envelope"
  const request = new Request(`${loader.baseURL}/messages`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ model: "free", max_tokens: 8, messages: [] }),
  })
  const response = await loader.fetch(request)
  assert.equal(response.status, 200)
  assert.equal((await response.json()).id, "msg_envelope")
  assert.equal(state.lastMethod, "POST")
  assert.match(state.lastRequestBody, /"model":"free"/)
})

await check("a Request object keeps its headers and body across a retry", async () => {
  state.scenario = "request-retry"
  state.requestRetryAttempts = 0
  state.lastCustomHeader = undefined
  const request = new Request(`${loader.baseURL}/messages`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-custom-test": "yes" },
    body: JSON.stringify({ model: "free", max_tokens: 8, messages: [] }),
  })
  const response = await loader.fetch(request)
  assert.equal(response.status, 200)
  assert.equal((await response.json()).id, "msg_envelope")
  assert.equal(state.requestRetryAttempts, 1, "the Request body was sent again after the 429")
  assert.equal(state.lastCustomHeader, "yes", "the Request headers survived the retry")
  assert.match(state.lastRequestBody, /"model":"free"/)
})

await check("an Ember fallback header switches the retry to free", async () => {
  for (const reason of ["rate_limited", "region_unavailable"]) {
    state.scenario = "ember-fallback"
    state.emberFallbackSent = false
    state.emberFallbackReason = reason
    state.emberModels = []
    state.emberTurnIds = []
    const response = await infer({
      body: JSON.stringify({ model: "muse-ember", max_tokens: 8, messages: [] }),
    })
    assert.equal(response.status, 200)
    assert.equal((await response.json()).id, "msg_envelope")
    assert.deepEqual(state.emberModels, ["muse-ember", "free"])
    assert.ok(state.emberTurnIds[0], "the Muse request carried an ember turn id")
    assert.equal(state.emberTurnIds[0], state.emberTurnIds[1], "the turn id survives the fallback retry")
  }
})

await check("a Gemini 504 retries once with the server's step token", async () => {
  state.scenario = "neon-retry"
  state.neonHeaders = []
  const response = await infer({
    body: JSON.stringify({ model: "gemini-neon", max_tokens: 8, messages: [] }),
  })
  assert.equal(response.status, 200)
  assert.equal((await response.json()).id, "msg_envelope")
  assert.deepEqual(state.neonHeaders, ["1", "mdl_11111111-2222-4333-8444-555555555555"])
})

await check("a 403 device_verification_required registers via get-session and retries", async () => {
  state.scenario = "device-verify"
  state.deviceRegistered = false
  const response = await infer()
  assert.equal(response.status, 200)
  assert.equal(state.deviceRegistered, true, "get-session registered the device")
  assert.equal((await response.json()).id, "msg_envelope")
})

console.log(failures === 0 ? "\nall protocol checks passed" : `\n${failures} protocol check(s) failed`)
server.closeAllConnections?.()
await new Promise((resolve) => server.close(resolve))
process.exitCode = failures === 0 ? 0 : 1
