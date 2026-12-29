// Inference framing and cancellation checks against a stand-in service API.
//
//   node test-protocol.mjs
//
// These exercise what the sign-in tests cannot: inference-progress envelopes,
// retries chosen from the unwrapped status, turn release on a broken stream,
// and prompt cancellation while a 429 backoff is pending.

import assert from "node:assert/strict"
import { createServer } from "node:http"
import { DesktopAuthPlugin } from "./index.mjs"
import { testProfile } from "./test-profile.mjs"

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

const state = {
  scenario: "envelope",
  messages: 0,
  inner429Sent: false,
  turns: [],
  lastTurn: undefined,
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

  if (url.pathname === "/api/workspace/account-slots/turn") {
    const parsed = JSON.parse(body)
    state.turns.push(parsed)
    return json(res, 200, { active: parsed.action !== "release" })
  }

  if (url.pathname !== "/api/workspace/inference/v1/messages") {
    return json(res, 404, { error: "no route" })
  }

  state.messages += 1
  state.lastTurn = req.headers[profile.headers.accountTurn]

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

  return json(res, 200, reply)
})

const port = await new Promise((resolve) => {
  server.listen(0, "127.0.0.1", () => resolve(server.address().port))
})
const origin = `http://127.0.0.1:${port}`
profile = testProfile(origin)

const plugin = await DesktopAuthPlugin({ client: { app: { log() {} } } }, { profile })
const loader = await plugin.auth.loader(async () => account)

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

console.log(failures === 0 ? "\nall protocol checks passed" : `\n${failures} protocol check(s) failed`)
server.closeAllConnections?.()
await new Promise((resolve) => server.close(resolve))
process.exitCode = failures === 0 ? 0 : 1
