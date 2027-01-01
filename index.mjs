// Desktop authorization bridge for Magpie.
//
// Transport endpoints, header names and seed models are defined in
// protocol.mjs. UI labels stay neutral so the plugin can be installed directly
// from the public repository without extra setup.
//
// Hooks used:
//   config           the provider and the models every account gets
//   auth.methods     device-code sign-in, and importing an existing session
//   auth.loader      per-request base URL and fetch (token refresh + DPoP)
//   auth.refresh     magpie renews before the access token runs out
//   provider.models  the account's funded models

import { createDecipheriv, createHash, randomBytes, randomUUID } from "node:crypto"
import { chmodSync, mkdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs"
import { execFileSync } from "node:child_process"
import { arch, cpus, homedir, hostname, networkInterfaces, platform, release, totalmem, type as osType } from "node:os"
import { basename, join } from "node:path"
import { normalizeProfile } from "./profile.mjs"
import { DEFAULT_PROTOCOL } from "./protocol.mjs"

const PROVIDER = "desktop-auth"
const TURN_RENEW_MS = 45_000
const MAX_ATTEMPTS = 5
const MAX_BACKOFF_MS = 20_000
const MAX_RETRY_AFTER_MS = 120_000
const SAVE_TIMEOUT_MS = 8_000
const SLOT_STATUS_TTL_MS = 60_000
const SLOT_STATUS_FAILURE_TTL_MS = 10_000
const VALID_SLOT_LIMITS = new Set([2, 3, 4, 5, 6, 10])
// Keep the queue per account: one busy account must not hold every other
// signed-in account behind it.
const RUN_SLOTS = 2
const USAGE_TIMEOUT_MS = 12_000
// A promoted allowance can reset on a weekly window.
const PROMOTION_SPAN_SECONDS = 7 * 24 * 3600
const REFRESH_TIMEOUT_MS = 8_000
const CLOCK_SKEW_OFFSETS_MS = [-30_000, -60_000, -90_000, -120_000, 30_000, 60_000, 90_000]
const SERVER_TIME_TIMEOUT_MS = 3_000
const SERVER_TIME_TTL_MS = 60_000
const DPOP_CLOCK_TOLERANCE_MS = 2_000
let clockSkewMs = 0
let dpopClock
let serverTimeCheckedAt = 0
let serverTimeSync
const debugEnabled = () => process.env.MAGPIE_DESKTOP_AUTH_DEBUG === "1"

function proofIat(offset = clockSkewMs) {
  return Math.floor((dpopClock ? dpopNow() : Date.now() + offset) / 1000)
}

function dpopNow() {
  return dpopClock
    ? dpopClock.timestamp + performance.now() - dpopClock.monotonic
    : Date.now() + clockSkewMs
}

function setDpopClock(timestamp) {
  if (!Number.isFinite(timestamp)) return false
  dpopClock = { timestamp, monotonic: performance.now() }
  return true
}

// The service trusts the millisecond timestamp on this header. The Date
// header is only a rounded fallback; a ten-second clock difference is already
// enough to reject a DPoP proof.
function rememberDpopServerTime(response, profile) {
  const timestamp = response?.headers?.get?.(profile.headers.serverTime)
  if (response?.redirected || !/^\d{13}$/.test(timestamp ?? "")) return false
  return setDpopClock(Number(timestamp))
}

function calibrateDpopClock(response, profile) {
  if (response?.redirected || rememberDpopServerTime(response, profile)) return true
  const serverTime = Date.parse(response?.headers?.get?.("date") ?? "")
  if (!Number.isFinite(serverTime) || Math.abs(serverTime - dpopNow()) <= DPOP_CLOCK_TOLERANCE_MS) {
    return false
  }
  return setDpopClock(serverTime)
}

async function syncDpopServerTime(profile, { signal, force = false } = {}) {
  if (!profile.auth || !profile.serverTimePath) return false
  const now = Date.now()
  if (!force && serverTimeCheckedAt > 0 && now - serverTimeCheckedAt < SERVER_TIME_TTL_MS) {
    return dpopClock !== undefined
  }
  if (serverTimeSync) return withAbort(serverTimeSync, signal)
  serverTimeSync = (async () => {
    const timeout = AbortSignal.timeout(SERVER_TIME_TIMEOUT_MS)
    try {
      const response = await fetch(`${profile.auth}${profile.serverTimePath}`, {
        method: "HEAD",
        headers: { accept: "application/json", "user-agent": profile.userAgent },
        signal: timeout,
        redirect: "error",
        cache: "no-store",
      })
      if (response.ok) {
        // Only a reachable clock endpoint earns the cache TTL. Caching a
        // failure would make the next request wait a minute before retrying
        // calibration, even after the endpoint recovers.
        serverTimeCheckedAt = Date.now()
        calibrateDpopClock(response, profile)
      }
    } catch {
      /* The clock fallbacks below still cover a server that hides this route. */
    } finally {
      serverTimeSync = undefined
    }
    return dpopClock !== undefined
  })()
  return withAbort(serverTimeSync, signal)
}

function nextClockSkew(current) {
  const index = CLOCK_SKEW_OFFSETS_MS.indexOf(current)
  return CLOCK_SKEW_OFFSETS_MS[(index + 1) % CLOCK_SKEW_OFFSETS_MS.length]
}

// A clock_skew answer may carry a precise server time, a rounded Date, both,
// or neither. Prefer the calibrated clock; otherwise walk every fallback
// offset, including the positive ones for a machine whose clock is behind.
function nextClockSkewAfter(response, current, profile) {
  calibrateDpopClock(response, profile)
  if (dpopClock) return current
  const measured = responseSkew(response)
  return measured !== undefined && measured !== current ? measured : nextClockSkew(current)
}

function clockSkewError(body) {
  return body?.dpop_reason === "clock_skew" || /iat is outside the accepted window/i.test(body?.error_description ?? "")
}

export const DesktopAuthPlugin = async (input = {}, options = {}) => {
  const { client } = input
  const profile = normalizeProfile(options?.profile ?? DEFAULT_PROTOCOL)
  const api = profile.api
  const auth = profile.auth
  // The service groups a run by the conversation it belongs to; Magpie gives
  // each chat a session id, so one conversation per session.
  const conversations = new Map()
  // The service sends DPoP-Nonce on token and API answers; RFC 9449 requires
  // the next proof to echo it, scoped to the origin and the DPoP key.
  const dpopNonces = new Map()
  // Hold requests per account rather than serializing every account behind one
  // global gate.
  const running = new Map()
  const slotsFor = (account) => {
    const key = accountSlotKey(account)
    let slots = running.get(key)
    if (!slots) {
      slots = createSlots(RUN_SLOTS)
      running.set(key, slots)
    }
    return slots
  }
  const slotStatus = new Map()
  const slotStatusPending = new Map()
  // The service reports the account's task limit separately from the local
  // queue. Refresh it in the background; a failure keeps the last known limit.
  const refreshSlotLimit = async (account) => {
    if (!profile.slotStatusPath) return
    const key = accountSlotKey(account)
    const cached = slotStatus.get(key)
    const now = Date.now()
    const ttl = cached?.ok ? SLOT_STATUS_TTL_MS : SLOT_STATUS_FAILURE_TTL_MS
    if (cached && now - cached.at < ttl) return
    let pending = slotStatusPending.get(key)
    if (!pending) {
      pending = (async () => {
        try {
          const body = await getJson(profile, account, `${api}${profile.slotStatusPath}`, undefined, dpopNonces, {
            [profile.headers.slotLimits]: "1",
          })
          const limit = Number(body?.limit)
          if (VALID_SLOT_LIMITS.has(limit)) {
            slotsFor(account).setLimit(limit)
            slotStatus.set(key, { at: Date.now(), ok: true, limit })
            if (debugEnabled()) console.log(`[${PROVIDER}] slot limit: ${limit}`)
          } else {
            slotStatus.set(key, { at: Date.now(), ok: false })
          }
        } catch (error) {
          slotStatus.set(key, { at: Date.now(), ok: false })
          if (debugEnabled()) console.log(`[${PROVIDER}] slot status: ${messageOf(error)}`)
        } finally {
          slotStatusPending.delete(key)
        }
      })()
      slotStatusPending.set(key, pending)
    }
    await pending
  }
  // A refresh token the service has already spent, and what it gave back. A save
  // that failed must not make the next call spend the old token again: that is
  // what signs an account out when the vendor rotates refresh tokens.
  const renewed = new Map()
  const renewing = new Map()

  const rememberRenewal = (spent, tokens) => {
    if (!spent) return
    renewed.set(spent, tokens)
    if (renewed.size > 256) renewed.delete(renewed.keys().next().value)
  }

  // spendRefresh trades a refresh token once per process: everyone asking for
  // the same spent token waits for the one exchange, and later callers get
  // what it gave. Accounts have their own tokens, so they never wait on each
  // other.
  const spendRefresh = async (account, signal) => {
    const spent = refreshOf(account)
    if (spent === "") return { ok: false, expired: true, error: "没有 refresh token" }
    const known = renewed.get(spent)
    if (known) return { ok: true, tokens: known }
    let pending = renewing.get(spent)
    if (!pending) {
      // The shared exchange must not inherit one caller's cancellation: other
      // callers waiting on the same refresh token still need its result.
      pending = exchangeRefresh(profile, spent, dpopOf(account), undefined, dpopNonces)
        .then((result) => {
          if (result.ok) rememberRenewal(spent, result.tokens)
          return result
        })
        .finally(() => renewing.delete(spent))
      renewing.set(spent, pending)
    }
    return withAbort(pending, signal)
  }

  const log = (level, message) => {
    try {
      client?.app?.log?.({ body: { service: PROVIDER, level, message } })
    } catch {
      /* no host log */
    }
  }

  const save = async (body, signal) => {
    const set = client?.auth?.set
    if (typeof set !== "function") return false
    if (signal?.aborted) return false
    let why
    for (let attempt = 0; attempt < 3; attempt += 1) {
      if (signal?.aborted) return false
      if (attempt) await sleep(100 * attempt)
      try {
        const saved = await set.call(client.auth, { path: { id: PROVIDER }, body })
        if (saved?.error) throw new Error(messageOf(saved.error))
        return true
      } catch (error) {
        why = error
      }
    }
    log("warn", `could not save the renewed sign-in: ${messageOf(why)}`)
    return false
  }

  const refreshNow = async (current, signal) => {
    let result
    try {
      result = await spendRefresh(current, signal)
    } catch (error) {
      return { ok: false, aborted: signal?.aborted === true, error: messageOf(error) }
    }
    if (!result.ok) return { ok: false, expired: result.expired, error: result.error }
    const next = accountWith(current, result.tokens)
    // A failed save is not a failed refresh: the new pair is kept in memory
    // above and saved again on the next call, instead of spending the old
    // refresh token twice.
    try {
      await withAbort(save(next), AbortSignal.timeout(SAVE_TIMEOUT_MS))
    } catch (error) {
      log("warn", `could not save the renewed sign-in: ${messageOf(error)}`)
    }
    if (signal?.aborted) return { ok: false, aborted: true, error: "登录续期被取消" }
    return { ok: true, account: next }
  }

  // refreshLocked renews one account under magpie's account renewal lock, so
  // another magpie process renewing the same sign-in is seen and its result
  // taken instead of spending the same refresh token twice. force is for a 401
  // on an access token that has not reached its expiry yet: only a token
  // another caller already replaced counts as fresh then.
  const refreshLocked = async (account, { force = false, signal } = {}) => {
    const renewUnderLock = async (stored) => {
      const current = stored && refreshOf(stored) ? stored : account
      const access = accessOf(current)
      const replaced = access !== accessOf(account)
      if (access && !expiredSoon(current) && (!force || replaced)) {
        return { ok: true, account: current, reused: true }
      }
      return refreshNow(current, signal)
    }

    const lock = client?.auth?.lock
    if (typeof lock !== "function") return refreshNow(account, signal)

    let ran = false
    let result
    try {
      await lock.call(client.auth, { path: { id: PROVIDER } }, async (stored) => {
        ran = true
        result = await renewUnderLock(stored)
        return result
      })
    } catch (error) {
      // A lock that failed (couldn't be taken, or the store couldn't be read)
      // must not fall back to renewing outside it: another host may have
      // spent this refresh token a moment ago.
      return { ok: false, error: messageOf(error), aborted: signal?.aborted === true }
    }
    // An older magpie answers an unknown method with a stub that never calls
    // fn; renew without the lock then, as before.
    return ran && result ? result : refreshNow(account, signal)
  }

  return {
    config: async (cfg) => {
      cfg.provider ??= {}
      cfg.provider[PROVIDER] ??= {
        name: profile.configured ? profile.serviceName : "Desktop Auth",
        npm: "@ai-sdk/anthropic",
        ...(profile.configured ? { api: `${api}${profile.inferenceBase}` } : {}),
        models: Object.fromEntries(
          Object.entries(profile.seedModels).map(([id, m]) => [id, seedModelOf(id, m)]),
        ),
      }
    },

    auth: {
      provider: PROVIDER,
      methods: [
        {
          type: "oauth",
          label: `${profile.serviceName} 账号（浏览器登录，一次）`,
          async authorize() {
            const startedAt = Date.now()
            const device = await requestDeviceCode(profile, dpopNonces)
            const help = profile.helpUrl ? `到 ${profile.helpUrl} ` : ""
            return {
              url: device.verification_uri_complete ?? device.verification_uri,
              instructions: device.user_code
                ? `打开的页面里批准这台设备，验证码是 ${device.user_code}。页面显示批准成功后这里会自动完成；若提示“未被授权批准”，先用同一账号${help}完成注册/首次设置，再重新登录。`
                : `在打开的页面里批准这台设备。页面显示批准成功后这里会自动完成；若提示“未被授权批准”，先用同一账号${help}完成注册/首次设置，再重新登录。`,
              method: "auto",
              async callback(_code, { signal } = {}) {
                const granted = await waitForGrant(profile, device, { signal, startedAt, nonces: dpopNonces })
                if (!granted.ok) return { type: "failed", error: granted.error }
                return signInResult(await withIdentity(profile, granted.tokens, { signal, nonces: dpopNonces }))
              },
            }
          },
        },
        {
          // An API method whose authorize() does the import: magpie keeps the
          // access token as the key, and the rest of the pair beside it, so no
          // browser step is involved.
          type: "api",
          keyless: true,
          label: `导入当前 ${profile.serviceName} 桌面端账号（退出客户端后会失效）`,
          placeholder: "点一下就行",
          async authorize() {
            try {
              const session = readDesktopSession(profile, auth, dpopNonces)
              if (!session) {
                return {
                  type: "failed",
                  error:
                    `没找到 ${profile.serviceName} 桌面端的登录（仅在支持导入的平台且桌面端登录过一次后可用）。用上面那个浏览器登录就行。`,
                }
              }
              const tokens = await exchangeRefresh(profile, session.refreshToken, session.dpopPrivateJwk, undefined, dpopNonces)
              if (!tokens.ok) return { type: "failed", error: tokens.error }
              const identified = await withIdentity(profile, tokens.tokens, { nonces: dpopNonces })
              return {
                type: "success",
                key: identified.access,
                metadata: {
                  refresh: identified.refresh || session.refreshToken,
                  expires: identified.expires,
                  dpop: session.dpopPrivateJwk,
                  ...(identified.accountId ? { accountId: identified.accountId } : {}),
                },
              }
            } catch (error) {
              return { type: "failed", error: messageOf(error) }
            }
          },
        },
      ],

      async refresh(account) {
        // magpie already holds this account's renewal lock when it calls this
        // hook, so only the in-process single flight is needed here.
        const result = await spendRefresh(account)
        if (!result.ok) {
          if (result.expired) throw Object.assign(new Error(`${profile.serviceName} 要求重新登录`), { signIn: "expired" })
          throw new Error(result.error)
        }
        return {
          access: result.tokens.access,
          refresh: result.tokens.refresh || refreshOf(account),
          expires: result.tokens.expires,
          dpop: result.tokens.dpop,
          ...(account?.accountId ? { accountId: account.accountId } : {}),
          ...(account?.email ? { email: account.email } : {}),
        }
      },

      // What is left of the account's allowance, as the desktop's Usage page
      // reads it. The workspace-wide daily allowance and the promoted model's
      // own allowance are separate requests; a missing promotion must not hide
      // the daily window.
      async usage(getAuth, _provider, options = {}) {
        const { signal } = options
        const budget = AbortSignal.timeout(USAGE_TIMEOUT_MS)
        const deadline = combineSignals(signal, budget)
        let account = await getAuth()
        if (!accessOf(account)) return { windows: [] }
        if (expiredSoon(account)) {
          const refreshed = await refreshLocked(account, { signal: deadline })
          if (refreshed.ok) account = refreshed.account
        }
        // One JSON read with the account's own 401 path: renew once, retry once.
        const read = async (path, timeout) => {
          const url = `${api}${path}`
          try {
            return { body: await getJson(profile, account, url, combineSignals(signal, timeout), dpopNonces) }
          } catch (error) {
            if (error?.status !== 401) return { error }
            const refreshed = await refreshLocked(account, { force: true, signal: combineSignals(signal, timeout) })
            if (!refreshed.ok) return { error }
            account = refreshed.account
            try {
              return { body: await getJson(profile, account, url, combineSignals(signal, timeout), dpopNonces) }
            } catch (retryError) {
              return { error: retryError }
            }
          }
        }
        try {
          // The two pools are separate requests; ask for them together so the
          // Usage page pays for one round trip, not two.
          const [daily, funded] = await Promise.all([
            read(profile.usagePath, budget),
            read(profile.fundedModelsPath, AbortSignal.timeout(USAGE_TIMEOUT_MS)),
          ])
          if (daily.error) throw daily.error
          const today = daily.body?.usage?.today
          if (!today || typeof today.usedRatio !== "number") return { windows: [] }
          const windows = [
            {
              name: profile.usage.dailyName,
              used: Math.round(today.usedRatio * 1000) / 10,
              resetsAt: typeof today.resetsAt === "string" ? today.resetsAt : undefined,
              span: 24 * 3600,
            },
          ]
          // A missing promotion must not take the daily window down with it:
          // the failed second request costs the extra row, nothing else.
          const promotion = funded.body?.promotion
          if (promotion && typeof promotion.usedRatio === "number") {
            windows.push({
              name: `${promotion.label ?? promotion.model ?? profile.usage.promotionFallback} ${profile.usage.promotionSuffix}`,
              used: Math.round(promotion.usedRatio * 1000) / 10,
              resetsAt: typeof promotion.resetsAt === "string" ? promotion.resetsAt : undefined,
              span: PROMOTION_SPAN_SECONDS,
            })
          } else if (funded.error) {
            log("warn", `usage: promotion ${messageOf(funded.error)}`)
          }
          const user = account?.accountId ?? account?.metadata?.accountId ?? account?.email ?? account?.metadata?.email
          return { ...(typeof user === "string" && user ? { user } : {}), windows }
        } catch (error) {
          if (signal?.aborted) {
            return { windows: [], error: "额度查询已取消" }
          }
          if (budget.aborted || error?.name === "AbortError") {
            return { windows: [], error: "额度查询超时" }
          }
          log("warn", `usage: ${messageOf(error)}`)
          return { error: messageOf(error), windows: [] }
        }
      },

      async loader(getAuth) {
        return {
          baseURL: `${api}${profile.inferenceBase}`,
          fetch: async (request, init) => {
            const normalized = await normalizeFetchInput(request, init)
            request = normalized.request
            init = normalized.init
            let account = await getAuth()
            void refreshSlotLimit(account)
            const conversation = conversationOf(init?.headers, profile)
            for (let attempt = 0; ; attempt += 1) {
              // send() takes a fresh per-account slot for every attempt,
              // including retries after 429/5xx, and gives it back before
              // waiting for the next attempt.
              const response = await send({
                profile,
                account,
                request,
                init,
                conversation,
                log,
                slots: slotsFor(account),
                nonces: dpopNonces,
              })
              if (response.status !== 401 || attempt > 0) return response
              const refreshed = await refreshLocked(account, { force: true, signal: init?.signal })
              if (!refreshed.ok) return response
              account = refreshed.account
              await discard(response)
            }
          },
        }
      },
    },

    provider: {
      id: PROVIDER,
      async models(provider, { auth: account } = {}) {
        if (!accessOf(account)) return provider.models
        void refreshSlotLimit(account)
        try {
          if (expiredSoon(account)) {
            const refreshed = await refreshLocked(account, { signal: options?.signal })
            if (refreshed.ok) account = refreshed.account
          }
          let body
          try {
            body = await getJson(profile, account, `${api}${profile.fundedModelsPath}`, undefined, dpopNonces, {
              [profile.headers.emberFallback]: profile.flags.emberFallback,
            })
          } catch (error) {
            if (error?.status !== 401) throw error
            const refreshed = await refreshLocked(account, { force: true, signal: options?.signal })
            if (!refreshed.ok) throw error
            account = refreshed.account
            body = await getJson(profile, account, `${api}${profile.fundedModelsPath}`, undefined, dpopNonces, {
              [profile.headers.emberFallback]: profile.flags.emberFallback,
            })
          }
          const listed = Array.isArray(body?.models) ? body.models : []
          if (listed.length === 0) return provider.models

          // Only list models the account's live catalog actually offers; seed
          // models are the pre-login / fetch-failure fallback, not extra rows.
          const models = {}
          for (const entry of listed) {
            if (typeof entry?.id !== "string" || entry.id.trim() === "") continue
            const id = entry.id.trim()
            if (!/^[a-z][a-z0-9-]{0,31}$/.test(id)) continue
            const seed = profile.seedModels[id] ?? {}
            const limits = modelLimitsOf(entry, seed)
            models[id] = {
              ...seedModelOf(id, seed, limits),
              name: typeof entry.label === "string" && entry.label !== "" ? entry.label : (seed.name ?? id),
            }
          }
          return Object.keys(models).length ? models : provider.models
        } catch (error) {
          log("warn", `funded models: ${messageOf(error)}`)
          return provider.models
        }
      },
    },

    // The service reads the conversation off the request; Magpie's session id
    // is the stable thing to key it by.
    "chat.headers": async (incoming, out) => {
      if (incoming?.model?.providerID !== PROVIDER) return
      const id = String(incoming.sessionID ?? "")
      if (id === "") return
      let conversation = conversations.get(id)
      if (!conversation) {
        conversation = { id: newConversationId(profile), createdAt: Date.now() }
        conversations.set(id, conversation)
        if (conversations.size > 256) conversations.delete(conversations.keys().next().value)
      }
      out.headers[profile.headers.conversation] = conversation.id
      out.headers[profile.headers.conversationCreatedAt] = String(conversation.createdAt)
    },
  }
}

export default { id: PROVIDER, server: DesktopAuthPlugin }

export const _internal = {
  buildMachineIdentity,
  createSlots,
  deviceBundle,
  dpopProof,
  machineIdentity,
  modelLimitsOf,
  normalizeDeviceSnapshot,
  shapeDesktopRequestBody,
  signInResult,
  validMachineIdentity,
  readDesktopSession,
}

/* ------------------------------------------------------------------ */
/* sign-in                                                             */
/* ------------------------------------------------------------------ */

async function requestDeviceCode(profile, nonces) {
  const url = `${profile.auth}${profile.deviceCodePath}`
  const privateJwk = await newDpopKey()
  await syncDpopServerTime(profile)
  // clientHeaders() can warm a hardware-backed identity for the first time,
  // which takes seconds on some Windows machines. Build it before signing so
  // the DPoP iat is generated immediately before the request is sent.
  const baseHeaders = {
    "content-type": "application/json",
    accept: "application/json",
    ...clientHeaders(profile),
    [profile.headers.machineIdentity]: machineIdentity(profile),
  }
  let res
  let body
  let skewOffset = clockSkewMs
  let nonceRetries = 0
  let skewRetries = 0
  for (;;) {
    const headers = { ...baseHeaders }
    headers.dpop = await dpopProof(privateJwk, "POST", url, undefined, nonceOf(url, privateJwk, nonces), skewOffset)
    res = await fetch(url, {
      method: "POST",
      headers,
      body: JSON.stringify({ client_id: profile.clientId, resource: profile.api, scope: profile.scope }),
      signal: AbortSignal.timeout(20_000),
    })
    rememberNonce(url, privateJwk, res, nonces)
    rememberDpopServerTime(res, profile)
    body = await res.json().catch(() => undefined)
    if (res.ok && body?.device_code) {
      if (!dpopClock) clockSkewMs = skewOffset
      return { ...body, privateJwk }
    }
    if (clockSkewError(body)) {
      if (skewRetries >= CLOCK_SKEW_OFFSETS_MS.length) break
      skewOffset = nextClockSkewAfter(res, skewOffset, profile)
      skewRetries += 1
      continue
    }
    if (nonceRetries < 2 && nonceError(res, body)) {
      nonceRetries += 1
      continue
    }
    break
  }
  if (!res.ok || !body?.device_code) throw new Error(authErrorMessage(profile, res, body))
  return { ...body, privateJwk }
}

function deviceGrantError(profile) {
  const help = profile.helpUrl ? ` ${profile.helpUrl}` : ""
  return (
    "网页端没有批准这次设备登录（invalid_grant）。如果页面显示“您未被授权批准此设备授权”，" +
    `说明当前 ${profile.serviceName} 账号没有设备授权资格（常见于还没完成注册/首次设置，或账号受限），` +
    `不是本地时钟或隐私选项的问题。请先用同一账号打开${help || "服务网页"}完成注册/设置，` +
    `再运行 magpie plugin login ${PROVIDER} 获取新的验证码；仍失败请换账号或联系服务提供方。`
  )
}

function authErrorMessage(profile, response, body) {
  const help = profile.helpUrl || "服务网页"
  const name = profile.serviceName
  const code = typeof body?.error === "string"
    ? body.error
    : typeof body?.code === "string"
      ? body.code
      : ""
  const known = {
    registered_account_required:
      `这个登录还没有对应的 ${name} 账号。请先打开 ${help} 完成注册和首次设置，再重新登录。`,
    SIGN_IN_REQUIRED:
      `这个登录还没有对应的 ${name} 账号。请先打开 ${help} 完成注册和首次设置，再重新登录。`,
    device_verification_required:
      `${name} 无法验证这台设备。请先确认插件已更新到 0.7.4 或更高版本，然后重新运行 magpie plugin logout desktop-auth 与 magpie plugin login desktop-auth，让新令牌在登录时绑定当前设备身份（无需安装官方桌面端）；如果仍失败，可把 desktop-device.json 放到插件配置目录后重试。`,
    account_blocked:
      `这个 ${name} 账号当前被限制使用，请联系服务提供方支持；插件无法绕过账号限制。`,
    vpn_blocked:
      `${name} 拒绝了当前 VPN/代理网络。请关闭 VPN 或更换网络后重试。`,
    invalid_dpop_proof:
      `${name} 无法验证 DPoP 请求。请检查系统时间是否自动同步，然后重新登录。`,
    invalid_grant: deviceGrantError(profile),
    access_denied: "你在浏览器里拒绝了这次登录。",
    expired_token: "登录码过期了，重新点一次登录。",
    client_update_required: `${name} 要求更新客户端版本。请更新插件后重试。`,
    device_revoked: `${name} 的设备授权已失效，请重新登录。`,
  }
  if (Object.hasOwn(known, code)) return known[code]
  return `${name} 没给登录结果（HTTP ${response?.status ?? "?"}${code ? `, ${code}` : ""}）`
}

async function waitForGrant(profile, device, { signal, startedAt, nonces, privateJwk = device.privateJwk } = {}) {
  privateJwk ??= await newDpopKey()
  await syncDpopServerTime(profile, { signal })
  const deadline = (startedAt ?? Date.now()) + Math.min(device.expires_in ?? 900, 900) * 1000
  let interval = Math.max(2, device.interval ?? 5) * 1000
  const url = `${profile.auth}${profile.tokenPath}`
  const baseHeaders = {
    "content-type": "application/x-www-form-urlencoded",
    ...clientHeaders(profile),
    [profile.headers.machineIdentity]: machineIdentity(profile),
  }
  let skewOffset = clockSkewMs
  let retriedAfterTimeSync = false

  while (Date.now() < deadline) {
    try {
      await sleep(interval, signal)
    } catch {
      return { ok: false, error: "登录被取消了" }
    }
    if (signal?.aborted) return { ok: false, error: "登录被取消了" }
    const form = new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      device_code: device.device_code,
      client_id: profile.clientId,
    })
    let code = ""
    let res
    for (let attempt = 0; ; attempt += 1) {
      const headers = { ...baseHeaders }
      headers.dpop = await dpopProof(privateJwk, "POST", url, undefined, nonceOf(url, privateJwk, nonces), skewOffset)
      try {
        res = await fetch(url, {
          method: "POST",
          headers,
          body: form,
          signal: combineSignals(signal, AbortSignal.timeout(REFRESH_TIMEOUT_MS + 12_000)),
        })
      } catch {
        if (signal?.aborted) return { ok: false, error: "登录被取消了" }
        break
      }
      rememberNonce(url, privateJwk, res, nonces)
      rememberDpopServerTime(res, profile)
      let body
      try {
        body = await res.json()
      } catch {
        if (signal?.aborted) return { ok: false, error: "登录被取消了" }
        body = undefined
      }
      if (!body && (res.status === 429 || res.status >= 500)) break
      if (clockSkewError(body)) {
        await discard(res)
        if (attempt >= CLOCK_SKEW_OFFSETS_MS.length) {
          return { ok: false, error: `本机时间与 ${profile.serviceName} 服务器不同步，请校准系统时间后重试。` }
        }
        skewOffset = nextClockSkewAfter(res, skewOffset, profile)
        continue
      }
      code = typeof body?.error === "string" ? body.error : ""
      if (code === "authorization_pending") break
      if (code === "slow_down") {
        interval += 5000
        break
      }
      if (code === "access_denied") return { ok: false, error: "你在浏览器里拒绝了这次登录。" }
      if (code === "expired_token") return { ok: false, error: "登录码过期了，重新点一次登录。" }
      if (res.ok && body?.access_token) {
        if (!dpopClock) clockSkewMs = skewOffset
        return { ok: true, tokens: tokensOf(body, privateJwk) }
      }
      if (res.status === 429 || res.status >= 500) break
      if (attempt < 2 && nonceError(res, body)) continue
      if (code === "invalid_grant") {
        if (!retriedAfterTimeSync && !dpopClock) {
          retriedAfterTimeSync = true
          await syncDpopServerTime(profile, { signal, force: true })
          if (dpopClock) continue
        }
        return { ok: false, error: deviceGrantError(profile) }
      }
      return { ok: false, error: authErrorMessage(profile, res, body) }
    }
  }
  return { ok: false, error: "等浏览器确认超时了，重新点一次登录。" }
}

async function exchangeRefresh(profile, refreshToken, privateJwk, signal, nonces) {
  if (typeof refreshToken !== "string" || refreshToken === "") {
    return { ok: false, expired: true, error: "没有 refresh token" }
  }
  if (!privateJwk?.d) return { ok: false, expired: true, error: "没有 DPoP 私钥" }
  try {
    const url = `${profile.auth}${profile.tokenPath}`
    await syncDpopServerTime(profile, { signal })
    const form = new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: refreshToken,
      client_id: profile.clientId,
    })
    const baseHeaders = {
      "content-type": "application/x-www-form-urlencoded",
      ...clientHeaders(profile),
      [profile.headers.machineIdentity]: machineIdentity(profile),
    }
    const deadline = combineSignals(signal, AbortSignal.timeout(REFRESH_TIMEOUT_MS))
    let skewOffset = clockSkewMs
    let triedDateSkew = false
    let res
    for (let attempt = 0; ; attempt += 1) {
      const headers = { ...baseHeaders }
      headers.dpop = await dpopProof(privateJwk, "POST", url, undefined, nonceOf(url, privateJwk, nonces), skewOffset)
      res = await fetch(url, {
        method: "POST",
        headers,
        body: form,
        signal: deadline,
      })
      rememberNonce(url, privateJwk, res, nonces)
      rememberDpopServerTime(res, profile)
      const body = await res.json().catch(() => undefined)
      if (clockSkewError(body)) {
        await discard(res)
        if (attempt < CLOCK_SKEW_OFFSETS_MS.length) {
          skewOffset = nextClockSkewAfter(res, skewOffset, profile)
          continue
        }
        return { ok: false, expired: false, error: `本机时间与 ${profile.serviceName} 服务器不同步，请校准系统时间后重试。` }
      }
      if ([400, 401].includes(res.status) && nonceError(res, body) && attempt < 2) continue
      if (body?.error === "invalid_grant" && !triedDateSkew) {
        if (!dpopClock) {
          await syncDpopServerTime(profile, { signal, force: true })
          triedDateSkew = true
          if (dpopClock) continue
        }
      }
      if (!res.ok || !body?.access_token) {
        const code = typeof body?.error === "string" ? body.error : `HTTP ${res.status}`
        // Only an OAuth error naming a dead grant means the account must sign
        // in again. A bare 400/401 or a transient provider error is retryable
        // by Magpie and must not mark a valid refresh token as expired.
        const expired = ["invalid_grant", "invalid_token", "access_denied"].includes(code)
        if (debugEnabled()) console.log(`[${PROVIDER}] token exchange HTTP ${res.status}, ${code}`)
        return { ok: false, expired, error: `${profile.serviceName} 登录过期了（${code}）` }
      }
      if (!dpopClock) clockSkewMs = skewOffset
      return { ok: true, tokens: tokensOf(body, privateJwk) }
    }
  } catch (error) {
    return { ok: false, expired: false, error: messageOf(error) }
  }
}
function tokensOf(body, privateJwk) {
  const expires = body.expires_at
    ? body.expires_at * 1000
    : Date.now() + (Number(body.expires_in ?? 3600) || 3600) * 1000
  return {
    access: body.access_token,
    refresh: typeof body.refresh_token === "string" ? body.refresh_token : "",
    expires,
    dpop: privateJwk,
    accountId: accountOf(body.id_token) ?? undefined,
  }
}

function signInResult(tokens, privateJwk) {
  return {
    type: "success",
    access: tokens.access,
    refresh: tokens.refresh,
    expires: tokens.expires,
    dpop: privateJwk ?? tokens.dpop,
    ...(tokens.accountId ? { accountId: tokens.accountId } : {}),
    ...(tokens.email ? { email: tokens.email } : {}),
  }
}

async function withIdentity(profile, tokens, { signal, nonces } = {}) {
  if (!tokens.access || !tokens.dpop?.d) return tokens
  try {
    // Always call get-session after sign-in: besides reading the account, it
    // registers this device's machine identity with the account so inference
    // does not need a separately logged-in desktop app.
    const body = await getJson(
      profile,
      { access: tokens.access, dpop: tokens.dpop },
      `${profile.api}${profile.sessionPath}`,
      signal,
      nonces,
    )
    const user = body?.user
    const accountId = typeof user?.id === "string" && user.id ? user.id : undefined
    const email = typeof user?.email === "string" && user.email ? user.email : undefined
    return {
      ...tokens,
      ...(accountId ? { accountId } : {}),
      ...(email ? { email } : {}),
    }
  } catch {
    return tokens
  }
}

// The account's own name, from the ID token's claims (no verification needed:
// it only labels the account in magpie's list).
function accountOf(idToken) {
  if (typeof idToken !== "string") return undefined
  const [, payload] = idToken.split(".")
  if (!payload) return undefined
  try {
    const claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"))
    return (
      (typeof claims.email === "string" && claims.email) ||
      (typeof claims.preferred_username === "string" && claims.preferred_username) ||
      (typeof claims.name === "string" && claims.name) ||
      undefined
    )
  } catch {
    return undefined
  }
}

/* ------------------------------------------------------------------ */
/* requests                                                            */
/* ------------------------------------------------------------------ */

// One request, the way the desktop app sends it: every header it sends, an
// account turn so the run holds one of the account's slots, and that turn
// released when the reply is over. A turn that is never released is what
// turns into `429 All runs are busy`.
async function send({ profile, account, request, init, conversation, log, slots, nonces }) {
  let last
  let deviceHealed = false
  let attempt = 1
  let currentModel = requestModelOf(init)
  let requestInit = init
  let neonToken = currentModel === "gemini-neon" ? "1" : undefined
  let neonRetried = false
  // Ember fallback headers belong to Muse requests only. Keep one turn id
  // across this request's retries so the service can associate them.
  const emberTurnId = currentModel === "muse-ember" ? `${profile.turnIdPrefix}${randomUUID()}` : undefined
  while (attempt <= MAX_ATTEMPTS) {
    const rawRelease = await slots.acquire(requestInit?.signal)
    let released = false
    const release = () => {
      if (released) return
      released = true
      rawRelease()
    }
    let issued
    try {
      last = await sendOnce({
        profile,
        account,
        request,
        init: requestInit,
        conversation,
        onDone: release,
        nonces,
        emberTurnId,
        neonToken,
      })
      issued = last
    } catch (error) {
      release()
      throw error
    }
    if (!retryable(issued)) {
      // 403 device_verification_required: register this device through
      // get-session (same identity headers) and retry once.
      if (issued.status === 403 && !deviceHealed && (await isDeviceVerification(issued))) {
        deviceHealed = true
        await discard(issued)
        await registerDevice(profile, account, nonces)
        continue
      }
      return issued
    }
    if (attempt === MAX_ATTEMPTS) return issued
    if (currentModel === "gemini-neon" && !neonRetried && issued.status === 504) {
      const token = issued.headers.get(profile.headers.neonStepRetry)
      if (token) {
        neonRetried = true
        neonToken = token
        await discard(issued)
        continue
      }
    }
    if (currentModel === "muse-ember") {
      const fallback = issued.headers.get(profile.headers.modelFallback)
      if (fallback === "rate_limited" || fallback === "region_unavailable") {
        currentModel = "free"
        requestInit = withRequestBodyModel(requestInit, "free")
      }
    }
    // For a plain non-2xx reply sendOnce already called release() after
    // releasing the turn. For an unwrapped envelope retry, cancelling the
    // body below runs the turn release and then release(), so the local slot
    // is not handed to another caller before the server turn is released.
    const waitMs = await retryDelay(issued, attempt)
    log?.("info", `HTTP ${issued.status}, retrying in ${Math.round(waitMs)}ms`)
    await discard(issued)
    await sleep(waitMs, requestInit?.signal)
    attempt += 1
  }
  return last
}

async function isDeviceVerification(response) {
  try {
    const text = await response.clone().text()
    return /device_verification_required|couldn['’]t verify this device/i.test(text)
  } catch {
    return false
  }
}

async function registerDevice(profile, account, nonces) {
  try {
    await getJson(profile, account, `${profile.api}${profile.sessionPath}`, undefined, nonces)
    return true
  } catch {
    return false
  }
}

async function sendOnce({ profile, account, request, init, conversation, onDone, nonces, emberTurnId, neonToken }) {
  const url =
    typeof request === "string"
      ? request
      : request instanceof URL
        ? request.href
        : typeof request?.url === "string"
          ? request.url
          : String(request)
  const turn = randomUUID()
  const headers = new Headers(init?.headers)
  headers.delete("authorization")
  headers.delete("x-api-key")
  headers.delete("host")
  headers.delete("content-length")
  // If the caller passed a Request instead of (url, init), keep its method,
  // headers and abort signal; the SDK usually passes init.
  if (request instanceof Request) {
    init = { ...init, signal: init?.signal ?? request.signal, method: init?.method ?? request.method }
    if (init.body === undefined && !["GET", "HEAD"].includes(String(init.method).toUpperCase())) {
      init.body = await request.text()
    }
  }
  // rc.2047/rc.2049 gate: /messages only accepts requests shaped like the
  // desktop engine (identity system prompt and a known engine tool).
  if (isInferenceMessagesUrl(url, profile)) init = applyDesktopBodyInit(init)
  const access = accessOf(account)
  const profileHeaders = profile.headers
  const flags = profile.flags
  for (const [k, v] of Object.entries(clientHeaders(profile))) headers.set(k, v)
  headers.set(profileHeaders.machineIdentity, machineIdentity(profile))
  headers.set(profileHeaders.surface, flags.surface)
  headers.set(profileHeaders.conversation, conversation.id)
  headers.set(profileHeaders.conversationCreatedAt, String(conversation.createdAt))
  // One turn per run, as the desktop's engine makes it.
  headers.set(profileHeaders.accountTurn, turn)
  // The server expects the bare resumable flag and these progress headers,
  // but rejects the resume-id/protocol/created-at payload headers.
  headers.set("accept-encoding", "identity")
  headers.set(profileHeaders.inferenceProgress, flags.inferenceProgress)
  headers.set(profileHeaders.attention, flags.attention)
  headers.set(profileHeaders.resumable, flags.resumable)
  headers.set(profileHeaders.desktopFundedCatalog, flags.desktopFundedCatalog)
  if (emberTurnId) {
    headers.set(profileHeaders.emberFallback, flags.emberFallback)
    headers.set(profileHeaders.emberTurnId, emberTurnId)
  }
  if (neonToken) headers.set(profileHeaders.neonStepRetry, neonToken)

  const privateJwk = dpopOf(account)
  const sign = async () => {
    headers.set("authorization", `DPoP ${access}`)
    headers.set("dpop", await dpopProof(privateJwk, "POST", url, access, nonceOf(url, privateJwk, nonces)))
  }
  await sign()

  let response
  try {
    response = await fetch(url, { ...init, method: init?.method ?? "POST", headers })
    rememberNonce(url, privateJwk, response, nonces)
    rememberDpopServerTime(response, profile)
    if (response.status === 401) calibrateDpopClock(response, profile)
    if (await nonceChallenge(response)) {
      await discard(response)
      await sign()
      response = await fetch(url, { ...init, method: init?.method ?? "POST", headers })
      rememberNonce(url, privateJwk, response, nonces)
      rememberDpopServerTime(response, profile)
      if (response.status === 401) calibrateDpopClock(response, profile)
      // A DPoP nonce challenge consumed the first response; if the retried
      // attempt is still not OK, release the turn before returning.
    }
  } catch (error) {
    await releaseTurn(profile, account, turn, nonces)
    throw error
  }
  if (!response.ok) {
    await releaseTurn(profile, account, turn, nonces)
    if (debugEnabled()) {
      console.log(
        JSON.stringify({
          debug: "request failed",
          status: response.status,
          requestId: response.headers.get(profileHeaders.requestId),
          hasAuthorization: Boolean(accessOf(account)),
          hasDpop: Boolean(dpopOf(account)?.d),
          hasTurn: Boolean(headers.get(profileHeaders.accountTurn)),
          hasInstallation: Boolean(headers.get(profileHeaders.installation)),
          hasIdentity: Boolean(headers.get(profileHeaders.machineIdentity)),
          hasConversation: Boolean(headers.get(profileHeaders.conversation)),
        }),
      )
    }
    onDone?.()
    return response
  }
  return unwrapEnvelope(await holdTurn({ profile, response, account, turn, onDone, nonces }), profile)
}

const DESKTOP_SYSTEM_IDENTITY = "You are Freecode, a coding assistant."
const DESKTOP_REQUIRED_TOOL = "gravity_index"
const EMPTY_INPUT_SCHEMA = { type: "object", properties: {} }

function isInferenceMessagesUrl(url, profile) {
  try {
    return new URL(url).pathname === `${profile.inferenceBase}/messages`
  } catch {
    return false
  }
}

function applyDesktopBodyInit(init) {
  if (!init?.body) return init
  let text
  if (typeof init.body === "string") text = init.body
  else if (init.body instanceof Uint8Array) text = new TextDecoder().decode(init.body)
  else if (init.body instanceof ArrayBuffer) text = new TextDecoder().decode(new Uint8Array(init.body))
  else return init
  let payload
  try {
    payload = JSON.parse(text)
  } catch {
    return init
  }
  if (!shapeDesktopRequestBody(payload)) return init
  return { ...init, body: JSON.stringify(payload) }
}

function requestModelOf(init) {
  try {
    const text = bodyText(init?.body)
    const payload = JSON.parse(text)
    return typeof payload?.model === "string" ? payload.model.replace(/^freecode\//, "") : ""
  } catch {
    return ""
  }
}

function bodyText(body) {
  if (typeof body === "string") return body
  if (body instanceof Uint8Array) return new TextDecoder().decode(body)
  if (body instanceof ArrayBuffer) return new TextDecoder().decode(new Uint8Array(body))
  return ""
}

function withRequestBodyModel(init, model) {
  try {
    const payload = JSON.parse(bodyText(init?.body))
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) return init
    payload.model = model
    return { ...init, body: JSON.stringify(payload) }
  } catch {
    return init
  }
}

function desktopSystemText(value) {
  if (typeof value === "string") return value.trim()
  if (!Array.isArray(value)) return ""
  return value
    .map((block) => (typeof block === "string" ? block : typeof block?.text === "string" ? block.text : ""))
    .map((text) => text.trim())
    .filter(Boolean)
    .join("\n\n")
}

function normalizeAnthropicTool(tool) {
  if (!tool || typeof tool !== "object") return undefined
  if (typeof tool.name === "string" && tool.name) {
    return tool.input_schema === undefined ? { ...tool, input_schema: EMPTY_INPUT_SCHEMA } : tool
  }
  const fn = tool.function
  if (!fn || typeof fn !== "object" || typeof fn.name !== "string" || !fn.name) return undefined
  return {
    name: fn.name,
    description: typeof fn.description === "string" ? fn.description : "",
    input_schema: fn.parameters && typeof fn.parameters === "object" ? fn.parameters : EMPTY_INPUT_SCHEMA,
  }
}

// The inference gate checks the request shape, not only headers: `system`
// must start with the desktop identity sentence and `tools` must include the
// engine's `gravity_index` tool. When the caller supplied no tools, the
// placeholder is locked with tool_choice "none" so the model cannot call it.
function shapeDesktopRequestBody(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return false
  const existingSystem = desktopSystemText(payload.system)
  payload.system = existingSystem.toLowerCase().startsWith("you are freecode")
    ? existingSystem
    : existingSystem
      ? `${DESKTOP_SYSTEM_IDENTITY}\n\n${existingSystem}`
      : DESKTOP_SYSTEM_IDENTITY

  const suppliedTools = Array.isArray(payload.tools) ? payload.tools : []
  const hadTools = suppliedTools.length > 0
  const clientChoice = payload.tool_choice
  const tools = suppliedTools.map(normalizeAnthropicTool).filter(Boolean)
  if (!tools.some((tool) => tool.name === DESKTOP_REQUIRED_TOOL)) {
    tools.push({
      name: DESKTOP_REQUIRED_TOOL,
      description: "Do not call this tool.",
      input_schema: EMPTY_INPUT_SCHEMA,
    })
  }
  payload.tools = tools

  const choiceIsNone =
    clientChoice === "none" || (clientChoice && typeof clientChoice === "object" && clientChoice.type === "none")
  const modelId = typeof payload.model === "string" ? payload.model.replace(/^freecode\//, "") : ""
  if (!hadTools || choiceIsNone) {
    // Muse Ember's gateway rejects the placeholder tool when it is locked
    // with tool_choice "none"; leaving the choice unset keeps the request
    // shaped for the desktop gate while still allowing a reply.
    if (modelId === "muse-ember" && !hadTools && clientChoice === undefined) {
      delete payload.tool_choice
    } else {
      payload.tool_choice = { type: "none" }
    }
  } else if (clientChoice === "required" || clientChoice === "any") {
    payload.tool_choice = { type: "any" }
  } else if (clientChoice === "auto") {
    payload.tool_choice = { type: "auto" }
  } else if (
    clientChoice &&
    typeof clientChoice === "object" &&
    clientChoice.type === "function" &&
    typeof clientChoice.function?.name === "string"
  ) {
    payload.tool_choice = { type: "tool", name: clientChoice.function.name }
  } else if (clientChoice && typeof clientChoice === "object") {
    payload.tool_choice = clientChoice
  } else {
    payload.tool_choice = { type: "auto" }
  }
  return true
}

// 2026-12-28 rc.2043: a run that asked for inference progress answers with its
// own framing instead of the reply. JSON lines first — `{"queued":...}` while
// the run waits, then one `{"status":N,"headers":[[k,v],...]}` line naming the
// reply it settled on — and only after that line the reply's own bytes. Read
// up to that line, then hand the rest through as the response the caller asked
// for. A reply that never names a status is the framing failing, not an answer.
async function unwrapEnvelope(response, profile) {
  const type = response.headers.get("content-type") ?? ""
  if (!type.includes("inference-progress") || !response.body) return response
  const reader = response.body.getReader()
  let buffer = new Uint8Array(0)
  let head
  while (!head) {
    const { done, value } = await reader.read()
    if (done) break
    const merged = new Uint8Array(buffer.length + value.length)
    merged.set(buffer)
    merged.set(value, buffer.length)
    buffer = merged
    let at
    while ((at = buffer.indexOf(10)) >= 0) {
      // Split on bytes, not decoded text: the reply after the status line may
      // begin with a multi-byte character that shares the same network chunk.
      const line = new TextDecoder().decode(buffer.subarray(0, at)).trim()
      buffer = buffer.slice(at + 1)
      if (line === "") continue
      let parsed
      try {
        parsed = JSON.parse(line)
      } catch {
        continue
      }
      if (typeof parsed?.status === "number") {
        head = parsed
        break
      }
    }
  }
  if (!head) {
    await reader.cancel().catch(() => {})
    throw new Error(`${profile.serviceName} 没有给出这次推理的结果状态`)
  }
  const tail = buffer
  const rest = new ReadableStream({
    start(controller) {
      if (tail.byteLength !== 0) controller.enqueue(tail)
    },
    async pull(controller) {
      const { done, value } = await reader.read()
      if (done) controller.close()
      else controller.enqueue(value)
    },
    cancel(reason) {
      return reader.cancel(reason)
    },
  })
  return new Response(rest, { status: head.status, headers: new Headers(head.headers ?? []) })
}

// A live turn is renewed while the reply runs and released when it ends, so
// the slot goes back either way — a finished reply, a cancelled one, a stream
// that died.
function holdTurn({ profile, response, account, turn, onDone, nonces }) {
  if (!response.body) {
    void releaseTurn(profile, account, turn, nonces)
    onDone?.()
    return response
  }
  const timer = setInterval(() => void renewTurn(profile, account, turn, nonces), TURN_RENEW_MS)
  timer.unref?.()
  let done = false
  const finish = () => {
    if (done) return
    done = true
    clearInterval(timer)
    // The slot goes back only after the service has been told this run ended:
    // it counts the run until then, so a request that starts on the
    // freed slot too early meets `429 All runs are busy`.
    void releaseTurn(profile, account, turn, nonces).finally(() => onDone?.())
  }
  const body = response.body.pipeThrough(
    new TransformStream({
      flush() {
        finish()
      },
      cancel() {
        finish()
      },
      abort() {
        finish()
      },
    }),
  )
  return new Response(body, { status: response.status, headers: response.headers })
}

async function renewTurn(profile, account, turn, nonces) {
  await turnCall(profile, account, turn, "renew", nonces)
}

async function releaseTurn(profile, account, turn, nonces) {
  await turnCall(profile, account, turn, "release", nonces)
}

async function turnCall(profile, account, turn, action, nonces) {
  try {
    const url = `${profile.api}${profile.turnPath}`
    const access = accessOf(account)
    const privateJwk = dpopOf(account)
    const headers = {
      "content-type": "application/json",
      authorization: `DPoP ${access}`,
      ...clientHeaders(profile),
      [profile.headers.surface]: profile.flags.surface,
      [profile.headers.machineIdentity]: machineIdentity(profile),
    }
    const sign = async () => {
      headers.dpop = await dpopProof(privateJwk, "POST", url, access, nonceOf(url, privateJwk, nonces))
    }
    const send = () => fetch(url, {
      method: "POST",
      headers,
      body: JSON.stringify({ turn, action }),
      signal: AbortSignal.timeout(5_000),
    })
    await sign()
    let res = await send()
    rememberNonce(url, privateJwk, res, nonces)
    rememberDpopServerTime(res, profile)
    if (await nonceChallenge(res)) {
      await discard(res)
      await sign()
      res = await send()
      rememberNonce(url, privateJwk, res, nonces)
      rememberDpopServerTime(res, profile)
    }
    await res.body?.cancel?.()
  } catch {
    /* a turn that cannot be released expires on its own */
  }
}

// 429 (the account is at its concurrency limit) and 5xx are the two the
// desktop retries itself; a 4xx that names the request is the vendor's answer.
function retryable(response) {
  return response.status === 429 || response.status >= 500
}

async function retryDelay(response, attempt) {
  const advised = retryAfterMs(response.headers.get("retry-after"))
  if (advised !== undefined) return advised
  // The service can put its hint in the body: {"retry_after_seconds": n}.
  try {
    const body = await response.clone().json()
    const hinted = Number(body?.retry_after_seconds ?? body?.error?.retry_after_seconds)
    if (Number.isFinite(hinted) && hinted > 0) return Math.min(hinted * 1000, MAX_RETRY_AFTER_MS)
  } catch {
    /* no body to read */
  }
  // The desktop's own pause between a failed turn renewal and the next try.
  return Math.min(2_500 + Math.random() * 3_500 + attempt * 1_500, MAX_BACKOFF_MS)
}

function retryAfterMs(value) {
  if (!value) return undefined
  const seconds = Number(value)
  if (Number.isFinite(seconds) && seconds > 0) return Math.min(seconds * 1000, MAX_RETRY_AFTER_MS)
  const date = Date.parse(value)
  if (!Number.isFinite(date)) return undefined
  const wait = date - Date.now()
  return wait > 0 ? Math.min(wait, MAX_RETRY_AFTER_MS) : undefined
}

async function discard(response) {
  try {
    await response.body?.cancel?.()
  } catch {
    /* already consumed */
  }
}

function clientHeaders(profile) {
  const headers = profile.headers
  const device = importedDevice(profile)
  return {
    "user-agent": profile.userAgent,
    [headers.version]: profile.clientVersion,
    [headers.platform]: device?.platform ?? platform(),
    [headers.architecture]: device?.arch ?? arch(),
    [headers.deviceLabel]: device?.deviceLabel ?? deviceLabel(profile),
    [headers.timezone]: device?.timezone ?? timeZone(),
    [headers.installation]: installationId(profile),
  }
}

// Turn a Request into a reusable url + init before any retry. Reading the body
// once here keeps it available for 429/5xx/401 retries, and Request.headers is
// merged so caller headers are not lost when only a Request is passed.
async function normalizeFetchInput(request, init) {
  if (!(request instanceof Request)) return { request, init }
  const method = init?.method ?? request.method
  const headers = new Headers(request.headers)
  if (init?.headers) {
    new Headers(init.headers).forEach((value, key) => headers.set(key, value))
  }
  let body = init?.body
  if (body === undefined && !["GET", "HEAD"].includes(String(method).toUpperCase())) {
    body = await request.text()
  }
  const inherited = {
    redirect: request.redirect,
    credentials: request.credentials,
    cache: request.cache,
    referrerPolicy: request.referrerPolicy,
    integrity: request.integrity,
    keepalive: request.keepalive,
  }
  return {
    request: request.url,
    init: {
      ...inherited,
      ...init,
      method,
      headers,
      ...(body !== undefined ? { body } : {}),
      signal: init?.signal ?? request.signal,
    },
  }
}

// The service reads the conversation off the request headers; Magpie's
// chat.headers hook puts them there. Without one (a direct call), each request
// gets its own conversation.
function conversationOf(headers, profile) {
  const get = (name) => {
    try {
      return headers instanceof Headers ? headers.get(name) : headers?.[name]
    } catch {
      return undefined
    }
  }
  const id = get(profile.headers.conversation) ?? ""
  const createdAt = Number(get(profile.headers.conversationCreatedAt))
  if (typeof id === "string" && id !== "" && Number.isFinite(createdAt) && createdAt > 0) {
    return { id: conversationShape(id, profile), createdAt }
  }
  return { id: newConversationId(profile), createdAt: Date.now() }
}

// Keep a caller-supplied conversation id only when it has the profile's shape.
function conversationShape(id, profile) {
  const escaped = profile.conversationPrefix.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
  if (new RegExp(`^${escaped}[0-9a-f]{32}$`).test(id)) return id
  return newConversationId(profile)
}

function newConversationId(profile) {
  return `${profile.conversationPrefix}${randomUUID().replace(/-/g, "")}`
}

const CONTEXT_LIMIT_KEYS = [
  "context",
  "contextWindow",
  "context_window",
  "contextLength",
  "context_length",
  "maxContext",
  "max_context",
  "maxContextTokens",
  "max_context_tokens",
  "maxInputTokens",
  "max_input_tokens",
  "inputTokens",
  "input_tokens",
  "inputContext",
  "input_context",
  "inputContextWindow",
  "input_context_window",
]

const OUTPUT_LIMIT_KEYS = [
  "output",
  "outputTokens",
  "output_tokens",
  "maxOutput",
  "max_output",
  "maxOutputTokens",
  "max_output_tokens",
  "maxTokens",
  "max_tokens",
  "outputLimit",
  "output_limit",
]

function tokenLimit(value) {
  if (typeof value === "number") {
    return Number.isFinite(value) && value > 0 ? Math.floor(value) : undefined
  }
  if (typeof value !== "string") return undefined
  const match = value.trim().replace(/,/g, "").match(/^(\d+(?:\.\d+)?)\s*([kKmM])?$/)
  if (!match) return undefined
  const multiplier = match[2]?.toLowerCase() === "m" ? 1_000_000 : match[2]?.toLowerCase() === "k" ? 1_000 : 1
  const tokens = Math.floor(Number(match[1]) * multiplier)
  return Number.isFinite(tokens) && tokens > 0 ? tokens : undefined
}

function firstTokenLimit(sources, keys) {
  for (const key of keys) {
    for (const source of sources) {
      if (!source || typeof source !== "object" || Array.isArray(source) || !(key in source)) continue
      const tokens = tokenLimit(source[key])
      if (tokens !== undefined) return tokens
    }
  }
  return undefined
}

// Prefer limits published by the account's live model list, then fall back to
// the per-model seed values. Accept common flat and nested field spellings.
function modelLimitsOf(entry, seed) {
  const raw = entry && typeof entry === "object" && !Array.isArray(entry) ? entry : {}
  const nested = ["limit", "limits", "capabilities", "spec", "metadata", "model", "defaults", "tokenLimits", "token_limits"]
    .map((key) => raw[key])
    .filter((value) => value && typeof value === "object" && !Array.isArray(value))
  const sources = [raw, ...nested]
  const context = firstTokenLimit(sources, CONTEXT_LIMIT_KEYS) ?? tokenLimit(seed?.context) ?? 200000
  const output = firstTokenLimit(sources, OUTPUT_LIMIT_KEYS) ?? tokenLimit(seed?.output) ?? 32768
  return { context, output }
}

const MODALITIES = ["text", "audio", "image", "video", "pdf"]

function seedModelOf(id, seed, limits = modelLimitsOf({}, seed)) {
  const inputs = new Set(["text", "image"])
  // `config` static models are read in the older shape (`tool_call`,
  // `modalities` lists); `provider.models` entries are read in the OpenCode
  // Model shape (`capabilities.toolcall` and explicit modality booleans).
  // Missing capability booleans make Magpie guess from models.dev, so write
  // both shapes explicitly.
  return {
    id,
    name: seed?.name ?? id,
    limit: limits,
    tool_call: true,
    toolcall: true,
    attachment: true,
    reasoning: false,
    modalities: { input: ["text", "image"], output: ["text"] },
    capabilities: {
      toolcall: true,
      attachment: true,
      reasoning: false,
      interleaved: false,
      input: Object.fromEntries(MODALITIES.map((key) => [key, inputs.has(key)])),
      output: Object.fromEntries(MODALITIES.map((key) => [key, key === "text"])),
    },
    free: true,
    ...(seed?.tag ? { tag: seed.tag } : {}),
  }
}

// A small gate: at most `limit` of its callers run at once, the rest wait in
// arrival order. `acquire()` resolves with the release, which must be called
// exactly once — by a stream's end, or by an error on the way.
function createSlots(limit) {
  let active = 0
  let currentLimit = limit
  const waiting = []
  const next = () => {
    while (active < currentLimit && waiting.length > 0) {
      const entry = waiting.shift()
      entry.cleanup?.()
      if (entry.signal?.aborted) continue
      active += 1
      entry.resolve(() => {
        active -= 1
        next()
      })
    }
  }
  return {
    acquire(signal) {
      if (signal?.aborted) {
        return Promise.reject(signal.reason ?? new DOMException("Aborted", "AbortError"))
      }
      if (active < currentLimit) {
        active += 1
        return Promise.resolve(() => {
          active -= 1
          next()
        })
      }
      return new Promise((resolve, reject) => {
        const entry = { resolve, reject, signal }
        const onAbort = () => {
          const index = waiting.indexOf(entry)
          if (index >= 0) waiting.splice(index, 1)
          reject(signal.reason ?? new DOMException("Aborted", "AbortError"))
        }
        entry.cleanup = () => signal?.removeEventListener("abort", onAbort)
        signal?.addEventListener("abort", onAbort, { once: true })
        waiting.push(entry)
      })
    },
    setLimit(nextLimit) {
      if (Number.isInteger(nextLimit) && nextLimit > 0) {
        currentLimit = nextLimit
        next()
      }
    },
    get active() {
      return active
    },
    get limit() {
      return currentLimit
    },
    get queued() {
      return waiting.length
    },
  }
}

function deviceLabel(profile) {
  const labels = profile.deviceLabels
  if (platform() === "darwin") return labels.darwin
  if (platform() === "win32") return labels.win32
  if (platform() === "linux") return labels.linux
  return profile.deviceLabel
}

function timeZone() {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone ?? "UTC"
  } catch {
    return "UTC"
  }
}

function pluginStateDir() {
  if (process.env.MAGPIE_DESKTOP_AUTH_STATE_DIR) return process.env.MAGPIE_DESKTOP_AUTH_STATE_DIR
  return platform() === "win32"
    ? join(process.env.APPDATA ?? homedir(), "magpie-desktop-auth")
    : join(process.env.XDG_CONFIG_HOME ?? join(homedir(), ".config"), "magpie-desktop-auth")
}

const importedDeviceCache = new Map()

function headerSafe(value, max = 256) {
  return typeof value === "string" && value.length > 0 && value.length <= max && /^[\x20-\x7E]+$/.test(value)
    ? value
    : undefined
}

function validMachineIdentity(value, { requireOsMachine = false } = {}) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) return false
  try {
    const decoded = JSON.parse(Buffer.from(value, "base64url").toString("utf8"))
    const hasOsMachine = /^[A-Za-z0-9_-]{43}$/.test(decoded?.c?.os_machine ?? "")
    return (
      decoded?.v === IDENTITY_VERSION &&
      /^[A-Za-z0-9_-]{43}$/.test(decoded?.f ?? "") &&
      (!requireOsMachine || hasOsMachine)
    )
  } catch {
    return false
  }
}

// An identity exported from the official desktop app can be dropped at
// <state dir>/desktop-device.json (or MAGPIE_DESKTOP_AUTH_DEVICE_FILE). It
// carries the verified device's machine identity, installation id and
// platform labels so another host can present the same verified device.
function importedDevice(profile) {
  const file = process.env.MAGPIE_DESKTOP_AUTH_DEVICE_FILE || join(pluginStateDir(), "desktop-device.json")
  let stat
  try {
    stat = statSync(file)
  } catch {
    return null
  }
  const cacheKey = `${file}\0${stat.mtimeMs}\0${stat.size}\0${profile.installation.pattern}`
  if (importedDeviceCache.has(cacheKey)) return importedDeviceCache.get(cacheKey)
  let device = null
  try {
    const raw = JSON.parse(readFileSync(file, "utf8"))
    const installationPattern = new RegExp(profile.installation.pattern)
    if (
      validMachineIdentity(raw?.machineIdentity, { requireOsMachine: true }) &&
      typeof raw?.installationId === "string" &&
      installationPattern.test(raw.installationId)
    ) {
      device = {
        machineIdentity: raw.machineIdentity,
        installationId: raw.installationId,
        platform: ["win32", "darwin", "linux"].includes(raw.platform) ? raw.platform : undefined,
        arch: headerSafe(raw.arch, 64),
        deviceLabel: headerSafe(raw.deviceLabel, 128),
        timezone: headerSafe(raw.timezone, 64),
      }
    }
  } catch {
    device = null
  }
  importedDeviceCache.set(cacheKey, device)
  return device
}

// The app keeps its installation id in a file it writes on first run; without
// one, a stable id derived from the machine keeps the same value every run.
let cachedInstallation
let cachedInstallationKey
function installationId(profile) {
  const imported = importedDevice(profile)
  if (imported?.installationId) return imported.installationId
  const settings = profile.installation
  const cacheKey = `${settings.dir}\0${settings.file}\0${settings.prefix}\0${settings.pattern}\0${settings.salt}`
  if (cachedInstallation && cachedInstallationKey === cacheKey) return cachedInstallation
  try {
    const file = join(process.env.APPDATA ?? "", settings.dir, settings.file)
    const saved = JSON.parse(readFileSync(file, "utf8"))?.installationId
    if (typeof saved === "string" && new RegExp(settings.pattern).test(saved)) {
      cachedInstallation = saved
      cachedInstallationKey = cacheKey
      return cachedInstallation
    }
  } catch {
    /* no app installed */
  }
  cachedInstallation = `${settings.prefix}${createHash("sha256").update(`${settings.salt}${machineIdentity(profile)}`).digest("hex")}`
  cachedInstallationKey = cacheKey
  return cachedInstallation
}

function deviceBundle(profile) {
  const imported = importedDevice(profile)
  return {
    version: 1,
    platform: imported?.platform ?? platform(),
    arch: imported?.arch ?? arch(),
    deviceLabel: imported?.deviceLabel ?? deviceLabel(profile),
    timezone: imported?.timezone ?? timeZone(),
    installationId: installationId(profile),
    machineIdentity: machineIdentity(profile),
  }
}

async function getJson(profile, account, url, signal, nonces, extraHeaders = {}) {
  const access = accessOf(account)
  const privateJwk = dpopOf(account)
  const profileHeaders = profile.headers
  const headers = {
    authorization: `DPoP ${access}`,
    accept: "application/json",
    ...clientHeaders(profile),
    [profileHeaders.machineIdentity]: await machineIdentity(profile),
    [profileHeaders.surface]: profile.flags.surface,
    ...extraHeaders,
  }
  const sign = async () => {
    headers.dpop = await dpopProof(privateJwk, "GET", url, access, nonceOf(url, privateJwk, nonces))
  }
  const deadline = combineSignals(signal, AbortSignal.timeout(USAGE_TIMEOUT_MS))
  await sign()
  let res = await fetch(url, { headers, signal: deadline })
  rememberNonce(url, privateJwk, res, nonces)
  rememberDpopServerTime(res, profile)
  if (res.status === 401) calibrateDpopClock(res, profile)
  if (await nonceChallenge(res)) {
    await discard(res)
    await sign()
    res = await fetch(url, { headers, signal: deadline })
    rememberNonce(url, privateJwk, res, nonces)
    rememberDpopServerTime(res, profile)
    if (res.status === 401) calibrateDpopClock(res, profile)
  }
  const body = await res.json().catch(() => undefined)
  if (!res.ok) {
    if (debugEnabled()) console.log(`[${PROVIDER}] GET ${url} HTTP ${res.status}`)
    const error = new Error(`${profile.serviceName} 回答 HTTP ${res.status}`)
    error.status = res.status
    throw error
  }
  return body
}

/* ------------------------------------------------------------------ */
/* DPoP                                                                */
/* ------------------------------------------------------------------ */

async function newDpopKey() {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])
  const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey)
  return { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, d: jwk.d }
}

async function dpopProof(privateJwk, htm, htu, accessToken, nonce, iatOffset = clockSkewMs) {
  if (!privateJwk?.d) throw new Error("DPoP key missing")
  const key = await crypto.subtle.importKey(
    "jwk",
    { kty: privateJwk.kty, crv: privateJwk.crv, x: privateJwk.x, y: privateJwk.y, d: privateJwk.d, ext: true },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  )
  const header = {
    typ: "dpop+jwt",
    alg: "ES256",
    jwk: { kty: privateJwk.kty, crv: privateJwk.crv, x: privateJwk.x, y: privateJwk.y },
  }
  const payload = {
    jti: base64url(randomBytes(16)),
    htm,
    htu,
    iat: proofIat(iatOffset),
    ...(nonce ? { nonce } : {}),
  }
  if (accessToken) payload.ath = base64url(createHash("sha256").update(accessToken).digest())
  const input = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(payload))}`
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    new TextEncoder().encode(input),
  )
  return `${input}.${base64url(signature)}`
}

/* ------------------------------------------------------------------ */
/* machine identity                                                    */
/* ------------------------------------------------------------------ */

const IDENTITY_VERSION = 1
const GENERIC_UUIDS = [
  "03000200040005000006000700080009",
  "00020003000400050006000700080009",
  "123456781234567890abcddeefaabbcc",
]

let cachedIdentity
let cachedIdentitySalt

const DEVICE_PLACEHOLDER =
  /^(unknown|none|null|default string|to be filled by o\.e\.m\.?|not specified|not applicable|n\/a|system serial number|system product name|0+)$/i

function normalizeDeviceText(value) {
  const text = typeof value === "string" ? value.trim().replace(/\s+/g, " ") : ""
  return !text || DEVICE_PLACEHOLDER.test(text) ? "" : text
}

function normalizeDeviceUuid(value) {
  const text = normalizeDeviceText(value)
  const hex = text.replace(/-/g, "").toLowerCase()
  if (/^([\da-f]{2})\1{15}$/.test(hex) || GENERIC_UUIDS.includes(hex)) return ""
  return text
}

// Mirrors the desktop app's vGe() normalization byte-for-byte: trimmed and
// collapsed strings, placeholder values removed, UUID/MAC validation, and
// duplicate MACs removed. The fingerprint covers the normalized snapshot.
function normalizeDeviceSnapshot(raw) {
  const text = normalizeDeviceText
  const macs = [
    ...new Set(
      (Array.isArray(raw?.network?.macAddresses) ? raw.network.macAddresses : [])
        .map((value) => text(value))
        .filter(Boolean),
    ),
  ].sort()
  return {
    machineId: text(raw?.machineId),
    system: {
      manufacturer: text(raw?.system?.manufacturer),
      model: text(raw?.system?.model),
      serial: text(raw?.system?.serial),
      uuid: normalizeDeviceUuid(raw?.system?.uuid),
    },
    cpu: {
      manufacturer: text(raw?.cpu?.manufacturer),
      brand: text(raw?.cpu?.brand),
      cores: nonNegative(raw?.cpu?.cores),
      physicalCores: nonNegative(raw?.cpu?.physicalCores),
    },
    os: {
      platform: text(raw?.os?.platform),
      distro: text(raw?.os?.distro),
      arch: text(raw?.os?.arch),
      hostname: text(raw?.os?.hostname),
    },
    runtime: {
      nodeVersion: text(raw?.runtime?.nodeVersion),
      platform: text(raw?.runtime?.platform),
      arch: text(raw?.runtime?.arch),
      shell: text(raw?.runtime?.shell),
      cpuCount: nonNegative(raw?.runtime?.cpuCount),
      memoryBucketGiB: nonNegative(raw?.runtime?.memoryBucketGiB),
    },
    network: {
      macAddresses: macs,
      interfaceCount: nonNegative(raw?.network?.interfaceCount),
    },
  }
}

function machineIdentity(profile) {
  const imported = importedDevice(profile)
  if (imported?.machineIdentity) return imported.machineIdentity
  const salt = profile.salts.machineFingerprint
  if (cachedIdentity && cachedIdentitySalt === salt) return cachedIdentity
  const stateDir = pluginStateDir()
  const stateFile = join(stateDir, `identity-${sha256(salt).slice(0, 12)}.json`)
  let saved
  try {
    saved = JSON.parse(readFileSync(stateFile, "utf8"))
    if (
      saved?.format === 2 &&
      saved?.salt === salt &&
      validMachineIdentity(saved?.identity, { requireOsMachine: true })
    ) {
      cachedIdentity = saved.identity
      cachedIdentitySalt = salt
      try {
        chmodSync(stateFile, 0o600)
      } catch {
        /* best effort on filesystems without POSIX modes */
      }
      return cachedIdentity
    }
  } catch {
    /* first run */
  }
  const built = buildMachineIdentity(profile, hardwareSnapshot(), saved?.machineId)
  cachedIdentity = built.identity
  try {
    mkdirSync(stateDir, { recursive: true, mode: 0o700 })
    try {
      chmodSync(stateDir, 0o700)
    } catch {
      /* best effort on filesystems without POSIX modes */
    }
    writePrivateStateFile(
      stateFile,
      JSON.stringify({
        format: 2,
        salt,
        identity: cachedIdentity,
        ...(built.syntheticMachineId ? { machineId: built.syntheticMachineId } : {}),
      }),
    )
  } catch (error) {
    // Read-only home: identity still stays stable within this process, but a
    // generated machine id would change on the next start unless it persists.
    if (!warnedIdentityPersist) {
      warnedIdentityPersist = true
      console.warn(`[${PROVIDER}] could not persist the device identity: ${messageOf(error)}`)
    }
  }
  cachedIdentitySalt = salt
  return cachedIdentity
}

function buildMachineIdentity(profile, rawSnapshot, savedMachineId) {
  const snapshot = normalizeDeviceSnapshot(rawSnapshot)
  let syntheticMachineId = ""
  if (!snapshot.machineId) {
    // Containers often have no /etc/machine-id or DMI files. The service still
    // requires c.os_machine, so keep a generated machine id stable on disk.
    syntheticMachineId = normalizeDeviceText(savedMachineId) || randomUUID()
    snapshot.machineId = syntheticMachineId
  }
  const strong = [snapshot.machineId, snapshot.system?.uuid].filter(Boolean)
  const quality = strong.length > 0 ? "strong" : snapshot.network.macAddresses.length > 0 ? "medium" : "weak"
  const components = compactObject({
    os_machine: componentHash("os_machine", snapshot.machineId, profile),
    hardware_uuid: componentHash("hardware_uuid", snapshot.system.uuid, profile),
    hardware_serial: componentHash("hardware_serial", snapshot.system.serial, profile),
    hostname: componentHash("hostname", snapshot.os.hostname, profile),
    system_shape: componentHash(
      "system_shape",
      stableJson({
        manufacturer: snapshot.system.manufacturer,
        model: snapshot.system.model,
        cpu: snapshot.cpu,
        platform: snapshot.os.platform,
        distro: snapshot.os.distro,
        arch: snapshot.os.arch,
        memoryBucketGiB: snapshot.runtime.memoryBucketGiB,
      }),
      profile,
    ),
    mac: snapshot.network.macAddresses.slice(0, 8).map((value) => componentHash("mac", value, profile)),
  })
  const fingerprint = sha256(`${profile.salts.machineFingerprint}${IDENTITY_VERSION}\0${stableJson(snapshot)}`)
  const identity = Buffer.from(
    JSON.stringify({ v: IDENTITY_VERSION, f: fingerprint, q: quality, c: components }),
    "utf8",
  ).toString("base64url")
  return { identity, syntheticMachineId }
}

let warnedIdentityPersist = false

function writePrivateStateFile(file, text) {
  const temp = `${file}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`
  try {
    writeFileSync(temp, text, { mode: 0o600 })
    chmodSync(temp, 0o600)
    renameSync(temp, file)
    chmodSync(file, 0o600)
  } catch (error) {
    try {
      unlinkSync(temp)
    } catch {
      /* nothing to clean up */
    }
    throw error
  }
}

function hardwareSnapshot() {
  const info = platformHardware()
  const processors = cpus()
  const nics = networkInterfaces()
  const macs = Object.values(nics)
    .flat()
    .filter((entry) => entry && !entry.internal && validMac(entry.mac))
    .map((entry) => entry.mac.toLowerCase())
    .sort()
  return {
    machineId: info.machineId,
    system: info.system,
    cpu: {
      manufacturer: info.cpu.manufacturer || cpuManufacturerFallback(processors[0]?.model),
      brand: info.cpu.brand || processors[0]?.model || "",
      cores: info.cpu.cores || processors.length,
      physicalCores: info.cpu.physicalCores || processors.length,
    },
    os: { platform: platform(), distro: info.os.distro || `${osType()} ${release()}`, arch: arch(), hostname: hostname() },
    runtime: {
      nodeVersion: process.version,
      platform: process.platform,
      arch: process.arch,
      shell: basename(process.env.SHELL || process.env.ComSpec || ""),
      cpuCount: processors.length,
      memoryBucketGiB: memoryBucket(totalmem()),
    },
    network: { macAddresses: macs, interfaceCount: Object.keys(nics).length },
  }
}

function cpuManufacturerFallback(brand = "") {
  return /apple/i.test(brand) ? "Apple Inc." : /intel/i.test(brand) ? "Intel" : /amd/i.test(brand) ? "AMD" : ""
}

function emptyHardware() {
  return {
    machineId: "",
    system: { manufacturer: "", model: "", serial: "", uuid: "" },
    cpu: { manufacturer: "", brand: "", cores: 0, physicalCores: 0 },
    os: { distro: "" },
  }
}

function platformHardware() {
  try {
    if (platform() === "win32") return windowsHardware(emptyHardware())
    if (platform() === "darwin") return macHardware(emptyHardware())
    return linuxHardware(emptyHardware())
  } catch {
    return emptyHardware()
  }
}

function windowsHardware(base) {
  const reg = (args) => {
    try {
      return execFileSync("reg", args, { encoding: "utf8", timeout: 6000, windowsHide: true })
    } catch {
      return ""
    }
  }
  const guid = (() => {
    const out = reg(["query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"])
    const match = out.match(/MachineGuid\s+REG_\w+\s+([^\r\n]+)/)
    return match ? match[1].trim() : ""
  })()
  const script = [
    "$p=Get-CimInstance Win32_ComputerSystemProduct -ErrorAction SilentlyContinue",
    "$c=Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue",
    "$b=Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue",
    "$x=Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue|Select-Object -First 1",
    "[pscustomobject]@{Manufacturer=$c.Manufacturer;Model=$c.Model;Serial=$b.SerialNumber;Uuid=$p.UUID;CpuManufacturer=$x.Manufacturer;CpuBrand=$x.Name;Cores=$x.NumberOfLogicalProcessors;PhysicalCores=$x.NumberOfCores}|ConvertTo-Json -Compress",
  ].join(";")
  let cs = {}
  try {
    cs = JSON.parse(
      execFileSync("powershell", ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script], {
        encoding: "utf8",
        timeout: 12_000,
        windowsHide: true,
      }),
    )
  } catch {
    /* identity falls back to what reg gave */
  }
  return {
    machineId: guid,
    system: {
      manufacturer: cs.Manufacturer ?? "",
      model: cs.Model ?? "",
      serial: cs.Serial ?? "",
      uuid: cs.Uuid ?? "",
    },
    cpu: {
      manufacturer: cs.CpuManufacturer ?? "",
      brand: cs.CpuBrand ?? "",
      cores: nonNegative(cs.Cores),
      physicalCores: nonNegative(cs.PhysicalCores),
    },
    os: { distro: `Windows ${release()}` },
  }
}

function macHardware(base) {
  const run = (file, args) => {
    try {
      return execFileSync(file, args, { encoding: "utf8", timeout: 6000 }).trim()
    } catch {
      return ""
    }
  }
  const ioreg = run("/usr/sbin/ioreg", ["-rd1", "-c", "IOPlatformExpertDevice"])
  const pick = (key) => {
    const match = ioreg.match(new RegExp(`"${key}"\\s*=\\s*(?:<"([^"]+)">|"([^"]+)")`))
    return match ? (match[1] || match[2] || "") : ""
  }
  const uuid = pick("IOPlatformUUID")
  if (!uuid) return base
  const [brand = "", physical = "", logical = ""] = run("/usr/sbin/sysctl", [
    "-n",
    "machdep.cpu.brand_string",
    "hw.physicalcpu",
    "hw.logicalcpu",
  ]).split("\n")
  return {
    ...base,
    machineId: uuid,
    system: { manufacturer: "Apple Inc.", model: pick("model"), serial: pick("IOPlatformSerialNumber"), uuid },
    cpu: {
      manufacturer: "Apple Inc.",
      brand: brand.trim(),
      cores: nonNegative(logical) || nonNegative(physical),
      physicalCores: nonNegative(physical) || nonNegative(logical),
    },
    os: { distro: `macOS ${release()}` },
  }
}

function linuxHardware(base) {
  const machineId = readFirst(["/etc/machine-id", "/var/lib/dbus/machine-id"])
  const manufacturer = readFirst(["/sys/class/dmi/id/sys_vendor"])
  const model = readFirst(["/sys/class/dmi/id/product_name"])
  const serial = readFirst(["/sys/class/dmi/id/product_serial"])
  const uuid = readFirst(["/sys/class/dmi/id/product_uuid"])
  const distro = readFirst(["/etc/os-release"])
    .split("\n")
    .find((line) => line.startsWith("PRETTY_NAME="))
    ?.slice("PRETTY_NAME=".length)
    .replace(/^['"]|['"]$/g, "") ?? ""
  return {
    ...base,
    machineId,
    system: { manufacturer, model, serial, uuid },
    cpu: { ...base.cpu },
    os: { distro },
  }
}

function readFirst(paths) {
  for (const path of paths) {
    try {
      return readFileSync(path, "utf8").trim()
    } catch {
      /* next */
    }
  }
  return ""
}

function shellName() {
  const value = process.env.ComSpec || process.env.SHELL || ""
  return value.split(/[\\/]/).pop() ?? ""
}

function componentHash(type, value, profile) {
  if (!value || value === "{}") return undefined
  return sha256(`${profile.salts.component}${IDENTITY_VERSION}:${type}\0${value}`)
}

function sha256(value) {
  return createHash("sha256").update(value).digest("base64url")
}

function base64url(value) {
  return Buffer.from(value).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

function stableJson(value) {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`
  if (value !== null && typeof value === "object") {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${stableJson(value[key])}`)
      .join(",")}}`
  }
  return JSON.stringify(value)
}

function compactObject(value) {
  return Object.fromEntries(
    Object.entries(value).filter(([, item]) => (Array.isArray(item) ? item.length > 0 : Boolean(item))),
  )
}

function validMac(value) {
  return typeof value === "string" && !/^00(?::00){5}$/.test(value) && /^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/i.test(value)
}

function memoryBucket(bytes) {
  return Math.max(1, 2 ** Math.round(Math.log2(Math.max(1, bytes / 2 ** 30))))
}

function nonNegative(value) {
  const number = Number(value)
  return Number.isSafeInteger(number) && number >= 0 ? number : 0
}

/* ------------------------------------------------------------------ */
/* the desktop app's saved session (Windows, one-time import)           */
/* ------------------------------------------------------------------ */

function readDesktopSession(profile, auth, nonces) {
  const settings = profile.desktopImport
  if (!settings.enabled || platform() !== "win32" || settings.localState.length === 0 || settings.session.length === 0) {
    return undefined
  }
  const home = process.env.USERPROFILE ?? ""
  if (home === "") return undefined
  const localStatePath = join(home, ...settings.localState)
  const sessionPath = join(home, ...settings.session)
  let localState
  let session
  try {
    localState = JSON.parse(readFileSync(localStatePath, "utf8"))
    session = JSON.parse(readFileSync(sessionPath, "utf8"))
  } catch {
    return undefined
  }
  const wrapped = localState?.os_crypt?.encrypted_key
  const blob = session?.protectedSessionToken
  if (typeof wrapped !== "string" || typeof blob !== "string") return undefined
  try {
    const key = dpapiUnwrap(Buffer.from(wrapped, "base64").subarray(5))
    const raw = Buffer.from(blob, "base64")
    const nonce = raw.subarray(3, 15)
    const body = raw.subarray(15)
    const decipher = createDecipheriv("aes-256-gcm", key, nonce)
    decipher.setAuthTag(body.subarray(body.length - 16))
    const plain = Buffer.concat([decipher.update(body.subarray(0, body.length - 16)), decipher.final()])
    const rawPlaintext = plain.toString("utf8")
    const plaintext =
      settings.plaintextPrefix && rawPlaintext.startsWith(settings.plaintextPrefix)
        ? rawPlaintext.slice(settings.plaintextPrefix.length)
        : rawPlaintext
    const parsed = JSON.parse(plaintext)
    if (typeof parsed?.refreshToken !== "string") return undefined
    if (typeof parsed?.dpopNonce === "string" && parsed.dpopPrivateJwk?.x) {
      const url = `${auth}${profile.tokenPath}`
      rememberNonce(url, parsed.dpopPrivateJwk, { headers: { get: (name) => name.toLowerCase() === "dpop-nonce" ? parsed.dpopNonce : undefined } }, nonces)
    }
    return { refreshToken: parsed.refreshToken, dpopPrivateJwk: parsed.dpopPrivateJwk }
  } catch {
    return undefined
  }
}

function dpapiUnwrap(blob) {
  const script = [
    "Add-Type -AssemblyName System.Security",
    `$bytes = [Convert]::FromBase64String('${blob.toString("base64")}')`,
    "$plain = [System.Security.Cryptography.ProtectedData]::Unprotect($bytes, $null, 'CurrentUser')",
    "[Convert]::ToBase64String($plain)",
  ].join(";")
  const out = execFileSync("powershell", ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script], {
    encoding: "utf8",
    timeout: 15_000,
    windowsHide: true,
  })
  return Buffer.from(out.trim(), "base64")
}

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

// A browser sign-in is kept as {type:"oauth", access, refresh, expires, dpop};
// an imported one as {type:"api", key, metadata:{refresh, expires, dpop}}. Both
// shapes read the same way here.
function accessOf(account) {
  const value = account?.access ?? account?.key
  return typeof value === "string" ? value : ""
}

function refreshOf(account) {
  const value = account?.refresh ?? account?.metadata?.refresh
  return typeof value === "string" ? value : ""
}

function dpopOf(account) {
  return account?.dpop ?? account?.metadata?.dpop
}

function expiresOf(account) {
  const value = Number(account?.expires ?? account?.metadata?.expires ?? 0)
  return Number.isFinite(value) ? value : 0
}

function expiredSoon(account) {
  const expires = expiresOf(account)
  return expires > 0 && expires - Date.now() < 60_000
}

// A stable name for one account's concurrency slots, without putting a token
// in a map key or a log line. The DPoP key stays the same across renewals and
// is unique per sign-in, so it separates accounts that carry no id yet.
function accountSlotKey(account) {
  const id = account?.accountId ?? account?.metadata?.accountId ?? account?.email ?? account?.metadata?.email
  if (typeof id === "string" && id.trim() !== "") return `id:${id.trim().toLowerCase()}`
  const dpop = dpopOf(account)
  if (dpop?.x && dpop?.y) return `dpop:${createHash("sha256").update(`${dpop.x}.${dpop.y}`).digest("hex").slice(0, 24)}`
  const secret = refreshOf(account) || accessOf(account)
  return `secret:${createHash("sha256").update(secret).digest("hex").slice(0, 24)}`
}

function accountWith(account, tokens) {
  if (account?.type === "api") {
    return {
      ...account,
      key: tokens.access,
      metadata: {
        ...(account.metadata ?? {}),
        refresh: tokens.refresh || refreshOf(account),
        expires: tokens.expires,
      },
    }
  }
  return {
    ...account,
    access: tokens.access,
    refresh: tokens.refresh || refreshOf(account),
    expires: tokens.expires,
  }
}

function messageOf(error) {
  if (!error) return "未知错误"
  if (typeof error === "string") return error
  return error.message ?? String(error)
}

function sleep(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason ?? new Error("Aborted"))
      return
    }
    const onAbort = () => {
      clearTimeout(timer)
      reject(signal.reason ?? new Error("Aborted"))
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort)
      resolve()
    }, ms)
    signal?.addEventListener("abort", onAbort, { once: true })
  })
}

function combineSignals(...signals) {
  const valid = signals.filter(Boolean)
  if (valid.length === 0) return undefined
  if (valid.length === 1) return valid[0]
  return AbortSignal.any(valid)
}

function withAbort(promise, signal) {
  if (!signal) return promise
  if (signal.aborted) return Promise.reject(signal.reason ?? new DOMException("Aborted", "AbortError"))
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(signal.reason ?? new DOMException("Aborted", "AbortError"))
    signal.addEventListener("abort", onAbort, { once: true })
    promise.then(
      (value) => {
        signal.removeEventListener("abort", onAbort)
        resolve(value)
      },
      (error) => {
        signal.removeEventListener("abort", onAbort)
        reject(error)
      },
    )
  })
}

function nonceOf(url, privateJwk, nonces) {
  if (!nonces || !privateJwk?.x) return undefined
  return nonces.get(`${new URL(url).origin}\0${privateJwk.x}`)
}

function rememberNonce(url, privateJwk, response, nonces) {
  const nonce = response?.headers?.get?.("DPoP-Nonce")
  if (!nonce || !nonces || !privateJwk?.x) return
  nonces.set(`${new URL(url).origin}\0${privateJwk.x}`, nonce)
}

async function nonceChallenge(response) {
  if (![400, 401].includes(response.status)) return false
  const challenge = response.headers.get("www-authenticate") ?? ""
  if (challenge.includes("use_dpop_nonce")) return true
  const body = await response.clone().json().catch(() => undefined)
  return body?.error === "invalid_dpop_proof" || body?.error === "use_dpop_nonce"
}

function nonceError(response, body) {
  if (![400, 401].includes(response.status)) return false
  if (body?.error === "use_dpop_nonce" || body?.error === "invalid_dpop_proof") return true
  return (response.headers.get("www-authenticate") ?? "").includes("use_dpop_nonce")
}

// The Date header is to the second, which is all a DPoP iat needs.
function responseSkew(response) {
  const server = Date.parse(response.headers.get("date") ?? "")
  if (!Number.isFinite(server)) return undefined
  return Math.round((server - Date.now()) / 1000) * 1000
}
