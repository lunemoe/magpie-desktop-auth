// Validates and normalizes a protocol profile. The built-in profile lives in protocol.mjs.

const object = (value) => (value && typeof value === "object" && !Array.isArray(value) ? value : {})
const string = (value, fallback = "") => (typeof value === "string" ? value : fallback)
const text = (value, fallback = "") => (typeof value === "string" && value.trim() !== "" ? value.trim() : fallback)
const headerName = (value, fallback) => text(value, fallback)

function origin(value, fallback = "") {
  if (typeof value !== "string" || value.trim() === "") return fallback
  try {
    const url = new URL(value.trim())
    if (url.protocol !== "https:" && url.protocol !== "http:") return fallback
    return url.origin
  } catch {
    return fallback
  }
}

function seedsOf(value) {
  const out = {}
  for (const [id, raw] of Object.entries(object(value))) {
    if (!id || !raw || typeof raw !== "object") continue
    const item = object(raw)
    const seed = {
      name: string(item.name, id),
      context: Number.isSafeInteger(item.context) && item.context > 0 ? item.context : 200000,
      output: Number.isSafeInteger(item.output) && item.output > 0 ? item.output : 32768,
    }
    if (typeof item.tag === "string" && item.tag) seed.tag = item.tag
    out[id] = seed
  }
  return out
}

function headersOf(value) {
  const raw = object(value)
  return {
    serverTime: headerName(raw.serverTime, "x-desktop-auth-server-time"),
    version: headerName(raw.version, "x-desktop-auth-version"),
    platform: headerName(raw.platform, "x-desktop-auth-platform"),
    architecture: headerName(raw.architecture, "x-desktop-auth-architecture"),
    deviceLabel: headerName(raw.deviceLabel, "x-desktop-auth-device-label"),
    timezone: headerName(raw.timezone, "x-desktop-auth-timezone"),
    installation: headerName(raw.installation, "x-desktop-auth-installation"),
    machineIdentity: headerName(raw.machineIdentity, "x-desktop-auth-machine-identity"),
    surface: headerName(raw.surface, "x-desktop-auth-surface"),
    conversation: headerName(raw.conversation, "x-desktop-auth-conversation"),
    conversationCreatedAt: headerName(raw.conversationCreatedAt, "x-desktop-auth-conversation-created-at"),
    accountTurn: headerName(raw.accountTurn, "x-desktop-auth-account-turn"),
    inferenceProgress: headerName(raw.inferenceProgress, "x-desktop-auth-inference-progress"),
    attention: headerName(raw.attention, "x-desktop-auth-attention"),
    resumable: headerName(raw.resumable, "x-desktop-auth-resumable"),
    emberFallback: headerName(raw.emberFallback, "x-desktop-auth-fallback"),
    emberTurnId: headerName(raw.emberTurnId, "x-desktop-auth-turn-id"),
    modelFallback: headerName(raw.modelFallback, "x-desktop-auth-model-fallback"),
    neonStepRetry: headerName(raw.neonStepRetry, "x-desktop-auth-neon-step-retry"),
    slotLimits: headerName(raw.slotLimits, "x-desktop-auth-slot-limits"),
    desktopFundedCatalog: headerName(raw.desktopFundedCatalog, "x-desktop-auth-funded-catalog"),
    requestId: headerName(raw.requestId, "x-desktop-auth-request-id"),
  }
}

export function normalizeProfile(input, { configured = undefined } = {}) {
  const raw = object(input)
  const active = configured ?? Object.keys(raw).length > 0
  const headers = headersOf(raw.headers)
  const flags = object(raw.flags)
  const installation = object(raw.installation)
  const desktopImport = object(raw.desktopImport)
  const salts = object(raw.salts)
  const usage = object(raw.usage)
  const deviceLabels = object(raw.deviceLabels)

  const profile = {
    configured: active,
    serviceName: string(raw.serviceName, "Desktop Auth"),
    helpUrl: string(raw.helpUrl, ""),
    api: origin(raw.api),
    auth: origin(raw.auth),
    clientId: string(raw.clientId, ""),
    scope: string(raw.scope, ""),
    tokenPath: string(raw.tokenPath, ""),
    deviceCodePath: string(raw.deviceCodePath, ""),
    serverTimePath: string(raw.serverTimePath, ""),
    usagePath: string(raw.usagePath, ""),
    fundedModelsPath: string(raw.fundedModelsPath, ""),
    sessionPath: string(raw.sessionPath, ""),
    inferenceBase: string(raw.inferenceBase, ""),
    turnPath: string(raw.turnPath, ""),
    slotStatusPath: string(raw.slotStatusPath, ""),
    clientVersion: string(raw.clientVersion, ""),
    userAgent: string(raw.userAgent, ""),
    headers,
    flags: {
      surface: string(flags.surface, "desktop"),
      inferenceProgress: string(flags.inferenceProgress, "1"),
      attention: string(flags.attention, "watching"),
      resumable: string(flags.resumable, "1"),
      emberFallback: string(flags.emberFallback, "1"),
      desktopFundedCatalog: string(flags.desktopFundedCatalog, "1"),
    },
    conversationPrefix: string(raw.conversationPrefix, "ses_desktop_auth_"),
    turnIdPrefix: string(raw.turnIdPrefix, "msg_"),
    deviceLabel: string(raw.deviceLabel, "Desktop Auth"),
    deviceLabels: {
      darwin: string(deviceLabels.darwin, string(raw.deviceLabel, "Desktop Auth") + " on macOS"),
      win32: string(deviceLabels.win32, string(raw.deviceLabel, "Desktop Auth") + " on Windows"),
      linux: string(deviceLabels.linux, string(raw.deviceLabel, "Desktop Auth") + " on Linux"),
    },
    installation: {
      dir: string(installation.dir, "magpie-desktop-auth"),
      file: string(installation.file, "installation.json"),
      prefix: string(installation.prefix, "di_"),
      pattern: string(installation.pattern, "^di_[a-f0-9]{64}$"),
      salt: string(installation.salt, "desktop-auth:installation:"),
    },
    salts: {
      machineFingerprint: string(salts.machineFingerprint, "desktop-auth:machine-fingerprint:v"),
      component: string(salts.component, "desktop-auth:machine-component:v"),
    },
    desktopImport: {
      enabled: typeof desktopImport.enabled === "boolean" ? desktopImport.enabled : false,
      localState: Array.isArray(desktopImport.localState)
        ? desktopImport.localState.map((part) => string(part))
        : [],
      session: Array.isArray(desktopImport.session)
        ? desktopImport.session.map((part) => string(part))
        : [],
      plaintextPrefix: string(desktopImport.plaintextPrefix, ""),
    },
    seedModels: seedsOf(raw.seedModels),
    usage: {
      dailyName: string(usage.dailyName, "每日额度"),
      promotionSuffix: string(usage.promotionSuffix, "额度"),
      promotionFallback: string(usage.promotionFallback, "推广模型"),
    },
  }

  if (active) {
    const missing = [
      ["api", profile.api],
      ["auth", profile.auth],
      ["clientId", profile.clientId],
      ["scope", profile.scope],
      ["tokenPath", profile.tokenPath],
      ["deviceCodePath", profile.deviceCodePath],
      ["fundedModelsPath", profile.fundedModelsPath],
      ["usagePath", profile.usagePath],
      ["sessionPath", profile.sessionPath],
      ["inferenceBase", profile.inferenceBase],
      ["turnPath", profile.turnPath],
      ["clientVersion", profile.clientVersion],
      ["userAgent", profile.userAgent],
    ]
      .filter(([, value]) => !value)
      .map(([key]) => key)
    if (missing.length) throw new Error(`协议配置缺少字段: ${missing.join(", ")}`)
  }
  return profile
}
