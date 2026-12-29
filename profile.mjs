// Loads the service-specific protocol profile from local, non-public sources.
//
// Resolution order:
//   1. options.profile (object or JSON string)
//   2. options.profileFile / MAGPIE_DESKTOP_AUTH_PROFILE
//   3. ./profile.local.json next to this file (gitignored)
//   4. private GitHub repository through an environment token, gh config,
//      the gh CLI, or an existing GitHub SSH/HTTPS Git login
//
// The public repository contains no service endpoints, header names or labels.

import { mkdtempSync, readFileSync, rmSync } from "node:fs"
import { execFileSync } from "node:child_process"
import { homedir, tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"

const DEFAULT_PROFILE_REPO = "lunemoe/magpie-desktop-auth-profile"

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
    clientVersion: string(raw.clientVersion, ""),
    userAgent: string(raw.userAgent, ""),
    headers,
    flags: {
      surface: string(flags.surface, "desktop"),
      inferenceProgress: string(flags.inferenceProgress, "1"),
      attention: string(flags.attention, "watching"),
      resumable: string(flags.resumable, "1"),
      emberFallback: string(flags.emberFallback, "1"),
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

function readJsonFile(path, required = false) {
  try {
    return JSON.parse(readFileSync(path, "utf8"))
  } catch (error) {
    if (required) throw new Error(`无法读取协议配置 ${path}: ${error?.message ?? error}`)
    return undefined
  }
}

function parseSupplied(value) {
  if (typeof value === "string") {
    try {
      return JSON.parse(value)
    } catch {
      return undefined
    }
  }
  return value && typeof value === "object" ? value : undefined
}

function githubConfigDirs() {
  const dirs = []
  const add = (dir) => {
    if (dir && !dirs.includes(dir)) dirs.push(dir)
  }
  add(text(process.env.GH_CONFIG_DIR))
  add(text(process.env.XDG_CONFIG_HOME) ? join(process.env.XDG_CONFIG_HOME, "gh") : "")
  add(text(process.env.HOME) ? join(process.env.HOME, ".config", "gh") : "")
  add(text(process.env.APPDATA) ? join(process.env.APPDATA, "GitHub CLI") : "")
  try {
    add(join(homedir(), ".config", "gh"))
    add(join(homedir(), "AppData", "Roaming", "GitHub CLI"))
  } catch {
    /* no home directory */
  }
  return dirs
}

function githubTokensFromConfig() {
  const tokens = []
  for (const dir of githubConfigDirs()) {
    let content
    try {
      content = readFileSync(join(dir, "hosts.yml"), "utf8")
    } catch {
      continue
    }
    let inGithub = false
    for (const line of content.split(/\r?\n/)) {
      if (/^\S/.test(line)) {
        inGithub = /^github\.com:\s*$/.test(line)
        continue
      }
      if (!inGithub) continue
      const match = line.match(/^\s+oauth_token:\s*(.+?)\s*$/)
      if (!match) continue
      const token = match[1].trim().replace(/^['"]|['"]$/g, "")
      if (token && !tokens.includes(token)) tokens.push(token)
      break
    }
  }
  return tokens
}

function githubTokens() {
  const tokens = []
  for (const value of [process.env.GH_TOKEN, process.env.GITHUB_TOKEN, ...githubTokensFromConfig()]) {
    const token = text(value)
    if (token && !tokens.includes(token)) tokens.push(token)
  }
  return tokens
}

function messageOfError(error) {
  return String(error?.message ?? error ?? "unknown").split(/\r?\n/)[0].slice(0, 160)
}

async function profileFromApi(repo, token, source, attempts) {
  try {
    const response = await fetch(`https://api.github.com/repos/${repo}/contents/profile.json`, {
      headers: {
        accept: "application/vnd.github.raw+json",
        authorization: `Bearer ${token}`,
        "user-agent": "magpie-desktop-auth",
        "x-github-api-version": "2022-11-28",
      },
      signal: AbortSignal.timeout(8_000),
    })
    if (!response.ok) {
      attempts.push(`${source}: HTTP ${response.status}`)
      return undefined
    }
    const parsed = JSON.parse(await response.text())
    attempts.push(`${source}: ok`)
    return parsed
  } catch (error) {
    attempts.push(`${source}: ${messageOfError(error)}`)
    return undefined
  }
}

function profileFromGhCli(repo, attempts) {
  try {
    const encoded = execFileSync(
      "gh",
      ["api", `repos/${repo}/contents/profile.json`, "--jq", ".content"],
      { encoding: "utf8", timeout: 8_000, windowsHide: true },
    ).replace(/\s+/g, "")
    if (!encoded) {
      attempts.push("gh-cli: empty response")
      return undefined
    }
    const parsed = JSON.parse(Buffer.from(encoded, "base64").toString("utf8"))
    attempts.push("gh-cli: ok")
    return parsed
  } catch (error) {
    attempts.push(`gh-cli: ${error?.code ?? messageOfError(error)}`)
    return undefined
  }
}

function profileFromGit(repo, attempts) {
  const sources = [
    ["git-ssh", `git@github.com:${repo}.git`],
    ["git-https", `https://github.com/${repo}.git`],
  ]
  for (const [kind, url] of sources) {
    const dir = mkdtempSync(join(tmpdir(), "magpie-desktop-auth-"))
    try {
      const env = { ...process.env, GIT_TERMINAL_PROMPT: "0" }
      if (kind === "git-ssh" && !env.GIT_SSH_COMMAND) {
        env.GIT_SSH_COMMAND = "ssh -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=accept-new"
      }
      execFileSync("git", ["clone", "--depth", "1", "--quiet", url, "repo"], {
        cwd: dir,
        env,
        stdio: "ignore",
        timeout: 15_000,
        windowsHide: true,
      })
      const raw = readJsonFile(join(dir, "repo", "profile.json"))
      if (raw) {
        attempts.push(`${kind}: ok`)
        return raw
      }
      attempts.push(`${kind}: profile.json missing`)
    } catch (error) {
      attempts.push(`${kind}: ${error?.code ?? messageOfError(error)}`)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }
  return undefined
}

async function profileFromPrivateRepo(repo, attempts) {
  const tokens = githubTokens()
  for (const [index, token] of tokens.entries()) {
    const source = index === 0 ? "token" : `token-${index + 1}`
    const profile = await profileFromApi(repo, token, source, attempts)
    if (profile) return profile
  }
  const cliProfile = profileFromGhCli(repo, attempts)
  if (cliProfile) return cliProfile
  return profileFromGit(repo, attempts)
}

function withOverrides(profile, options) {
  if (typeof options?.api === "string" && options.api.trim() !== "") {
    profile.api = origin(options.api, profile.api)
  }
  if (typeof options?.auth === "string" && options.auth.trim() !== "") {
    profile.auth = origin(options.auth, profile.auth)
  }
  return profile
}

export async function loadProfile(options = {}) {
  const supplied = parseSupplied(options?.profile)
  if (supplied) return withOverrides(normalizeProfile(supplied), options)

  const explicitFile = text(options?.profileFile) || text(process.env.MAGPIE_DESKTOP_AUTH_PROFILE)
  if (explicitFile) {
    const raw = readJsonFile(explicitFile, true)
    return withOverrides(normalizeProfile(raw), options)
  }

  const localFile = fileURLToPath(new URL("./profile.local.json", import.meta.url))
  const local = readJsonFile(localFile)
  if (local) return withOverrides(normalizeProfile(local), options)

  const repo = text(options?.profileRepo) || text(process.env.MAGPIE_DESKTOP_AUTH_PROFILE_REPO) || DEFAULT_PROFILE_REPO
  const attempts = []
  const remote = await profileFromPrivateRepo(repo, attempts)
  if (remote) return withOverrides(normalizeProfile(remote), options)

  const empty = normalizeProfile({}, { configured: false })
  empty.loadAttempts = attempts
  return empty
}
