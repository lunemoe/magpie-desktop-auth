// Exports the verified device identity used by the official FreeCode desktop
// app so another host (for example a Linux server) can present the same device.
//
//   node export-desktop-device.mjs [--install] [output.json]
//
// On Windows this re-runs itself through the installed desktop app's Electron
// runtime (ELECTRON_RUN_AS_NODE=1) so process.version and the hardware snapshot
// are exactly the ones the desktop app uses for its fingerprint.

import { spawnSync } from "node:child_process"
import { existsSync, mkdirSync, writeFileSync } from "node:fs"
import { homedir, tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"

if (!process.versions.electron) {
  const candidates = [
    process.env.FREECODE_DESKTOP_EXE,
    process.platform === "win32"
      ? join(process.env.LOCALAPPDATA ?? "", "Programs", "freecode", "freecode.exe")
      : undefined,
    process.platform === "darwin" ? "/Applications/Freecode.app/Contents/MacOS/Freecode" : undefined,
  ].filter(Boolean)
  const exe = candidates.find((candidate) => existsSync(candidate))
  if (!exe) {
    console.error("需要已安装的 FreeCode 桌面端，或设置 FREECODE_DESKTOP_EXE 指向其可执行文件。")
    process.exit(1)
  }
  const result = spawnSync(exe, [fileURLToPath(import.meta.url), ...process.argv.slice(2)], {
    stdio: "inherit",
    env: { ...process.env, ELECTRON_RUN_AS_NODE: "1" },
  })
  process.exit(result.status ?? 1)
}

const { _internal } = await import("./index.mjs")
const { normalizeProfile } = await import("./profile.mjs")
const { DEFAULT_PROTOCOL } = await import("./protocol.mjs")

const args = process.argv.slice(2)
const install = args.includes("--install")
const outArg = args.find((arg) => !arg.startsWith("--"))
const outputPath = outArg || "desktop-device.json"

// Export the identity computed for THIS desktop machine, not a previously
// imported bundle.
process.env.MAGPIE_DESKTOP_AUTH_DEVICE_FILE = join(tmpdir(), `magpie-desktop-auth-export-none-${process.pid}.json`)
const profile = normalizeProfile(DEFAULT_PROTOCOL)
const bundle = _internal.deviceBundle(profile)
const installationFile = join(process.env.APPDATA ?? "", "freecode", "installation.json")
if (process.platform === "win32" && !existsSync(installationFile)) {
  console.warn("警告：未找到桌面端的 installation.json，安装号可能不是桌面端当前使用的值。请先登录桌面端。")
}
const text = `${JSON.stringify(bundle, null, 2)}\n`
writeFileSync(outputPath, text)
console.log(`已导出设备身份：${outputPath}`)
if (install) {
  const stateDir =
    process.env.MAGPIE_DESKTOP_AUTH_STATE_DIR ||
    (process.platform === "win32"
      ? join(process.env.APPDATA ?? homedir(), "magpie-desktop-auth")
      : join(process.env.XDG_CONFIG_HOME ?? join(homedir(), ".config"), "magpie-desktop-auth"))
  mkdirSync(stateDir, { recursive: true })
  writeFileSync(join(stateDir, "desktop-device.json"), text)
  console.log(`已安装到当前用户：${join(stateDir, "desktop-device.json")}`)
}
