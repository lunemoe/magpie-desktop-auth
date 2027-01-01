// Exports the verified device identity used by the official FreeCode desktop
// app so another host (for example a Linux server) can present the same device.
//
//   node export-desktop-device.mjs [--install] [output.json]
//
// On Windows this re-runs itself through the installed desktop app's Electron
// runtime (ELECTRON_RUN_AS_NODE=1) so process.version and the hardware snapshot
// are exactly the ones the desktop app uses for its fingerprint.

import { spawnSync } from "node:child_process"
import { chmodSync, existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs"
import { homedir, tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"

if (!process.versions.electron) {
  const candidates = [
    process.env.MAGPIE_DESKTOP_AUTH_EXE,
    process.env.FREECODE_DESKTOP_EXE,
    process.platform === "win32"
      ? join(process.env.LOCALAPPDATA ?? "", "Programs", "freecode", "freecode.exe")
      : undefined,
    process.platform === "darwin" ? "/Applications/Freecode.app/Contents/MacOS/Freecode" : undefined,
    process.platform === "linux" ? "/opt/Freecode/freecode" : undefined,
    process.platform === "linux" ? "/usr/bin/freecode" : undefined,
  ].filter(Boolean)
  const exe = candidates.find((candidate) => existsSync(candidate))
  if (!exe) {
    console.error("需要已安装的官方桌面端，或设置 MAGPIE_DESKTOP_AUTH_EXE 指向其可执行文件。")
    process.exit(1)
  }
  const result = spawnSync(exe, [fileURLToPath(import.meta.url), ...process.argv.slice(2)], {
    stdio: "inherit",
    env: { ...process.env, ELECTRON_RUN_AS_NODE: "1" },
  })
  if (result.error) {
    console.error(`无法启动桌面端运行时：${result.error.message}`)
    process.exit(1)
  }
  if (result.signal) {
    console.error(`桌面端运行时被信号 ${result.signal} 终止`)
    process.exit(1)
  }
  process.exit(result.status ?? 1)
}

const { _internal } = await import("./index.mjs")
const { normalizeProfile } = await import("./profile.mjs")
const { DEFAULT_PROTOCOL } = await import("./protocol.mjs")

const args = process.argv.slice(2)
const unknownFlag = args.find((arg) => arg.startsWith("--") && arg !== "--install")
if (unknownFlag) {
  console.error(`未知选项：${unknownFlag}`)
  process.exit(1)
}
const install = args.includes("--install")
const outArg = args.find((arg) => !arg.startsWith("--"))
const outputPath = outArg || "desktop-device.json"

// Export the identity computed for THIS desktop machine, not a previously
// imported bundle or a cached identity produced by another runtime.
const exportStateDir = join(tmpdir(), `magpie-desktop-auth-export-${process.pid}-${Date.now()}`)
const previousStateDir = process.env.MAGPIE_DESKTOP_AUTH_STATE_DIR
const previousDeviceFile = process.env.MAGPIE_DESKTOP_AUTH_DEVICE_FILE
process.env.MAGPIE_DESKTOP_AUTH_STATE_DIR = exportStateDir
process.env.MAGPIE_DESKTOP_AUTH_DEVICE_FILE = join(exportStateDir, "no-device.json")
const profile = normalizeProfile(DEFAULT_PROTOCOL)
let bundle
try {
  bundle = _internal.deviceBundle(profile)
} finally {
  if (previousStateDir === undefined) delete process.env.MAGPIE_DESKTOP_AUTH_STATE_DIR
  else process.env.MAGPIE_DESKTOP_AUTH_STATE_DIR = previousStateDir
  if (previousDeviceFile === undefined) delete process.env.MAGPIE_DESKTOP_AUTH_DEVICE_FILE
  else process.env.MAGPIE_DESKTOP_AUTH_DEVICE_FILE = previousDeviceFile
  try {
    rmSync(exportStateDir, { recursive: true, force: true })
  } catch {
    /* cleanup must not hide the export result */
  }
}
const installationFile = join(process.env.APPDATA ?? "", "freecode", "installation.json")
if (process.platform === "win32" && !existsSync(installationFile)) {
  console.warn("警告：未找到桌面端的 installation.json，安装号可能不是桌面端当前使用的值。请先登录桌面端。")
}
const text = `${JSON.stringify(bundle, null, 2)}\n`
writeFileSync(outputPath, text, { mode: 0o600 })
try {
  chmodSync(outputPath, 0o600)
} catch {
  /* best effort on filesystems without POSIX modes */
}
console.log(`已导出设备身份：${outputPath}`)
if (install) {
  const stateDir =
    process.env.MAGPIE_DESKTOP_AUTH_STATE_DIR ||
    (process.platform === "win32"
      ? join(process.env.APPDATA ?? homedir(), "magpie-desktop-auth")
      : join(process.env.XDG_CONFIG_HOME ?? join(homedir(), ".config"), "magpie-desktop-auth"))
  mkdirSync(stateDir, { recursive: true, mode: 0o700 })
  try {
    chmodSync(stateDir, 0o700)
  } catch {
    /* best effort on filesystems without POSIX modes */
  }
  writeFileSync(join(stateDir, "desktop-device.json"), text, { mode: 0o600 })
  try {
    chmodSync(join(stateDir, "desktop-device.json"), 0o600)
  } catch {
    /* best effort on filesystems without POSIX modes */
  }
  console.log(`已安装到当前用户：${join(stateDir, "desktop-device.json")}`)
}
