# CHANGELOG

## 0.4.1

- 修复 Magpie 插件宿主只依赖 `gh` 子进程读取私有配置的问题：宿主 PATH 中没有 `gh` 或无法继承其登录态时，之前会静默回退为空配置并导致登录失败。
- 私有配置现在依次尝试 `GH_TOKEN` / `GITHUB_TOKEN`、`gh` 配置中的 OAuth token 直连 GitHub API、`gh` CLI，以及已有 GitHub SSH / HTTPS Git 凭据的浅克隆。
- 未加载配置时的错误会列出实际加载尝试，便于区分缺少登录、API 拒绝和私有仓库不可访问。
- 保留插件选项 `profile` / `profileFile`、环境变量 `MAGPIE_DESKTOP_AUTH_PROFILE` 和本地 `profile.local.json` 作为显式配置来源。

## 0.4.0

- 改为通用桌面授权桥接插件，移除公开仓库中的所有真实服务名称、域名、请求头、模型名和客户端标识。
- 新增 `profile.mjs`：协议配置可按插件选项、`profileFile`、环境变量、本地 `profile.local.json` 或本机 `gh` 可读的私有 GitHub 仓库加载。
- 包名与 Magpie provider 改为 `magpie-desktop-auth` / `desktop-auth`，入口保持 `index.mjs`。
- 新增中性的 `profile.example.json` 与 `test-profile.mjs`，测试不再依赖真实服务信息。
- 保留并验证此前的稳定性修复：首次请求 DPoP 时钟、正负时钟偏差回退、时间端点失败不缓存、推理进度信封按字节拆包、内层 429 重试、断流释放账号槽位和可取消的退避等待。
- 更新安装、私有配置、开发测试与隐私说明。

## 0.3.0

- 从归档前的源码恢复完整 Magpie 插件。
- 修复首次 Windows 登录时硬件信息采集阻塞造成的 DPoP 时间过期。
- 修复时钟偏差回退只尝试负偏移，以及设备授权未处理 `clock_skew` 的问题。
- 修复推理进度信封跨数据块时中文字符损坏。
- 修复流断开后账号 turn 与本地并发槽位未释放。
- 429 退避等待可被取消，新增协议与取消测试。

## 0.2.11

- 恢复并保留桌面会话协议的请求头、会话 ID 和推理进度信封兼容性。
- 时间校准、多账号刷新锁和额度查询逻辑纳入本地模拟测试。
