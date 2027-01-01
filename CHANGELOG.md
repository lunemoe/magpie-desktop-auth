# CHANGELOG

## 0.9.0

- 动态读取账号并发上限：后台调用 `/api/workspace/account-slots/status`（携带 `x-freecode-slot-limits-v2: 1`），按服务端 `limit` 调整本地槽位；成功缓存 60 秒、失败 10 秒后重试，默认仍为 2，状态接口失败不影响推理。`package.json` 的 `magpie.maxConcurrency` 提高到 10，让更高的账号上限真正生效。
- 支持 Ember 模型回退响应头：Muse 请求收到 `rate_limited` 或 `region_unavailable` 时，下一次重试改用 `free`，并复用同一个 Ember turn id。
- 支持 Gemini 超时重试：`gemini-neon` 首次请求携带 `x-freecode-neon-step-retry: 1`，遇到 504 且响应头给出 step token 时立即用该 token 重试一次。
- 续期令牌保存增加独立 8 秒超时，不再因 Magpie 保存接口卡住而无限等待；`requestModelOf` 支持 ArrayBuffer 请求体；身份状态目录权限收紧为 `700`；`Request` 归一化保留 redirect/credentials/cache 等属性；导出脚本清理失败不再覆盖导出结果。
- 新增本地槽位动态扩容、Muse Ember 回退和 Gemini 504 重试回归测试。

## 0.8.0

- 修复 Muse Ember 无工具请求返回 `503 model_gateway_unavailable`：插件不再对 `muse-ember` 强制 `tool_choice: {type:"none"}`，保留桌面门禁要求的系统身份句与占位工具，同时允许模型正常回复。真实账号实测 `muse-ember` 与 `free` 均返回 200。
- 修复 `Request` 输入：在进入重试循环前一次性读取并缓存 body，合并 `Request.headers` 与 `init.headers`，429/5xx/401 重试不再出现 “Body has already been read” 或丢失 `content-type` 等请求头。
- 共享时钟同步与刷新不再绑定第一个调用方的取消信号；一个调用方取消不会连带其他等待同一刷新令牌的请求失败，已轮换的令牌仍会保存。
- 本地并发槽位排队支持 `AbortSignal`：取消排队请求会立即将其移出队列，不再等待前序长流结束。
- 设备码登录轮询遇到一次瞬时网络错误、429 或 5xx 会继续轮询到截止时间，不再直接结束登录。
- 尊重服务端 `Retry-After`（秒数或 HTTP 日期）最长 120 秒，避免 37/41 秒限流下 20 秒过早重试；随机退避仍封顶 20 秒。
- 身份文件改为同目录临时文件 + 原子重命名，并尽力收紧为 `600`；持久化失败会输出一次警告。导出脚本隔离计算用状态目录，避免复用旧身份，输出与安装文件权限为 `600`、目录 `700`，并校验未知选项与运行时启动错误。
- 调试日志只保留布尔状态、状态码与请求 ID，不再输出令牌前缀、长度、会话标识或响应体。
- 导入的设备身份包会校验请求头安全字符；模型 ID 按桌面端规则校验；登录错误映射补充 `client_update_required` 与 `device_revoked`，并避免原型键误命中。
- 三个测试入口都在导入插件前把状态目录指向临时目录，不再污染真实用户配置；新增 Request 重试、排队取消、共享续期取消、Muse 无工具请求体、缺失 `os_machine` 身份包等回归测试。
- Node 版本声明提升为 `>=20.3.0`；新增 GitHub Actions CI（Node 20/22/24，全量测试 + 打包产物测试）；补齐 `repository`、`homepage`、`bugs` 元数据。
- 文档更新：无桌面环境登录命令、环境变量、Docker 设备包路径与权限、模型目录回退说明，并移除 README 中的品牌化技术头。

## 0.7.5

- 修复模型列表只显示 `free` 的问题：读取实时 `funded-models` 时现在会像官方桌面端一样携带 Ember fallback 请求头。同一账号不带该头只返回 `free`，带上后返回 `free`（DeepSeek 4.1 Flash）与 `muse-ember`（Muse Ember 1.1），并把 `defaultModel` 设为 `muse-ember`。
- 新增回归测试，确认实时模型目录请求携带桌面端的 Ember fallback 头。
- 真实账号验证：插件模型列表返回 `free` 与 `muse-ember`，`free` 推理返回 200。

## 0.7.4

- 修复容器环境无法通过设备校验的问题：精简容器里通常没有 `/etc/machine-id` 和 DMI 文件，插件原先算不出 `c.os_machine`，并把缺少该组件的旧身份文件当作有效身份复用，导致登录成功但推理返回 `403 device_verification_required`。现在硬件机器标识缺失时会生成一个随机 UUID 并持久化到身份文件，保证 `os_machine` 始终存在且跨进程稳定。
- 身份校验更严格：读取已保存身份与导入的 `desktop-device.json` 时都要求 `c.os_machine` 是合法的 43 字符 base64url；缺少该组件的旧身份会自动重建并覆盖。
- 新增回归测试：无硬件机器标识时仍生成 `os_machine` 且复用同一合成机器标识；缺少 `os_machine` 的旧身份文件会在新进程中重建并保持稳定。
- 已在 `us-03` 的 Docker 容器中移除 `desktop-device.json`、退出旧登录，仅用浏览器设备码批准重新登录，推理通过（模型 `free`）。

## 0.7.3

- 实测确认：使用全新的随机强设备身份（非桌面端导出），走完整浏览器设备码登录并批准后，推理直接返回 200 OK。证明 0.7.1+ 登录请求携带机器身份后，纯浏览器登录即可登记新设备，无需安装或登录官方桌面端。
- 更正文档与错误提示：移除“账号从未在桌面端登录过时必须先登录桌面端”的错误结论；升级后只需 `logout` / `login` 一次让新令牌绑定当前设备身份。
- 桌面端设备身份包（`desktop-device.json`）保留为可选兜底，用于仍被拒的旧账号或特殊情况。

## 0.7.2

- 设备校验失败（`device_verification_required`）的登录错误提示改为明确引导：先更新插件并重新 `logout` / `login`，让新令牌在登录时携带设备身份；仍失败时使用 `desktop-device.json`。
- 文档补充说明：升级到 0.7.1 后，旧登录令牌没有绑定设备身份，必须重新登录一次才能生效；`us-03` 的解决顺序为更新 → 重登 → 测试 → 仍失败再用设备身份包。

## 0.7.1

- 登录链路补齐设备身份：`requestDeviceCode`、`waitForGrant`（轮询令牌）与 `exchangeRefresh` 现在都携带 `x-freecode-machine-identity`（此前只有安装号），与官方桌面端登录请求一致；真实服务已验证携带机器身份的 device-code 申请正常通过。
- 登录成功后始终调用一次 `get-session`（即使 id_token 已带账号信息），用同一设备身份完成设备登记，不再只在缺少账号信息时才请求。
- 明确设备校验规则：服务端校验 `x-freecode-machine-identity` 中 `c.os_machine` 是否等于该账号在官方桌面端登记过的设备标识哈希。纯浏览器登录在已登记机器上可直接通过；若账号从未在桌面端登录过，仍需在任意一台桌面端登录一次，再用 `export-desktop-device.mjs` 把设备身份包复制到其他主机（如 us-03），无需在目标主机安装桌面端。（0.7.3 已更正：该结论错误，纯浏览器登录即可登记新设备。）

## 0.7.0

- 设备身份算法改为与官方桌面端（Electron）逐字节一致：按桌面端规则归一化硬件字段、过滤占位序列号/UUID、去重排序 MAC、使用 `Windows <release>` 分布串，并在快照中纳入桌面端相同的运行时字段。
- 新增 `export-desktop-device.mjs`：在 Windows 上自动通过已安装的桌面端 Electron 运行时（Node 24.22.0）计算并导出已验证设备身份包 `desktop-device.json`（含 `machineIdentity`、`installationId`、平台标签与时区）；`--install` 会写入本机插件状态目录。
- 插件新增设备身份包读取：默认读取 `<配置目录>/magpie-desktop-auth/desktop-device.json`，也可用 `MAGPIE_DESKTOP_AUTH_DEVICE_FILE` 指定；读取后所有账号请求统一发送该设备的机器身份、安装号、平台、架构、设备标签与时区，便于在 Linux 主机（如 us-03）上复用已通过设备校验的桌面端设备身份。
- 本机身份持久化格式升级为 v2，旧版由错误快照算出的缓存身份会自动作废并重算；新增设备快照归一化与身份包覆盖测试。

## 0.6.3

- 稳定设备身份：`machineIdentity` 不再把 `runtime.nodeVersion`、`shell` 等随 Node/Bun 运行时或会话变化的字段算入指纹，并将生成的身份持久化到用户配置目录，避免重启、升级或 VPN 网卡变化导致设备身份漂移而触发 `403 device_verification_required`。
- 推理遇到 `403 device_verification_required`（couldn't verify this device）时，用同一份设备身份调用 `get-session` 登记设备并自动重试一次；`get-session` 等只读接口也携带 `x-freecode-surface: desktop`。
- `provider.models` 只展示账号实时 `funded-models` 返回的可用模型；内置种子模型仅作为登录前或列表获取失败时的兜底，不再展示账号不可用的 `muse-ember` / `gemini-neon`。
- 新增设备校验登记重试回归测试；真实账号验证 `free` 请求 200 成功，返回的模型列表只包含账号可用项。

## 0.6.2

- 适配桌面端 `rc.2047` / `rc.2049` 推理门禁：客户端版本升至 `0.1.0-rc.2049`，推理请求补发 `x-freecode-desktop-funded-catalog: 1`。
- `/messages` 请求体现在自动整理为桌面引擎形状：`system` 以 `You are Freecode, a coding assistant.` 开头，`tools` 补齐 `gravity_index` 占位工具；调用方未提供工具时用 `tool_choice: {type:"none"}` 禁止模型调用占位工具，已有工具与 `tool_choice` 语义保持不变（支持 Anthropic 与 OpenAI function 两种工具形状）。
- 模型目录与额度中的 funded-models 请求改为 `/api/workspace/funded-models?launches=1`，与桌面端一致。
- 新增请求体整形单元测试与协议集成断言；使用真实账号验证流式推理返回 200 与 `OK`。

## 0.6.1

- 每次请求（含 429/5xx 重试）都重新获取每账号本地并发槽位；退避等待前释放槽位，重试成功后继续持有槽位直到流结束或取消。
- 模型条目同时写出旧版 `config` 形状（`tool_call`、`modalities`）和 `provider.models` 的 `capabilities` 形状（`toolcall`、`attachment`、`reasoning`、显式输入输出模态布尔值），避免 Magpie 按 models.dev 猜测能力。
- 模型限制解析补充 `input_tokens` / `inputTokens`；`index.mjs` 支持 `Request` 对象输入（保留方法、请求体、信号）与 `URL` 输入，未传方法时默认 `POST`。
- 令牌刷新只在 OAuth 明确返回 `invalid_grant` / `invalid_token` / `access_denied` 时标记登录失效，瞬态 400/401/5xx 不再误标账号过期。
- 账号 turn 的续期与释放请求现在携带 DPoP-Nonce，并能响应 `use_dpop_nonce` 挑战重试一次，避免续期/释放因 Nonce 被拒后服务端槽位长期不释放。
- 新增回归测试：退避期间释放槽位、重试后的流仍占槽位、瞬态刷新失败不标过期、模型能力布尔字段、`Request` 输入。
- `protocol.mjs` 的默认额度文案改为中性表述；`package.json` 描述与 Magpie 摘要更新为内置协议的零配置安装说明。

## 0.6.0

- 修正模型上下文与最大输出的展示上限：不再把所有模型统一写成 200K / 32K。
- 种子模型按实际情况分别配置：`free` 为 200K / 32K、`muse-ember` 为 1M / 32K、`gemini-neon` 为 1,048,576 / 32K。
- `provider.models` 现在优先读取账号实时模型列表返回的限制字段，支持 `context`、`contextWindow`、`context_window`、`contextLength`、`maxInputTokens`、`inputContextWindow`、`maxOutputTokens`、`maxTokens` 等常见平铺或嵌套写法，也支持 `1m` / `64k` 这类字符串；无效值回退到种子值。
- 新增模型限制解析测试。它验证实时字段覆盖种子值以及无效值回退；未用真实账号验证线上字段名。

## 0.5.0

- 简化安装流程：协议内置在插件里，公开仓库安装后登录即可使用，不再需要额外配置文件、私有仓库、`gh` 或环境变量。
- 移除 0.4.x 的协议配置加载器和私有配置仓库依赖。
- 界面显示名称、包名和错误文案改为中性的 `desktop-auth`，技术协议常量保留在 `protocol.mjs` 中。
- 保留并验证此前的稳定性修复：首次请求 DPoP 时钟、正负时钟偏差回退、时间端点失败不缓存、推理进度信封按字节拆包、内层 429 重试、断流释放账号槽位和可取消的退避等待。

## 0.3.0

- 从归档前的源码恢复完整 Magpie 插件。
- 修复首次 Windows 登录时硬件信息采集阻塞造成的 DPoP 时间过期。
- 修复时钟偏差回退只尝试负偏移，以及设备授权未处理 `clock_skew` 的问题。
- 修复推理进度信封跨数据块时中文字符损坏。
- 修复流断开后账号 turn 与本地并发槽位未释放。
- 429 退避等待可被取消，新增协议与取消测试。
