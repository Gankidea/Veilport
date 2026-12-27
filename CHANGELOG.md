# Changelog

本文件记录 **Veilport** 公开开源仓的主要功能演进、缺陷修复与工程门禁变更（格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)）。

## [Unreleased]

### Added

- **Passkey 设备就地重命名**（`14958f5`）
  - Layer 1 存储层 `outputs/vps-control/webauthn_auth.py` 新增原子 `rename_passkey()`，严格校验 1–40 字符并清洗控制字符与多余空白，拒绝空/纯空白/非字符串/超长输入；保留全部公钥、计数器、时间与 `0600` 文件权限，损坏或符号链接维持 Fail-Closed 抛出 `PasskeyConfigError`。
  - 托管接口 `outputs/vps-control/hosted.py` 新增 `POST /panel/api/passkeys/rename`，受登录会话、`X-CSRF-Token`、Origin 校验与锁内存活二次检查保护；返回 `400`/`404`/`503` 精确状态码，名称实际变更时写入 `passkey_rename` 审计日志。
  - 前端 `ui-prefs.js` / `style.css` 新增行内重命名表单（无 `window.prompt`），预填当前名称并全选聚焦，与行内删除互斥展开，支持 `Esc` 取消回焦与移动端 `16px` 防缩放。
  - 补充 `test_hosted.py` 单元测试与 `verify_loopback_browser.py` 真实 Headless Chrome CDP CTAP2 端到端回归（含 6 视口浅/深双主题布局与 WCAG AA 对比度校验）。
- **诊断页一键全面体检可选「联网检查 Xray 最新版本」开关**（`a4dec66`）
  - 诊断操作区新增默认未勾选的 `#diag-health-check-latest` 复选框（不写入 `localStorage`），保持常规体检零外网请求。
  - 勾选后按 `check_latest: true` 调用 `xray_version_info`，区分呈现「可升级（`warn`）」「已是最新（`ok`）」与「联网查询失败容错（`warn`，不阻断其余 4 个体检维度）」，并扩展 `STAGE1_UX_PACK_UI_OK` 浏览器回归覆盖全部状态与双主题对比度。

### Fixed

- **macOS 下 SSH `ControlMaster` 套接字路径超限**（`4e4d285`）
  - 将 `outputs/vps-control/host_store.py` 中 `SSH_MUX_MAX_PATH_BYTES` 由 `96` 调整为 `80`，为 OpenSSH 原子绑定时追加的 17 字节随机后缀（`.XXXXXXXXXXXXXXXX`）与 `\0` 预留足够空间（严格满足 macOS 104 字节 `sun_path` 上限），使长 `TMPDIR` 自动回退至 `/tmp/vcm-<uid>` 短路径；在 `test_control.py` 补齐 48 字节 macOS 临时目录边界单测。
- **Linux CI 单元测试宿主机路径隔离**（`58b0667`）
  - 在 `outputs/vps-control/test_dnspod.py` 与 `outputs/vps-control/test_migration.py` 中将 `restore_service.restore()` 的宿主机绝对路径访问重定向至各自临时目录 `rootfs/`，消除非 root `ubuntu-latest` Runner 访问 `/etc/sudoers.d/vps-control-web` 触发的 `PermissionError`，同时保持生产代码 `outputs/vps-backup/restore_service.py` 权限校验语义零改动，GitHub Actions `Offline Section-7 Checks` 全绿通过。

## [2026-12-26]

### Added

- **零依赖 Passkey/WebAuthn、30 天记住本机与日常体验增强**（`c56d62e`）
  - 新增纯 Python 标准库 WebAuthn/Passkey 免密登录（`webauthn_auth.py`，RFC 8949 有界 CBOR + ASN.1 DER SPKI + OpenSSL ES256/RS256 验签、强制 `UP+UV`、`signCount` 防克隆检测、Fail-Closed `503` 与密码/TOTP 兜底、公钥库纳入整站加密灾备）。
  - 新增可选「记住本机（30 天免登录）」哈希持久化会话（`session_store.py`，`0600` 权限、仅存 Cookie SHA-256 哈希、严格排除出整站加密灾备）。
  - 新增记住上次选中主机（`veilport-selected-host`）、用户名称/备注实时搜索与四态状态胶囊筛选、诊断页一键五维全面体检，以及外置自定义静态主页 `/var/lib/vps-web/home.custom.html`（`0600`）升级自动保留。
- **Veilport 开源发布（MIT）**（`dbbd0b1`）
  - 发布本机控制面 + 公网低权限监看面双态架构、443 单端口 SNI 复用网关、Xray gRPC 零断流热增删、零依赖 RFC 6238 TOTP 2FA、多端订阅分发、认证加密离机灾备、站外四路探测与四层单向依赖架构守卫及离线质量门禁。

### Changed

- **README 与架构文档导航优化**（`0dd2dd6`、`5cce9e3`、`6825907`）
  - 重写 `README.md` 并对齐 `docs/ARCHITECTURE.md` 与 `outputs/vps-control/README.md` 导航结构，压缩表格列宽并将门禁说明调整为紧凑列表以适配桌面与移动端阅读。
