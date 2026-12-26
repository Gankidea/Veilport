# Veilport 控制台（`outputs/vps-control`）

基于 Python 3.10+ 纯标准库与零构建原生静态前端实现的本地/公网双态 VPS 管理面板，通过固定指纹 OpenSSH 管理 Debian / Ubuntu 上的 Xray（VLESS + REALITY + Vision）节点与 443 SNI 复用 HTTPS 网站。

> 服务端底层目录保持 `/opt/vps-control`、`/var/lib/vps-web`、`/etc/vps-control`，systemd 服务名保持 `vps-web`、`vps-xray` 与 `vps-control-helper`，确保既有生产环境无缝升级。

## 启动方式

运行仅需 Python 3.10+、OpenSSH 客户端与 `curl`（Passkey/WebAuthn 验签与整站加密离机备份另需系统 `openssl`）；**零 `pip` / `npm` 依赖**。

- **macOS**：双击项目根目录或本目录的 `启动面板.command`（终端接入向导：`接入VPS.command` / `终端接入.command`）
- **Windows**：双击 `启动面板.bat`（原生 Windows 使用已授权 SSH 私钥）
- **Linux / WSL / 终端启动**：

```bash
# 常规启动（可选 --no-open 仅打印地址，或 --enroll 直达接入向导）
python3 -B -X utf8 app.py

# 使用隔离临时数据目录试跑（不触碰正式 .local/）
VPS_CONTROL_DATA=/tmp/veilport-demo python3 -B -X utf8 app.py --no-open
```

本地模式仅监听 `127.0.0.1:<随机端口>`，需要启动会话令牌鉴权；运行态私密数据保存在 `.local/`（含 `site.json`、`hosts.json`、私钥原件、指纹与可选 `dnspod.json`，受 `.gitignore` 严格屏蔽，永不进入源码发布包）。按 `Ctrl+C` 退出本地面板不会影响远端运行中的服务。

## 核心能力

- **安全接入与连接复用**：支持初始密码一次性 `SSH_ASKPASS` 自动装钥换钥（不落盘、不回显）、旧机自动寻钥、预置公钥接入与网页内嵌 PTY 终端（`enroll.py`）。首次信任指纹后即固定，指纹变更直接中止连接；通过受控 OpenSSH `ControlMaster` 复用与带代际栅栏（generation fencing）的短 TTL 缓存降低重复查询延迟。
- **域名与 DNS 解耦（`site.json`）**：主域名按 `VPS_CONTROL_ORIGIN` → `<DATA>/site.json`（`0600`）→ 可选 `<DATA>/dnspod.json` 顺序解析。不依赖特定 DNS 服务商，DNSPod 仅作为可选自动切流插件提供。
- **零断流节点管控与配额自动化**：增删、启停独立配置或触发限额时，经 Xray gRPC `HandlerService`（`xray api adu`/`rmu`）零断流生效并在移除前采集尾量，失败自动还原配置并回退完整重启。支持单用户流量配额与到期自动熔断热解封、东八区（CST）账单日按月自动重置（保留 365 天日级与 48 小时历史）、月度账单套餐预警与防公式注入 CSV 导出。
- **公网监看与账号安全（`hosted.py`）**：常驻 VPS（由 Nginx SNI 共享 443 经 `127.0.0.1:8443` HTTP/2 反代至 `127.0.0.1:8080`），提供 Veilport 默认落地页与后台可视化编辑（`home_ui.py`）、三态胶囊主题直选与同步防闪白（`home-theme.js` / `theme-controls.js`，存储键 `veilport-theme`）、记住上次选中主机（存储键 `veilport-selected-host`）、用户列表实时搜索与状态筛选、诊断页五维「一键全面体检」、三层 `Cache-Control` / `gzip` / `ETag` / `304` 与 `HEAD`；内置零依赖 RFC 6238 TOTP 2FA 与 8 组 scrypt 一次性恢复码（`totp_auth.py`，损坏时 Fail-Closed 返回 503）、零依赖 Passkey / WebAuthn 生物识别免密登录（`webauthn_auth.py`，支持 ES256/RS256、强制 UP+UV 与 `signCount` 克隆检测，`passkeys.json` 仅存公钥元数据并纳入整站加密离机备份）、可选「记住本机（30 天免登录）」哈希持久化会话（`session_store.py`，`0600` 权限、仅存 SHA-256 哈希且严格排除出整站加密离机备份）、活跃会话管理与踢出、500 条脱敏 JSONL 安全审计日志（`audit_log.py`）、按需实时在线 IP 防共享提醒与 `ntfy` 离线模拟告警（`alert_config.py`，默认禁外发）。公网严格禁用 `/api/dnspod`、`/api/terminal/*` 及新机凭据写入。
- **双栈订阅与三端分流定制**：支持 VLESS / Shadowrocket / Mihomo / sing-box 四格式固定订阅、专属分享页（`/sub/<token>`）与按人跨机订阅分配；每 6 小时经 `ETag` / `304` 同步上游 Shadowrocket 规则并在异常时自动回退；`panel_prefs.py` 支持三端统一自定义直连白名单、去广告开关与订阅页展示文案。
- **整站加密离机备份与受控退役**：统一收口为整站认证加密离机备份（已封堵易泄露明文的单节点 HTTP `action=backup`；公网浏览器内 `export`/`restore` 接口默认 Fail-Closed 关闭），配合来源受限跨机授权（`restrict,from=<网站IP>`）与带跨进程互斥锁的受控退役清理（`retirement.py`）。
- **服务端要求**：目标 VPS 需具备 `root`、Python 3.10+、APT 与 `systemd`。纯节点支持 Debian 12/13、Ubuntu 22.04+（`x86_64` / `ARM64`）；整站部署、迁移与灾备恢复支持同架构空白 **Debian 12（Bookworm）或 Debian 13（Trixie）**，并按实际 Nginx 版本自动适配 HTTP/2 语法。

## 模块结构与测试

项目总览见 [README.md](../../README.md)，四层单向依赖、模块清单与打包契约详见 [docs/ARCHITECTURE.md](../../docs/ARCHITECTURE.md)，完整使用说明见 [使用说明.md](../使用说明.md)。

```bash
# 运行统一离线质量门禁（推荐，与 GitHub Actions CI 同源）
python3 -B ../../work/run_checks.py --skip-cores

# 仅运行本目录全部单元测试（含架构守卫与备份恢复同步契约）
python3 -B -m unittest discover -s . -p 'test_*.py'

# 无头 Chrome 回环端到端验收
python3 -B verify_loopback_browser.py
```
