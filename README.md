# Veilport

**Veilport**（隐匿端口）是一套以纯 Python 3.10+ 标准库与零构建原生前端实现的自托管多机 VPS 控制面、443 SNI 同口复用网关、三端订阅分发与认证加密灾备系统。

系统采用严格分离的**双态架构**：将日常状态监看、可自定义公开主页、账号安全审计与跨机双栈订阅留在公网低权限服务中，把逐机 SSH 管理私钥原件、可选 DNS API 凭据、认证加密口令与整站迁移操作隔离在管理电脑的本机回环控制面内。无需 `pip` 或 `npm` 依赖即可在管理电脑直接启动。

> **命名与服务端路径兼容说明**：项目对外品牌统一为 **Veilport**；为保障既有生产环境平滑升级，Linux 服务端底层目录与 systemd 服务名保持稳定不变——运行代码位于 `/opt/vps-control`，面板数据位于 `/var/lib/vps-web`，节点配置位于 `/etc/vps-control`，systemd 服务名为 `vps-web`、`vps-xray` 与 `vps-control-helper`。全新部署默认生成 `/etc/nginx/conf.d/vps-site.conf` 与 `/etc/nginx/streams-enabled/vps-stream.conf`，同时支持按内容自动探测既有 Nginx 站点与 Stream 配置。

[架构规范](docs/ARCHITECTURE.md) · [控制台说明](outputs/vps-control/README.md) · [日常使用说明](outputs/使用说明.md) · [外部监测方案](outputs/外部监测与自动恢复方案.md) · [开源许可 (MIT)](LICENSE)

---

## 部署拓扑与权限边界

```text
[公网监看与分发面 · VPS TCP 443 SNI 同口复用]
浏览器 / 订阅客户端 ── TCP 443 ── nginx stream (ssl_preread)
  ├─ 网站 / 应用域名 SNI ─> nginx TLS/HTTP2 (127.0.0.1:8443)
  │                         ├─ 主站 / 面板 ─> hosted.py (127.0.0.1:8080, 低权限 vps-web)
  │                         │    ├─ 可定制公开主页 (/)、登录 (/panel/login)、控制台 (/panel/)
  │                         │    ├─ TOTP 2FA、可选 30 天记住本机（仅存令牌哈希）、活跃会话与审计日志
  │                         │    ├─ 4 格式固定订阅、三端分流定制与专属分享页 (/sub/<token>)
  │                         │    └─ 跨机状态聚合 (来源受限公钥 restrict,from=<网站IP>)
  │                         └─ 可选自托管应用 ─> 127.0.0.1:18000+ (Vaultwarden / ntfy / GoatCounter)
  └─ 其余 SNI ────────────> vps-xray (127.0.0.1:9443, VLESS + REALITY + Vision)

[高危控制面 · 管理电脑本机回环]
启动脚本 / app.py (127.0.0.1:<随机端口>, 一次性 Bearer 会话令牌)
  ├─ 私密状态 (.local/, 0700/0600, 四段式 .gitignore 硬屏蔽)
  │   └─ 逐机 Ed25519 私钥原件、固定主机指纹、site.json、可选 DNSPod 凭据、加密备份口令
  └─ 固定指纹 OpenSSH (受控 ControlMaster 连接复用)
      ├─ 节点部署、gRPC 热增删、Xray 安全升降级与诊断 (stdin 投递单文件 remote.py)
      ├─ 内嵌 PTY 接入向导 (enroll.py) 与跨机受限授权 (web_access.py)
      ├─ 整站加密离机备份、独立命名空间隔离演练、持久恢复与切流 (outputs/vps-backup/)
      └─ 依赖核验、跨进程互斥锁撤权与安全退役清理 (retirement.py)

[独立外部监测面 · 站外探测]
outputs/vps-monitor/probe.py + failover_lock.py
  └─ DNS / HTTPS / SSH / 可选 IPv6 与 REALITY 真实代理隧道四路验证 + 防脑裂租约锁
```

| 运行边界 | 开放能力 | 安全红线与默认关闭项（Fail-Closed） |
| --- | --- | --- |
| **公网监看面** · [`hosted.py`](outputs/vps-control/hosted.py) | 公开主页、登录（含可选 30 天记住本机）、TOTP 2FA、会话管理、审计日志、一键全面体检、多机用量与跨机订阅分发 | 低权限 `vps-web` 进程；scrypt 密码校验、`__Host-` 会话 Cookie、SHA-256 哈希持久化（排除出整站备份）、CSRF 与限速；禁用 `/api/dnspod`、`/api/terminal/*` 及公网新机凭据写入；浏览器内整站灾备 `export`/`restore` 与公网实时告警外发默认 **Fail-Closed 关闭** |
| **本机控制面** · [`app.py`](outputs/vps-control/app.py) | 主机接入、PTY 终端、受限授权与撤钥、整站加密离机备份、迁移切流与退役 | 仅监听 `127.0.0.1` 随机端口并校验会话令牌；逐机独立 Ed25519 私钥，首次信任后固定指纹，指纹变化即中止 |
| **本机凭据边界** · `outputs/vps-control/.local/` | 保存私钥原件、主机指纹、`site.json`、可选 DNSPod 凭据、加密归档与口令 | `.gitignore` 白名单与敏感模式双重屏蔽；私钥原件与口令永不上传远端 VPS，也不进入源码发布包 |

---

## 从零开始搭建指南（Zero-to-Hero）

### 准备清单

| 角色 | 必需条件 | 说明 |
| --- | --- | --- |
| **目标 VPS** | 全新 **Debian 12（Bookworm）或 Debian 13（Trixie）**，具备 `root`、APT、`systemd`（`x86_64` 或 `ARM64`） | 仅部署纯代理节点时也兼容 Ubuntu 22.04+；Nginx 版本低于 `1.25.1`（如 Debian 12 默认 1.22）会自动适配 `listen ... ssl http2;` 语法 |
| **管理电脑** | macOS / Linux / Windows，安装 **Python 3.10+**、OpenSSH 客户端、`curl` | 零 `pip` / `npm` 依赖；如需整站加密离机备份，另需本机 `openssl` |
| **自有域名（可选）** | 任意可配置 DNS 记录的域名（如 `example.com`，Cloudflare / Route53 / DNSPod / 任意服务商均可） | 仅步骤 3（公网 HTTPS 托管面板）与步骤 4（自托管应用栈）需要；纯节点模式可直接按 IP 接入与导出 |

---

### 第一步：启动本机控制面并接入第一台 VPS

1. 克隆仓库并启动本机回环控制面：

```bash
git clone https://github.com/Gankidea/Veilport.git
cd Veilport  # 如本地目录名不同，请按实际路径进入

# 推荐先用隔离临时目录试跑体验（退出后 rm -rf /tmp/veilport-demo 即可清理）
VPS_CONTROL_DATA=/tmp/veilport-demo \
  python3 -B -X utf8 outputs/vps-control/app.py --no-open

# 正式运行（默认持久化在 outputs/vps-control/.local/，受 .gitignore 严格屏蔽）
python3 -B -X utf8 outputs/vps-control/app.py
```

- **macOS** 也可直接双击根目录 `启动面板.command`（终端接入向导：`接入VPS.command`）；
- **Windows** 可双击根目录 `启动面板.bat`（或 `接入VPS.bat`）。

2. **预期界面与检查点**：
   - 终端打印 `http://127.0.0.1:<随机端口>/#token=<一次性令牌>` 并自动打开浏览器进入 **Veilport 控制台**。
   - 如更习惯命令行交互式接入，可直接运行：

```bash
python3 -B -X utf8 outputs/vps-control/app.py --enroll
```

3. **接入第一台 VPS**：
   - 在控制台「主机管理 → 接入新主机」填写 VPS 的公网 IP（如 `203.0.113.10`）、SSH 端口（默认 `22`）与用户（`root`）。
   - 点击获取 SSH 指纹并与服务商 VNC 控制台核对一致后固定保存。
   - macOS / Linux 在目标机尚允许密码登录时，可通过一次性 `SSH_ASKPASS` 自动生成并安装该机专属 Ed25519 密钥（私钥仅留在本机 `.local/keys/`，不落盘密码）；若目标机已禁用密码登录，直接选择本地已有私钥接入即可。
   - **检查点**：主机卡片显示「在线」，且「运行概览」正常返回系统版本与硬件信息。

---

### 第二步：一键部署 VLESS-REALITY 节点、创建用户并导出三端订阅

1. 在「运行概览」或「系统与安全 → 节点与 SNI」选择已接入的 VPS，点击**一键部署节点**：
   - Veilport 自动通过固定指纹 SSH 向远端 `stdin` 投递单文件 [`remote.py`](outputs/vps-control/remote.py)，下载并校验官方 Xray-core，生成 `VLESS + REALITY + Vision` 服务端配置并启动 `vps-xray.service`（默认监听 TCP `443`）。
   - 无需手动修改防火墙以外的配置，也不会向远端写入任何管理私钥。
2. 在「配置与分发」点击**新增独立配置**：
   - 输入使用者名称、可选月度流量配额（GB）、到期日期与在线 IP 提醒上限。
   - 配置经 Xray gRPC `HandlerService`（`xray api adu`）**零断流热生效**，不中断其他已有连接。
3. **导出三端客户端配置**：
   - 点击配置卡片的「导入配置」，可立即导出或扫码获取：
     - **Mihomo**（Clash Verge Rev / FlClash）：完整 YAML 配置（含 AI / 国内直连 / 广告过滤规则）；
     - **sing-box**（SFA / SFM / Karing）：完整 JSON 配置；
     - **Shadowrocket**（iOS / macOS）：节点链接、订阅二维码与分流规则；
     - **VLESS 单节点链接**（兼容 v2rayN / v2rayNG）。
   - **检查点**：在客户端导入并启用连接，点击控制台「测速」或访问外部网页确认出口 IP 为目标 VPS。

---

### 第三步（可选）：部署公网 HTTPS 托管面板与 443 SNI 复用主页

若希望在手机、平板或其他电脑随时通过 `https://<你的域名>/panel/` 管理节点并下发自动更新的固定订阅链接，可将 Veilport 公网服务部署到已完成第二步的空白 Debian 12 / 13 VPS 上：

1. **配置 DNS 解析**（在你的任意 DNS 服务商控制台添加两条 A 记录，如使用独立 IPv6 节点可再加 `v6.<你的域名>` AAAA 记录）：
   - `@`（即 `example.com`）→ `<VPS 公网 IPv4>`
   - `node`（即 `node.example.com`）→ `<VPS 公网 IPv4>`
2. **只读预检并首次建站**（将 `<host-id>` 替换为本机 `hosts.json` 中的主机 ID，`example.com` 替换为你的域名）：

```bash
# 1) 只读预检（核对 Debian 12/13、端口 80/8080/8443/9443 空闲、DNS A 记录唯一收敛）
python3 -B work/bootstrap_website.py \
  --target '<host-id>' \
  --domain 'example.com' \
  --node-domain 'node.example.com' \
  --validate-only

# 2) 正式首次建站（安装 Nginx + Certbot、签发 ECDSA 证书、切换 443 SNI 同口复用并启动 vps-web）
python3 -B work/bootstrap_website.py \
  --target '<host-id>' \
  --domain 'example.com' \
  --node-domain 'node.example.com'
```

- 首次建站会自动在本机与远端 `/var/lib/vps-web/site.json`（`0600`）持久化主域名配置，**完全不依赖 DNSPod**；若你使用腾讯云 DNSPod，后续可在本地面板「备份与迁移」可选开启全自动 DNS 切流插件。
- 初始管理员账号密码仅写入本机 `outputs/vps-control/.local/first-website-<host-id>.txt`（`0600`）。
3. **首次登录与安全加固检查点**：
   - 访问 `https://example.com/`：查看 **Veilport** 默认主页（可在后台「系统与安全 → 订阅与主页」可视化自定义文案、快捷入口与控制台链接显隐；若需完全自定义独立 HTML 主页，只需将静态页面放置于 `/var/lib/vps-web/home.custom.html`（`0600`、`≤ 512 KB`），即可覆盖开源默认主页且在面板升级时零覆盖、随整站加密备份自动携带）。
   - 访问 `https://example.com/panel/login`：使用初始密码登录，建议立即修改管理员密码并在「系统与安全 → 账单与安全」开启 **TOTP 双重验证（2FA）**、离线保存 8 组一次性恢复码。
   - 后续升级线上代码可使用零中断发布脚本（自动留存回滚快照并复验主页、面板与 4 种订阅格式）：

```bash
python3 -B work/update_panel.py --target '<host-id>' --domain 'example.com' --skip-vault-check
```

---

### 第四步（可选）：整站加密离机备份、隔离恢复演练、外部监测与自托管应用栈

#### 1. 整站认证加密离机备份与零写入恢复演练

```bash
# 在管理电脑创建认证加密整站灾备包（首次可加 --init-passphrase 生成 0600 口令文件）
python3 -B outputs/vps-backup/backup_offsite.py create \
  --disaster --host-id '<source-host-id>' --init-passphrase

# 在内存中解密并核验归档完整性与 SQLite / 证书一致性
python3 -B outputs/vps-backup/backup_offsite.py verify \
  vps-disaster-current.tar.gz.enc --disaster

# 在另一台空白 Debian 12/13 目标机执行独立命名空间隔离演练（零持久写入，演练结束自动清理）
python3 -B work/deploy_web.py --disaster \
  --source '<source-host-id>' \
  --target '<target-host-id>' \
  --archive vps-disaster-current.tar.gz.enc \
  --mode rehearse --prompt-admin-password
```

> 隔离演练通过后，经人工确认可将 `--mode rehearse` 改为 `--mode stage` 执行持久恢复；DNS 切换并收敛后运行 [`activate_certbot.py`](outputs/vps-backup/activate_certbot.py) 仅在新主激活 `certbot.timer`，防止双主并发续签。

#### 2. 独立外部四路监测

```bash
# 默认 IPv4 探测（无需 SSH：检查 DNS、HTTPS、SSH 22）；可按需附加 --with-ipv6 / --with-proxy / --append-log
python3 -B outputs/vps-monitor/probe.py \
  --web-host 'example.com' \
  --target-ip '203.0.113.10'
```

详见 [外部监测与自动恢复方案](outputs/外部监测与自动恢复方案.md)。

#### 3. 自托管 Docker 微应用栈（按需组合，零新增公网端口）

[`outputs/vps-infra/`](outputs/vps-infra/) 与 [`work/deploy_docker_apps.py`](work/deploy_docker_apps.py) 支持在已完成第三步的 VPS 上按需独立部署 **Vaultwarden**（密码库）、**ntfy**（私有推送告警）或 **GoatCounter**（无痕统计），**三个应用完全独立可选，无需前置已有 Vaultwarden**。所有容器严格绑定 `127.0.0.1:18000-18999`，统一复用宿主机 443 Nginx SNI 与 Certbot：

```bash
# 示例：在空白主机仅部署 ntfy 与 GoatCounter（先 --dry-run 预览 diff，确认后改为 --apply）
python3 -B work/deploy_docker_apps.py \
  --host-id '<host-id>' \
  --domain 'example.com' \
  --apps 'ntfy,goatcounter' \
  --dry-run

# 如需连同 Vaultwarden 一并部署，将 --apps 设为 'vaultwarden,ntfy,goatcounter'
```

---

## 技术架构与核心工程取舍

Veilport 在可维护性、零依赖可移植性与攻击面之间做了三处核心工程取舍，并由自动化架构守卫持续约束（完整规范见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)）：

1. **双态最小权限隔离与 Fail-Closed 凭据边界**
   - **设计**：拒绝把 SSH 私钥原件、DNS API 凭据或高危主机接入放进公网面板，改由本机回环 [`app.py`](outputs/vps-control/app.py) 独占高危操作，公网 [`hosted.py`](outputs/vps-control/hosted.py) 仅以低权限运行监看与分发，跨机管理采用 `restrict,from=<网站IP>` 受限公钥；公网灾备 `export`/`restore` 与公网告警外发默认关闭，[`totp_auth.py`](outputs/vps-control/totp_auth.py) 与 [`webauthn_auth.py`](outputs/vps-control/webauthn_auth.py) 在配置损坏时严格返回 HTTP 503 拒绝降级。
   - **验证**：[`test_architecture_guard.py`](outputs/vps-control/test_architecture_guard.py) · [`test_hosted.py`](outputs/vps-control/test_hosted.py) · [`test_retirement.py`](outputs/vps-control/test_retirement.py)
2. **零依赖单文件 `stdin` 执行器 + Xray gRPC 零断流热增删与代际栅栏缓存**
   - **设计**：远端执行器 [`remote.py`](outputs/vps-control/remote.py) 保持纯标准库单文件并通过固定指纹 OpenSSH `stdin` 投递，目标 VPS 无需预装 Agent；用户变更经 Xray gRPC `HandlerService` 零断流生效并自动采集尾量，失败即回退重启；短 TTL 缓存使用 [`runtime_env.py`](outputs/vps-control/runtime_env.py) 的代际栅栏（generation fencing）防并发回填脏数据。
   - **验证**：[`test_architecture_guard.py`](outputs/vps-control/test_architecture_guard.py) · [`test_control.py`](outputs/vps-control/test_control.py) · [`test_hosted.py`](outputs/vps-control/test_hosted.py)
3. **单一真相源的认证加密灾备与可回滚恢复事务**
   - **设计**：以 [`release_manifest.py`](outputs/vps-control/release_manifest.py) 作为面板运行文件与持久化数据的唯一清单源，同步驱动发布、整站备份与隔离演练；[`disaster_archive.py`](outputs/vps-control/disaster_archive.py) 对流式认证解密、解压字节数、成员数、符号链接与路径穿越施加强制上限并执行 SQLite 在线一致快照；[`restore_transaction.py`](outputs/vps-control/restore_transaction.py) 强制执行「先拍回滚快照 → 校验应用 → 验活 → 失败自动回滚」。
   - **验证**：[`test_backup_restore_sync.py`](outputs/vps-control/test_backup_restore_sync.py) · [`test_migration.py`](outputs/vps-control/test_migration.py) · [`test_failover_lock.py`](outputs/vps-monitor/test_failover_lock.py)

---

## 离线验证门禁

仓库提供与 [`.github/workflows/ci.yml`](.github/workflows/ci.yml) 同源的统一离线门禁 [`work/run_checks.py`](work/run_checks.py)，全程本地隔离执行，不访问任何远端主机或真实凭据：

```bash
# 标准离线门禁（自动检测本机 Mihomo / sing-box）
python3 -B work/run_checks.py

# 仅跑无双内核的离线 CI 检查
python3 -B work/run_checks.py --skip-cores

# 全量严格 8/8 门禁（要求官方 Mihomo + sing-box 双内核 + 无头 Chrome 6 视口浅深双主题与 WCAG 对比度验收）
python3 -B work/run_checks.py --with-browser --require-cores --json
```

### 运行边界与默认关闭项

- **默认关闭（Fail-Closed）**：公网面板浏览器内整站灾备 `export`/`restore` 接口默认关闭；公网 `ntfy` 实时告警外发需在部署私有 `ntfy` 后显式启用 `VPS_CONTROL_ALLOW_LIVE_ALERTS`；`totp.json` 与 `passkeys.json` 损坏时均返回 HTTP 503 拒绝降级放行（`passkeys.json` 异常时仍保留密码 + TOTP 登录兜底）。
- **需在维护窗口独立验证项**：真实公网与运营商 IPv6 路径、生产 DNS 权威切流、远端 `certbot` 实际续签以及空白主机的 OS 级全栈持久化恢复。

---

## 常见问题排查

- **启动本地面板提示端口或令牌问题**：确认使用完整 URL（含 `#token=...` 片段），或直接按 `Ctrl+C` 退出后重新运行 `app.py`（退出本地控制面不会影响远端运行中的代理或网站服务）。
- **Debian 12 上 Nginx 报 `unknown directive "http2"`**：Veilport 的 `bootstrap_service.py`、`restore_service.py` 与 `deploy_docker_apps.py` 已按目标机 `nginx -v` 自动适配（`< 1.25.1` 使用 `listen 127.0.0.1:8443 ssl http2;`，`>= 1.25.1` 使用 `http2 on;`）；如需手动调整旧配置可运行 `python3 -B work/tune_nginx_http2.py --target '<host-id>' --domain '<domain>' --dry-run`。
- **客户端更新订阅后无法连接**：打开专属分享页 `/sub/<token>` 检查「备用地址」与分流规则缓存；确认手机与电脑系统时间已开启自动同步（REALITY/TLS 对时钟偏差敏感）。
- **不使用腾讯云 DNSPod 能否完整使用？**：可以。主域名由 `site.json` 与 `VPS_CONTROL_ORIGIN` 独立维护，Cloudflare / Route53 等任意 DNS 服务商均可正常建站、备份、演练与手动切流；DNSPod 仅为可选自动切流插件。

---

## 许可

本项目基于 [MIT License](LICENSE) 开源。第三方组件与数据来源声明见 [outputs/vps-control/THIRD_PARTY_NOTICES.md](outputs/vps-control/THIRD_PARTY_NOTICES.md)。
