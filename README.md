# Veilport

自托管多机 VPS 控制面、443 单端口 SNI 复用网关、三端订阅分发与认证加密灾备系统。全栈基于 **Python 3.10+ 纯标准库** 与 **零构建原生前端** 实现，无需 `pip` 或 `npm` 依赖即可运行。

**解决什么问题**：个人或小团队维护多台 Debian / Ubuntu VPS（代理节点、个人主页与轻量自托管服务）时，往往面临端口暴露过多、管理私钥留在公网服务器、改用户配置断流、手机端反复输密码以及换机重建成本高的问题。Veilport 用**本机控制面 + 公网低权限监看面**的双态架构把私钥与高危变更留在管理电脑，把日常监看、通行密钥登录、热增删与订阅分发留在 443 同口复用的公网服务中。

```bash
# 30 秒本地隔离试跑（不触碰正式 .local/，退出后删除临时目录即可）
git clone https://github.com/Gankidea/Veilport.git && cd Veilport
VPS_CONTROL_DATA=/tmp/veilport-demo python3 -B -X utf8 outputs/vps-control/app.py --no-open
# 终端打印 http://127.0.0.1:<随机端口>/#token=<一次性令牌>，Ctrl+C 退出后执行：
rm -rf /tmp/veilport-demo
```

**可核实工程基线**：与 [GitHub Actions CI](.github/workflows/ci.yml) 同源的离线质量门禁 [`work/run_checks.py`](work/run_checks.py) 覆盖代码洁净度、语法编译、架构守卫（零三方依赖、单向分层、零死链）、单元测试、官方 Mihomo / sing-box 双内核静态校验与 Headless Chrome 回环端到端验证（含虚拟 CTAP2 Passkey 注册登录与 6 视口浅/深 WCAG 对比度验收）。

[架构规范](docs/ARCHITECTURE.md) · [控制台模块说明](outputs/vps-control/README.md) · [日常使用说明](outputs/使用说明.md) · [外部监测方案](outputs/外部监测与自动恢复方案.md) · [MIT 许可](LICENSE)

---

## 系统拓扑与双态边界

```mermaid
flowchart TB
  subgraph Pub["公网监看与分发面 · VPS TCP 443"]
    Client["浏览器 / 订阅客户端"] --> Stream["Nginx Stream · ssl_preread"]
    Stream -->|"网站与应用域名 SNI"| Http["Nginx TLS/HTTP2 · 127.0.0.1:8443"]
    Stream -->|"其余 SNI"| Xray["vps-xray · 127.0.0.1:9443 (VLESS + REALITY)"]
    Http --> Hosted["hosted.py · 127.0.0.1:8080 (低权限 vps-web)"]
    Http -.->|"可选微应用"| Apps["127.0.0.1:18000+ (Vaultwarden / ntfy / GoatCounter)"]
  end

  subgraph Local["高危控制面 · 管理电脑本机回环"]
    App["app.py · 127.0.0.1:随机端口 + Bearer Token"] --> Secrets[".local/ (0700/0600 · 私钥原件 / 指纹 / 加密口令)"]
    App -->|"固定指纹 OpenSSH · stdin 投递 remote.py"| Ops["节点部署 / gRPC 热增删 / 加密离机备份 / 迁移退役"]
  end
```

| 运行面 | 核心入口 | 负责内容 | 安全与权限红线 |
| --- | --- | --- | --- |
| **公网监看与分发面** | [`hosted.py`](outputs/vps-control/hosted.py) | 公开主页、Passkey/WebAuthn 与 TOTP 2FA 登录、30 天记住本机、用户检索筛选、一键 5 维体检、四格式固定订阅与跨机聚合 | 低权限 `vps-web` 运行；跨机仅用 `restrict,from=<网站IP>` 受限公钥；禁用 `/api/dnspod`、`/api/terminal/*` 与新机凭据写入；在线整站灾备 `export`/`restore` 与公网告警外发默认 **Fail-Closed 关闭** |
| **本机高危控制面** | [`app.py`](outputs/vps-control/app.py) | 主机接入与内嵌 PTY 终端、受限授权与撤钥、整站认证加密离机备份、隔离恢复演练、切流与安全退役 | 仅监听 `127.0.0.1` 随机端口并校验一次性会话令牌；逐机独立 Ed25519 私钥，首次信任后固定指纹，变更即中止 |
| **独立站外监测面** | [`probe.py`](outputs/vps-monitor/probe.py) | DNS / HTTPS / SSH / 可选 IPv6 与 REALITY 隧道四路只读探测 + 防脑裂租约锁 | 纯只读报告，不自动重启服务或修改 DNS |

---

## 快速开始

### 前置条件与依赖区分

| 角色 | 必需依赖 | 可选依赖 |
| --- | --- | --- |
| **管理电脑**（macOS / Linux / Windows） | Python 3.10+、OpenSSH 客户端、`curl`（零 `pip` / `npm` 依赖） | `openssl`（整站认证加密离机备份必需） |
| **目标 VPS** | Debian 12（Bookworm）或 Debian 13（Trixie），含 `root`、APT、`systemd`（`x86_64` / `ARM64`）；纯节点亦支持 Ubuntu 22.04+ | 自有域名（仅公网 HTTPS 托管面板与自托管应用需要，任意 DNS 服务商均可） |
| **本地开发与 CI 门禁** | Python 3.10+、`git` | `node`（JS 语法检查）、`mihomo` 与 `sing-box`（18 场景官方双内核校验）、Chrome / Chromium（回环浏览器验收） |

### 1. 本地隔离试跑与正式启动

```bash
# 隔离试跑（验证界面与本地接口，退出后 rm -rf /tmp/veilport-demo 即可清理）
VPS_CONTROL_DATA=/tmp/veilport-demo python3 -B -X utf8 outputs/vps-control/app.py --no-open

# 正式运行（私密状态保存在受 .gitignore 屏蔽的 outputs/vps-control/.local/）
python3 -B -X utf8 outputs/vps-control/app.py

# 命令行交互式接入向导
python3 -B -X utf8 outputs/vps-control/app.py --enroll
```

macOS 可直接双击根目录 `启动面板.command` / `接入VPS.command`；Windows 可双击 `启动面板.bat` / `接入VPS.bat`。按 `Ctrl+C` 退出本地控制面不会影响远端正在运行的服务。

### 2. 生产主机部署（纯节点 / 公网 HTTPS 托管面板）

1. **接入主机并部署节点**：在本地面板「主机管理 → 接入新主机」填写目标 IP（如 `203.0.113.10`）、端口与用户，核对并固定 SSH 指纹后完成装钥或私钥接入；随后在「运行概览」点击**一键部署节点**，通过固定指纹 SSH 向远端 `stdin` 投递 [`remote.py`](outputs/vps-control/remote.py) 安装官方 Xray-core（`VLESS + REALITY + Vision`）。
2. **首次建站（可选，启用 443 SNI 复用与公网控制台）**：在任意 DNS 服务商将 `@`（`example.com`）与 `node`（`node.example.com`）解析至目标机 IPv4（独立 IPv6 节点另加 `v6` 的 AAAA 记录），先跑只读预检再执行建站：

```bash
# 1) 只读预检（检查 Debian 12/13、端口 80/8080/8443/9443 空闲与 DNS A 记录唯一收敛）
python3 -B work/bootstrap_website.py \
  --target '<host-id>' \
  --domain 'example.com' \
  --node-domain 'node.example.com' \
  --validate-only

# 2) 正式首次建站（配置 Nginx 443 SNI 复用、Certbot ECDSA 证书并启动 vps-web）
python3 -B work/bootstrap_website.py \
  --target '<host-id>' \
  --domain 'example.com' \
  --node-domain 'node.example.com'
```

- 初始管理员凭据仅落盘于本机 `outputs/vps-control/.local/first-website-<host-id>.txt`（`0600`），不会写入代码仓。
- 首次登录后建议立即改密，并在「系统与安全 → 账单与安全」开启 **TOTP 双重验证** 与 **通行密钥（Passkey）**。

### 3. 零中断升级与自动回滚

```bash
# 上传最新面板运行时并自动留存回滚快照，复验公开页、登录页与多格式订阅；验活失败自动回滚
python3 -B work/update_panel.py --target '<host-id>' --domain 'example.com' --skip-vault-check
```

---

## 关键工作流

### 1. 443 同口复用与多端固定订阅分发

- **工作流**：在「配置与分发」新建独立配置（支持流量配额 GB、到期日期、在线 IP 提醒上限 `1–20`），系统优先调用 Xray gRPC `HandlerService`（`xray api adu`/`rmu`）热生效，同时在专属分享页 `/sub/<token>` 输出 **Mihomo**（YAML）、**sing-box**（JSON）、**Shadowrocket** 与 **VLESS** 四种格式，并支持三端统一自定义直连白名单（最多 200 条）与去广告开关。
- **失败症状与恢复**：
  - gRPC 热增删返回异常 → [`remote.py`](outputs/vps-control/remote.py) 自动采样尾量、回滚 `state.json`/`xray.json` 并安全降级为完整重载，不留半写入状态。
  - 客户端受本地 DNS 污染无法连通 → 展开 `/sub/<token>` 页面的「备用地址」切换数字 IP，并核对客户端系统时钟已开启自动同步。

### 2. 零依赖账号安全：Passkey / WebAuthn + TOTP 2FA + 30 天记住本机

- **工作流**：
  - **通行密钥（Touch ID / Face ID / 硬件密钥）**：在「系统与安全 → 账单与安全」输入设备名称（1–40 字符）与当前管理员密码注册（上限 10 个，支持 ES256 / RS256，强制要求 `UP + UV` 与 `signCount` 防克隆校验）；绑定后登录页自动展示通行密钥入口，免密免动态码直登控制台。
  - **TOTP 2FA 与恢复码**：RFC 6238 6 位动态码（±1 时间窗、防重放）配 8 组 scrypt 一次性恢复码，启停或重置自动踢出其他会话。
  - **可选 30 天记住本机**：登录页默认签发 12 小时纯内存会话；在本人可信设备勾选「记住本机（30 天免登录）」后，仅将 Cookie 的 SHA-256 哈希持久化至 `sessions.json`（上限 8 条），高危操作仍强制验证管理员密码，可在「活跃会话」随时单条或一键下线。
- **失败症状与恢复**：
  - 浏览器非 HTTPS 或使用裸 IP 访问 → [`webauthn_auth.py`](outputs/vps-control/webauthn_auth.py) 拒绝签发挑战，前端提示改用 HTTPS 域名或 `localhost`。
  - `passkeys.json` 损坏或被替换为符号链接 → 通行密钥接口严格 Fail-Closed 返回 HTTP `503`，**保留密码 + TOTP 兜底登录**。
  - `totp.json` 损坏 → 登录严格返回 HTTP `503` 拒绝降级为纯密码，需经 SSH 核查或从加密备份恢复 `/var/lib/vps-web/totp.json`。

### 3. 日常高频运维：多机记忆、用户检索筛选与一键 5 维健康体检

- **记住上次选中主机**：多机切换写入浏览器 `localStorage`（键 `veilport-selected-host`），刷新自动恢复；目标主机被移除时安全回退首台主机。
- **用户实时搜索与状态筛选**：支持按名称/备注即时检索，并按「全部 / 在线 / 已停用 / 已暂停（超额或到期）」四态分段筛选，切主机自动重置筛选条件。
- **一键 5 维全面体检**：在「运行概览 → 诊断与维护」并发核验 **核心服务状态、伪装域名 TLS 1.3 握手、TLS 证书余期、Xray 内核与回滚保护、系统资源水位**。常规体检默认 `check_latest: false` 不触发外网版本查询，且任一维度失败时其余维度照常输出并给出排查提示；同区提供按行数（20–200）、级别与关键词的纯内存脱敏日志过滤，以及 Xray SHA-256 安全升级与 `xray.prev` 双向回滚。

### 4. 整站认证加密离机备份、隔离演练与可选微应用栈

```bash
# 1. 创建认证加密整站灾备包（AES-256-CBC + HMAC，首次可加 --init-passphrase 生成 0600 口令）
python3 -B outputs/vps-backup/backup_offsite.py create \
  --disaster --host-id '<source-host-id>' --init-passphrase

# 2. 离线解密并核验归档完整性、路径边界与 SQLite 一致性
python3 -B outputs/vps-backup/backup_offsite.py verify \
  vps-disaster-current.tar.gz.enc --disaster

# 3. 在空白 Debian 12/13 目标机执行独立命名空间零写入隔离演练（演练结束自动清理）
python3 -B work/deploy_web.py --disaster \
  --source '<source-host-id>' \
  --target '<target-host-id>' \
  --archive vps-disaster-current.tar.gz.enc \
  --mode rehearse --prompt-admin-password
```

演练通过并经人工确认后，将 `--mode rehearse` 改为 `--mode stage` 执行持久恢复；DNS 收敛后运行 [`activate_certbot.py`](outputs/vps-backup/activate_certbot.py) 仅在新主激活 `certbot.timer` 防止双主并发续签。如需在同机 443 端口下扩展 **Vaultwarden**、**ntfy** 或 **GoatCounter**（三者完全独立可选，严格监听 `127.0.0.1:18000-18999`），可用 [`work/deploy_docker_apps.py`](work/deploy_docker_apps.py) 先 `--dry-run` 再 `--apply`。

---

## 技术设计与核心工程取舍

Veilport 的四层单向依赖架构与安全契约由自动化守卫 [`test_architecture_guard.py`](outputs/vps-control/test_architecture_guard.py) 持续校验（完整规范见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)）。以下三处设计最能体现项目取舍：

1. **零第三方 Python 依赖的 WebAuthn / Passkey 与 TOTP 实现**
   - **取舍**：未引入 `cryptography`、`cbor2` 或 `fido2` 等原生编译依赖，确保任意 Python 3.10+ 环境与最小化 Debian VPS 均可零构建直接运行。
   - **实现**：[`webauthn_auth.py`](outputs/vps-control/webauthn_auth.py) 用纯标准库实现有界 RFC 8949 CBOR 解码器（限制体积/深度/键数、拒不定长与重复键）、NIST P-256 曲线点验证、纯 Python ASN.1 DER SPKI 编码器（ES256 与 2048–4096 位 RS256），并通过 `0700` 临时目录调用系统 `openssl dgst -sha256 -verify`（`shell=False`）完成真密码学验签；[`totp_auth.py`](outputs/vps-control/totp_auth.py) 纯标准库实现 RFC 6238 与 scrypt 恢复码。
   - **代价与限制**：仅支持最主流的 ES256 / RS256 算法，且依赖宿主机系统自带 `openssl` CLI；未做硬件厂商 AAGUID 证明链校验（采用标准自托管 `attestation: none` 路线）。
   - **源码与回归**：[`webauthn_auth.py`](outputs/vps-control/webauthn_auth.py) · [`totp_auth.py`](outputs/vps-control/totp_auth.py) · [`test_hosted.py`](outputs/vps-control/test_hosted.py) · [`verify_loopback_browser.py`](outputs/vps-control/verify_loopback_browser.py)

2. **单文件 `stdin` 远端执行器 + Xray gRPC 零断流热更新与代际栅栏缓存**
   - **取舍**：拒绝在目标 VPS 长期安装常驻 Python Agent 或开放公网 RPC，改由本机通过固定指纹 OpenSSH 将单文件 [`remote.py`](outputs/vps-control/remote.py) 经 `stdin` 投递执行。
   - **实现**：[`remote.py`](outputs/vps-control/remote.py) 严格禁止导入任何同仓内部模块；用户变更优先经本机 gRPC `HandlerService` 零断流热生效并在移除前采集尾量，失败自动还原配置并回退重启；状态读取通过 [`runtime_env.py`](outputs/vps-control/runtime_env.py) 的代际栅栏（generation fencing）短 TTL 缓存与受控 SSH `ControlMaster` 复用兼顾响应速度与强一致性。
   - **代价与限制**：单文件需要严格控制模块职责与语法测试覆盖；单次操作延迟受 SSH 往返影响，但换取了零远端守护攻击面与极低升级维护成本。
   - **源码与回归**：[`remote.py`](outputs/vps-control/remote.py) · [`runtime_env.py`](outputs/vps-control/runtime_env.py) · [`test_control.py`](outputs/vps-control/test_control.py) · [`test_architecture_guard.py`](outputs/vps-control/test_architecture_guard.py)

3. **单一真相源的认证加密灾备与可回滚恢复事务**
   - **取舍**：避免发布脚本、备份脚本、恢复脚本各自维护一份文件白名单导致漏备或权限漂移。
   - **实现**：以 [`release_manifest.py`](outputs/vps-control/release_manifest.py) 统一声明面板运行时文件与持久化数据清单；[`disaster_archive.py`](outputs/vps-control/disaster_archive.py) 对流式认证解密、解压总字节数、成员数、符号链接与路径穿越施加强制上限并执行 SQLite 在线一致快照；[`restore_transaction.py`](outputs/vps-control/restore_transaction.py) 固化「拍回滚快照 → 校验应用 → 验活 → 失败自动回滚」事务。
   - **代价与限制**：所有新增持久化 JSON 必须同步登记清单并通过同步契约单测；默认采用离机单文件认证加密归档，不提供多节点实时数据库主从复制。
   - **源码与回归**：[`release_manifest.py`](outputs/vps-control/release_manifest.py) · [`disaster_archive.py`](outputs/vps-control/disaster_archive.py) · [`restore_transaction.py`](outputs/vps-control/restore_transaction.py) · [`test_backup_restore_sync.py`](outputs/vps-control/test_backup_restore_sync.py)

---

## 数据与运行边界

### 关键持久化文件安全对照

| 数据路径 | 权限与存储内容 | 是否纳入整站加密备份 | 异常或损坏处理策略 |
| --- | --- | --- | --- |
| `/var/lib/vps-web/passkeys.json` | `0600` · 仅存通行密钥公钥（SPKI PEM）、`rp_id`、`sign_count` 与设备名称 | **纳入**（换机恢复同域名后可直接复用） | **Fail-Closed**：返回 HTTP 503 拒绝通行密钥登录，保留密码 + TOTP 兜底 |
| `/var/lib/vps-web/sessions.json` | `0600` · 仅存「记住本机」Cookie 的 SHA-256 哈希与元信息（30 天上限、最多 8 条） | **严格排除**（防止跨机恢复继承旧设备登录态） | **Fail-Safe**：损坏、超限或符号链接均安全回退为空会话并要求重新登录 |
| `/var/lib/vps-web/totp.json` | `0600` · TOTP 密钥与 scrypt 哈希恢复码 | **纳入** | **Fail-Closed**：返回 HTTP 503，绝不降级为纯密码放行 |
| `/var/lib/vps-web/home.custom.html` | `0600`、`≤ 512 KB` · 可选外置自定义静态主页，覆盖开源默认落地页 | **纳入**（面板升级零覆盖，灾备自动携带） | 不存在、超限或为符号链接时自动回退开源默认主页 |
| `outputs/vps-control/.local/` | `0700`/`0600` · 逐机 Ed25519 私钥原件、固定指纹、`site.json`、加密口令与可选 DNSPod 凭据 | 仅存管理电脑本机（四段式 `.gitignore` 硬屏蔽） | 永不上传远端 VPS，不进入源码发布包 |

<details>
<summary><strong>服务端路径兼容约定与默认关闭项（展开查看）</strong></summary>

- **服务端底层路径与服务名兼容**：项目对外品牌统一为 **Veilport**；为保证既有生产环境平滑升级，Linux 服务端目录固定为 `/opt/vps-control`、`/var/lib/vps-web`、`/etc/vps-control`，systemd 单元名保持 `vps-web`、`vps-xray` 与 `vps-control-helper`。全新部署默认生成 `/etc/nginx/conf.d/vps-site.conf` 与 `/etc/nginx/streams-enabled/vps-stream.conf`，运维脚本按配置内容（`127.0.0.1:8080` / `ssl_preread`）自动探测既有配置。
- **默认关闭（Fail-Closed）项**：公网浏览器内整站灾备 `export` / `restore` 接口默认关闭；公网 `ntfy` 实时告警外发需部署私有 `ntfy` 并显式启用 `VPS_CONTROL_ALLOW_LIVE_ALERTS`；HTTP `/api/action` 已封堵明文 `action=backup`。
- **外部 DNS 独立性**：主域名按 `VPS_CONTROL_ORIGIN` → `<DATA>/site.json` → 可选 `dnspod.json` 解析，不绑定任何特定 DNS 服务商；DNSPod 仅为可选自动切流插件。

</details>

---

## 验证与维护

### 离线质量门禁

```bash
# 1. 标准 CI 离线检查（不依赖本地代理内核，与 .github/workflows/ci.yml 一致）
python3 -B work/run_checks.py --skip-cores

# 2. 完整 8/8 离线严格门禁（需本机安装 node、mihomo、sing-box 与 Chrome/Chromium）
python3 -B work/run_checks.py --with-browser --require-cores --json
```

| 门禁项 | 覆盖内容 |
| --- | --- |
| 洁净度与语法 | 零跟踪密钥 / 字节码 / 游离图片；全量 `.py` 编译检查与 `web/*.js` `node --check` |
| 架构守卫与单测 | 零三方依赖、四层单向依赖、无循环导入、`remote.py` stdin 独立执行、公网/本机权限边界、备份同步契约、核心文档零死链与全量单元测试（[`test_architecture_guard.py`](outputs/vps-control/test_architecture_guard.py)） |
| 官方双内核校验 | 使用本机官方 `mihomo` 与 `sing-box` 二进制校验 18 组导出配置（单栈/双栈/数字地址/名称碰撞/自定义直连与去广告） |
| 回环浏览器验收 | Headless Chrome 实测登录、30 天会话重启持久化、虚拟 CTAP2 Passkey 注册与登录、用户搜索筛选、5 维体检、6 视口浅/深双主题布局几何、WCAG 对比度与零 JS 异常（[`verify_loopback_browser.py`](outputs/vps-control/verify_loopback_browser.py)） |

**离线门禁未覆盖边界**（需在维护窗口或真机环境独立验证）：真实运营商 IPv4/IPv6 与晚高峰链路质量、Apple Touch ID / Face ID 真机硬件认证器交互、生产权威 DNS 切流、远端 Certbot 真实续签以及独立空白 Debian 13 目标机的 OS 级全栈持久化恢复。

<details>
<summary><strong>常见问题排查（展开查看）</strong></summary>

- **启动本地面板后提示令牌无效**：确认浏览器打开的是终端输出的完整 URL（包含 `#token=...`），或按 `Ctrl+C` 重启 `app.py`。
- **Debian 12 上 Nginx 报 `unknown directive "http2"`**：建站、恢复与容器部署脚本均按目标机 `nginx -v` 自动适配（`< 1.25.1` 使用 `listen ... ssl http2;`，`>= 1.25.1` 使用 `http2 on;`）；旧配置可运行 `python3 -B work/tune_nginx_http2.py --target '<host-id>' --domain '<domain>' --dry-run` 预检修复。
- **开启 Passkey 后登录页未出现通行密钥按钮**：确认通过有效 HTTPS 域名（或 `localhost`）访问、当前浏览器支持 WebAuthn，且已在控制台为当前域名完成至少 1 把通行密钥绑定。
- **不使用腾讯云 DNSPod 能否完整使用？**：可以。Cloudflare、Route53 等任意 DNS 服务商均可正常完成建站、备份、隔离演练与手动切流。

</details>

---

## 文档导航与许可

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)：四层单向依赖架构、单一真相源与安全契约
- [outputs/vps-control/README.md](outputs/vps-control/README.md)：控制台模块结构、本地启动参数与测试入口
- [outputs/使用说明.md](outputs/使用说明.md)：日常节点配置、订阅分发、Passkey/2FA、备份与退役操作手册
- [outputs/外部监测与自动恢复方案.md](outputs/外部监测与自动恢复方案.md)：站外四路探测与防脑裂租约锁指南
- 开源许可：[MIT License](LICENSE)；第三方组件与数据来源声明见 [THIRD_PARTY_NOTICES.md](outputs/vps-control/THIRD_PARTY_NOTICES.md)。
