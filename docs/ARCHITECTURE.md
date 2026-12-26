# Veilport 架构规范

> 本规范为 **Veilport** 仓库的单一权威架构准则（项目总览见 [README.md](../README.md)），配套自动化守卫单测 [test_architecture_guard.py](../outputs/vps-control/test_architecture_guard.py) 与 [test_backup_restore_sync.py](../outputs/vps-control/test_backup_restore_sync.py)，通过代码门禁持续约束依赖方向、安全边界、打包清单与前端契约。

---

## 1. 系统定位与双态心智模型

系统采用严格分离的**双态架构**，以最小权限原则隔离「日常监看/分发」与「高危接入/迁移」：

```text
[监看态 · 公网 HTTPS]
浏览器 / 订阅客户端 ── TCP 443 ── nginx stream (ssl_preread)
  ├── 网站 / 应用域名 SNI ──> nginx HTTP/TLS (127.0.0.1:8443) ──> hosted.py (127.0.0.1:8080)
  │                             ├─ Veilport 主页 (/)、登录 (/panel/login)、控制台 (/panel/)
  │                             ├─ 4 种格式订阅 & 分享页 (/sub/<token>)
  │                             └─ 跨机订阅与流量采集 (subscription_routes.py + 独立受限钥)
  └── 其他 SNI ──────────────> vps-xray (127.0.0.1:9443, VLESS + REALITY + Vision)

[控制态 · 本机回环]
管理电脑启动器 ──> app.py (127.0.0.1:<随机端口>, Bearer TOKEN 鉴权)
  ├── 持私钥原件 (.local/keys/key-*) 与固定指纹 (.local/known_hosts)
  ├── 持本机站点配置 (.local/site.json)、可选 DNSPod 凭据 (.local/dnspod.json) 与加密备份口令
  └── 通过固定指纹 OpenSSH 执行：
       ├─ 节点配置/状态/流量/Xray 升降级 (stdin 投递 remote.py 单文件)
       ├─ 内嵌终端接入向导 (PTY -> enroll.py)
       ├─ 网站永久受限授权与元数据同步 (web_access.py)
       └─ 离机加密备份、隔离演练、持久恢复与切流交接 (outputs/vps-backup/* + work/deploy_web.py)
```

> **服务端底层路径与服务名兼容约定**：Linux 服务端目录 `/opt/vps-control`、`/var/lib/vps-web`、`/etc/vps-control` 与 systemd 单元 `vps-web`、`vps-xray`、`vps-control-helper` 保持原名不变。新部署默认写入 `/etc/nginx/conf.d/vps-site.conf` 与 `/etc/nginx/streams-enabled/vps-stream.conf`，运维脚本按配置内容（`127.0.0.1:8080` / `ssl_preread`）自动探测，兼容任意自定义或历史文件名。

---

## 2. 目录职责与归属

| 路径 | 归属与职责 | 约束 |
| --- | --- | --- |
| `outputs/vps-control/` | 面板核心运行时（本地入口、公网后台、领域服务、节点执行器、静态前端与单测） | 所有非测试 `.py`（除 `enroll.py`、`snapshot_prototype.py`）与 `web/` 资源必须自动纳入 `release_manifest.py` |
| `outputs/vps-control/.local/` | **本机私密状态目录**（私钥、指纹、`hosts.json`、`site.json`、可选 `dnspod.json`、加密 `.enc` 备份、口令） | `.gitignore` 硬屏蔽，权限 `0700`/`0600`，严禁入库或上传远端 |
| `outputs/vps-backup/` | 离机加密备份、隔离恢复预演、持久整站恢复、切流后单主证书激活（`activate_certbot.py`）、`/opt/infra/backups` 增量拉取验真（`pull_infra_backups.py`）与站外校验脚本 | 统一引用 `release_manifest.py` 打包清单与持久化数据清单；兼容 Debian 12 & 13 |
| `outputs/vps-infra/` | 自托管容器服务模板（Vaultwarden、ntfy、GoatCounter，各自独立可选）与 Nginx / Compose 渲染器（`render_docker_app.py`） | 默认仅监听 `127.0.0.1` 回环，禁用 `Alt-Svc` 与公网管理入口 |
| `outputs/vps-monitor/` | 四路外部探测（DNS / HTTPS / SSH / 节点、`probe.py`）、多点仲裁与防脑裂租约锁（`failover_lock.py`）及单测 | 独立纯标准库模块 |
| `work/` | 运维发布与质量门禁脚本（`update_panel.py`、`deploy_web.py`、`bootstrap_website.py`、`deploy_docker_apps.py`、`migrate_caddy_to_nginx.py`、`harden_ssh.py`、`tune_nginx_http2.py`、`run_checks.py`） | 禁止存放截图、媒体、临时 JSON 或私密密钥 |
| `docs/` | 正式工程与架构规范文档（本文件 `ARCHITECTURE.md`） | 纳入 `.gitignore` 精确白名单 |
| 根目录启动器 | `启动面板.command/.bat`、`接入VPS.command/.bat` | 按文件签名（含 `app.py` + `remote.py`）自动寻址 |

---

## 3. 零外部依赖与运行时硬约束

1. **Python 零第三方依赖**：全部生产 Python 模块与脚本（`outputs/vps-control/`、`outputs/vps-backup/`、`outputs/vps-infra/`、`outputs/vps-monitor/`、`work/`）必须仅使用 **Python 3.10+ 标准库** 与同仓内部模块，**零 `pip` 依赖**。
2. **前端零构建工具与零外部网络资源**：`outputs/vps-control/web/` 仅使用原生 HTML / CSS / ES JavaScript；严禁引入 bundler（webpack/vite 等）、严禁引用任何外部 CDN 或外部字体。
3. **`remote.py` 单文件独立可执行约束**：`outputs/vps-control/remote.py` 通过 OpenSSH `stdin` 直接传输到远端 VPS 上独立执行，**绝对禁止导入任何同仓内部模块**，仅允许 Python 标准库。

---

## 4. 模块分层与单向依赖规则

核心面板 `outputs/vps-control/` 采用清晰的四层架构，**严格禁止顶层循环依赖与跨层越权**：

```text
Layer 0 — 基础设施与独立工具层（零向上依赖）
  ├── release_manifest.py   (单一打包与持久化数据清单)
  ├── remote.py             (单文件远端节点执行器：热增删/配额熔断/Xray升降级/WARP/日志过滤，仅标准库)
  ├── dnspod.py             (仅本机可选腾讯云 DNSPod API 3.0 客户端，仅标准库)
  ├── askpass.py            (一次性 SSH 密码辅助脚本，仅标准库)
  └── runtime_env.py        (公网/本机模式判定、site.json 解析、Nginx 自动探测、原子写盘与代际栅栏 TTLCache)

Layer 1 — 纯存储配置与领域服务层（零跨层反向依赖）
  ├─ 纯配置/安全存储子层（仅依赖 stdlib 与 runtime_env）
  │   ├── panel_prefs.py        (订阅展示、分流白名单/去广告、月度账单配额与 SNI 候选池)
  │   ├── measurements_store.py (测速与延迟记录持久化存储)
  │   ├── home_ui.py            (公开主页可视化编辑与入口显隐配置；hosted.py 另支持 `/var/lib/vps-web/home.custom.html` 外置静态页覆盖，升级零覆盖且随整站灾备自动携带)
  │   ├── alert_config.py       (ntfy 告警配置、SSRF 防护与 5 场景纯离线模拟)
  │   ├── totp_auth.py          (零依赖 RFC 6238 TOTP 2FA、防重放与 scrypt 一次性恢复码)
  │   ├── webauthn_auth.py      (零依赖 Passkey / WebAuthn：RFC 8949 CBOR、ES256/RS256 SPKI、OpenSSL 验签与 0600 Fail-Closed 公钥库，纳入整站加密离机备份)
  │   ├── session_store.py      (记住本机 30 天持久化安全会话，0600 仅存令牌 SHA-256 哈希，严格排除出整站加密离机备份)
  │   └── audit_log.py          (500 条有界脱敏 JSONL 安全审计日志)
  └─ 领域服务与灾备事务子层
      ├── host_store.py         (主机清单、固定指纹、ControlMaster 复用、SSH 寻钥/执行与开通解析)
      ├── client_export.py      (VLESS / Mihomo / sing-box / Shadowrocket 导出、规则同步与测速)
      ├── disaster_archive.py   (有界流式认证加解密、成员安全校验与 SQLite 在线一致快照)
      ├── restore_transaction.py(隔离恢复事务编排：快照验真、应用、验活与失败自动回滚)
      ├── migration_ops.py      (整站加密离机备份、演练、迁移、DNS 核验/可选 DNSPod 切流与交接编排)
      ├── retirement.py         (依赖核验、跨进程互斥锁、SSH 复用关断与安全退役清理)
      ├── terminal_session.py   (本地 PTY 内嵌终端会话管理)
      ├── web_access.py         (网站来源受限公钥授权、元数据同步与撤钥)
      └── subscription_routes.py(跨机订阅路由解析、短 TTL 缓存与多机状态聚合)

Layer 2 — HTTP 接口与交互入口层（组合 Layer 0 & Layer 1）
  ├── app.py                (本地回环 HTTP 控制器、Handler、对外兼容 Facade)
  ├── hosted.py             (公网 HTTPS 后台：Passkey/WebAuthn 与 TOTP 认证/30 天哈希会话/CSRF/审计/限速/订阅分发/静态路由重写)
  └── enroll.py             (终端交互式 VPS 接入向导)

Layer 3 — 前端原生分层（outputs/vps-control/web/，零构建有序加载）
  ├── home-theme.js         (四页同步防闪白主题预应用脚本，存储键 veilport-theme，必须位于样式表之前)
  ├── theme-controls.js     (浅色/深色/跟随系统三态胶囊主题切换、跨标签与键盘同步)
  ├── qrcode.js             (本地零依赖二维码库)
  ├── ui-core.js            (全局状态、DOM/格式化工具、通知、API 客户端、主机排序与接入向导)
  ├── ui-usage.js           (365 天多机历史总用量、趋势 SVG 图表与防公式注入 CSV 导出)
  ├── ui-prefs.js           (订阅/主页/分流/账单/告警/2FA/会话/审计/Xray/WARP 设置交互)
  ├── ui-views.js           (主机管理卡片、运行概览、配置与分发、实时在线 IP 与共享弹窗)
  ├── ui-migration.js       (整站加密离机备份、迁移进度条、切流反馈与可选 DNSPod 面板)
  ├── ui.js                 (全站事件绑定、表单交互与初始化启动入口)
  └── home.js / login.js / sub.js (独立主页、登录 2FA 与专属分享页脚本)
```

### 强约束规则
- **公网/本机模式与主域名解析收口**：统一经 `runtime_env.is_hosted_mode()` 与 `runtime_env.hosted_origin()` / `runtime_env.site_domain()` 解析，读取顺序为 `VPS_CONTROL_ORIGIN` → `<DATA>/site.json` → 可选 `<DATA>/dnspod.json`，禁止硬编码个人域名。
- **Facade 向后兼容**：`app.py` 保持既有公共符号向后兼容。
- **公网边界不可逾越**：`hosted.py` 严禁直接导入仅本机模块（`dnspod`、`enroll`、`terminal_session`）；`HostedHandler.local_enrollment` 必须恒为 `False`，强制拦截 `/api/dnspod`、`/api/terminal/*`、`/api/parse-host` 及公网新机凭据写入。

---

## 5. 单一真相源与同步契约

1. **统一打包清单**：`outputs/vps-control/release_manifest.py` 的 `panel_runtime_files()` 是面板后端模块与前端静态资源的唯一打包真相源。
2. **前后端静态资源同步**：`web/index.html` 与 `web/home.html` 引用的全部静态资源必须同时存在于 `web/`、纳入 `release_manifest.panel_runtime_files()`，并由 `app.py`、`hosted.py` 与 `work/update_panel.py` 同步托管与复验。
3. **整站备份/恢复数据同步契约**：任何新增 `/etc/vps-control/*.json` 或 `/var/lib/vps-web/*.json`（含 `site.json`、`totp.json`、`passkeys.json` 等仅存公钥或持久化状态的文件）持久化状态文件，必须同步登记到 `release_manifest.py`、`disaster_archive.py` 与 `restore_service.py` 并钳位 `0600` 权限；仅设备本地登录态文件 `/var/lib/vps-web/sessions.json` 刻意排除出整站加密离机备份与恢复清单，防止跨机恢复继承旧设备会话。
4. **Nginx 配置通用化与 Debian 12/13 适配**：所有站点/Stream 配置定位均支持按内容自动探测；凡生成 127.0.0.1:8443 HTTPS 配置的脚本均按目标机 `nginx -v` 动态选择 `http2 on;`（`>= 1.25.1`）或 `listen 127.0.0.1:8443 ssl http2;`（`< 1.25.1`）。

---

## 6. 安全、权限隔离与隐私红线

1. **凭据归属铁律**：
   - 每台 VPS 独立一把 Ed25519 管理密钥（`key-<地址去符号>`），私钥原件仅存管理电脑 `.local/keys/`（`0600`），绝不上传任何远端 VPS。
   - 系统密码仅在首次接入时经 `SSH_ASKPASS` 传递，不落盘、不回显。
   - 网站管理多台节点仅使用本机授予的独立受限公钥（`restrict,from=<网站IP>`）。
   - 可选 DNSPod `SecretId`/`SecretKey` 仅存本机 `.local/dnspod.json`（`0600`），公网 `/api/dnspod` 永久拒绝。
2. **Git 白名单纵深防御**：`.gitignore` 采用「默认忽略一切 (`*`) + 目录遍历 (`!*/`) + 精确白名单 + 敏感模式硬屏蔽」四段式策略，禁止将 `.local/`、`site.json`、私钥、密码、Token、真实公网 IP 或加密归档提交入库。
3. **高危生产关口**：生产 DNS 切换、线上发布、订阅默认来源变更、旧机撤钥、服务商重装或销毁实例均须人工确认且改动前先备份。

---

## 7. 前端设计契约

- 保持 `:root` 浅/深双主题令牌对称与 3 级正文字阶，零外部 CDN/字体。
- 严禁使用 `transition: all`（仅过渡具体属性）。
- 常温禁用按钮必须为 `cursor: not-allowed`，仅异步执行 `work()` 期间显示 `cursor: wait`。
- 全站大标题 `<h1>` 末尾不使用中文句号 `。`。

---

## 8. 自动化架构守卫与回归门禁

所有变更合并前须通过统一离线门禁 `python3 -B work/run_checks.py --with-browser --require-cores --json`（与 `.github/workflows/ci.yml` 同源）：

1. **洁净度与语法检查**：工作区无跟踪密钥/字节码/游离位图；`py_compile` 覆盖全部 `.py`；`node --check` 覆盖全部 `web/*.js`。
2. **架构守卫**：`outputs/vps-control/test_architecture_guard.py`（零三方依赖、单向分层与无顶层循环导入、`remote.py` 纯标准库 stdin 可执行、公网/本机权限边界、静态资源一致、前端无外部 CDN/无 `transition: all`/主题 token 一致性、`.gitignore` 白名单与防泄漏、核心文档零死链、内嵌远端脚本语法与自托管模板安全守卫）。
3. **同步契约与全量单元测试**：`outputs/vps-monitor`（严格 `ResourceWarning`）+ `outputs/vps-control` + `work/` 全绿。
4. **官方双内核静态校验**：使用本机官方 `mihomo` 与 `sing-box` 二进制校验 18/18 导出配置场景。
5. **回环浏览器端到端验收**：无头 Chrome 校验虚拟 CTAP2 Passkey 注册登录（`PASSKEY_WEBAUTHN_E2E_OK`）、30 天会话与用户筛选/5 维体检（`STAGE1_UX_PACK_UI_OK`）、6 视口浅/深双主题几何布局（`LAYOUT_GEOMETRY_OK`）、WCAG 对比度（`THEME_WCAG_CONTRAST_OK`）与零 JS 异常（`ZERO_JS_EXCEPTIONS_OK`）。
