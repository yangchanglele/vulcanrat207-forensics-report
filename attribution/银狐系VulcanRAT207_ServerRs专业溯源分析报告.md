# 银狐系 `VulcanRAT207`（`ServerRs`）样本与网络基础设施专业溯源分析报告

> **分析边界与合规声明**：本报告所有样本取证数据均通过纯内存只读静态解析提取，全程零落盘解压可执行体、零挂载镜像、零触发运行；所有网络基础设施数据均来自 APNIC RDAP、RIPEstat、MaxMind、公开 DNS 及 Shodan InternetDB 缓存等**纯被动第三方权威数据源**，未向目标 C2 主机发送任何主动探测或攻击性流量。全文恶意网络指标均已按安全规范脱敏处理（如 `43[.]134[.]215[.]206`）。

---

## 执行摘要与归因结论总览

在前期静态逆向还原四阶段投放链（`12.21裁员名单及补偿方案_HR(1).rar` → IMAPI2 混合镜像 → `20261221.exe` 白加黑 → `Rainmeter.dll` → `Rainmeter.bin` → `Server64.dll`）的基础上，本阶段开展深度**样本与攻击手法溯源**及**网络基础设施被动溯源**，取得以下四项核心突破：

1. **精确家族收敛（置信度：极高 / A1）**：前期报告将样本宽泛归类为“银狐系 Rust 远控”。本次通过提取全部 721/727 处 AES-128-ECB 解密串、逆向应用层网络帧结构与 BYOVD IOCTL 调用链，并与公开威胁情报交叉核验，确认本样本精确归属于 **`VulcanRAT207`** 远控家族的 **2026 年 12 月 Rust 迭代版（内部工程名 `ServerRs` / `Server64.dll`）**，其代码血缘与安全厂商 Morphisec 于 2026 年 10 月披露的 **`VulcanRAT207.A/.B`**（关联 Proofpoint 追踪集群 **`TA4922`** / 银狐 Silver Fox 生态）呈 **10 维字节级/符号级 1-to-1 重合**，包括 50 字节协议头偏移 `0x2E` 处的框架魔数 **`0x02072024`**、`analplug` 互斥体前缀、`USOPrivate` 持久化伪装、`PrivacyScreenClass` 黑屏类名、双脆弱驱动 `PoisonX`（`0x22E010`/`0x22E008`）与 `GoFly64.sys`（`0x12227A`/`0x1221FA`）回退链。
2. **双阶段同源构建铁证（置信度：极高 / A1）**：在二阶黑 DLL（`Rainmeter.dll`）的 `.stub` 保护壳节提取出 RSDS 调试路径 **`D:\Build\analplug\x64\Release\StubEx.pdb`**（GUID `481ce378-18f2-4037-b4c4-9bbc9028088d`，Age `1`），与四阶核心载荷（`Server64.dll`）内的 **`analplug`** 互斥体前缀（`0x180067148`）及 **`analplugChatImgPopupImage`** 弹窗类名（`RVA 0x96690`）形成跨阶段强绑定；同时二阶与四阶 PE 均由 **MSVC Linker `14.52`** 链接且均主动剥离 Rich Header，证明二阶保护壳与四阶核心远控出自**同一中文开发团队的内部构建工程**，而非外采商业加壳器。
3. **跨宿主侧加载模板演化实证（置信度：高 / A1）**：解释了 `Rainmeter.dll` 导出表第 8 号函数名为 **`vkEnumerateInstanceVersion`** 的技术根源——该名称直接沿袭自 2026 年 10 月 `VulcanRAT207.A` 滥用 Intel 签名 `vulkaninfo-64.exe` 侧加载 `vulkan-1.dll` 的旧版模板；攻击者在 12 月批次中复用同一套 `rustdll.dll` 多宿主模板（兼容 `NvSmartMaxNotifyAppHWND`、通用 `A1–A5`/`run` 与 `Ordinal #8`），仅将白程序平滑替换为同样按 `Ordinal #8` 导入的 Rainmeter 官方 `SkinInstaller.exe`。
4. **C2 主机画像与低 OPSEC 运营特征（置信度：高 / A2）**：被动测绘证实唯一 C2 节点 **`43[.]134[.]215[.]206:2222`** 位于**腾讯云香港（`AS132203`，前缀 `43[.]134[.]192[.]0/19`，APNIC 登记实体 `ACEVILLEPTELTD-SG`）**，无 PTR 反向解析（`NXDOMAIN`），无公开 CT 证书记录。Shodan InternetDB 被动缓存揭示该主机直接向公网暴露 **`135`（MSRPC）、`445`（SMB，命中 `CVE-2020-0796` 特征）、`3389`（RDP，自签名证书）、`5985` / `47001`（WinRM）**，实证其为一台**面向公网开放 RDP 的 Windows Server 腾讯云香港 CVM**——高度契合银狐/VulcanRAT 原生 Windows GUI 主控端部署习惯；同时端口 `2222` 尚未进入 Shodan 快照，与样本 `1220` 批次（`2026-12-20 23:32 CST` 编译、`2026-12-21 11:05 CST` 热投）构成“24 小时短命热启、曝光即弃”的快打快撤基础设施闭环。

| 归因维度 | 核心结论 | 置信度 | 情报评级（Admiralty） | 关键支撑依据 |
|---|---|---|---|---|
| 恶意软件家族 | `VulcanRAT207`（2026-12 `ServerRs` Rust 迭代版） | **极高（95%+）** | **A1** | `0x02072024` 50B 协议头、`analplug`、`USOPrivate`、双 BYOVD IOCTL、17 个 `x*` 插件 |
| 威胁集群 / 生态 | 银狐（Silver Fox）生态 / `TA4922` 关联集群 | **高（85%–95%）** | **B2** | Morphisec（2026-10）与 Proofpoint `TA4922` 报告、`12.21裁员名单`社工特征、Telegram `tdata` 专偷 |
| 研发语言与地域画像 | 简体中文原生 Rust/C++ 开发团队，UTC+8 夜间出包、上午投放 | **高（85%–95%）** | **A2** | 70+ 条地道简体中文 TLS/WS/KCP 报错、`闲/忙` 状态、360/腾讯管家专杀、UTC+8 编译时序 |
| C2 基础设施属性 | 腾讯云香港单机 Windows Server CVM（`AS132203`），短周期裸 IP WS | **高（90%+）** | **A2** | APNIC RDAP + RIPEstat + Shodan InternetDB（`135/445/3389/5985/47001`）+ 4/4 配置槽一致 |
| 自然人 / 运营主体身份 | **暂无法直接归因（情报缺口）** | **不适用** | **—** | 公有云租户计费、实名与 RDP 登录源 IP 需云商（腾讯云）配合执法部门协查 |

---

## 第一部分：样本与攻击手法溯源（Sample, Code-Lineage & TTP Attribution）

### 1.1 精确家族血缘：与 `VulcanRAT207`（`TA4922`）的 10 维代码级铁证比对

前期逆向将核心载荷识别为内部名 `ServerRs`（`Server64.dll`）的 Rust 远控。本轮深度提取全部 727 处 AES-128-ECB 加密串调用点（成功还原 **721 处 / 99.17%**，去重得 **564 条唯一字符串**），并静态反汇编网络帧封装例程与内核驱动通信例程，确认其与 Morphisec 于 2026 年 10 月披露的 **`VulcanRAT207.A/.B`**（关联银狐 / `TA4922` 集群）在底层协议、项目代号、持久化、防杀驱动与模块体系上实现 10 维精确对齐（表 1）。

| 序号 | 比对维度 | 公开情报：`VulcanRAT207.A/.B`（Morphisec, 2026-10） | 本案样本：`Server64.dll` / `Rainmeter.dll`（2026-12-21） | 匹配性质 |
|---|---|---|---|---|
| 1 | **C2 协议魔数与帧头** | 50 字节（`0x32`）应用层头，偏移 `0x2E` 固定魔数 `0x02072024`（家族命名由来） | 实测 `0x18003fc7f` 精确构造 `0x32` 字节头，偏移 `0x2E` 写入 **`0x02072024`**（`.text` 共 10 处硬编码，收包于 `0x18006217e` 校验） | **字节级一致** |
| 2 | **内部代号与互斥体** | 单实例互斥体前缀 **`analplug<config suffix>`** | Stage 2 `.stub` RSDS 路径 **`D:\Build\analplug\x64\Release\StubEx.pdb`**；Stage 4 `0x180067148` 拼接 **`analplug`** + 配置后缀调 `CreateMutexA`；`.rdata` `0x96690` 含 **`analplugChatImgPopupImage`** | **跨阶段字节级一致** |
| 3 | **持久化伪装标识** | `Microsoft\Windows` 下注册 **`USOPrivate`** / **`USOPrivate Kit`**，目录 `C:\Program Files\Common Files` | 解密配置偏移 `0x670`/`0x6d4`/`0x738`/`0x864` 精确还原 **`USOPrivate Kit`** / **`USOPrivate`**、`C:\Program Files\Common Files`、登录任务 **`ServerRsLogon`** | **完全一致** |
| 4 | **核心工程标识符** | 含 `SERVER_RS_WS_PATH`、`ServerRsLogon`、`ServerRsChatWnd`、`CutActiveRs`、`PrivacyScreenClass` | AES 解密串原样还原全部 5 项标识符（`0x161d7`、`0x13387`、`0x07707`、`0x08337`、`0x1da17`），并新增 `SERVER_RS_ENDPOINT` / `SERVER_RS_NO_AUTO_PUSH` / `SERVER_RS_LOG` / `[server_rs] ` | **完全一致** |
| 5 | **BYOVD 驱动 1（PoisonX）** | 设备符号链接 `\\.\{F8284233-48F4-4680-ADDD-F8284233}`（WHQL 签名 `PoisonX.sys` / `g11.sys`），IOCTL **`0x22E010`** 杀 PPL/EDR、**`0x22E008`** 注册 C2 端口 | AES 串 `0x162a7` 精确还原相同 GUID 路径；`0x1800667b3` 传入 **`0x22E010`** 杀进程，`0x180067acb` 传入 **`0x22E008`** 注册端口 | **IOCTL 与符号链接双一致** |
| 6 | **BYOVD 驱动 2（GoFly）** | 设备符号链接 **`\\.\GoFly`**（`GoFly64.sys`，南京偲言睿网络科技有限公司签名），IOCTL **`0x12227A`** 杀安全软件进程 | AES 串 `0x16b97` 还原 `\\.\GoFly`；`0x180066844` 在 PoisonX 之后无缝降级调用 **`0x12227A`**（传 4 字节 PID），另在 `0x18002ba99` 循环调用 **`0x1221FA`** | **双驱动级联逻辑一致** |
| 7 | **WFP 断网会话命名** | WFP 会话 **`NetstatBlockSession`** 与 **`BlockAllTrafficSession`** | AES 串 `0x120d7`–`0x124e7`、`0x1ea57`–`0x20047` 完整还原 `BlockAllTrafficSession`、`NetstatBlockSession`、`BlockAllOutboundIPv4/6`、`BlockAddr_Out_Proc_` 等 | **完全一致** |
| 8 | **白加黑导出符号残留** | 滥用 `vulkaninfo-64.exe` 侧加载 `vulkan-1.dll`，以导出函数 **`vkEnumerateInstanceVersion`** 为恶意触发点 | `Rainmeter.dll`（`rustdll.dll`）导出表第 8 项赫然保留 **`vkEnumerateInstanceVersion`**（`RVA 0x14361`），借 `Ordinal #8` 兼容 Rainmeter `SkinInstaller.exe` | **模板继承铁证** |
| 9 | **多协议通信栈** | Raw TCP + HTTP/1.1 WebSocket（v13）+ UDP/KCP | 支持 `TCP`、`HTTP`、`WS`（RFC 6455 v13）、`WSS`（自研 CNG TLS 1.3 客户端/服务端状态机）与 `UDP/KCP` | **协议栈完全同源** |
| 10 | **高危远控与对抗能力** | SYSTEM 提权、黑屏遮罩（`PrivacyScreenClass`）、远控屏流、键录、进程隐藏 | 完整覆盖 17 个 `x*` 插件（`xscreen` H.264 硬编、`PrivacyScreenClass`、`xkeylog`、`xtginfo` Telegram 5 账号 `tdata` 打包与内存热补丁、COM/Appinfo RPC UAC 绕过、PPID 欺骗、`RtlSetProcessIsCritical` 蓝屏保护） | **能力高度同源并持续迭代** |

> **关键归因释义**：`0x02072024` 按小端序编码对应十六进制日期 **`2024-02-07`**（极可能为该跨协议远控框架初代立项或协议定版纪元），其高 16 位 `0x0207` 即为安全界命名 `VulcanRAT207` 的直接来源。`analplug` 既是开发机本地构建路径 `D:\Build\analplug\x64\Release\StubEx.pdb` 的工程目录名，也是 `Server64.dll` 的互斥体前缀与聊天图片弹窗类名 `analplugChatImgPopupImage`，彻底排除了“不同团伙拼凑第三方远控与外购免杀壳”的混淆假设，证明**加载器保护壳（`.stub`）与核心远控（`ServerRs`）系同一开发源直接维护**。

### 1.2 构建环境、编译器指纹与工业化流水线时序画像

为防止仅凭单一时间戳误判，本文对全部 6 个阶段的 PE 头、Rich Header、Debug Directory、导出表时间戳、RAR5 `HTIME` 与 ISO9660/UDF 卷描述符实施交叉取证（表 2）。

| 样本阶段 | 内部名 / 来源 | 编译 / 生成时间（UTC） | 换算北京时间（UTC+8） | Linker / 构建器 | Rich Header / Debug / 签名指纹 |
|---|---|---|---|---|---|
| **Stage 1** `20261221.exe` | 官方 `SkinInstaller.exe` | `2026-05-20 22:10:13` | `2026-05-21 06:10:13` | MSVC `14.44` | Rich 明文 MD5 `3130fcd531132ba80e6b0dd9fc7b2ced`（VS 2022 17.14）；RSDS GUID `241f5a94-9792-4362-94d3-9045b1e1bea2`；PDB `D:\a\rainmeter\...\SkinInstaller.pdb`；SignPath 有效签名 |
| **Stage 4** `Server64.dll` | 恶意核心 `ServerRs` | `2026-12-17 14:04:50` | **`2026-12-17 22:04:50`** | **MSVC `14.52`**（Rust） | **主动剥离 Rich Header**；保留 Debug Type 13（POGO，680 B）；磁盘态抹除 `MZ`/`PE` 魔数；`Imphash = e070d32733adc769d47136d139b1d5e2` |
| **Stage 2** `Rainmeter.dll` | 恶意加载器 `rustdll.dll` | `2026-12-20 15:32:46` | **`2026-12-20 23:32:46`** | **MSVC `14.52`**（Rust + C++ `.stub`） | **主动剥离 Rich Header**；导出表时间戳置 `0xFFFFFFFF`（`2106-02-07`）；`.stub` 残留 RSDS GUID **`481ce378-18f2-4037-b4c4-9bbc9028088d`**（`D:\Build\analplug\x64\Release\StubEx.pdb`）；`.rsrc` 嵌入官方 WinRAR 7.00（`sfxrar.pdb`）；`Imphash = d8a56ae164fdd785efc04449f0e32597` |
| **Stage 0b** `..._HR.img` | 混合光盘镜像 | `2026-12-21 03:05:17` | **`2026-12-21 11:05:17`** | `IMAPI2 (1.0)` | ISO9660 PVD 时区偏移 `0`（UTC 写入），卷标 `DVD_ROM`，三视图（ISO9660/Joliet/UDF）一致对黑件置 `0x01` 隐藏位 |
| **Stage 0a** `..._HR(1).rar` | 外层 RAR5 诱饵 | `2026-12-21 ~03:05` | **`2026-12-21 ~11:05`** | WinRAR 5.x+ | 标准 RAR5（`method=3`，含 `QO` 块），无 CVE-2023-38831 / CVE-2025-8088 利用迹象 |

上述时间链与编译特征揭示出高度清晰的**三层分工构建流水线与作息画像**：

1. **统一前沿编译器与反溯源卫生习惯**：Stage 2（`Rainmeter.dll`）与 Stage 4（`Server64.dll`）共享完全一致的 **MSVC Linker `14.52`**，且两者均刻意清空了 PE DOS Stub 与 NT 头之间的 **Rich Header**（阻断基于编译器构建号组合的自动聚类），但开发者在 `.stub` C++ 保护壳的 Release 编译配置中遗漏剥离 RSDS 调试块，直接泄露了 `D:\Build\analplug\x64\Release\StubEx.pdb` 与唯一 GUID `481ce378-18f2-4037-b4c4-9bbc9028088d`。
2. **三节点错峰工业化出包节奏（高度吻合 UTC+8 活动规律）**：
   - **T-4 日夜间（12 月 17 日 22:04 CST）**：编译相对稳定的核心远控主干 `Server64.dll`（封装好 C2 加密配置、`1220` 批次槽位与 17 个远控插件）。
   - **T-1 日深夜（12 月 20 日 23:32 CST）**：编译免杀侧加载壳体 `Rainmeter.dll`（对应配置中硬编码的批次标签 **`1220`**），注入 4.10 MB 正版签名 WinRAR 7.00 资源膨胀并套用 `.stub` 页保护壳。
   - **T 日工作日上午（12 月 21 日 11:05 CST）**：在 Windows 宿主机上通过微软原生 `IMAPI2` 接口将白程序重命名为当日日期 **`20261221.exe`**，与两个隐藏黑件打入 `.img` 光盘镜像并套壳 `12.21裁员名单及补偿方案_HR(1).rar` 立即投放——精准切中周一午休前企业员工查看微信/邮件的高频窗口。
3. **开发者语言文化与原生代码指纹**：
   - **地道简体中文工程日志**：在 `Server64.dll` 的自研传输层中发现 70 余条简体中文错误与状态描述，例如 `WS RSV 位非零`、`TLS 服务端握手飞行过大`、`TLS 证书 SPKI 编码失败`、`UDP/KCP 对端失联`、`旧 join listener 未退出`、`没有可用的上线地址`、`未知进程/模块`、`自动启动/手动启动/禁止启动/系统启动`、`排队中/已准备/运行中/已禁用`；并沿用中文远控生态（Gh0st / HoldingHands / ValleyRAT / Winos 4.0）标志性的主机活跃度双字标记 **`闲`** / **`忙`**（`0x16d37` / `0x16e07`）。
   - **极具辨识度的密码学实现癖好（Code Authorship Quirk）**：在 `0x18007ba8a` → `0x18007b717` 的 ChaCha20 封装中，调用方先构造 12 字节（`0x0c`）Nonce 缓冲，但底层函数 `0x18007b717` 实际按 **DJB 8 字节 Nonce 布局**初始化矩阵（`state[12]=1`，强制清零 `state[13]=0`，仅读取 `nonce[0..7]` 填入 `state[14..15]`，静默丢弃后 4 字节）；配置解密端则对每 64 字节密钥流额外施加周期 `00 FF FF` 位掩码（`RVA 0x96041`）。这类非标准实现怪癖极难偶然撞车，可作为追踪该作者后续变种的强代码基因。
   - **研发侧遗留调试后门与路径痕迹**：核心库保留 `SERVER_RS_ENDPOINT`、`SERVER_RS_WS_PATH`、`SERVER_RS_NO_AUTO_PUSH`、`SERVER_RS_LOG`（前缀 `[server_rs] `）四项本地联调环境变量，以及 `Inject Test`、`boom...`、`C:\Users\Public\Desktop\C2`、`\cp.cfg`、`\install.lock`、`\plugins\install.lock` 等开发测试遗留标识。

### 1.3 攻击手法演化谱系与 MITRE ATT&CK 映射

对比 2026 年 10 月披露的 `VulcanRAT207.A` 与本次 2026 年 12 月截获的 `ServerRs` 样本，可见该团伙在短短两个月内针对大中华区办公终端完成了**四项定向免杀与变现升级**（表 3）：

| 攻击链环节 | 2026-10 `VulcanRAT207.A`（WhatsApp / 国际及东亚批次） | 2026-12 本案 `ServerRs`（中文 HR 裁员热投批次） | 演进意图研判 |
|---|---|---|---|
| **入口容器与诱饵** | WhatsApp 投递 ZIP 压缩包 + 财务对账单诱饵（`Statement.exe`） | 针对中文职场岁末焦虑的 `12.21裁员名单及补偿方案_HR(1).rar` + 内嵌 **IMAPI2 混合镜像（`.img`）** 隐藏黑件 | 叠加 MotW 标记弱化（T1553.005）与虚拟光驱只读目录锁定，防止用户单拖 EXE 破坏侧加载上下文 |
| **白加黑宿主** | Intel 签名 `vulkaninfo-64.exe` → `vulkan-1.dll!vkEnumerateInstanceVersion` | SignPath 签名 Rainmeter `SkinInstaller.exe`（改名 `20261221.exe`）→ `Rainmeter.dll!Ordinal #8`（保留 `vkEnumerateInstanceVersion`） | 轮换未被高频规则盯防的小众开源合法白程序，同时保留多宿主导出模板以降低批量换白成本 |
| **静态免杀与壳体** | NRV2E 内存解压缩包装器 | **96.02% 整包正版 WinRAR 7.00 资源膨胀** + `.stub` 自定义页保护壳 + 5 字节算术跳转 VM + **12-bit 查表 Huffman 无头（去 MZ/PE）反射加载** | 兼顾绕过网关大文件阈值、污染静态统计特征、破坏反汇编交叉引用与规避内存 `MZ/PE` 魔数扫描 |
| **持久化与窃密定向** | PoolParty（Variant 7）注入计划任务宿主取 `SYSTEM` + `USOPrivate` | 保留 `USOPrivate` / `Common Files` 三件套重放与双 BYOVD（`PoisonX` + `GoFly`）；强化 **360/腾讯电脑管家专杀**（`kill360`/`killqqpc`）、**WMI 关闭 Defender**、**`x264`/NVENC/AMF/QSV 低延迟硬编屏控 + `PrivacyScreenClass` 锁键鼠黑屏**、**`xtginfo` 窃取 5 账号 Telegram `tdata` 并内存热补丁 `ProxyIcon::paintEvent`** | 深度贴合国内办公安全软件生态（360/腾讯/火绒对抗）与灰产经济变现目标（网银/数字货币暗箱转账 + Telegram 账号劫持二次裂变） |

#### 全链 MITRE ATT&CK 战术技术映射表

| ATT&CK 战术阶段 | 技术编号与名称 | 本案实证落地手法（含关键偏移/标识） |
|---|---|---|
| **Initial Access** | `T1566.001` Spearphishing Attachment | 职场敏感主题诱饵 `12.21裁员名单及补偿方案_HR(1).rar`，依赖社工点击，无零日漏洞 |
| **Execution** | `T1204.002` Malicious File | 挂载 `.img` 后仅可见单个当日命名程序 `20261221.exe`，诱导双击执行 |
| **Persistence** | `T1543.003` Windows Service；`T1053.005` Scheduled Task | 复制白加黑三件套至 `C:\Program Files\Common Files`，还原白文件名 `SkinInstaller.exe`，注册 `USOPrivate` / `USOPrivate Kit` 服务与 `ServerRsLogon` 计划任务 |
| **Privilege Escalation** | `T1548.002` Bypass UAC；`T1134.001/.004` Token Impersonation & PPID Spoofing | PEB 伪装 `explorer.exe` + COM 提权 Moniker（`IFileOperation` `{3AD05575-...}`、`ICMLuaUtil`/`bdeunlock.exe` `{BDB57FF2-...}`）+ Appinfo ALPC RPC（`201ef99a-7fa0-444c-9399-19ba84f12a1a`）+ `SeDebugPrivilege`/`SeTcbPrivilege` 窃取 `winlogon.exe`/`services.exe` 令牌 |
| **Defense Evasion** | `T1553.005` MotW Bypass；`T1574.002` DLL Side-Loading；`T1027.001/.002/.009` Binary Padding/Packing；`T1620` Reflective Code Loading；`T1562.001/.004` Impair Defenses (BYOVD/WMI/WFP)；`T1070.001` Clear Windows Event Logs | RAR5+ISO/UDF 隐藏属性；96.02% WinRAR 资源膨胀；`.stub` 页属性还原；5B 算术 VM；无 `MZ/PE` 头 Huffman 反射加载；双 BYOVD（`PoisonX` `0x22E010` + `GoFly` `0x12227A`）强杀 360/QQPC/Bitdefender；WMI 修改 `MSFT_MpPreference` 关闭 Defender；`fwpuclnt.dll` 下发 `BlockAllTrafficSession`/`NetstatBlockSession`；`RtlSetProcessIsCritical` 蓝屏防杀；`wevtapi.dll` 清理 4 大事件日志；14 款逆向分析进程黑名单 |
| **Credential Access** | `T1056.001` Keylogging；`T1528`/`T1552` Session Theft | `xkeylog` 键录与 `CutActiveRs` 剪贴板监控（缓存 `C:\Windows\PLA\temp`）；`xtginfo` 调用 `rar.exe -m5` 打包窃取 Telegram 5 账号 `tdata` 会话并热补丁 `ProxyIcon::paintEvent` |
| **Discovery** | `T1082` System Info；`T1057` Process；`T1049` Network Connections；`T1012` Registry；`T1518.001` Security Software | 枚举 CPU/GPU/OS 版本（兼容至 Windows Server 2025）、已装软件、服务、计划任务、端口连接（`xnetstat`/`xprocess`/`xsoft`/`xservice`/`xtask`）与安全软件进程 |
| **Collection** | `T1113` Screen Capture；`T1125` Video Capture；`T1115` Clipboard Data；`T1560.001` Archive via Utility | `xscreen` DXGI/D3D11 + NVENC/AMF/QSV/x264 硬编 H.264 推流 + `PrivacyScreenClass` 全屏黑屏与 `BlockInput`；`xvideo` DirectShow 摄像头偷拍；`rar.exe` 压缩窃密 |
| **Command and Control** | `T1071.001` Web Protocols（WS/HTTP）；`T1573.001/.002` Encrypted Channel；`T1090` Proxy | `43[.]134[.]215[.]206:2222` 裸 IP WebSocket（RFC 6455）+ 50 字节 ChaCha20 加密头（魔数 `0x02072024`）；内建 CNG TLS 1.3、`UDP/KCP`、`xproxy`/`xjoin` 代理与中继监听；`8[.]8[.]8[.]8:80` 连通探测 |
| **Persistence / Impact** | `T1136.001` Create Local Account；`T1490` VSS Access | 导入 `NetUserAdd` / `NetLocalGroupAddMembers` 具备创建隐藏 `Administrators` 后门账户能力；导入 `VSSAPI.DLL` 支持卷影拷贝访问 |

### 1.4 全链样本多维指纹簇（跨样本关联与情报库狩猎基准）

| 阶段与实体 | 体积 (B) | MD5 | SHA-256 | 关键辅助关联指纹（Imphash / 节哈希 / GUID） |
|---|---:|---|---|---|
| **Stage 0a** RAR5 归档 | 4,380,980 | `ba60cfbf703f96f2273115df7be03d0a` | `b2ce20d981cb250320522e3814cc097b2ae48bc16604b00bae96db6d43f28905` | SHA-1 `cf48f19b52c77e1a978bffbc49d2f98fd2b49609` |
| **Stage 0b** 混合 `.img` | 6,488,064 | `112860b54e609dee839f25c186e8fa57` | `ac1a38b638c088be818f2c2c0aa5ba6ffb3fcd5fbb96b36a981837ecc86ba913` | `CRC32 = 0x33d4ad1e`；IMAPI2 `DVD_ROM` |
| **Stage 1** `20261221.exe`（白） | 476,464 | `d43925daee633bf9494286a7aeacac12` | `2f05f62e970cc03a5efb97baa7fe235724c741a1a2b692f5e0a3c09e206a82ad` | Imphash `d1c635d2dd9d0f09293048819fd6e737`（官方白件，勿误报） |
| **Stage 2** `Rainmeter.dll`（黑） | 4,276,736 | `9a3ded901a79d2b3f17e153c009325fb` | `69d8b21056a01fc932359b0c0a92d20358d401d942730dfbbad915ced8da7ca9` | **Imphash** `d8a56ae164fdd785efc04449f0e32597`；**`.text` SHA-256** `f65374283d76fcf971214bfe228a39580c434ee93692d709593df945fe5c7124`；**`.stub` SHA-256** `cd563d136dd28251dc6e14850aa6ffb5d5872d0a7151c80ea705f5f397a6a758`；**RSDS GUID** `481ce378-18f2-4037-b4c4-9bbc9028088d` |
| **Stage 3** `Rainmeter.bin`（壳） | 542,948 | `4c7a6d826a4d09ce8546d88dc48288d6` | `ed84b07297741594c6e4d6cad36e9fbb36a2ad440902a5fec803b33b9ef838d8` | **前 3,392 B 反射 Shellcode SHA-256** `05e2ddb9a4cd2b9619051c89f9e95c7aa7b9c3c7c9a14ee2bdbaea0d2834a414`（高复用跨批次关联锚点） |
| **Stage 4** `Server64.dll`（核） | 672,256 | `adea0decc8b81fb659e14b5bd4f77c95` | `9af2010ccf6d4f10fbf40ac242972af36710db8a01cbd7469836efcd5d82ffec` | **Imphash** `e070d32733adc769d47136d139b1d5e2`；**`.text` SHA-256** `6eb35af6a0a3456ed86a8a4705d8dc9641a71b7b4130839bf7c7ef3941a2f9e9`；**`.rdata` SHA-256** `23195c8eec3e59ce1959224f0026fd85f35648610c10c63a6b1b0c39471eb12d` |

> **关键跨批次狩猎提示**：攻击者每轮投放仅更换诱饵与 2,708 B `.data` 节配置或重新膨胀 `.rsrc` 节，但 **Stage 2 `.stub` 节（`cd563d13...`）**、**Stage 3 前 3,392 B 反射 Shellcode（`05e2ddb9...`）** 以及 **Stage 4 `.text` 代码节（`6eb35af6...`）与 Imphash（`e070d327...`）** 在同周期内高度稳定，最适合在 VirusTotal / ThreatBook / 内部沙箱库中执行跨批次关联拓线。

---

## 第二部分：网络基础设施溯源（Network Infrastructure Attribution）

### 2.1 目标 C2 权威注册、BGP 路由与被动测绘档案

全面检查 `Server64.dll` 全部 2,708 字节解密配置及 564 条解密字符串后确认：本样本**未配置任何域名、DGA 算法、第三方云存储死信箱（OSS/COS/GitHub/Pastebin）或备用回连节点**；全部 4 个主备配置槽（偏移 `0x000`/`0x10c`/`0x218`/`0x324`）均指向同一裸 IPv4 与端口 **`43[.]134[.]215[.]206:2222`**（协议 `WS`，重连间隔 `300,000 ms`），仅额外存在用于本地外网出口网卡探测的 `8[.]8[.]8[.]8:80`。表 4 汇总了通过纯被动权威数据源获取的完整网络基础设施档案。

| 基础设施属性 | 实测核验取值（2026-12-21 UTC+8 被动核查） | 数据来源 |
|---|---|---|
| **C2 IP 与端口** | `43[.]134[.]215[.]206` · TCP `2222`（应用协议：`WS` / 50B 自定义帧） | `Server64.dll` 配置解密 |
| **归属自治系统（ASN）** | **`AS132203`**（`TENCENT-NET-AP-CN` — Tencent Building, Kejizhongyi Avenue） | RIPEstat / APNIC / ipinfo |
| **BGP 宣告前缀** | **`43[.]134[.]192[.]0/19`**（范围 `43[.]134[.]192[.]0 – 43[.]134[.]223[.]255`，共 8,192 个 IP） | APNIC RDAP / RIPEstat |
| **APNIC 登记主体** | **`ACEVILLEPTELTD-SG`**（腾讯云海外主体 Aceville Pte. Ltd.，16 Collyer Quay, Singapore），国家代码 **`HK`**，注册日期 `2022-02-08T01:49:25Z` | APNIC RDAP |
| **地理定位** | **中国香港（Hong Kong, HK）**（MaxMind 100% 置信，`22.2842, 114.1759`；ipinfo `22.2783, 114.1747`） | MaxMind GeoLite / ipinfo |
| **BGP 路由状态与 RPKI** | 首次公告 `2021-10-22`，当前 RIPE RIS 全球可见度 **`324/324`（100%）**；IRR 登记于 `APNIC`/`NTTCOM`/`RADB`；RPKI ROA 状态 `unknown`（未签发 ROA） | RIPEstat Routing / RPKI |
| **反向 DNS（PTR）** | **`NXDOMAIN`**（`206[.]215[.]134[.]43.in-addr.arpa` 无任何记录） | 系统 DNS / RIPEstat |
| **证书透明度（CT Logs）** | **`404 Not Found`**（无任何关联公开 CA 签发 TLS 证书） | `crt.sh` |
| **被动开放端口与服务指纹** | **`135`（MSRPC）、`445`（SMB）、`3389`（RDP）、`5985`（WinRM HTTP）、`47001`（WinRM/HTTPAPI）**；标签 **`self-signed`**；启发式漏洞标记 **`CVE-2020-0796`** | **Shodan InternetDB**（被动缓存） |
| **权威滥用处置联系人** | `IRT-ACEVILLEPTELTD-SG`：**`abuse[@]tencent[.]com`**（首选）、**`qcloud_net_duty[@]tencent[.]com`** | APNIC RDAP / RIPEstat |

### 2.2 C2 主机部署模式与攻击者 OPSEC 深度研判

结合 Shodan InternetDB 被动缓存、邻近 `/24` 采样与样本编译时间线，可对攻击者的基础设施运营模式作出四点高置信度研判：

1. **实证公网暴露 RDP 的 Windows Server 云主机，精准契合银狐/VulcanRAT 主控端架构**：
   - Shodan InternetDB 缓存明确记录 `43[.]134[.]215[.]206` 开放 **`135, 445, 3389, 5985, 47001`** 五个典型 Windows Server 默认管理端口（附自签名 RDP 证书与 SMB `CVE-2020-0796` 特征）。
   - 与传统 Linux 命令行 C2（如 Cobalt Strike / Sliver / Havoc）截然不同，银狐 / ValleyRAT / Winos 4.0 / VulcanRAT 生态的主控端面板长期采用 **Windows 原生桌面 GUI 程序**（便于操作手实时查看受害者桌面推流、操控 `PrivacyScreenClass` 黑屏、同步窃取 Telegram `tdata` 并人工翻查网银/聊天气泡）。因此，操作手习惯直接租用腾讯云香港 Windows Server CVM，通过公网 `3389` RDP 登录运维，甚至未对安全组收敛 `135/445/5985`，体现出**“重免杀开发、轻 C2 基础设施隐蔽加固”的典型商业化中文灰产低 OPSEC 特征**。
2. **端口 `2222` 缺失于 Shodan 缓存的时间差印证“当日现启、短周期热投”机制**：
   - 本样本主控配置批次标签为 `1220`，加载器编译于 `2026-12-20 23:32 CST`，外层诱饵打包于 `2026-12-21 11:05 CST`。Shodan InternetDB 虽已记录该主机的常规 Windows 端口，但尚未抓取到非标端口 `2222`，合理解释在于：其一，攻击者在 24 小时内新启或切换了 `2222` 端口的 `ServerRs` 监听服务，尚未落入 Shodan 全网扫描周期；其二，该非标端口不在 Shodan 高频默认探测端口集内，且服务仅响应合规 RFC 6455 WebSocket 升级与 `0x02072024` 魔数报文。
3. **单机散租公有云，而非防弹主机包段**：
   - 对同 `/24` 邻近地址段（`43[.]134[.]215[.]200 – 43[.]134[.]215[.]212`）执行纯被动 Shodan InternetDB 采样发现：除目标主机外（邻近 12 IP 中），10 个 IP 无公开端口缓存（`404`），`.202` 为普通代理节点（`22/3128`），`.212` 为普通 Linux Web 节点（`22/80/443/9090`）。这证实 `43[.]134[.]215[.]0/24` 属于腾讯云香港面向公众开放的常规弹性公网 IP 池，攻击者系通过黑产代购/实名接码账号按需散租单台 CVM，无包段独占特征。
4. **“香港区位 + 无域名裸 IP + 全主备同槽”背后的风控权衡**：
   - **选址香港**：兼顾内地与东亚受害者极低 RTT 延迟（支撑 `xscreen` H.264 实时控屏）、无需中国大陆 ICP 备案，且腾讯云香港出口 IP 位于企业默认允许访问的常规云厂商白名单段，较东欧/防弹主机 ASN 更不易被边界防火墙按信誉直接拦截。
   - **裸 IP 无备用槽**：4 个主备槽全填同一 IP、不绑定域名，说明该批次 C2 属于**一次性消耗品（Burn-after-use）**——在 12.21 社工钓鱼黄金窗口期内快速完成首批主机收割、持久化接管与高价值目标筛选，随后即可通过远控命令动态迁移高价值肉鸡至二线长期隐蔽 C2，原一线入口 IP 一旦曝光直接废弃。

### 2.3 跨批次基础设施演进对比（2026-10 vs 2026-12）

为验证基础设施侧的连续性，本文同步对 Morphisec 于 2026 年 10 月披露的同家族 `VulcanRAT207.A` 历史 C2 **`61[.]18[.]208[.]27:8888`** 开展纯被动档案比对（表 5）：

| 对比维度 | 历史批次：`VulcanRAT207.A`（2026-10） | 本案批次：`ServerRs`（2026-12） | 基础设施同源性与演化规律 |
|---|---|---|---|
| **C2 端点** | `61[.]18[.]208[.]27:8888` | `43[.]134[.]215[.]206:2222` | 均采用**裸 IPv4 + 四位叠号非标端口**（`8888` → `2222`） |
| **地理与时区** | **中国香港（HK，`Asia/Hong_Kong`）** | **中国香港（HK，`Asia/Hong_Kong`）** | **100% 锁定香港节点**，服务东亚/大中华低延迟交互控屏 |
| **ASN 与托管商** | `AS22160`（INIsmart Technology Ltd.，IPXO 租用 `/24` `61[.]18[.]208[.]0/24`，残余 PTR `cm61-18-208-27.hkcable.com.hk`） | `AS132203`（腾讯云香港 `ACEVILLEPTELTD-SG`，`43[.]134[.]192[.]0/19`，无 PTR） | 具备**跨云商/跨机房敏捷切换能力**（小型 IPXO 租借商 → 一线大厂腾讯云香港），规避单 ASN 封禁 |
| **当前存活态（被动）** | Shodan IDB 返回 `404`（披露 2 个月后已下线/回收） | Shodan IDB 在线（暴露 Windows `135/445/3389/5985/47001`） | 印证短命热投基础设施“**曝光即废弃**”策略 |
| **传输与应用帧协议** | Raw TCP → HTTP/1.1 WebSocket（v13）→ 50B 帧头（`0x02072024`） | Raw TCP → HTTP/1.1 WebSocket（v13）→ **完全相同的 50B 帧头（`0x02072024`）**（另备 CNG TLS 1.3 / UDP-KCP） | **协议层完全延续**，为跨 IP / 跨 ASN 聚类关联提供决定性稳定指纹 |

### 2.4 线级通信协议密码学剖析与基础设施测绘拓线方法

基于对 `Server64.dll` 帧编码函数（`0x18003fc7f`）、帧解码函数（`0x18003fb78`）及加密包装函数（`0x18007ba8a` → `0x18007b717`）的逐指令逆向，本文首次完整还原 `VulcanRAT207` / `ServerRs` 的**线级双层网络指纹**：

#### 1. 外层极简 WebSocket 握手指纹（HTTP/1.1 Upgrade）
由解密串 `0x08f67`–`0x092a7` 还原，当未设置环境变量 `SERVER_RS_WS_PATH` 时，样本发出的握手请求严格固定为如下 4 个头字段，**缺失常规浏览器/标准库自带的 `User-Agent`、`Origin`、`Accept-Encoding` 及 `Pragma` 头**：

```http
GET / HTTP/1.1\r\n
Host: 43[.]134[.]215[.]206:2222\r\n
Upgrade: websocket\r\n
Connection: Upgrade\r\n
Sec-WebSocket-Key: <24-char Base64>\r\n
Sec-WebSocket-Version: 13\r\n
\r\n
```

#### 2. 内层 50 字节（`0x32`）应用协议头结构与“无密钥确定性解密”发现
WebSocket 升级完成后，每条应用层消息均以固定 50 字节头起头，其字节布局如下：

| 字节偏移 | 长度 | 字段含义 | 加密状态与校验约束 |
|---|---:|---|---|
| `0x00 .. 0x03` | 4 B | `key_len`（小端 `uint32`） | 明文；当 `key_len == 0` 时后 32 字节不加密；当 `key_len > 0` 时取 `min(key_len, 14)` |
| `0x04 .. 0x11` | 14 B | `key_buf`（逐包临时密钥） | **明文随包携带** |
| `0x12 .. 0x19` | 8 B | `session_or_token`（`uint64`） | 经 DJB ChaCha20 加密（共 32 B 密文区起址） |
| `0x1A .. 0x2D` | 20 B | `field_0c` / `cmd_id` / `payload_len` / `flags` / `seq`（5 × `uint32`） | 经 DJB ChaCha20 加密 |
| **`0x2E .. 0x31`** | **4 B** | **框架魔数 `0x02072024`（小端 `24 20 07 02`）** | **解密后恒等于 `0x02072024`**（`0x18006217e` 强校验） |

> **关键蓝队溯源突破**：由于每包临时密钥 `key_buf` 明文封装在帧头前 18 字节，且密文段 `[0x12..0x31]` 固定使用 `DJB-ChaCha20(key = key_buf[:min(key_len,14)].ljust(32, 0x00), nonce8 = key[:8], counter64 = 1)` 加密，**网络侧安全设备或事后 PCAP 取证无需掌握任何共享主密钥，即可对任意可疑 WebSocket/TCP 载荷前 50 字节执行零误差解密并校验末尾 4 字节是否等于 `0x02072024`（随机碰撞率仅 $2^{-32} \approx 2.3 \times 10^{-10}$）**！配套离线验证脚本已随本报告交付于 `verify_vulcanrat207_wire_header.py`。

#### 3. 空间测绘与威胁情报平台关联拓线语句（Passive Pivoting Playbook）

分析师可在合规威胁情报与网络空间测绘平台执行以下**纯被动关联查询**，挖掘同团伙仍在服役的兄弟 C2 与同批次变种样本：

- **Shodan / Censys（同网段 Windows C2 主机画像聚类）**：
  - Shodan：`asn:AS132203 country:HK port:3389 port:445 port:5985`（进一步结合 `port:2222` 或 `port:8888` 缩圈）
  - Censys：`autonomous_system.asn=132203 and location.country_code="HK" and services.port=3389 and services.port=445 and services.port=5985`
- **FOFA（香港云主机 RDP + WebSocket 101 非标端口聚类）**：
  - `asn="132203" && country="HK" && (port="2222" || port="8888") && protocol="websocket"`
  - `region="HK" && port="3389" && body="Sec-WebSocket-Accept"`
- **VirusTotal / ThreatBook（样本基因跨批次聚类）**：
  - 检索同源 `.stub` PDB 与 GUID：`metadata:"StubEx.pdb" OR metadata:"481ce378-18f2-4037-b4c4-9bbc9028088d"`
  - 检索同源核心远控 Imphash：`imphash:e070d32733adc769d47136d139b1d5e2 OR imphash:d8a56ae164fdd785efc04449f0e32597`
  - 检索同源反射壳与代码节哈希：`section_sha256:6eb35af6a0a3456ed86a8a4705d8dc9641a71b7b4130839bf7c7ef3941a2f9e9 OR section_sha256:cd563d136dd28251dc6e14850aa6ffb5d5872d0a7151c80ea705f5f397a6a758`

### 2.5 云厂商滥用举报与跨机构阻断情报包

基于 APNIC RDAP 与 RIPEstat 权威登记结果，受害单位或应急响应团队可直接向腾讯云安全应急通道提交下线与保全申请：

- **权威受理邮箱**：`abuse[@]tencent[.]com`（主送）、`qcloud_net_duty[@]tencent[.]com`（抄送，APNIC 登记维护实体 `IRT-ACEVILLEPTELTD-SG`）
- **核心举证要素**：
  1. 滥用资产：`43[.]134[.]215[.]206`（归属 `AS132203` / `43[.]134[.]192[.]0/19`，香港区 CVM），恶意监听端口 `TCP/2222`（WebSocket 远控主控端）。
  2. 恶意证据：当日热投木马外层 SHA-256 `b2ce20d981cb250320522e3814cc097b2ae48bc16604b00bae96db6d43f28905`，核心载荷 `Server64.dll`（`VulcanRAT207` / `ServerRs`）SHA-256 `9af2010ccf6d4f10fbf40ac242972af36710db8a01cbd7469836efcd5d82ffec`，解密上线配置 4 个槽位均直指该 IP:2222。
  3. 执法保全建议：建议云厂商在关停实例前，依法固定 `2026-12-17` 至 `2026-12-21` 期间该 CVM 的**账号注册与支付流水、安全组变更日志、RDP（3389）登录源 IP 记录及出入口 NetFlow 日志**，以备网安执法部门溯源落地。

---

## 第三部分：钻石模型综合归因、置信度评估与情报缺口

### 3.1 钻石模型（Diamond Model of Intrusion Analysis）全景映射

```mermaid
flowchart TB
    A["对手 Adversary<br/>银狐 Silver Fox 生态 / TA4922 关联集群<br/>简体中文原生研发团队（UTC+8 夜间出包、上午热投）<br/>经济犯罪与凭证窃取驱动"]
    C["能力 Capability<br/>VulcanRAT207（2026-12 ServerRs Rust 版）<br/>IMAPI2 混合镜像 + Rainmeter 白加黑 + 96% WinRAR 膨胀<br/>analplug .stub 壳 + 无头 Huffman 反射 + 0x02072024 协议<br/>双 BYOVD（PoisonX + GoFly）+ H.264 黑屏 + Telegram 窃密"]
    I["基础设施 Infrastructure<br/>43[.]134[.]215[.]206:2222（裸 IP WebSocket）<br/>腾讯云香港 AS132203（43[.]134[.]192[.]0/19 / ACEVILLEPTELTD-SG）<br/>公网暴露 135/445/3389/5985/47001 的 Windows Server CVM<br/>演化脉络：2026-10 香港 IPXO 61[.]18[.]208[.]27:8888 → 2026-12 腾讯云 HK"]
    V["受害者 Victim<br/>中国大陆/中文办公环境企业员工、HR 与财务人员<br/>岁末裁员补偿社工诱饵精准触达<br/>核心资产目标：网银/加密资产、Telegram 活跃会话、内网跳板"]

    A --- C
    A --- I
    C --- V
    I --- V
    C -. "同源构建：analplug PDB + 0x02072024 协议" .-> I
    A -. "社会政治/时间节点：2026 年底职场裁员窗口" .-> V
```

### 3.2 证据分级与归因克制声明（情报缺口与下一步协查路径）

严格遵循专业 CTI 归因审慎原则，本报告明确划定**已证实结论**与**待补齐缺口**的边界：

1. **已完全实证（可直接用于检测拦截与司法取证）**：
   - 样本精确归属 **`VulcanRAT207`（`ServerRs`）** 家族，且 Stage 2 `.stub` 保护壳与 Stage 4 核心载荷同源构建（`analplug` + Linker `14.52`）。
   - 样本高度关联 **银狐（Silver Fox） / `TA4922`** 威胁生态（10 维代码与 TTP 重合 + 岁末中文职场社工诱饵）。
   - C2 `43[.]134[.]215[.]206:2222` 确认为托管于**腾讯云香港 `AS132203`、暴露 Windows Server 管理端口（含 3389 RDP）的短周期热投 CVM**。
2. **当前情报缺口（不得越界臆测）**：
   - **投递上游源头缺失**：目前仅有终端侧截获的 `.rar` 文件，尚缺少原始邮件头（`Received` 链 / SPF / DKIM）或企业 IM 群发账号日志，无法判定首跳投递是由攻击者自持黑号发送，还是由已失陷的同事/供应商终端二次转发。
   - **二线长期 C2 尚未暴露**：鉴于一线 C2 采用单 IP 裸奔模式，攻击者极可能在筛选高价值肉鸡后通过 `xfile` / `Downloader` 下发二线持久化载荷或切换隐蔽域名 C2，需结合真实沙箱/失陷主机出口流量或同批次新样本持续追踪。
   - **自然人归因留待执法协查**：云主机购买主体、支付渠道、3389 登录源 IP 与 Telegram 窃密接收端无法通过合规被动 OSINT 获取，必须经由受害单位报案后，依托腾讯云 `IRT-ACEVILLEPTELTD-SG` 依法调证闭合。

---

## 附录：配套可落地交付清单

本次溯源工作同步在 `attribution/` 目录下沉淀了以下可直接部署的机读证据与检测规则：
- **增强型溯源 YARA 规则**：`vulcanrat207_attribution_rules.yar`（覆盖 Stage 2 `StubEx.pdb` GUID 与 `vkEnumerateInstanceVersion`、Stage 3 Huffman/ROR-13 反射壳、Stage 4 `0x02072024` 魔数 + `analplug` + `PoisonX`/`GoFly` 双 IOCTL + 周期掩码）。
- **Suricata NIDS 与空间测绘规则**：`vulcanrat207_network_detection.rules`（覆盖目标 C2 阻断、极简无 `User-Agent` WebSocket 握手告警及 FOFA/Censys/Shodan/VT 被动狩猎查询）。
- **50 字节线级协议头离线验证器**：`verify_vulcanrat207_wire_header.py`（零依赖 Python 复现 `0x18007b717` DJB ChaCha20 帧头解密与 `0x02072024` 魔数校验）。
- **结构化溯源证据包**：`attribution_evidence_bundle.json`（汇总样本二进制取证与被动网络 OSINT 全部核验字段）。

### 参考公开威胁情报与权威数据源
1. Morphisec Threat Labs, *From WhatsApp to SYSTEM: Inside the VulcanRAT207.A Intrusion Chain* & *VulcanRAT207.B Analysis* (2026-10).
2. Proofpoint Threat Research, *TA4922 / Silver Fox Global Expansion & ValleyRAT Ecosystem Tracking* (2026).
3. LOLDrivers / LOLDex Registry, *GoFly64.sys (Nanjing Siyanrui Network Technology, IOCTL 0x12227A)* & *PoisonX.sys / g11.sys (IOCTL 0x22E010 / 0x22E008)*.
4. LAC / Xcitium / Morphisec, *BYOVD Analysis of Signed Driver `\\.\{F8284233-48F4-4680-ADDD-F8284233}` (PoisonX)*.
5. APNIC RDAP (`43[.]134[.]192[.]0/19`, `61[.]18[.]208[.]0/24`), RIPEstat (`AS132203`, `AS22160`), MaxMind GeoLite2, Shodan InternetDB Passive Cache (queried 2026-12-21).
