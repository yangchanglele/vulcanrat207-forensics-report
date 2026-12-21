# 银狐系 VulcanRAT207（ServerRs）深度逆向与溯源分析报告

> 全程纯内存静态逆向 + 纯被动网络基础设施测绘（零样本执行、零恶意载荷落盘、零主动探测目标主机）

<p align="center">
  <img src="assets/cover_preview.png" alt="银狐系 VulcanRAT207 深度逆向与溯源分析报告封面" width="460" />
</p>

## 报告概览与下载

- **完整 22 页出版级超清 PDF**：[`final_report/银狐系VulcanRAT207深度逆向与溯源分析报告_22页超清终版.pdf`](final_report/%E9%93%B6%E7%8B%90%E7%B3%BBVulcanRAT207%E6%B7%B1%E5%BA%A6%E9%80%86%E5%90%91%E4%B8%8E%E6%BA%AF%E6%BA%90%E5%88%86%E6%9E%90%E6%8A%A5%E5%91%8A_22%E9%A1%B5%E8%B6%85%E6%B8%85%E7%BB%88%E7%89%88.pdf)（SHA-256: `d375dbb205e4ae01a83aa1d00b594371550aa4cc86df7f98cb30df6cd0a15bf2`）
- **报告规模**：7 章 22 节、15 张全矢量/定量出版级插图、12 张三线实证表、5 组密码学与信息熵数学模型、4 项命题证明、2 项 IEEE `Algorithm` 伪代码与 3 段可复现分析代码。
- **研究对象**：以岁末职场裁员补偿为诱饵的定向投递样本 `12.21裁员名单及补偿方案_HR(1).rar`（打包时间 `2026-12-21 11:05:17 +08:00`），静态全链解包还原出无 `MZ/PE` 头的 Rust x64 远控核心 `Server64.dll`（`ServerRs`，`672,256 B`）。

---

## 核心技术发现

| 分析维度 | 实证核验结论 |
|---|---|
| **四阶段投递与隐蔽链** | `RAR5` → `IMAPI2` 混合光盘镜像（ISO9660/Joliet/UDF 三视图一致隐藏黑件 `0x01`）→ SignPath 合法签名 `SkinInstaller.exe` 侧加载 `Rainmeter.dll`（`96.02%` 整包正版 WinRAR 资源膨胀 + `.stub` 13 区块页保护壳 + `5 B` 算术跳转 VM）→ `Rainmeter.bin` 无导入表 ROR-13 + 12-bit 查表 Huffman 无头反射映射 → `Server64.dll` |
| **双层密码学还原** | ① 批量还原全库 `721/727`（`99.17%`）处编译期独立密钥 AES-128-ECB 加密串，去重得 `564` 条唯一字符串；② 还原 `.data` 节 `2,708 B` 周期位掩码（`00 FF FF`）DJB ChaCha20 上线配置（4 槽位一致指向 `43[.]134[.]215[.]206:2222`，协议 `WS`，批次 `1220`，服务伪装 `USOPrivate` / `USOPrivate Kit`） |
| **家族血缘归属（A1）** | 与 2026-10 公开基线 `VulcanRAT207.A/.B`（关联 Silver Fox / `TA4922`）呈 **10 维字节/符号级 1-to-1 重合**：50 B 帧头魔数 `0x02072024`（`.text` 10 处硬编码）、跨阶段 `analplug` 工程代号与 `StubEx.pdb` GUID `481ce378-18f2-4037-b4c4-9bbc9028088d`、双 BYOVD IOCTL（`PoisonX` `0x22E010`/`0x22E008` 与 `GoFly64.sys` `0x12227A`/`0x1221FA`）、`vkEnumerateInstanceVersion` 多宿主残余导出及 17 个 `x*` 高危插件 |
| **被动基础设施档案（A2）** | `43[.]134[.]215[.]206` 归属腾讯云香港 `AS132203`（`43[.]134[.]192[.]0/19`，APNIC `ACEVILLEPTELTD-SG`，RIPE RIS `324/324`，PTR `NXDOMAIN`，CT `0` 条）；Shodan 被动暴露 `135/445/3389/5985/47001` 实证公网 RDP Windows Server GUI 主控；同 `/24` `.200–.212` 13 IP 被动采样（除目标 `.206` 外 10 项 `404` + `.202` 代理 + `.212` Web）证实单机散租、24 h 现启热投、曝光即弃 |
| **线级无主密钥验真突破** | 协议帧头 `[0x00..0x11]` 明文随包携带 14 B 逐包密钥，任意被动探针或离线 PCAP 分析器可按 DJB ChaCha20（`state[12]=1, state[13]=0, nonce8=key32[:8]`）零误差解密 `[0x12..0x31]` 并校验 `0x02072024`（单帧随机误报率严格上界 $2^{-32} \approx 2.33 \times 10^{-10}$） |

---

## 核心插图预览

<p align="center">
  <img src="assets/fig01_architecture.png" alt="图 1 四层架构图" width="88%" />
</p>
<p align="center">
  <img src="assets/fig12_timeline.png" alt="图 12 构建时序图" width="88%" />
</p>
<p align="center">
  <img src="assets/fig15_diamond.png" alt="图 15 钻石归因图" width="88%" />
</p>

---

## 仓库目录结构

```text
.
├── assets/                                              # README 预览图
├── attribution/
│   ├── attribution_evidence_bundle.json                 # 结构化样本与被动网络溯源证据包（已脱敏）
│   ├── verify_vulcanrat207_wire_header.py               # 零依赖 50 B 线级帧头离线无主密钥验真器
│   ├── vulcanrat207_attribution_rules.yar               # 覆盖 Stage 2/3/4 基因锚点的 YARA 狩猎规则
│   ├── vulcanrat207_network_detection.rules             # Suricata NIDS 规则与空间测绘被动拓线语句
│   └── 银狐系VulcanRAT207_ServerRs专业溯源分析报告.md     # 配套 Markdown 溯源技术底稿（已脱敏）
├── data/
│   └── sample_metrics.json                              # 静态逆向实测结构化指标（零样本落盘）
├── final_report/
│   ├── 银狐系VulcanRAT207深度逆向与溯源分析报告_22页超清终版.pdf  # 22 页出版级定稿 PDF
│   ├── main.tex / preamble_tro.tex                      # XeLaTeX 专著排版源码
│   ├── build_final_figures.py                           # 全 15 张矢量/定量插图生成脚本
│   └── diagrams/                                        # 15 张出版级矢量 PDF 插图 + 封面主视觉
└── project-manifest.yaml                                # 报告与图件交付清单
```

---

## 快速复现与规则验证

### 1. 运行 50 字节线级协议帧头离线验真器（零外部依赖）
```bash
python attribution/verify_vulcanrat207_wire_header.py
```
脚本将自动构造合规 `VulcanRAT207` 50 B 加密帧头并复现 `Server64.dll @ 0x18007b717` 的 DJB ChaCha20 状态机执行环回自测，输出 `SELF-TEST PASSED` 与还原的 `0x02072024` 魔数及控制字。

### 2. 部署 YARA 与 Suricata 检测规则
- 样本狩猎规则：[`attribution/vulcanrat207_attribution_rules.yar`](attribution/vulcanrat207_attribution_rules.yar)
- 网络侧极简 WebSocket 握手与 C2 监测规则：[`attribution/vulcanrat207_network_detection.rules`](attribution/vulcanrat207_network_detection.rules)

### 3. 本地重新编译 XeLaTeX PDF（可选）
本仓库已剔除约 37 MB 的大体积字体二进制文件；如需本地重编 `final_report/main.tex`，请先下载开源字体 [LXGW WenKai (霞鹜文楷)](https://github.com/lxgw/LxgwWenKai) 的 `LXGWWenKai-Regular.ttf` 与 `LXGWWenKai-Bold.ttf` 放入 `final_report/fonts/`，随后执行：
```bash
cd final_report
xelatex -interaction=nonstopmode main.tex
xelatex -interaction=nonstopmode main.tex
xelatex -interaction=nonstopmode main.tex
```

---

## 安全与合规声明

1. **不含任何恶意样本**：本仓库**不包含**任何原始恶意压缩包、镜像、可执行文件、Shellcode 或驱动二进制文件，仅提供静态逆向分析结论、脱敏指标、检测规则与离线协议验证脚本。
2. **纯被动情报边界**：所有网络基础设施信息均来自 APNIC RDAP、RIPEstat、MaxMind、公开 DNS/CT 日志及 Shodan InternetDB 等公开第三方被动数据源，未对任何外部目标实施主动扫描或渗透测试。
3. **仅限防御研究用途**：仓库内全部内容仅供网络安全防御、应急响应、威胁情报研究与学术交流使用。
