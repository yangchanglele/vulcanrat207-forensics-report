<div align="center">

# 银狐系 VulcanRAT207（ServerRs）深度逆向与溯源分析报告

**嵌套镜像投递 · 白加黑膨胀 · 无头反射加载 · 样本代码血缘与被动网络基础设施溯源**

![Static Analysis](https://img.shields.io/badge/Analysis-Pure%20In--Memory%20Static-1B3A5C?style=flat-square)
![Safety](https://img.shields.io/badge/Payload-Zero%20Binary%20Included-1F6E58?style=flat-square)
![Monograph](https://img.shields.io/badge/Report-22%20Pages%20%7C%2015%20Vector%20Figs-0F172A?style=flat-square)
![Family](https://img.shields.io/badge/Family-VulcanRAT207%20%2F%20ServerRs-9B2226?style=flat-square)
![Attribution](https://img.shields.io/badge/Admiralty-A1%20Lineage%20%7C%20A2%20Infra-334155?style=flat-square)

<br/>

[下载 22 页超清完整 PDF](final_report/%E9%93%B6%E7%8B%90%E7%B3%BBVulcanRAT207%E6%B7%B1%E5%BA%A6%E9%80%86%E5%90%91%E4%B8%8E%E6%BA%AF%E6%BA%90%E5%88%86%E6%9E%90%E6%8A%A5%E5%91%8A_22%E9%A1%B5%E8%B6%85%E6%B8%85%E7%BB%88%E7%89%88.pdf) · [四阶段全景](#一全景攻击链与定量特征) · [隐蔽投递与反射加载](#二隐蔽容器白加黑与无头反射加载) · [核心远控与密码学](#三核心远控-server64dll-密码学与能力解剖) · [血缘与网络溯源](#四家族代码血缘与被动网络基础设施溯源) · [PDF 实页预览](#五22-页出版级-pdf-实页排版预览) · [规则与复现](#六快速复现与规则部署)

</div>

---

## 核心取证速览

<table>
  <tr>
    <td width="38%" align="center" valign="middle">
      <a href="final_report/%E9%93%B6%E7%8B%90%E7%B3%BBVulcanRAT207%E6%B7%B1%E5%BA%A6%E9%80%86%E5%90%91%E4%B8%8E%E6%BA%AF%E6%BA%90%E5%88%86%E6%9E%90%E6%8A%A5%E5%91%8A_22%E9%A1%B5%E8%B6%85%E6%B8%85%E7%BB%88%E7%89%88.pdf">
        <img src="assets/cover_preview.png" alt="银狐系 VulcanRAT207 深度逆向与溯源分析报告封面" width="100%" />
      </a>
    </td>
    <td width="62%" valign="top">

### 报告亮点与关键实证指标

- **完整 22 页出版级定稿 PDF**：[`银狐系VulcanRAT207深度逆向与溯源分析报告_22页超清终版.pdf`](final_report/%E9%93%B6%E7%8B%90%E7%B3%BBVulcanRAT207%E6%B7%B1%E5%BA%A6%E9%80%86%E5%90%91%E4%B8%8E%E6%BA%AF%E6%BA%90%E5%88%86%E6%9E%90%E6%8A%A5%E5%91%8A_22%E9%A1%B5%E8%B6%85%E6%B8%85%E7%BB%88%E7%89%88.pdf)
- **内容配置**：**7 章 22 节 · 15 张超清矢量/定量图 · 12 张三线实证表 · 5 组数学方程 · 4 项命题证明 · 2 项 IEEE Algorithm · 3 段可复现代码**。
- **分析安全边界**：全程采用 Python 纯内存流式解析与纯被动第三方情报核查——**零落盘可执行载荷、零镜像挂载、零代码执行、零主动探测目标主机**。

| 核心维度 | 实测核验结论 |
|---|---|
| **诱饵样本** | `12.21裁员名单及补偿方案_HR(1).rar`（打包时间 `2026-12-21 11:05:17 +08:00`） |
| **家族归属（A1）** | `VulcanRAT207` 2026-12 Rust 迭代版（`ServerRs / Server64.dll`），关联 Silver Fox / `TA4922` 生态，**10 维代码血缘 1-to-1 对齐** |
| **双层加密还原** | 批量还原 `721/727`（`99.17%`）处独立密钥 AES-128-ECB 串（`564` 条唯一串）+ `2,708 B` 周期掩码（`00 FF FF`）DJB ChaCha20 配置 |
| **回连 C2（脱敏）** | `43[.]134[.]215[.]206:2222`（裸 IP WS，`4/4` 槽一致，腾讯云香港 `AS132203` Windows Server CVM，批次 `1220`） |
| **线级验真突破** | 50 B 帧头 `[0x00..0x11]` 明文随包携带 14 B 密钥，可**无主密钥确定性离线验真** `0x02072024`（单帧误报率上界 $2^{-32} \approx 2.33\times10^{-10}$） |
| **双 BYOVD 对抗** | 实证 `PoisonX`（`0x22E010` / `0x22E008`）+ `GoFly64.sys`（`0x12227A` / `0x1221FA`）降级链、WMI 关 Defender、WFP 断网、H.264 黑屏与 Telegram 5 账号窃密 |

</td>
  </tr>
</table>

---

## 一、全景攻击链与定量特征

### 图 1 · 四阶段解耦纵深投放架构
<p align="center">
  <img src="assets/fig01_architecture.png" alt="图 1 四层架构图" width="96%" />
  <br/>
  <sub><b>图 1</b>：从外层 RAR5 + IMAPI2 混合镜像，经合法签名白程序侧加载、96.02% WinRAR 资源膨胀与 5B 算术虚拟机，最终无头 Huffman 反射映射 Rust 远控 <code>Server64.dll</code> 的全链闭环。</sub>
</p>

### 图 2 & 图 5 · 六阶段体积熵跃迁与 96.02% 资源膨胀定量实证
<table>
  <tr>
    <td width="50%" align="center">
      <img src="assets/fig02_stage_metrics.png" alt="图 2 体积熵分布图" width="100%" />
      <br/>
      <sub><b>图 2</b>：外层镜像（6.19 MiB）与黑加载库（4.08 MiB）构成体积主体，核心远控仅 0.64 MiB；解压后代码熵由 7.929 回落至常规编译态 6.372 bits/byte。</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/fig05_dll_bloat.png" alt="图 5 资源膨胀熵图" width="100%" />
      <br/>
      <sub><b>图 5</b>：<code>Rainmeter.dll</code> 高达 <b>96.02%</b>（4.11 MB）体积为整包官方签名 WinRAR 7.00 安装包，按 Jensen 不等式单节贡献 7.6425 bits/byte 熵下界。</sub>
    </td>
  </tr>
</table>

---

## 二、隐蔽容器、白加黑与无头反射加载

### 图 3 & 图 4 · 混合光盘扇区布局与双层壳体劫持链
<table>
  <tr>
    <td width="50%" align="center">
      <img src="assets/fig03_container_layout.png" alt="图 3 容器扇区图" width="100%" />
      <br/>
      <sub><b>图 3</b>：外层 RAR5 零路径穿越/ADS 漏洞利用；内层 IMAPI2 混合镜像（3,168 扇区）在 ISO9660/Joliet/UDF 三套目录表一致置隐藏位 <code>0x01</code>。</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/fig04_sideload_stub.png" alt="图 4 侧加载保护图" width="100%" />
      <br/>
      <sub><b>图 4</b>：SignPath 合法签名 <code>SkinInstaller.exe</code> 通过 IAT Ordinal #8 直跳 <code>Rainmeter.dll</code>，经 <code>.stub</code> 13 区块页属性还原与 5B 算术 VM 派发。</sub>
    </td>
  </tr>
</table>

### 图 6 & 图 7 · 无导入表反射映射流水线与 `0x0d40` 熵边界显微放大
<table>
  <tr>
    <td width="50%" align="center">
      <img src="assets/fig06_reflective_flow.png" alt="图 6 反射加载图" width="100%" />
      <br/>
      <sub><b>图 6</b>：<code>Rainmeter.bin</code> 前 3,392 B 为 x64 PIC Shellcode，经 PEB + ROR-13 哈希解析 6 项 API 后按 12-bit 查表 Huffman 解压并跳过抹除的 <code>MZ/PE</code> 头完成重定位。</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/fig07_rbin_entropy.png" alt="图 7 壳体边界图" width="100%" />
      <br/>
      <sub><b>图 7</b>：32 KiB 分块熵平稳于 7.71–7.95；512 B 滑窗熵在 <code>0x0d40</code> 魔数边界呈现从 Shellcode（~6.1）骤跌至频表谷底（3.94）再跃升至比特流（~7.5）的指纹跃迁。</sub>
    </td>
  </tr>
</table>

---

## 三、核心远控 `Server64.dll` 密码学与能力解剖

### 图 8 · 编译期 AES-128-ECB + 周期掩码 DJB ChaCha20 双层解密链
<p align="center">
  <img src="assets/fig08_crypto_pipeline.png" alt="图 8 双层加解密图" width="96%" />
  <br/>
  <sub><b>图 8</b>：第一层自动化寄存器追踪还原 721/727 处独立密钥 AES-128-ECB 字符串（去重 564 条）；第二层利用 <code>00 FF FF</code> 周期位掩码完整解密 2,708 B 上线驻留配置。</sub>
</p>

### 图 9 & 图 10 · 六大对抗子系统辐射拓扑与 24 库 412 项 API 能力面
<table>
  <tr>
    <td width="50%" align="center">
      <img src="assets/fig09_server64_radial.png" alt="图 9 核心辐射图" width="100%" />
      <br/>
      <sub><b>图 9</b>：<code>Server64.dll</code> 覆盖 WS/TLS 1.3/KCP 多协议栈、DXGI/H.264 硬编黑屏、COM/Appinfo 提权、双 BYOVD 杀软对抗与 Telegram 5 账号热补丁窃密。</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/fig10_api_surface.png" alt="图 10 导入接口图" width="100%" />
      <br/>
      <sub><b>图 10</b>：全部 24 个导入 DLL 共 412 项 API 实测聚类：进程/内存（31.1%）、屏控/键鼠（25.2%）、网络/WFP/CNG（16.0%）、权限/日志（15.3%）与 COM/RPC/VSS（12.4%）。</sub>
    </td>
  </tr>
</table>

---

## 四、家族代码血缘与被动网络基础设施溯源

### 图 11 & 图 12 · 跨批次家族演进与 UTC+8 工业化构建流水线
<table>
  <tr>
    <td width="50%" align="center">
      <img src="assets/fig11_lineage_evolution.png" alt="图 11 家族演进图" width="100%" />
      <br/>
      <sub><b>图 11</b>：对比 2026-10 <code>VulcanRAT207.A</code>（Intel <code>vulkaninfo-64</code> + NRV2E + <code>AS22160</code>）与本案 2026-12 <code>ServerRs</code> 四环节定向升级，保留 <code>vkEnumerateInstanceVersion</code> 与 <code>0x02072024</code> 魔数。</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/fig12_timeline.png" alt="图 12 构建时序图" width="100%" />
      <br/>
      <sub><b>图 12</b>：MSVC Linker 14.52 共建流水线（核心→黑壳 73.5 h + 黑壳→热投 11.5 h = 总跨度 85.0 h）与五维静态/被动取证闭合率（99.17%–100.00%）。</sub>
    </td>
  </tr>
</table>

### 图 13 · 目标 C2 被动网络拓扑、邻近 `/24` 采样与跨云迁移对照
<p align="center">
  <img src="assets/fig13_infra_topology.png" alt="图 13 网络溯源图" width="96%" />
  <br/>
  <sub><b>图 13</b>：腾讯云香港 <code>AS132203</code>（<code>43[.]134[.]192[.]0/19</code>）公网暴露 <code>135/445/3389/5985/47001</code> 实证 Windows Server GUI 主控；邻近 12 IP 中 10 项 404 + 代理 + Web 证实单机散租与 24 h 现启快打。</sub>
</p>

### 图 14 · 极简 WebSocket 握手与 50 字节帧头无主密钥离线验真管道
<p align="center">
  <img src="assets/fig14_wire_protocol.png" alt="图 14 线级帧头图" width="96%" />
  <br/>
  <sub><b>图 14</b>：复现 <code>0x18007ba8a → 0x18007b717 → 0x18006217e</code> 加密与校验链，实现无需预共享主密钥的 PCAP/NIDS 确定性解密与 <code>0x02072024</code> 魔数验真。</sub>
</p>

### 图 15 · 钻石模型（Diamond Model）四维综合归因拓扑
<p align="center">
  <img src="assets/fig15_diamond.png" alt="图 15 钻石归因图" width="96%" />
  <br/>
  <sub><b>图 15</b>：以 <code>0x02072024</code> 魔数、<code>analplug</code> PDB/互斥体与 Linker 14.52 为 A1 铁证中枢，严格标定对手（B2）、能力（A1）、基础设施（A2）与受害者（A2）边界，克制标明自然人协查缺口。</sub>
</p>

---

## 五、22 页出版级 PDF 实页排版预览

<table>
  <tr>
    <td width="25%" align="center">
      <img src="assets/cover_preview.png" alt="封面页" width="100%" />
      <br/><sub><b>P1 · 黑曜石钛金银狐封面</b></sub>
    </td>
    <td width="25%" align="center">
      <img src="assets/page_02_toc.png" alt="单页目录" width="100%" />
      <br/><sub><b>P2 · 全 7 章 22 节单页目录</b></sub>
    </td>
    <td width="25%" align="center">
      <img src="assets/page_09_alg1.png" alt="Algorithm 1 与图 6" width="100%" />
      <br/><sub><b>P9 · 图 6 + Algorithm 1 + 命题 2</b></sub>
    </td>
    <td width="25%" align="center">
      <img src="assets/page_22_diamond.png" alt="钻石归因末页" width="100%" />
      <br/><sub><b>P22 · 钻石模型 + Admiralty 评级</b></sub>
    </td>
  </tr>
</table>

---

## 六、快速复现与规则部署

### 1. 运行 50 字节线级帧头离线无主密钥验真器（零外部依赖）
```bash
python attribution/verify_vulcanrat207_wire_header.py
```
脚本内置 `Server64.dll @ 0x18007b717` 等价 DJB ChaCha20 实现（`state[12]=1, state[13]=0, nonce8=key32[:8]`），执行环回自测输出 `SELF-TEST PASSED` 并还原 `0x02072024` 魔数及控制字段。

### 2. 部署 YARA 与 Suricata 检测规则
- **YARA 样本基因规则**：[`attribution/vulcanrat207_attribution_rules.yar`](attribution/vulcanrat207_attribution_rules.yar)（覆盖 Stage 2 `StubEx.pdb` GUID 与 `vkEnumerateInstanceVersion`、Stage 3 Huffman/ROR-13 反射壳、Stage 4 `0x02072024` + `analplug` + 双 BYOVD IOCTL + 周期掩码）
- **Suricata NIDS 与空间测绘语句**：[`attribution/vulcanrat207_network_detection.rules`](attribution/vulcanrat207_network_detection.rules)（覆盖 C2 阻断、缺失 `User-Agent` 极简 WS 握手告警及 Shodan/Censys/FOFA/VT 被动拓线语句）

<details>
<summary><b>展开查看完整仓库目录与 XeLaTeX 本地重编命令</b></summary>

```text
.
├── assets/                                              # README 展示用超清 PNG（15 张插图 + 4 张 PDF 实页预览）
├── attribution/
│   ├── attribution_evidence_bundle.json                 # 结构化样本与被动网络溯源证据包（已脱敏）
│   ├── verify_vulcanrat207_wire_header.py               # 零依赖 50 B 线级帧头离线无主密钥验真器
│   ├── vulcanrat207_attribution_rules.yar               # 覆盖 Stage 2/3/4 基因锚点的 YARA 狩猎规则
│   ├── vulcanrat207_network_detection.rules             # Suricata NIDS 规则与空间测绘被动拓线语句
│   └── 银狐系VulcanRAT207_ServerRs专业溯源分析报告.md     # 配套 Markdown 溯源底稿（已脱敏）
├── data/
│   └── sample_metrics.json                              # 静态逆向实测结构化指标
├── final_report/
│   ├── 银狐系VulcanRAT207深度逆向与溯源分析报告_22页超清终版.pdf  # 22 页出版级定稿 PDF
│   ├── main.tex / preamble_tro.tex                      # XeLaTeX 专著排版源码
│   ├── build_final_figures.py                           # 全 15 张真矢量/定量插图生成脚本
│   └── diagrams/                                        # 15 张矢量 PDF 插图 + 封面主视觉
└── project-manifest.yaml                                # 报告与图件交付清单
```

如需本地重编 `final_report/main.tex`，下载开源字体 [LXGW WenKai (霞鹜文楷)](https://github.com/lxgw/LxgwWenKai) 的 `LXGWWenKai-Regular.ttf` 与 `LXGWWenKai-Bold.ttf` 放入 `final_report/fonts/` 后执行：
```bash
cd final_report
xelatex -interaction=nonstopmode main.tex
xelatex -interaction=nonstopmode main.tex
xelatex -interaction=nonstopmode main.tex
```

</details>

---

## 安全与合规声明

1. **零恶意样本**：本仓库**不包含**任何原始恶意压缩包、光盘镜像、可执行文件、Shellcode 或内核驱动二进制，仅收录静态逆向分析结论、脱敏指标、检测规则与离线协议验证脚本。
2. **纯被动情报边界**：全部网络基础设施档案均来源于 APNIC RDAP、RIPEstat、MaxMind、公开 DNS/CT 日志与 Shodan InternetDB 等公开被动第三方数据源，未对任何外部目标实施主动扫描或入侵测试。
3. **防御研究用途**：仓库全部内容仅供网络安全防御、威胁情报研判、应急响应与学术交流使用。
