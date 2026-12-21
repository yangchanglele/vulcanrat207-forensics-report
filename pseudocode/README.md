# 样本核心逆向伪代码与静态解码模块

本目录收录对 `VulcanRAT207`（`ServerRs`）四阶段样本执行纯内存静态反汇编后整理的**分析用伪代码（Decompiled Pseudocode）**与**蓝队静态解码器**。所有地址偏移、常量、校验和与密码学状态机均逐字节对齐主报告实测结果，仓库内不包含任何可执行样本或可编译的攻击载荷。

## 模块索引

| 文件 | 对应阶段与实体 | 核心逆向逻辑 | 对应主报告位置 |
|---|---|---|---|
| [`01_stage2_stub_and_5b_vm.c`](01_stage2_stub_and_5b_vm.c) | Stage 1 → Stage 2 (`Rainmeter.dll`) | 白程序 `Ordinal #8` 侧加载跳板、`.stub` 13 区块页保护壳（`0x412d50` → `0x180412fe0` → OEP `0x29a0`）与 `5 B` 定长算术派发虚拟机（`0x18000ea00`） | 第 3 章 · Code 1 · 图 4 |
| [`02_stage3_reflective_huffman_loader.c`](02_stage3_reflective_huffman_loader.c) | Stage 3 (`Rainmeter.bin` 前 `3,392 B`) | `gs:[0x60]` PEB 遍历与 ROR-13 动态 API 解析（`0x750`/`0x71c`）、`0x708` 校验和魔数定位（`0x818`）、12-bit 查表 Huffman 解压（`0x49c`）与无 `MZ/PE` 头反射映射（`0xae5`–`0xd17`） | 第 4 章 · Algorithm 1–2 · 图 6 |
| [`03_stage4_crypto_and_config_decoder.py`](03_stage4_crypto_and_config_decoder.py) | Stage 4 (`Server64.dll` 密文层) | 双层密文还原静态逻辑（`0x180062b81` 独立密钥 AES-128-ECB 字符串解密流程 + `0x180005fe3`/`0x18007b717` 周期位掩码 `00 FF FF` DJB ChaCha20 配置解密与 2,708 B 结构体解析，**支持零依赖离线自测**） | 第 5.1 节 · Code 2 · 表 5 · 图 8 |
| [`04_stage4_wire_protocol_and_countermeasures.c`](04_stage4_wire_protocol_and_countermeasures.c) | Stage 4 (`Server64.dll` 协议与对抗) | 极简 4 头 WebSocket 升级（`0x08f67`–`0x092a7`）、50 B (`0x32`) 帧头编码/解码与 `0x02072024` 魔数校验（`0x18003fc7f`/`0x18003fb78`/`0x18007ba8a`/`0x18006217e`）、双 BYOVD 降级调度与 14 款反分析进程清单（蓝队检测视图） | 第 5.3–5.4 节 · 第 7.2 节 · Code 3 · 图 14 |

## 离线验证命令

本目录中的 Python 静态解码器与 `attribution/` 中的线级帧头验真器均无需第三方依赖，亦无需接触任何恶意样本即可离线验证算法等价性：

```bash
# 1. 验证周期位掩码 (00 FF FF) DJB ChaCha20 配置解密与零字节周期泄露特性
python pseudocode/03_stage4_crypto_and_config_decoder.py

# 2. 验证 50 字节线级协议帧头无主密钥离线解密与 0x02072024 魔数校验
python attribution/verify_vulcanrat207_wire_header.py
```

## 安全边界说明

- 全部 `.c` 文件均为**只读逆向分析伪代码**（用于展示控制流、哈希算法、结构体布局与检测锚点），已刻意省略攻击性系统调用实现细节与内核利用缓冲，不可直接编译运行。
- 全部 `.py` 文件仅用于**蓝队静态解包、离线配置提取与 PCAP 协议验真**。
