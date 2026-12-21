# -*- coding: utf-8 -*-
"""Generate all 15 publication-grade figures (10 monochrome-accent vector diagrams +
5 closed-box quantitative charts) for the Silver Fox / VulcanRAT207 static
malware forensics & attribution monograph, strictly following Engineering Craft v3.0.0.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pymupdf
from matplotlib.patches import Arc, Circle, Ellipse, PathPatch, Polygon, Rectangle
from matplotlib.path import Path as MplPath
from PIL import Image

sys.path.insert(0, str(Path.home() / ".agents" / "skills" / "tro-monograph-craft" / "templates"))
import tro_figure_kit as kit

PROJ = Path(__file__).resolve().parent.parent
FONT_DIR = PROJ / "fonts"
FIG_DIR = PROJ / "final_report" / "diagrams"
FIG_DIR.mkdir(parents=True, exist_ok=True)
DATA = json.loads((PROJ / "data" / "sample_metrics.json").read_text(encoding="utf-8"))
ATTR = json.loads((PROJ / "attribution" / "attribution_evidence_bundle.json").read_text(encoding="utf-8"))


def draw_hd_glyph(ax, kind: str, cx: float, cy: float, size_mm: float = 3.55, lw: float = 0.48, zorder: float = 5.4):
    """Draw an ultra-HD pure analytical vector glyph (true circles/arcs/polygons,
    zero raster/polyline flattening, infinite PDF vector resolution, strict #000000/#FFFFFF).
    Note: tro_figure_kit canvas uses y-down coordinates (y increases downward).
    """
    r = size_mm / 2.0
    kw = dict(facecolor="none", edgecolor=kit.BLACK, lw=lw, zorder=zorder)
    lkw = dict(color=kit.BLACK, lw=lw, solid_capstyle="round", solid_joinstyle="round", zorder=zorder)

    def px(u: float) -> float:
        return cx + u * r

    def py(v: float) -> float:
        return cy + v * r

    if kind == "shield":
        pts = [(px(0.0), py(-0.88)), (px(0.74), py(-0.56)), (px(0.66), py(0.14)),
               (px(0.0), py(0.88)), (px(-0.66), py(0.14)), (px(-0.74), py(-0.56))]
        ax.add_patch(Polygon(pts, closed=True, joinstyle="round", **kw))
        ax.add_patch(Circle((px(0.0), py(-0.08)), 0.14 * r, facecolor=kit.BLACK, edgecolor="none", zorder=zorder + 0.1))
        ax.plot([px(0.0), px(0.0)], [py(0.06), py(0.38)], **lkw)
    elif kind == "lock":
        # Rectangular body + smooth upper U-shackle (y-down: 180..360 is upper half)
        ax.add_patch(Rectangle((px(-0.64), py(-0.06)), 1.28 * r, 0.90 * r, joinstyle="miter", **kw))
        ax.add_patch(Arc((px(0.0), py(-0.06)), 0.78 * r, 1.06 * r, angle=0, theta1=180, theta2=360,
                         edgecolor=kit.BLACK, lw=lw, capstyle="round", zorder=zorder))
        ax.add_patch(Circle((px(0.0), py(0.39)), 0.14 * r, facecolor=kit.BLACK, edgecolor="none", zorder=zorder + 0.1))
    elif kind == "layers":
        # Crisp 3-layer isometric memory/protocol stack (replaces illegible tiny 01 digits)
        top = [(px(0.0), py(-0.82)), (px(0.84), py(-0.38)), (px(0.0), py(0.06)), (px(-0.84), py(-0.38))]
        ax.add_patch(Polygon(top, closed=True, joinstyle="round", **kw))
        for dv in (0.38, 0.74):
            ax.plot([px(-0.80), px(0.0), px(0.80)], [py(-0.38 + dv), py(0.06 + dv), py(-0.38 + dv)], **lkw)
    elif kind == "cpu":
        # Clean square silicon die + centered core + 8 generously spaced pins (2 per side)
        ax.add_patch(Rectangle((px(-0.52), py(-0.52)), 1.04 * r, 1.04 * r, joinstyle="miter", **kw))
        ax.add_patch(Rectangle((px(-0.22), py(-0.22)), 0.44 * r, 0.44 * r, joinstyle="miter", **kw))
        for off in (-0.24, 0.24):
            ax.plot([px(off), px(off)], [py(-0.88), py(-0.52)], **lkw)
            ax.plot([px(off), px(off)], [py(0.52), py(0.88)], **lkw)
            ax.plot([px(-0.88), px(-0.52)], [py(off), py(off)], **lkw)
            ax.plot([px(0.52), px(0.88)], [py(off), py(off)], **lkw)
    elif kind == "server":
        # 2 crisp stacked rack blades with status dot & vent bar
        for y0 in (-0.72, 0.12):
            ax.add_patch(Rectangle((px(-0.78), py(y0)), 1.56 * r, 0.58 * r, joinstyle="miter", **kw))
            ax.add_patch(Circle((px(-0.48), py(y0 + 0.29)), 0.11 * r, facecolor=kit.BLACK, edgecolor="none", zorder=zorder + 0.1))
            ax.plot([px(0.02), px(0.52)], [py(y0 + 0.29), py(y0 + 0.29)], **lkw)
    elif kind == "globe":
        # Clean minimalist globe: true outer circle + equator + vertical meridian ellipse
        ax.add_patch(Circle((cx, cy), 0.84 * r, **kw))
        ax.add_patch(Ellipse((cx, cy), width=0.88 * r, height=1.68 * r, **kw))
        ax.plot([px(-0.84), px(0.84)], [cy, cy], **lkw)
    elif kind == "terminal":
        # Clean framed console window + crisp >_ prompt
        ax.add_patch(Rectangle((px(-0.82), py(-0.68)), 1.64 * r, 1.36 * r, joinstyle="miter", **kw))
        ax.plot([px(-0.48), px(-0.08), px(-0.48)], [py(-0.26), py(0.02), py(0.30)], **lkw)
        ax.plot([px(0.08), px(0.50)], [py(0.30), py(0.30)], **lkw)
    elif kind == "nodes":
        # Clean 3-node orthogonal subnet bus topology
        ax.add_patch(Circle((px(0.0), py(-0.56)), 0.22 * r, **kw))
        ax.add_patch(Circle((px(-0.58), py(0.58)), 0.22 * r, **kw))
        ax.add_patch(Circle((px(0.58), py(0.58)), 0.22 * r, **kw))
        ax.plot([px(0.0), px(0.0)], [py(-0.34), py(0.04)], **lkw)
        ax.plot([px(-0.58), px(0.58)], [py(0.04), py(0.04)], **lkw)
        ax.plot([px(-0.58), px(-0.58)], [py(0.04), py(0.36)], **lkw)
        ax.plot([px(0.58), px(0.58)], [py(0.04), py(0.36)], **lkw)
    elif kind == "actor":
        # Clean geometric attribution fingerprint: 3 generously spaced concentric upper arches + core ridge
        ax.add_patch(Arc((px(0.0), py(0.18)), 1.56 * r, 1.66 * r, angle=0, theta1=185, theta2=355,
                         edgecolor=kit.BLACK, lw=lw, capstyle="round", zorder=zorder))
        ax.add_patch(Arc((px(0.0), py(0.24)), 1.00 * r, 1.10 * r, angle=0, theta1=180, theta2=360,
                         edgecolor=kit.BLACK, lw=lw, capstyle="round", zorder=zorder))
        ax.add_patch(Arc((px(0.0), py(0.30)), 0.46 * r, 0.56 * r, angle=0, theta1=180, theta2=360,
                         edgecolor=kit.BLACK, lw=lw, capstyle="round", zorder=zorder))
        ax.plot([px(-0.50), px(-0.50)], [py(0.24), py(0.74)], **lkw)
        ax.plot([px(0.50), px(0.50)], [py(0.24), py(0.74)], **lkw)
        ax.plot([px(0.0), px(0.0)], [py(0.26), py(0.84)], **lkw)
    elif kind == "target":
        # Crisp bullseye target: 2 concentric rings + center dot + 4 short cardinal ticks
        ax.add_patch(Circle((cx, cy), 0.72 * r, **kw))
        ax.add_patch(Circle((cx, cy), 0.38 * r, **kw))
        ax.add_patch(Circle((cx, cy), 0.13 * r, facecolor=kit.BLACK, edgecolor="none", zorder=zorder + 0.1))
        ax.plot([cx, cx], [py(-0.92), py(-0.72)], **lkw)
        ax.plot([cx, cx], [py(0.72), py(0.92)], **lkw)
        ax.plot([px(-0.92), px(-0.72)], [cy, cy], **lkw)
        ax.plot([px(0.72), px(0.92)], [cy, cy], **lkw)
    else:
        raise ValueError(f"Unknown HD glyph kind: {kind}")


def icon_zone(ax, x: float, y: float, w: float, h: float, title: str, icon: str,
              tag_fill: str | None = None, head_h: float = 5.6, lw: float = 0.72, title_pt: float = 7.4) -> dict:
    """Zone container with a flush-docked left pure-white icon cell (0.00mm corner alignment, zero floating box)."""
    tf = kit.FILLS["neutral"] if tag_fill is None else tag_fill
    cell = head_h
    ax.add_patch(Rectangle((x, y), w, h, facecolor=kit.WHITE, edgecolor="none", zorder=0.5))
    ax.add_patch(Rectangle((x + cell, y), w - cell, head_h, facecolor=tf, edgecolor="none", zorder=0.8))
    ax.add_patch(Rectangle((x, y), cell, head_h, facecolor=kit.WHITE, edgecolor="none", zorder=0.85))
    ax.plot([x, x + w], [y + head_h, y + head_h], color=kit.BLACK, lw=lw, solid_capstyle="butt", zorder=1.35)
    ax.plot([x + cell, x + cell], [y, y + head_h], color=kit.BLACK, lw=lw, solid_capstyle="butt", zorder=1.35)
    ax.add_patch(Rectangle((x, y), w, h, facecolor="none", edgecolor=kit.BLACK, linewidth=lw, joinstyle="miter", zorder=1.4))
    draw_hd_glyph(ax, icon, x + cell / 2.0, y + head_h / 2.0, size_mm=cell * 0.64, lw=0.48, zorder=1.6)
    kit.label(ax, x + cell + (w - cell) / 2.0, y + head_h / 2.0, title, title_pt, bold=True,
              slot_mm=w - cell - 2.6, owner=title)
    return {"bbox": [x, y, x + w, y + h]}


def icon_card(ax, x: float, y: float, w: float, h: float, title: str, lines, icon: str,
              head_fill: str | None = None, body_fill: str = kit.WHITE,
              head_h: float = 5.6, head_pt: float = 7.0, body_pt: float = 6.2,
              align: str = "center", lw: float = 0.72) -> dict:
    """Architectural card with a flush-docked left pure-white icon cell and mathematically centered title."""
    hf = kit.FILLS["blue"] if head_fill is None else head_fill
    cell = head_h
    ports = kit.box(ax, x, y, w, h, fill=body_fill, lw=lw, node_id=title)
    ax.add_patch(Rectangle((x + cell, y), w - cell, head_h, facecolor=hf, edgecolor="none", zorder=3.2))
    ax.add_patch(Rectangle((x, y), cell, head_h, facecolor=kit.WHITE, edgecolor="none", zorder=3.25))
    ax.plot([x, x + w], [y + head_h, y + head_h], color=kit.BLACK, lw=lw, solid_capstyle="butt", zorder=4.0)
    ax.plot([x + cell, x + cell], [y, y + head_h], color=kit.BLACK, lw=lw, solid_capstyle="butt", zorder=4.0)
    draw_hd_glyph(ax, icon, x + cell / 2.0, y + head_h / 2.0, size_mm=cell * 0.64, lw=0.48, zorder=4.4)
    kit.label(ax, x + cell + (w - cell) / 2.0, y + head_h / 2.0, title, head_pt, bold=True,
              slot_mm=w - cell - 2.0, owner=title)
    avail = h - head_h - 1.0
    step = avail / len(lines)
    top = y + head_h + 0.5
    for idx, ln in enumerate(lines):
        yy = top + (idx + 0.5) * step
        if align == "left":
            kit.label(ax, x + 1.8, yy, ln, body_pt, ha="left", slot_mm=w - 3.4, owner=title)
        else:
            kit.label(ax, x + w / 2.0, yy, ln, body_pt, ha="center", slot_mm=w - 2.2, owner=title)
    return ports

LEGEND_4 = [
    (kit.FILLS["blue"],  "投递接入层"),
    (kit.FILLS["teal"],  "加载核心引擎"),
    (kit.FILLS["peach"], "配置持久存储"),
    (kit.FILLS["rose"],  "高危对抗模块"),
]


def clean_tag(ax, cx: float, cy: float, text: str, width: float, height: float = 4.0, size_pt: float = 6.3):
    """Draw a pure-white opaque signal tag ABOVE connector zorder (4.2) so wires never strike through text."""
    x, y = cx - width / 2.0, cy - height / 2.0
    ax.add_patch(Rectangle((x, y), width, height, facecolor=kit.WHITE, edgecolor="none", zorder=4.6))
    ax.add_patch(Rectangle((x, y), width, height, facecolor="none", edgecolor=kit.BLACK, lw=0.55, joinstyle="miter", zorder=4.8))
    kit.label(ax, cx, cy, text, size_pt, ha="center", va="center", slot_mm=width - 1.4, owner=text)


def hollow_zoom(ax, p1, p2, r=0.85, lw=0.72):
    """Draw hollow anchor-ring dashed zoom link (○ - - - ○, no arrowheads)."""
    if abs(p1[0] - p2[0]) > 1e-6 and abs(p1[1] - p2[1]) > 1e-6:
        xm = (p1[0] + p2[0]) / 2.0
        pts = [p1, (xm, p1[1]), (xm, p2[1]), p2]
    else:
        pts = [p1, p2]
    kit.connector(ax, pts, role="gradient", arrow=False, lw=lw)
    for px, py in (p1, p2):
        ax.add_patch(Circle((px, py), r, facecolor=kit.WHITE, edgecolor=kit.BLACK, lw=0.72, zorder=6.5))


# ==============================================================================
# Fig 01: Four-Layer Vertical Stack Architecture (Top-Down)
# ==============================================================================
def build_fig01():
    fig, ax = kit.canvas(168.0, 108.0, font_dir=FONT_DIR, status="FINAL-F01-STACK")

    # L1: Social Engineering Delivery & Container Layer
    icon_zone(ax, 3.0, 3.0, 162.0, 19.5, "L1 · 社会工程投递容器层", "shield", head_h=5.6, title_pt=7.5)
    l1a = kit.card(ax, 6.0, 10.2, 48.0, 10.6, "RAR5 钓鱼归档", ["裁员补偿诱饵文件名"],
                   head_fill=kit.FILLS["blue"], head_h=4.6, head_pt=6.8, body_pt=6.2)
    l1b = kit.card(ax, 60.0, 10.2, 48.0, 10.6, "IMAPI2 混合镜像", ["ISO9660 / Joliet / UDF"],
                   head_fill=kit.FILLS["peach"], head_h=4.6, head_pt=6.8, body_pt=6.2)
    l1c = kit.card(ax, 114.0, 10.2, 48.0, 10.6, "隐藏目录项布局", ["1 可见白程序 + 2 隐藏黑件"],
                   head_fill=kit.FILLS["blue"], head_h=4.6, head_pt=6.8, body_pt=6.2)
    kit.connector(ax, [l1a["right"], l1b["left"]])
    kit.connector(ax, [l1b["right"], l1c["left"]])

    # L2: DLL Side-Loading & Protector Layer
    icon_zone(ax, 3.0, 27.5, 162.0, 19.5, "L2 · 白加黑侧加载保护层", "lock", head_h=5.6, title_pt=7.5)
    l2a = kit.card(ax, 6.0, 34.7, 48.0, 10.6, "20261221.exe (白)", ["SignPath 签名 SkinInstaller"],
                   head_fill=kit.FILLS["blue"], head_h=4.6, head_pt=6.8, body_pt=6.2)
    l2b = kit.card(ax, 60.0, 34.7, 48.0, 10.6, "Rainmeter.dll (.stub)", ["13 区块保护 + 96.02% 膨胀"],
                   head_fill=kit.FILLS["teal"], head_h=4.6, head_pt=6.8, body_pt=6.2)
    l2c = kit.card(ax, 114.0, 34.7, 48.0, 10.6, "5B 算术虚拟机", ["Ordinal #8 间接派发执行"],
                   head_fill=kit.FILLS["teal"], head_h=4.6, head_pt=6.8, body_pt=6.2)
    kit.connector(ax, [l2a["right"], l2b["left"]])
    kit.connector(ax, [l2b["right"], l2c["left"]])

    # L3: In-Memory Unpacking & Reflective Mapping Layer
    icon_zone(ax, 3.0, 52.0, 162.0, 19.5, "L3 · 内存解码反射映射层", "layers", head_h=5.6, title_pt=7.5)
    l3a = kit.card(ax, 6.0, 59.2, 48.0, 10.6, "PEB / ROR-13 解析", ["无导入表解析 6 项核心 API"],
                   head_fill=kit.FILLS["teal"], head_h=4.6, head_pt=6.8, body_pt=6.2)
    l3b = kit.card(ax, 60.0, 59.2, 48.0, 10.6, "Huffman 流解压器", ["0x0d40 魔数 -> 656.5 KiB"],
                   head_fill=kit.FILLS["peach"], head_h=4.6, head_pt=6.8, body_pt=6.2)
    l3c = kit.card(ax, 114.0, 59.2, 48.0, 10.6, "无头 PE 反射映射", ["跳过抹除 MZ 头完成重定位"],
                   head_fill=kit.FILLS["teal"], head_h=4.6, head_pt=6.8, body_pt=6.2)
    kit.connector(ax, [l3a["right"], l3b["left"]])
    kit.connector(ax, [l3b["right"], l3c["left"]])

    # L4: RAT Execution, Persistence & Countermeasure Layer
    icon_zone(ax, 3.0, 76.5, 162.0, 19.5, "L4 · 远控执行驻留对抗层", "cpu", head_h=5.6, title_pt=7.5)
    kit.card(ax, 6.0, 83.7, 36.5, 10.6, "C2 通信 (WS/TLS1.3)", ["43[.]134[.]215[.]206:2222"],
             head_fill=kit.FILLS["blue"], head_h=4.6, head_pt=6.6, body_pt=6.0)
    kit.card(ax, 45.8, 83.7, 36.5, 10.6, "配置持久化", ["ChaCha20 / USOPrivate"],
             head_fill=kit.FILLS["peach"], head_h=4.6, head_pt=6.6, body_pt=6.1)
    kit.card(ax, 85.7, 83.7, 36.5, 10.6, "远控监视引擎", ["H.264 屏控 / 键录 / Shell"],
             head_fill=kit.FILLS["teal"], head_h=4.6, head_pt=6.6, body_pt=6.1)
    kit.card(ax, 125.5, 83.7, 36.5, 10.6, "提权 / BYOVD / TG", ["UAC / 杀软对抗 / 窃密"],
             head_fill=kit.FILLS["rose"], head_h=4.6, head_pt=6.6, body_pt=6.1)

    # Inter-layer vertical transitions + clean non-overlapping signal tags
    kit.connector(ax, [(84.0, 22.5), (84.0, 27.5)])
    clean_tag(ax, 117.0, 25.0, "双击挂载并启动白程序", width=36.0, height=3.8, size_pt=6.1)
    kit.connector(ax, [(84.0, 47.0), (84.0, 52.0)])
    clean_tag(ax, 117.0, 49.5, "NtReadFile 加载 530.2 KiB", width=36.0, height=3.8, size_pt=6.1)
    kit.connector(ax, [(84.0, 71.5), (84.0, 76.5)])
    clean_tag(ax, 117.0, 74.0, "跳转 Server64.dll EP 0x8e7e0", width=38.0, height=3.8, size_pt=6.1)

    kit.swatch_legend(ax, y_rule=99.2, items=LEGEND_4, y_row=103.6, x0=3.0, x1=165.0, size_pt=7.0)
    kit.export(fig, FIG_DIR / "fig01_killchain", dpi=400)
    plt.close(fig)


# ==============================================================================
# Fig 02: Stage File Size & Shannon Entropy (Closed-Box Dual Chart)
# ==============================================================================
def build_fig02():
    kit.init_plot_b_rc(target_pt=8.0, font_dir=FONT_DIR)
    stages = DATA["stages"]
    labels = ["RAR5\n诱饵包", "ISO/UDF\n镜像", "白程序\n(.exe)", "黑加载器\n(.dll)", "反射壳\n(.bin)", "核心载荷\n(Server64)"]
    sizes_mb = [s["size_bytes"] / (1024 * 1024) for s in stages]
    ents = [s["entropy"] for s in stages]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(168.0 / 25.4, 62.0 / 25.4), dpi=300)
    fig.subplots_adjust(left=0.075, right=0.985, top=0.91, bottom=0.22, wspace=0.25)
    kit.style_plot_b_axes([ax1, ax2], minor_x=False, minor_y=True, grid_axis="y")

    x = np.arange(len(labels))
    bar_colors = [kit.QUANT_COLORS["ice"], kit.QUANT_COLORS["ice"], kit.QUANT_COLORS["navy"],
                  kit.QUANT_COLORS["crimson"], kit.QUANT_COLORS["navy"], kit.QUANT_COLORS["navy"]]
    hatches = ["///", "///", "", "\\\\\\", "", ""]
    bars = ax1.bar(x, sizes_mb, width=0.56, color=bar_colors, edgecolor=kit.BLACK, lw=0.72, zorder=3)
    for b, h in zip(bars, hatches):
        if h:
            b.set_hatch(h)
    for xi, val in zip(x, sizes_mb):
        ax1.text(xi, val + 0.16, f"{val:.2f}", ha="center", va="bottom", fontsize=6.6, color=kit.BLACK)
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=6.5)
    ax1.set_ylabel("文件体积 (MiB)")
    ax1.set_ylim(0, 7.2)
    ax1.set_xlabel("(a) 六阶段样本实测体积分布")

    ax2.plot(x, ents, color=kit.QUANT_COLORS["navy"], lw=1.35, marker="o", ms=4.8,
             markerfacecolor=kit.WHITE, markeredgecolor=kit.QUANT_COLORS["navy"], markeredgewidth=1.1,
             label="实测 Shannon 熵", zorder=4)
    ax2.axhline(7.0, color=kit.QUANT_COLORS["crimson"], lw=0.95, ls="--", label="高熵警戒线 (7.0)", zorder=3)
    offsets = [(0.0, 0.38), (-0.28, -0.50), (0.0, -0.54), (-0.22, 0.44), (0.24, 0.44), (0.0, -0.54)]
    for xi, ev, (dx, dy) in zip(x, ents, offsets):
        ax2.text(xi + dx, ev + dy, f"{ev:.3f}", ha="center", va="center", fontsize=6.2, color=kit.BLACK)
    ax2.set_xlim(-0.55, 5.55)
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels, fontsize=6.5)
    ax2.set_ylabel("信息熵 (bits/byte)")
    ax2.set_ylim(1.5, 8.85)
    ax2.set_xlabel("(b) 六阶段信息熵跃迁剖面")
    kit.ieee_legend(ax2, loc="lower right")

    kit.save_quant_figure(fig, FIG_DIR / "fig02_stage_metrics", dpi=400)


# ==============================================================================
# Fig 03: RAR5 + ISO9660/Joliet/UDF Container & Sector Layout Diagram
# ==============================================================================
def build_fig03():
    fig, ax = kit.canvas(168.0, 88.0, font_dir=FONT_DIR, status="FINAL-F03")

    # Top strip: RAR5 Block Layout
    kit.zone(ax, 3.0, 3.0, 162.0, 22.0, "外层 RAR5 物理块序列（总计 4,380,980 B，零路径穿越/ADS 漏洞）", head_h=5.8, title_pt=7.4)
    b0 = kit.box(ax, 6.0, 11.2, 24.0, 11.2, fill=kit.FILLS["neutral"], text="RAR5 魔数\n+ MAIN 块", size_pt=6.4, node_id="rar_main")
    b1 = kit.box(ax, 33.5, 11.2, 74.0, 11.2, fill=kit.FILLS["blue"], text="FILE 块: 12.21裁员名单及补偿方案_HR.img\n压缩 4,380,761 B -> 解压 6,488,064 B (method=3)", size_pt=6.4, bold=True, node_id="rar_file")
    b2 = kit.box(ax, 111.0, 11.2, 26.5, 11.2, fill=kit.FILLS["peach"], text="SERVICE 块\nQO 快速打开", size_pt=6.4, node_id="rar_qo")
    b3 = kit.box(ax, 141.0, 11.2, 21.0, 11.2, fill=kit.FILLS["neutral"], text="ENDARC\n尾校验块", size_pt=6.4, node_id="rar_end")
    kit.connector(ax, [b0["right"], b1["left"]])
    kit.connector(ax, [b1["right"], b2["left"]])
    kit.connector(ax, [b2["right"], b3["left"]])

    # Bottom zone: ISO9660 / Joliet / UDF Hybrid Sector Map
    kit.zone(ax, 3.0, 31.0, 162.0, 44.0, "内层 IMAPI2 混合光盘镜像物理扇区布局（共 3,168 扇区 × 2,048 B）", head_h=5.8, title_pt=7.4)

    # Link RAR FILE -> ISO zone
    kit.connector(ax, [(70.5, 22.4), (70.5, 31.0)])
    clean_tag(ax, 98.0, 28.0, "纯内存流式解压 (CRC32 0x33d4ad1e)", width=47.0, height=4.0, size_pt=6.2)

    # Row 1 inside ISO: Volume descriptors & metadata
    s0 = kit.card(ax, 6.0, 39.2, 36.0, 15.0, "卷描述符区", ["Sec 16–18: ISO/Joliet", "Sec 19–21: UDF BEA/NSR"],
                  head_fill=kit.FILLS["peach"], head_h=4.8, head_pt=6.9, body_pt=6.2)
    s1 = kit.card(ax, 45.5, 39.2, 36.0, 15.0, "UDF 锚点分区", ["Sec 256: AVDP 锚点", "Sec 288–300: 根目录表"],
                  head_fill=kit.FILLS["peach"], head_h=4.8, head_pt=6.9, body_pt=6.2)
    s2 = kit.card(ax, 85.0, 39.2, 38.0, 15.0, "可见白程序扇区", ["LBA 301 (465.3 KiB)", "20261221.exe · flags=0x00"],
                  head_fill=kit.FILLS["blue"], head_h=4.8, head_pt=6.9, body_pt=6.2)
    s3 = kit.card(ax, 126.5, 39.2, 35.5, 15.0, "尾区 UDF 备份", ["Sec 2889–3167", "标准 IMAPI2 尾结构"],
                  head_fill=kit.FILLS["neutral"], head_h=4.8, head_pt=6.9, body_pt=6.2)

    # Row 2 inside ISO: Hidden payloads (highlighted rose/teal)
    h1 = kit.card(ax, 18.0, 57.5, 62.0, 14.5, "隐藏载荷 1 · Rainmeter.bin (+h 隐藏)",
                  ["LBA 534 · 542,948 B · ISO/Joliet/UDF 均置 flags=0x01"],
                  head_fill=kit.FILLS["rose"], head_h=5.0, head_pt=6.9, body_pt=6.2)
    h2 = kit.card(ax, 88.0, 57.5, 62.0, 14.5, "隐藏载荷 2 · Rainmeter.dll (+h 隐藏)",
                  ["LBA 800 · 4,276,736 B · ISO/Joliet/UDF 均置 flags=0x01"],
                  head_fill=kit.FILLS["teal"], head_h=5.0, head_pt=6.9, body_pt=6.2)

    kit.connector(ax, [s1["bottom"], (63.5, 55.8), (49.0, 55.8), (49.0, 57.5)], role="gradient")
    kit.connector(ax, [(63.5, 55.8), (119.0, 55.8), (119.0, 57.5)], role="gradient")
    kit.junction(ax, 63.5, 55.8)

    kit.swatch_legend(ax, y_rule=78.5, items=[
        (kit.FILLS["blue"], "可见白程序"),
        (kit.FILLS["teal"], "隐藏黑加载库"),
        (kit.FILLS["peach"], "镜像卷目录区"),
        (kit.FILLS["rose"], "隐藏壳载荷"),
    ], y_row=83.0, x0=3.0, x1=165.0, size_pt=7.0)
    kit.export(fig, FIG_DIR / "fig03_container_layout", dpi=400)
    plt.close(fig)


# ==============================================================================
# Fig 04: Stage 1-2 DLL Side-Loading, .stub Protector & 5-Byte Arithmetic VM
# ==============================================================================
def build_fig04():
    fig, ax = kit.canvas(168.0, 92.0, font_dir=FONT_DIR, status="FINAL-F04")

    # Left: White EXE
    w1 = kit.card(ax, 4.0, 8.0, 39.0, 32.0, "20261221.exe (白)",
                  ["SignPath/GlobalSign 签名", "原名 SkinInstaller.exe", "EP: 0x1400012a0", "解析命令行后直接 jmp", "导入 Rainmeter.dll Ord#8"],
                  head_fill=kit.FILLS["blue"], head_pt=7.2, body_pt=6.5)

    # Bottom Left: Bloated Resource
    w2 = kit.card(ax, 4.0, 48.0, 39.0, 29.0, ".rsrc 资源膨胀区",
                  ["资源名 WINRAR-X64-700SCP", "大小 4,106,352 B (96.02%)", "整包官方签名 WinRAR", "稀释静态扫描特征分"],
                  head_fill=kit.FILLS["peach"], head_pt=7.2, body_pt=6.5)

    # Center: Rainmeter.dll .stub protector
    kit.zone(ax, 50.0, 5.0, 62.0, 73.0, "Rainmeter.dll · 双层入口机制", head_h=6.0, title_pt=7.3)
    m1 = kit.card(ax, 54.0, 14.0, 54.0, 24.0, "1. .stub 保护壳 (DllMain @ 0x412d50)",
                  ["残余 PDB: ...\\StubEx.pdb", "遍历 0x412b05 处 13 区块保护表", "动态调用 VirtualProtect 恢复 .text 可执行", "跳转真实入口 OEP RVA 0x29a0"],
                  head_fill=kit.FILLS["rose"], head_pt=7.0, body_pt=6.3)
    m2 = kit.card(ax, 54.0, 46.0, 54.0, 28.0, "2. 导出 8 函数 · 5B 算术 VM",
                  ["Ord#8: vkEnumerateInstanceVersion", "调用 fn_ea00 5 字节指令虚拟机", "(b0 ^ b1) - 0x10 派发加减乘异或", "动态算出真实载荷函数指针并跳转"],
                  head_fill=kit.FILLS["teal"], head_pt=7.0, body_pt=6.3)

    # Right: Stage 3 launch
    r1 = kit.card(ax, 120.0, 14.0, 44.0, 27.0, "同目录隐藏文件读取",
                  ["GetModuleFileNameW 定位路径", "CreateFileW 打开 Rainmeter.bin", "ntdll!NtReadFile 读入 530.2 KiB"],
                  head_fill=kit.FILLS["peach"], head_pt=7.1, body_pt=6.4)
    r2 = kit.card(ax, 120.0, 48.0, 44.0, 26.0, "内存赋权并移交控制",
                  ["VirtualAlloc 申请内存页", "VirtualProtect 切换可执行属性", "直接跳转 Rainmeter.bin 0x0000"],
                  head_fill=kit.FILLS["teal"], head_pt=7.1, body_pt=6.4)

    # Orthogonal connectors (straight beats bent!)
    kit.connector(ax, [(43.0, 26.0), (54.0, 26.0)])
    kit.connector(ax, [m1["bottom"], m2["top"]])
    clean_tag(ax, 81.0, 42.0, "DllMain 完成初始化", width=26.5, height=4.0, size_pt=6.1)
    # Ordinal #8 call from White EXE to Export#8
    kit.connector(ax, [(23.5, 40.0), (23.5, 44.0), (46.5, 44.0), (46.5, 60.0), (54.0, 60.0)], role="gradient")
    # Resource bloat attached via hollow zoom to DLL zone
    hollow_zoom(ax, (43.0, 62.5), (50.0, 62.5))
    # VM -> Read -> Exec
    kit.connector(ax, [(108.0, 60.0), (115.5, 60.0), (115.5, 27.5), (120.0, 27.5)])
    kit.connector(ax, [r1["bottom"], r2["top"]])

    kit.swatch_legend(ax, y_rule=82.0, items=[
        (kit.FILLS["blue"], "签名白程序"),
        (kit.FILLS["teal"], "恶意加载引擎"),
        (kit.FILLS["peach"], "资源膨胀读取"),
        (kit.FILLS["rose"], "保护壳页改写"),
    ], y_row=86.5, x0=4.0, x1=164.0, size_pt=7.0)
    kit.export(fig, FIG_DIR / "fig04_sideload_stub", dpi=400)
    plt.close(fig)


# ==============================================================================
# Fig 05: Stage 2 Resource Bloat + 3-PE Section Entropy (Closed-Box Dual)
# ==============================================================================
def build_fig05():
    kit.init_plot_b_rc(target_pt=8.0, font_dir=FONT_DIR)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(168.0 / 25.4, 68.0 / 25.4), dpi=300)
    fig.subplots_adjust(left=0.08, right=0.985, top=0.92, bottom=0.21, wspace=0.22,
                        )
    # Better width ratio: left 0.36, right 0.64 via gridspec
    plt.close(fig)

    fig = plt.figure(figsize=(168.0 / 25.4, 68.0 / 25.4), dpi=300)
    gs = fig.add_gridspec(1, 2, width_ratios=[1.0, 1.85], left=0.08, right=0.985, top=0.92, bottom=0.23, wspace=0.22)
    ax1 = fig.add_subplot(gs[0])
    ax2 = fig.add_subplot(gs[1])
    kit.style_plot_b_axes([ax1, ax2], minor_x=False, minor_y=True, grid_axis="y")

    bl = DATA["dll_bloat_breakdown"]
    tot = bl["total_bytes"]
    cats = ["WinRAR\n膨胀资源", "Rust\n.text", ".stub\n保护壳", "其余\n节区"]
    pcts = [bl["winrar_rsrc_bytes"]/tot*100, bl["rust_text_bytes"]/tot*100,
            bl["stub_bytes"]/tot*100, bl["other_sections_bytes"]/tot*100]
    cols = [kit.QUANT_COLORS["crimson"], kit.QUANT_COLORS["navy"], kit.QUANT_COLORS["ice"], kit.QUANT_COLORS["apricot"]]
    hs = ["\\\\\\", "", "///", ""]
    x1 = np.arange(len(cats))
    b1 = ax1.bar(x1, pcts, width=0.56, color=cols, edgecolor=kit.BLACK, lw=0.72, zorder=3)
    for b, h in zip(b1, hs):
        if h:
            b.set_hatch(h)
    for xi, pv in zip(x1, pcts):
        ax1.text(xi, pv + 2.6, f"{pv:.2f}%", ha="center", va="bottom", fontsize=6.4, color=kit.BLACK)
    ax1.set_xticks(x1)
    ax1.set_xticklabels(cats, fontsize=6.2)
    ax1.set_ylim(0, 118)
    ax1.set_ylabel("体积占比 (%)")
    ax1.set_xlabel("(a) Rainmeter.dll 体积构成实测")

    sec_names, sec_ents, sec_cols = [], [], []
    short_sec = {".text": "text", ".pdata": "pdata", ".idata": "idata", ".rsrc": "rsrc",
                 ".rdata": "rdata", ".data": "data", ".reloc": "reloc", ".stub": "stub"}
    for pe_tag, key, col in [("白", "20261221.exe", kit.QUANT_COLORS["ice"]),
                             ("黑", "Rainmeter.dll", kit.QUANT_COLORS["crimson"]),
                             ("核", "Server64.dll", kit.QUANT_COLORS["navy"])]:
        for s in DATA["pe_sections"][key]:
            if s["raw_size"] > 0 and s["name"] != ".fptable":
                sec_names.append(f"{pe_tag}\n{short_sec.get(s['name'], s['name'])}")
                sec_ents.append(s["entropy"])
                sec_cols.append(col)
    x2 = np.arange(len(sec_names))
    b2 = ax2.bar(x2, sec_ents, width=0.58, color=sec_cols, edgecolor=kit.BLACK, lw=0.62, zorder=3)
    for b, c in zip(b2, sec_cols):
        if c == kit.QUANT_COLORS["ice"]:
            b.set_hatch("///")
        elif c == kit.QUANT_COLORS["crimson"]:
            b.set_hatch("\\\\\\")
    ax2.axhline(7.0, color=kit.BLACK, lw=0.8, ls="--", zorder=2)
    ax2.set_xticks(x2)
    ax2.set_xticklabels(sec_names, fontsize=5.6)
    ax2.set_ylim(0, 10.3)
    ax2.set_yticks([0, 2, 4, 6, 8])
    ax2.set_ylabel("节区 Shannon 熵")
    ax2.set_xlabel("(b) 白程序 / 黑加载库 / 核心载荷各 PE 节区信息熵对比")

    # Legend proxies on ax2
    from matplotlib.patches import Patch
    handles = [
        Patch(facecolor=kit.QUANT_COLORS["ice"], edgecolor=kit.BLACK, hatch="///", label="白.exe"),
        Patch(facecolor=kit.QUANT_COLORS["crimson"], edgecolor=kit.BLACK, hatch="\\\\\\", label="黑.dll"),
        Patch(facecolor=kit.QUANT_COLORS["navy"], edgecolor=kit.BLACK, label="核 Server64"),
    ]
    kit.ieee_legend(ax2, handles=handles, loc="upper left", ncol=3, columnspacing=0.9)

    kit.save_quant_figure(fig, FIG_DIR / "fig05_dll_bloat", dpi=400)


# ==============================================================================
# Fig 06: Stage 3 Reflective PE Loader & Huffman Unpacking Pipeline
# ==============================================================================
def build_fig06():
    fig, ax = kit.canvas(168.0, 92.0, font_dir=FONT_DIR, status="FINAL-F06")

    kit.zone(ax, 3.0, 3.0, 162.0, 36.0, "阶段 A · 动态 API 解析 / 魔数定位（偏移 0x0000–0x0d3f）", head_h=5.8, title_pt=7.4)
    a1 = kit.card(ax, 6.0, 11.5, 46.0, 24.5, "1. PEB 链遍历 (0x750)",
                  ["读取 gs:[0x60] -> Ldr 链表", "逐模块读取导出表名称数组", "不留静态 IAT 痕迹"],
                  head_fill=kit.FILLS["teal"], head_h=5.2, head_pt=7.0, body_pt=6.3)
    a2 = kit.card(ax, 61.0, 11.5, 46.0, 24.5, "2. ROR-13 哈希匹配",
                  ["大写归一化 DLL + API 哈希和", "解析 ZwAllocate/Protect/Free", "解析 LoadLibraryA / GetProcAddress"],
                  head_fill=kit.FILLS["peach"], head_h=5.2, head_pt=7.0, body_pt=6.3)
    a3 = kit.card(ax, 116.0, 11.5, 46.0, 24.5, "3. 校验魔数扫描 (0x818)",
                  ["首字节 0xFE / 次字节 0xFA / 尾 0xFF", "8 字节算术和恒等于 0x708", "命中偏移 0x0d40 (长 539,544 B)"],
                  head_fill=kit.FILLS["blue"], head_h=5.2, head_pt=7.0, body_pt=6.3)
    kit.connector(ax, [a1["right"], a2["left"]])
    kit.connector(ax, [a2["right"], a3["left"]])

    kit.zone(ax, 3.0, 44.5, 162.0, 34.5, "阶段 B · Huffman 解压 / 无头 PE 反射映射（0x49c -> 0xae5 -> 0xd17）", head_h=5.8, title_pt=7.4)
    b1 = kit.card(ax, 6.0, 53.0, 46.0, 23.0, "4. Huffman 解压缩 (0x49c)",
                  ["1,028 B 头部 (频表+明文长)", "12-bit 查找表高速解出比特流", "输出 672,256 B 核心镜像"],
                  head_fill=kit.FILLS["peach"], head_h=5.2, head_pt=7.0, body_pt=6.3)
    b2 = kit.card(ax, 61.0, 53.0, 46.0, 23.0, "5. 无 MZ 反射映射",
                  ["忽略随机化 DOS 头及清零 PE 签名", "按 e_lfanew=0x110 映射 5 个节区", "处理 DIR64 重定位与 24 库 IAT"],
                  head_fill=kit.FILLS["rose"], head_h=5.2, head_pt=7.0, body_pt=6.3)
    b3 = kit.card(ax, 116.0, 53.0, 46.0, 23.0, "6. 分节赋权启动",
                  ["ZwProtectVirtualMemory 设 RX/RW", "ZwFree 释放临时明文缓冲 (0x0a56)", "调用 DllMain(base, 1) @ 0x8e7e0"],
                  head_fill=kit.FILLS["teal"], head_h=5.2, head_pt=7.0, body_pt=6.3)
    kit.connector(ax, [b1["right"], b2["left"]])
    kit.connector(ax, [b2["right"], b3["left"]])

    # Connect Stage A -> Stage B cleanly down right/left channel
    kit.connector(ax, [(139.0, 36.0), (139.0, 41.8), (29.0, 41.8), (29.0, 53.0)])
    clean_tag(ax, 84.0, 41.8, "定位压缩流首址 0x0d4c", width=34.0, height=4.0, size_pt=6.2)

    kit.swatch_legend(ax, y_rule=82.2, items=[
        (kit.FILLS["blue"], "魔数定位输入"),
        (kit.FILLS["teal"], "解析执行步骤"),
        (kit.FILLS["peach"], "哈希解压结构"),
        (kit.FILLS["rose"], "无头反射映射"),
    ], y_row=86.8, x0=3.0, x1=165.0, size_pt=7.0)
    kit.export(fig, FIG_DIR / "fig06_reflective_flow", dpi=400)
    plt.close(fig)


# ==============================================================================
# Fig 07: Rainmeter.bin Full 32KB Chunks + Fine 12KB Zoom at 0x0d40 (Quantitative)
# ==============================================================================
def build_fig07():
    kit.init_plot_b_rc(target_pt=8.0, font_dir=FONT_DIR)
    chunks = DATA["rbin_structure"]["chunks_32k"]
    fine = DATA["rbin_structure"]["fine_512"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(168.0 / 25.4, 66.0 / 25.4), dpi=300)
    fig.subplots_adjust(left=0.08, right=0.985, top=0.93, bottom=0.19, wspace=0.24)
    kit.style_plot_b_axes([ax1, ax2], minor_x=True, minor_y=True)

    cx = [c["offset_kb"] for c in chunks]
    cy = [c["entropy"] for c in chunks]
    ax1.plot(cx, cy, color=kit.QUANT_COLORS["navy"], lw=1.35, marker="s", ms=3.8,
             markerfacecolor=kit.WHITE, markeredgewidth=1.0, label="32 KiB 块熵", zorder=4)
    ax1.axhline(7.9293, color=kit.QUANT_COLORS["crimson"], lw=0.95, ls="--", label="整文件均熵 (7.93)", zorder=3)
    ax1.set_ylim(7.55, 8.05)
    ax1.set_xlabel("(a) 全文件 32 KiB 分块熵偏移 (KiB)")
    ax1.set_ylabel("块 Shannon 熵 (bits/byte)")
    kit.ieee_legend(ax1, loc="lower left")

    fx = [d["offset_bytes"] / 1024.0 for d in fine]
    fy = [d["entropy"] for d in fine]
    marker_kb = 0x0d40 / 1024.0
    ax2.plot(fx, fy, color=kit.QUANT_COLORS["navy"], lw=1.35, marker="o", ms=3.8,
             markerfacecolor=kit.WHITE, markeredgewidth=1.0, label="512 B 滑窗熵", zorder=4)
    ax2.axvline(marker_kb, color=kit.QUANT_COLORS["crimson"], lw=1.05, ls="--", label="0x0d40 魔数边界", zorder=3)
    ax2.axvspan(0.0, marker_kb, facecolor=kit.QUANT_COLORS["apricot"], alpha=0.55, hatch="///",
                edgecolor=kit.BLACK, lw=0.4, zorder=1, label="Shellcode 区")
    ax2.set_xlim(0, 11.6)
    ax2.set_ylim(3.5, 8.2)
    ax2.set_xlabel("(b) 起始 12 KiB 滑窗熵偏移 (KiB)")
    ax2.set_ylabel("局部 Shannon 熵 (bits/byte)")
    kit.ieee_legend(ax2, loc="lower right")

    axins = ax2.inset_axes([0.45, 0.34, 0.48, 0.38])
    kit.style_plot_b_axes(axins, minor_x=False, minor_y=False)
    axins.plot(fx[:12], fy[:12], color=kit.QUANT_COLORS["navy"], lw=1.05, marker="o", ms=2.8, markerfacecolor=kit.WHITE)
    axins.axvline(marker_kb, color=kit.QUANT_COLORS["crimson"], lw=0.85, ls="--")
    axins.set_xlim(1.9, 5.3)
    axins.set_ylim(3.4, 8.1)
    axins.set_yticks([4, 5, 6, 7, 8])
    axins.tick_params(labelsize=5.5)
    axins.set_title("0x0d40 跃迁放大", fontsize=6.0, pad=3.2)

    kit.save_quant_figure(fig, FIG_DIR / "fig07_rbin_entropy", dpi=400)


# ==============================================================================
# Fig 08: Server64.dll Dual-Layer Crypto Pipeline (AES-128-ECB + Masked ChaCha20)
# ==============================================================================
def build_fig08():
    fig, ax = kit.canvas(168.0, 86.0, font_dir=FONT_DIR, status="FINAL-F08")

    # Top path: AES-128-ECB String & Key Decryption
    kit.zone(ax, 3.0, 3.0, 162.0, 31.0, "第一层 · 编译期逐串独立密钥 AES-128-ECB（全库 727 处调用，支持 CPUID AES-NI）", head_h=5.6, title_pt=7.3)
    e1 = kit.card(ax, 6.0, 11.0, 44.0, 20.0, ".rdata (RVA 0x936a0)",
                  ["3 × 16 B 加密字节流 (文件 0x928a0)", "逐串附带 64-bit 种子常量"],
                  head_fill=kit.FILLS["peach"], head_h=5.0, head_pt=7.0, body_pt=6.1)
    e2 = kit.card(ax, 60.0, 11.0, 48.0, 20.0, "AES-128-ECB 解密核 (0x62b81)",
                  ["fn_62fb4 拼接 16B 密钥", "CPUID bit25 切换 AES-NI"],
                  head_fill=kit.FILLS["teal"], head_h=5.0, head_pt=7.0, body_pt=6.3)
    e3 = kit.card(ax, 118.0, 11.0, 44.0, 20.0, "明文密钥 / 敏感串",
                  ["解出 41 B 主密钥串", "还原 564 条去重恶意串"],
                  head_fill=kit.FILLS["blue"], head_h=5.0, head_pt=7.0, body_pt=6.3)
    kit.connector(ax, [e1["right"], e2["left"]])
    kit.connector(ax, [e2["right"], e3["left"]])

    # Bottom path: Masked DJB ChaCha20 Config Decryption
    kit.zone(ax, 3.0, 40.0, 162.0, 33.5, "第二层 · DJB ChaCha20 + 64 字节周期位掩码配置还原（0x05fe3 -> 0x6258c -> 0x7b717）", head_h=5.6, title_pt=7.2)
    c1 = kit.card(ax, 6.0, 48.0, 44.0, 22.5, ".data 密文 (RVA 0x9f040)",
                  ["长 2,708 B (文件偏移 0x9d440)", "含 4 组 0x10c 字节 C2 槽", "块内每 3 字节现 0x00 特征"],
                  head_fill=kit.FILLS["peach"], head_h=5.0, head_pt=7.0, body_pt=6.1)
    c2 = kit.card(ax, 60.0, 48.0, 48.0, 22.5, "掩码 ChaCha20 核 (0x7b717)",
                  ["key32=主密钥前 32 B / ctr=1", "nonce8=前 8 B / 10 双轮", "ks[i] & mask64[i] (RVA 0x96041)"],
                  head_fill=kit.FILLS["rose"], head_h=5.0, head_pt=7.0, body_pt=6.2)
    c3 = kit.card(ax, 118.0, 48.0, 44.0, 22.5, "明文上线驻留配置",
                  ["C2: 43[.]134[.]215[.]206:2222", "协议 WS · 分组 1220", "服务 USOPrivate / 三件套"],
                  head_fill=kit.FILLS["blue"], head_h=5.0, head_pt=7.0, body_pt=6.2)
    kit.connector(ax, [c1["right"], c2["left"]])
    kit.connector(ax, [c2["right"], c3["left"]])

    # Feed decrypted 41B key from e3 down to c2
    kit.connector(ax, [(140.0, 31.0), (140.0, 37.2), (84.0, 37.2), (84.0, 48.0)])
    clean_tag(ax, 112.0, 37.2, "注入 32B 密钥 + 8B Nonce", width=36.0, height=4.0, size_pt=6.1)

    kit.swatch_legend(ax, y_rule=76.8, items=[
        (kit.FILLS["peach"], "磁盘密文结构"),
        (kit.FILLS["teal"], "分组解密引擎"),
        (kit.FILLS["rose"], "掩码流密码"),
        (kit.FILLS["blue"], "明文配置输出"),
    ], y_row=81.4, x0=3.0, x1=165.0, size_pt=7.0)
    kit.export(fig, FIG_DIR / "fig08_crypto_pipeline", dpi=400)
    plt.close(fig)


# ==============================================================================
# Fig 09: Server64.dll Core Radial Subsystem Dissection (F-C + Hollow Zoom)
# ==============================================================================
def build_fig09():
    fig, ax = kit.canvas(168.0, 102.0, font_dir=FONT_DIR, status="FINAL-F09")

    p_in1 = icon_card(ax, 4.0, 6.0, 42.0, 22.0, "多协议加密通信层",
                      ["WS / WSS / HTTP / TCP / KCP", "自研 TLS 1.3 (AES-GCM)", "回连 43[.]134[.]215[.]206"],
                      "globe", head_fill=kit.FILLS["blue"], head_h=5.6, head_pt=7.0, body_pt=6.4)
    p_in2 = icon_card(ax, 4.0, 35.0, 42.0, 24.0, "远控监视插件",
                      ["xscreen: DXGI/H.264 硬编", "PrivacyScreenClass 黑屏", "xkeylog / xvideo / xchat"],
                      "terminal", head_fill=kit.FILLS["teal"], head_h=5.6, head_pt=7.0, body_pt=6.4)
    p_in3 = icon_card(ax, 4.0, 66.0, 42.0, 23.0, "内网系统接管",
                      ["xfile / xshell / xregistry", "xproxy / xjoin 内网穿透", "xevlog 删日志 / VSS 卷影"],
                      "nodes", head_fill=kit.FILLS["peach"], head_h=5.6, head_pt=7.0, body_pt=6.4)

    icon_card(ax, 58.0, 23.0, 50.0, 50.0, "Server64.dll (ServerRs)",
              ["Rust x64 核心远控中枢", "672,256 B 无 MZ 驻留", "727 处 AES-128 字符串",
               "批次标签: 1220 · 0x02072024", "服务伪装: USOPrivate Kit", "RtlSetProcessIsCritical 防杀"],
              "cpu", head_fill=kit.FILLS["teal"], head_h=6.6, head_pt=7.4, body_pt=6.6)

    # Left <-> Center hollow zoom links
    hollow_zoom(ax, (46.0, 17.0), (58.0, 34.0))
    hollow_zoom(ax, (46.0, 47.0), (58.0, 47.0))
    hollow_zoom(ax, (46.0, 77.5), (58.0, 62.0))

    icon_card(ax, 120.0, 6.0, 44.0, 24.0, "UAC 绕过提权",
              ["PEB 伪装 explorer.exe", "COM Moniker + Appinfo RPC", "PPID 欺骗 / NetUserAdd"],
              "lock", head_fill=kit.FILLS["rose"], head_h=5.6, head_pt=7.0, body_pt=6.4)
    icon_card(ax, 120.0, 36.0, 44.0, 24.0, "杀软 / WFP 对抗",
              ["kill360 / killqqpc / BYOVD", "驱动 \\\\.\\GoFly 设备通信", "WMI 瘫痪 Defender / WFP"],
              "shield", head_fill=kit.FILLS["rose"], head_h=5.6, head_pt=7.0, body_pt=6.4)
    icon_card(ax, 120.0, 66.0, 44.0, 23.0, "Telegram 专项窃密",
              ["xtginfo 定位 5 账号 tdata", "rar.exe -m5 打包外传", "补丁 ProxyIcon 隐藏代理"],
              "target", head_fill=kit.FILLS["rose"], head_h=5.6, head_pt=7.0, body_pt=6.4)

    hollow_zoom(ax, (108.0, 34.0), (120.0, 18.0))
    hollow_zoom(ax, (108.0, 48.0), (120.0, 48.0))
    hollow_zoom(ax, (108.0, 62.0), (120.0, 77.5))

    kit.swatch_legend(ax, y_rule=93.5, items=LEGEND_4, y_row=98.0, x0=4.0, x1=164.0, size_pt=7.0)
    kit.export(fig, FIG_DIR / "fig09_server64_radial", dpi=400)
    plt.close(fig)


# ==============================================================================
# Fig 10: Server64.dll Imported DLL API Surface & Capability Category (Quantitative)
# ==============================================================================
def build_fig10():
    kit.init_plot_b_rc(target_pt=8.0, font_dir=FONT_DIR)
    imports = DATA["server64_imports"]

    # Derive exact category totals from verified 24-DLL import list (no fabrication)
    cat_map = {
        "进程/文件/内存\n(K32/ntdll/psapi)": ["KERNEL32.dll", "ntdll.dll", "psapi.dll"],
        "屏控/键鼠/剪贴板\n(USER32/GDI/gdip)": ["USER32.dll", "GDI32.dll", "gdiplus.dll"],
        "权限/服务/日志\n(ADVAPI32/wevt等)": ["ADVAPI32.dll", "wevtapi.dll", "netapi32.dll", "WTSAPI32.dll", "USERENV.dll"],
        "网络/防墙/加密\n(WS2/fwpuclnt等)": ["WS2_32.dll", "fwpuclnt.dll", "bcrypt.dll", "crypt32.dll", "WININET.dll", "IPHLPAPI.DLL", "MPR.dll"],
        "COM/RPC/卷影\n(ole/RPCRT4/VSS等)": ["ole32.dll", "oleaut32.dll", "RPCRT4.dll", "SHELL32.dll", "VSSAPI.DLL", "msvcrt.dll"],
    }
    imp_dict = {d["dll"]: d["api_count"] for d in imports}
    cat_labels = list(cat_map.keys())
    cat_vals = [sum(imp_dict.get(k, 0) for k in dlls) for dlls in cat_map.values()]
    total_apis = sum(d["api_count"] for d in imports)
    assert sum(cat_vals) == total_apis, f"Category sum mismatch: {sum(cat_vals)} vs {total_apis}"

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(168.0 / 25.4, 70.0 / 25.4), dpi=300)
    fig.subplots_adjust(left=0.105, right=0.985, top=0.93, bottom=0.19, wspace=0.60)
    kit.style_plot_b_axes([ax1, ax2], minor_x=False, minor_y=False, grid_axis="x")

    # Left: Top-12 imported DLLs
    top12 = imports[:12][::-1]
    n1 = [d["dll"].replace(".dll", "").replace(".DLL", "") for d in top12]
    v1 = [d["api_count"] for d in top12]
    y1 = np.arange(len(n1))
    c1 = [kit.QUANT_COLORS["crimson"] if nm in ("ADVAPI32", "USER32", "fwpuclnt", "bcrypt") else kit.QUANT_COLORS["navy"] for nm in n1]
    ax1.barh(y1, v1, height=0.64, color=c1, edgecolor=kit.BLACK, lw=0.65, zorder=3)
    for yi, cv in zip(y1, v1):
        ax1.text(cv + 2.2, yi, str(cv), ha="left", va="center", fontsize=6.3, color=kit.BLACK)
    ax1.set_yticks(y1)
    ax1.set_yticklabels(n1, fontsize=6.3)
    ax1.set_xlim(0, 136)
    ax1.set_xlabel("(a) 前 12 大导入库 API 计数")

    # Right: Capability category breakdown (all 24 DLLs, exact sum)
    y2 = np.arange(len(cat_labels))[::-1]
    c2 = [kit.QUANT_COLORS["navy"], kit.QUANT_COLORS["crimson"], kit.QUANT_COLORS["crimson"],
          kit.QUANT_COLORS["ice"], kit.QUANT_COLORS["apricot"]]
    h2 = ["", "", "\\\\\\", "///", ""]
    bars2 = ax2.barh(y2, cat_vals, height=0.58, color=c2, edgecolor=kit.BLACK, lw=0.68, zorder=3)
    for b, h in zip(bars2, h2):
        if h:
            b.set_hatch(h)
    for yi, cv in zip(y2, cat_vals):
        pct = cv / total_apis * 100.0
        ax2.text(cv + 2.5, yi, f"{cv} ({pct:.1f}%)", ha="left", va="center", fontsize=6.2, color=kit.BLACK)
    ax2.set_yticks(y2)
    ax2.set_yticklabels(cat_labels, fontsize=5.8)
    ax2.set_xlim(0, 178)
    ax2.set_xlabel(f"(b) 24 库共 {total_apis} 项 API 能力分布")

    kit.save_quant_figure(fig, FIG_DIR / "fig10_api_surface", dpi=400)


# ==============================================================================
# Fig 11: VulcanRAT207 Family Evolution (2026-10 vs 2026-12) with ui-atlas icons
# ==============================================================================
def build_fig11():
    fig, ax = kit.canvas(168.0, 108.0, font_dir=FONT_DIR, status="FINAL-F11-LINEAGE")

    kit.zone(ax, 3.0, 3.0, 72.0, 92.0, "2026-10 · VulcanRAT207.A（TA4922 基线）", tag_fill=kit.FILLS["blue"], head_h=6.0, title_pt=7.4)
    kit.zone(ax, 93.0, 3.0, 72.0, 92.0, "2026-12 · ServerRs（本案实测迭代）", tag_fill=kit.FILLS["teal"], head_h=6.0, title_pt=7.4)

    rows = [
        ("入口投递容器", "WhatsApp ZIP + Statement.exe 诱饵", kit.FILLS["blue"], "shield",
         "RAR5 + IMAPI2 .img 隐藏双黑件 (+h)", "MotW 弱化"),
        ("白加黑侧加载", "Intel vulkaninfo-64 -> vulkan-1.dll", kit.FILLS["teal"], "lock",
         "SkinInstaller -> Ord#8 (vkEnum...)", "模板继承"),
        ("免杀壳 / 反射", "NRV2E 内存解压 + PoolParty 注入", kit.FILLS["peach"], "layers",
         "96.02% WinRAR + .stub + 无头 Huffman", "Linker 14.52"),
        ("C2 / 变现对抗", "61[.]18[.]208[.]27:8888 (AS22160)", kit.FILLS["rose"], "server",
         "43[.]134[.]215[.]206:2222 + 360/TG", "0x02072024"),
    ]
    ys = [12.0, 33.0, 54.0, 75.0]
    for idx, (title, left_b, fill_c, ico, right_b, tag_txt) in enumerate(rows):
        y = ys[idx]
        lc = icon_card(ax, 6.0, y, 66.0, 16.5, title, [left_b], ico, head_fill=fill_c, head_h=5.6, head_pt=7.0, body_pt=6.2)
        rc = icon_card(ax, 96.0, y, 66.0, 16.5, title, [right_b], ico, head_fill=fill_c, head_h=5.6, head_pt=7.0, body_pt=6.2)
        kit.connector(ax, [lc["right"], rc["left"]], arrow=True)
        clean_tag(ax, 84.0, y + 8.25, tag_txt, width=19.0, height=4.2, size_pt=5.8)

    kit.swatch_legend(ax, y_rule=98.8, items=[
        (kit.FILLS["blue"],  "容器投递演化"),
        (kit.FILLS["teal"],  "白加黑壳演化"),
        (kit.FILLS["peach"], "免杀解包升级"),
        (kit.FILLS["rose"],  "C2 对抗升级"),
    ], y_row=103.5, x0=3.0, x1=165.0, size_pt=7.0)
    kit.export(fig, FIG_DIR / "fig11_lineage_evolution", dpi=400)
    plt.close(fig)


# ==============================================================================
# Fig 12: Industrial Build Timeline & Multi-Dim Attribution Coverage
# ==============================================================================
def build_fig12():
    kit.init_plot_b_rc(target_pt=8.0, font_dir=FONT_DIR)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(168.0 / 25.4, 68.0 / 25.4), dpi=300)
    fig.subplots_adjust(left=0.125, right=0.985, top=0.92, bottom=0.20, wspace=0.50)
    kit.style_plot_b_axes([ax1, ax2], minor_x=False, minor_y=False, grid_axis="x")

    # Left: Exact positive build-pipeline intervals (hours, UTC+8):
    # Core (12-17 22:04:50) -> Loader (12-20 23:32:46) = 73.47 h
    # Loader (12-20 23:32:46) -> Hot-drop (12-21 11:05:17) = 11.54 h
    # Total pipeline span (12-17 22:04:50 -> 12-21 11:05:17) = 85.01 h (exact sum)
    stages = [
        "黑壳 -> 诱饵热投\n(12-20 -> 12-21)",
        "核心 -> 黑壳封包\n(12-17 -> 12-20)",
        "全链构建总跨度\n(12-17 -> 12-21)",
    ]
    durations_h = [11.54, 73.47, 85.01]
    y1 = np.arange(len(stages))
    c1 = [kit.QUANT_COLORS["crimson"], kit.QUANT_COLORS["navy"], kit.QUANT_COLORS["ice"]]
    h1 = ["\\\\\\", "", "///"]
    bars1 = ax1.barh(y1, durations_h, height=0.50, color=c1, edgecolor=kit.BLACK, lw=0.72, zorder=3)
    for b, h in zip(bars1, h1):
        if h:
            b.set_hatch(h)
    lbls1 = ["11.5 h (次日热投)", "73.5 h (批次 1220)", "85.0 h (完整周期)"]
    for yi, hv, txt in zip(y1, durations_h, lbls1):
        ax1.text(hv + 2.8, yi, txt, ha="left", va="center", fontsize=6.0, color=kit.BLACK)
    ax1.set_yticks(y1)
    ax1.set_yticklabels(stages, fontsize=5.9)
    ax1.set_xlim(0, 148)
    ax1.set_xticks([0, 25, 50, 75, 100])
    ax1.set_xlabel("(a) 恶意组件工业化构建间隔 (小时, UTC+8)")

    # Right: Verified attribution & decryption closure rates (%)
    metrics = [
        "RIPE RIS 可见度\n(324/324)",
        "C2 槽位一致性\n(4/4)",
        "ROR-13 命中率\n(6/6)",
        "10 维血缘对齐\n(10/10)",
        "AES-128 串还原\n(721/727)",
    ]
    rates = [100.0, 100.0, 100.0, 100.0, 721.0 / 727.0 * 100.0]
    y2 = np.arange(len(metrics))
    c2 = [kit.QUANT_COLORS["ice"], kit.QUANT_COLORS["ice"], kit.QUANT_COLORS["navy"],
          kit.QUANT_COLORS["crimson"], kit.QUANT_COLORS["navy"]]
    h2 = ["///", "///", "", "\\\\\\", ""]
    bars2 = ax2.barh(y2, rates, height=0.56, color=c2, edgecolor=kit.BLACK, lw=0.68, zorder=3)
    for b, h in zip(bars2, h2):
        if h:
            b.set_hatch(h)
    for yi, rv in zip(y2, rates):
        ax2.text(rv + 2.0, yi, f"{rv:.2f}%", ha="left", va="center", fontsize=6.0, color=kit.BLACK)
    ax2.set_yticks(y2)
    ax2.set_yticklabels(metrics, fontsize=5.9)
    ax2.set_xlim(0, 134)
    ax2.set_xticks([0, 20, 40, 60, 80, 100])
    ax2.set_xlabel("(b) 静态逆向与被动溯源证据闭合率 (%)")

    kit.save_quant_figure(fig, FIG_DIR / "fig12_timeline_pipeline", dpi=400)


# ==============================================================================
# Fig 13: Passive C2 Infrastructure Topology & Neighbor /24 Analysis
# ==============================================================================
def build_fig13():
    fig, ax = kit.canvas(168.0, 106.0, font_dir=FONT_DIR, status="FINAL-F13-INFRA")

    icon_zone(ax, 3.0, 3.0, 162.0, 48.5, "AS132203 · 腾讯云香港前缀 43[.]134[.]192[.]0/19（APNIC: ACEVILLEPTELTD-SG）", "globe", head_h=5.8, title_pt=7.2)

    n1 = icon_card(ax, 6.0, 11.8, 49.0, 36.2, "目标 CVM · 43[.]134[.]215[.]206",
                   ["地理定位: 中国香港 (MaxMind 100%)", "RIS 全球路由可见度: 324/324",
                    "PTR: NXDOMAIN / CT 证书: 0 条", "RPKI: unknown / 4 槽位全一致", "滥用联系: abuse[@]tencent[.]com"],
                   "server", head_fill=kit.FILLS["blue"], head_h=5.4, head_pt=6.6, body_pt=6.0)
    n2 = icon_card(ax, 60.5, 11.8, 49.0, 36.2, "Shodan 被动端口暴露面",
                   ["135 (MSRPC) / 445 (SMB)", "SMB 命中 CVE-2020-0796 特征",
                    "3389 (RDP, self-signed 证书)", "5985 / 47001 (WinRM HTTPAPI)", "实证 Windows Server GUI 主控"],
                   "terminal", head_fill=kit.FILLS["rose"], head_h=5.4, head_pt=6.7, body_pt=6.0)
    n3 = icon_card(ax, 115.0, 11.8, 47.0, 36.2, "同 /24 邻近段采样 (.200–.212)",
                   ["除目标 .206 外邻近 12 IP", "10 个 IP 无公开缓存 (404)",
                    ".202: 代理节点 (22 / 3128)", ".212: Web (22/80/443/9090)", "结论: 常规弹性公网池散租单机"],
                   "nodes", head_fill=kit.FILLS["peach"], head_h=5.4, head_pt=6.6, body_pt=6.0)
    kit.connector(ax, [n1["right"], n2["left"]], arrow=True)
    kit.connector(ax, [n2["right"], n3["left"]], arrow=False, role="gradient")

    # Bottom comparison & hot-drop service
    b1 = icon_card(ax, 3.0, 61.5, 71.5, 31.5, "热启恶意监听服务（未入 Shodan 快照）",
                   ["端口: TCP/2222 裸 IP WebSocket（批次 1220）",
                    "24 h 内现启监听，仅响应 RFC 6455 + 0x02072024",
                    "低 OPSEC 运维特征: 暴露 3389 RDP、曝光即弃"],
                   "shield", head_fill=kit.FILLS["teal"], head_h=5.5, head_pt=6.8, body_pt=6.1)
    b2 = icon_card(ax, 93.5, 61.5, 71.5, 31.5, "历史对照 · 2026-10 VulcanRAT207.A (AS22160)",
                   ["C2: 61[.]18[.]208[.]27:8888 (INIsmart / IPXO HK)",
                    "2026-12 复查 Shodan 返回 404（披露后已退役）",
                    "共性: 锁定香港低延迟 + 4 位叠号端口 + 跨云轮换"],
                   "globe", head_fill=kit.FILLS["blue"], head_h=5.5, head_pt=6.6, body_pt=6.0)

    kit.connector(ax, [(30.5, 48.0), (30.5, 61.5)], arrow=True)
    clean_tag(ax, 53.5, 56.5, "24 h 热启 C2 服务", width=29.0, height=3.9, size_pt=6.0)
    kit.connector(ax, [b2["left"], b1["right"]], role="gradient", arrow=True)
    clean_tag(ax, 84.0, 71.5, "跨云迁移", width=15.0, height=3.9, size_pt=5.8)

    kit.swatch_legend(ax, y_rule=96.5, items=[
        (kit.FILLS["blue"],  "云商节点档案"),
        (kit.FILLS["teal"],  "热启监听服务"),
        (kit.FILLS["peach"], "邻近网段采样"),
        (kit.FILLS["rose"],  "公网高危暴露"),
    ], y_row=101.2, x0=3.0, x1=165.0, size_pt=7.0)
    kit.export(fig, FIG_DIR / "fig13_infra_topology", dpi=400)
    plt.close(fig)


# ==============================================================================
# Fig 14: 50-Byte Wire Frame & Zero-Key Deterministic PCAP Verifier
# ==============================================================================
def build_fig14():
    fig, ax = kit.canvas(168.0, 100.0, font_dir=FONT_DIR, status="FINAL-F14-WIRE")

    # Zone 1: Minimal HTTP/1.1 WS Upgrade Fingerprint
    icon_zone(ax, 3.0, 3.0, 162.0, 21.5, "外层极简 WebSocket 握手（0x08f67–0x092a7，缺失 UA / Origin / Accept-Encoding）", "nodes", head_h=5.6, title_pt=7.2)
    w1 = kit.box(ax, 6.0,   11.2, 30.0, 10.6, fill=kit.FILLS["blue"], text="GET / HTTP/1.1\n极简固定请求行", size_pt=6.1, node_id="ws1")
    w2 = kit.box(ax, 39.5,  11.2, 46.0, 10.6, fill=kit.FILLS["blue"], text="Host: 43[.]134[.]215[.]206:2222\n裸 IPv4 直连无域名", size_pt=6.1, node_id="ws2")
    w3 = kit.box(ax, 89.0,  11.2, 33.5, 10.6, fill=kit.FILLS["neutral"], text="Upgrade: websocket\nConnection: Upgrade", size_pt=6.1, node_id="ws3")
    w4 = kit.box(ax, 126.0, 11.2, 36.0, 10.6, fill=kit.FILLS["neutral"], text="Sec-WebSocket-Key\nVersion: 13 (RFC6455)", size_pt=6.1, node_id="ws4")
    kit.connector(ax, [w1["right"], w2["left"]], arrow=False)
    kit.connector(ax, [w2["right"], w3["left"]], arrow=False)
    kit.connector(ax, [w3["right"], w4["left"]], arrow=False)

    # Zone 2: 50-byte (0x32) Binary Wire Header Layout
    icon_zone(ax, 3.0, 29.0, 162.0, 27.5, "内层 50 字节（0x32）应用协议帧头布局（序列化 0x3fc7f / 反序列化 0x3fb78）", "layers", head_h=5.6, title_pt=7.2)

    # Offset ruler ticks above boxes
    segs = [
        (6.0,   20.0, "0x00..0x03", "key_len\n4 B 明文", kit.FILLS["peach"]),
        (26.0,  34.0, "0x04..0x11", "key_buf (14 B)\n明文随包携带", kit.FILLS["peach"]),
        (60.0,  28.0, "0x12..0x19", "session_id\n8 B 密文", kit.FILLS["teal"]),
        (88.0,  46.0, "0x1A..0x2D", "f_0c / cmd / len / flags / seq\n20 B 密文 (5 × uint32)", kit.FILLS["teal"]),
        (134.0, 28.0, "0x2E..0x31", "0x02072024\n4 B 魔数校验", kit.FILLS["rose"]),
    ]
    for x0, sw, off_lbl, txt, fc in segs:
        kit.label(ax, x0 + sw / 2.0, 38.0, off_lbl, 6.0, bold=True, ha="center", va="center", slot_mm=sw - 1.0, owner=off_lbl)
        kit.box(ax, x0, 40.5, sw, 13.2, fill=fc, text=txt, size_pt=6.0, bold=(fc == kit.FILLS["rose"]), node_id=off_lbl)

    # Zone 3: Zero-Master-Key Offline PCAP Verification Flow (clean vertical gap so arrows never cross header text)
    icon_zone(ax, 3.0, 65.5, 162.0, 26.5, "无主密钥确定性离线验真管道（0x7ba8a -> 0x7b717 -> 0x6217e）", "lock", head_h=5.6, title_pt=7.2)

    v1 = kit.card(ax, 6.0,   73.4, 46.0, 16.2, "1. 构造 32 B 逐包密钥",
                  ["截断 min(key_len, 14) 后零填 32 B", "取前 8 B 为 DJB Nonce"],
                  head_fill=kit.FILLS["peach"], head_h=4.8, head_pt=6.6, body_pt=5.9)
    v2 = kit.card(ax, 61.0,  73.4, 46.0, 16.2, "2. DJB ChaCha20 解密",
                  ["state[12]=1, 强制 state[13]=0", "异或解出 [0x12..0x31] 32 B 明文"],
                  head_fill=kit.FILLS["teal"], head_h=4.8, head_pt=6.6, body_pt=5.9)
    v3 = kit.card(ax, 116.0, 73.4, 46.0, 16.2, "3. 强校验 0x02072024",
                  ["偏移 0x2E 小端 24 20 07 02", "零密钥误报率 2^-32 ≈ 2.3e-10"],
                  head_fill=kit.FILLS["rose"], head_h=4.8, head_pt=6.6, body_pt=5.9)
    kit.connector(ax, [v1["right"], v2["left"]])
    kit.connector(ax, [v2["right"], v3["left"]])

    # Vertical linkages terminate cleanly on Zone 3 top border (zero wire crossing header text!)
    kit.connector(ax, [(84.0, 21.8), (84.0, 29.0)])
    kit.connector(ax, [(43.0, 53.7), (43.0, 65.5)])
    clean_tag(ax, 43.0, 60.5, "明文密钥输入 (0x00..0x11)", width=36.0, height=3.8, size_pt=5.8)
    kit.connector(ax, [(111.0, 53.7), (111.0, 65.5)], role="gradient")
    clean_tag(ax, 111.0, 60.5, "32 B 密文段输入 (0x12..0x31)", width=39.0, height=3.8, size_pt=5.8)

    kit.swatch_legend(ax, y_rule=94.2, items=[
        (kit.FILLS["blue"],  "极简握手头"),
        (kit.FILLS["peach"], "随包明文密钥"),
        (kit.FILLS["teal"],  "ChaCha20 密文"),
        (kit.FILLS["rose"],  "魔数校验锚点"),
    ], y_row=97.6, x0=3.0, x1=165.0, size_pt=7.0)
    kit.export(fig, FIG_DIR / "fig14_wire_protocol", dpi=400)
    plt.close(fig)


# ==============================================================================
# Fig 15: Diamond Model of Intrusion Analysis (Orthogonal + ui-atlas icons)
# ==============================================================================
def build_fig15():
    fig, ax = kit.canvas(168.0, 112.0, font_dir=FONT_DIR, status="FINAL-F15-DIAMOND")

    # Top vertex: Adversary
    top = icon_card(ax, 49.0, 3.5, 70.0, 22.0, "对手 · Adversary（B2）",
                    ["银狐 Silver Fox 生态 / TA4922 关联集群",
                     "简体中文原生 Rust/C++ 开发团队（UTC+8 作息）",
                     "经济变现导向：凭证窃取与网银暗箱操作"],
                    "actor", head_fill=kit.FILLS["rose"], head_h=5.6, head_pt=7.0, body_pt=6.0)

    # Left vertex: Capability
    left = icon_card(ax, 3.0, 40.5, 51.0, 31.0, "能力 · Capability（A1）",
                     ["VulcanRAT207 (ServerRs Rust 版)",
                      "IMAPI2 镜像 + 96% WinRAR 膨胀",
                      "analplug .stub + 无头 Huffman",
                      "双 BYOVD (PoisonX / GoFly)",
                      "H.264 黑屏 + TG 5 账号窃密"],
                     "cpu", head_fill=kit.FILLS["teal"], head_h=5.6, head_pt=6.8, body_pt=5.9)

    # Center nexus: Core Cryptographic / Build Anchor
    hub = kit.card(ax, 61.5, 45.5, 45.0, 21.0, "跨维同源铁证 · A1",
                   ["魔数 0x02072024 (50B 头)",
                    "analplug PDB + 互斥体",
                    "MSVC Linker 14.52 共建"],
                   head_fill=kit.FILLS["neutral"], head_h=5.2, head_pt=6.7, body_pt=5.9)

    # Right vertex: Infrastructure
    right = icon_card(ax, 114.0, 40.5, 51.0, 31.0, "基础设施 · Infra（A2）",
                      ["43[.]134[.]215[.]206:2222 (WS)",
                       "腾讯云香港 AS132203 (43[.]134/19)",
                       "暴露 135/445/3389/5985 CVM",
                       "单机散租、24 h 现启、曝光即弃",
                       "前序 AS22160 61[.]18[.]208[.]27"],
                      "server", head_fill=kit.FILLS["blue"], head_h=5.6, head_pt=6.8, body_pt=5.9)

    # Bottom vertex: Victim
    bot = icon_card(ax, 49.0, 81.5, 70.0, 20.5, "受害者 · Victim（A2）",
                    ["中国大陆 / 中文办公环境企业员工、HR 与财务人员",
                     "岁末裁员补偿（12.21）高敏社工诱饵定向触达",
                     "核心失陷资产：网银、加密钱包、Telegram 会话"],
                    "target", head_fill=kit.FILLS["peach"], head_h=5.6, head_pt=7.0, body_pt=6.0)

    # Strictly orthogonal outer diamond edges + clean tags (ZERO diagonal segments!)
    kit.connector(ax, [(49.0, 14.5), (28.5, 14.5), (28.5, 40.5)], arrow=True)
    clean_tag(ax, 28.5, 29.0, "夜间构建出包", width=22.0, height=3.8, size_pt=5.9)

    kit.connector(ax, [(119.0, 14.5), (139.5, 14.5), (139.5, 40.5)], arrow=True)
    clean_tag(ax, 139.5, 29.0, "香港云单机租用", width=24.0, height=3.8, size_pt=5.9)

    kit.connector(ax, [(28.5, 71.5), (28.5, 91.75), (49.0, 91.75)], arrow=True)
    clean_tag(ax, 28.5, 79.5, "白加黑定向窃密", width=24.0, height=3.8, size_pt=5.9)

    kit.connector(ax, [(139.5, 71.5), (139.5, 91.75), (119.0, 91.75)], arrow=True)
    clean_tag(ax, 139.5, 79.5, "WS 低延迟回连", width=23.0, height=3.8, size_pt=5.9)

    # Axial orthogonal links through center hub (hollow zoom anchor rings)
    hollow_zoom(ax, (84.0, 25.5), (84.0, 45.5))
    hollow_zoom(ax, (84.0, 66.5), (84.0, 81.5))
    hollow_zoom(ax, (54.0, 56.0), (61.5, 56.0))
    hollow_zoom(ax, (106.5, 56.0), (114.0, 56.0))
    clean_tag(ax, 84.0, 35.5, "社会工程窗口", width=21.0, height=3.8, size_pt=5.8)

    kit.swatch_legend(ax, y_rule=105.0, items=[
        (kit.FILLS["rose"],  "对手画像节点"),
        (kit.FILLS["teal"],  "载荷能力节点"),
        (kit.FILLS["blue"],  "网络设施节点"),
        (kit.FILLS["peach"], "受害目标节点"),
    ], y_row=109.0, x0=3.0, x1=165.0, size_pt=7.0)
    kit.export(fig, FIG_DIR / "fig15_diamond_model", dpi=400)
    plt.close(fig)


def make_contact_sheets():
    """Build 2x2 color + grayscale contact sheets for mandatory visual inspection (G18)."""
    names = [
        "fig01_killchain", "fig02_stage_metrics", "fig03_container_layout", "fig04_sideload_stub",
        "fig05_dll_bloat", "fig06_reflective_flow", "fig07_rbin_entropy", "fig08_crypto_pipeline",
        "fig09_server64_radial", "fig10_api_surface", "fig11_lineage_evolution", "fig12_timeline_pipeline",
        "fig13_infra_topology", "fig14_wire_protocol", "fig15_diamond_model",
    ]
    qa_dir = PROJ / "final_report" / "qa_sheets"
    qa_dir.mkdir(parents=True, exist_ok=True)
    for sheet_idx in range(0, len(names), 4):
        group = names[sheet_idx:sheet_idx + 4]
        ims = [Image.open(FIG_DIR / f"{n}.png").convert("RGB") for n in group]
        cell_w = 1350
        cell_h = 880
        pad = 24
        canvas = Image.new("RGB", (cell_w * 2 + pad * 3, cell_h * 2 + pad * 3), (255, 255, 255))
        for i, im in enumerate(ims):
            im.thumbnail((cell_w, cell_h), Image.Resampling.LANCZOS)
            r, c = divmod(i, 2)
            ox = pad + c * (cell_w + pad) + (cell_w - im.width) // 2
            oy = pad + r * (cell_h + pad) + (cell_h - im.height) // 2
            canvas.paste(im, (ox, oy))
        tag = f"sheet_{sheet_idx // 4 + 1}"
        canvas.save(qa_dir / f"{tag}_color.png")
        canvas.convert("L").save(qa_dir / f"{tag}_gray.png")
    print("Contact sheets saved to", qa_dir)


if __name__ == "__main__":
    for fn in (build_fig01, build_fig02, build_fig03, build_fig04, build_fig05,
               build_fig06, build_fig07, build_fig08, build_fig09, build_fig10,
               build_fig11, build_fig12, build_fig13, build_fig14, build_fig15):
        fn()
    make_contact_sheets()
    print("ALL 15 FINAL FIGURES GENERATED SUCCESSFULLY.")
