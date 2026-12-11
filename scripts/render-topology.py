"""生成「离线特征库与扫描工作流」拓扑图（纯 Pillow 绘制，便于随文档分发）。"""

from PIL import Image, ImageDraw, ImageFont

W, H = 1280, 1010
BG = (11, 15, 23)
BOX = (20, 27, 38)
BOX2 = (24, 34, 48)
LINE = (58, 72, 92)
TEXT = (226, 233, 243)
MUTED = (150, 163, 180)
ACCENT = (47, 129, 247)
GREEN = (46, 160, 67)
RED = (248, 81, 73)
YELLOW = (227, 179, 65)

FONT = "C:/Windows/Fonts/msyh.ttc"


def f(size, bold=False):
    try:
        return ImageFont.truetype("C:/Windows/Fonts/msyhbd.ttc" if bold else FONT, size)
    except Exception:
        return ImageFont.load_default()


img = Image.new("RGB", (W, H), BG)
d = ImageDraw.Draw(img)


def box(x, y, w, h, fill=BOX, outline=LINE, radius=12, width=2):
    d.rounded_rectangle([x, y, x + w, y + h], radius=radius, fill=fill, outline=outline, width=width)


def text(x, y, s, size=14, color=TEXT, bold=False):
    d.text((x, y), s, font=f(size, bold), fill=color)


def arrow(x1, y1, x2, y2, color=LINE, width=2):
    d.line([x1, y1, x2, y2], fill=color, width=width)
    # 箭头
    import math

    ang = math.atan2(y2 - y1, x2 - x1)
    for delta in (2.6, -2.6):
        d.line(
            [
                x2,
                y2,
                x2 + 12 * math.cos(ang + delta),
                y2 + 12 * math.sin(ang + delta),
            ],
            fill=color,
            width=width,
        )


# 标题
text(40, 28, "USBAV-Log 离线特征库 · 扫描工作流", 26, TEXT, True)
text(40, 66, "特征从哪来 → 怎么打包 → 运行时怎么用 → 结果落到哪里", 14, MUTED)

# ---------- 第一层：来源 ----------
box(40, 110, 330, 150)
text(58, 126, "① 官方病毒库（构建期）", 16, ACCENT, True)
text(58, 156, "database.clamav.net", 14, TEXT)
text(58, 180, "main.cvd  84.9 MB", 13, MUTED)
text(58, 202, "daily.cvd 22.4 MB", 13, MUTED)
text(58, 226, "bytecode.cvd 0.3 MB（未用）", 12, MUTED)

# ---------- 第二层：提取 ----------
box(40, 300, 330, 150)
text(58, 316, "② 提取哈希特征（构建期）", 16, ACCENT, True)
text(58, 346, "scripts/build-signatures.py", 14, TEXT)
text(58, 372, "解 CVD → .hdb(MD5) / .hsb(SHA256)", 13, MUTED)
text(58, 396, "输出 watchlist.bin", 13, MUTED)
text(58, 420, "541,975 条（MD5 541,750 / SHA256 225）", 12, YELLOW)

# ---------- 第三层：产物 ----------
box(40, 490, 330, 170)
text(58, 506, "③ 随包分发（安装后）", 16, ACCENT, True)
text(58, 536, "安装包：", 13, MUTED)
text(58, 558, r"C:\Program Files\USBAV-Log\tools\signatures" + "\\", 12, TEXT)
text(58, 580, "绿色版：", 13, MUTED)
text(58, 602, "<解压目录>" + chr(92) + "tools" + chr(92) + "signatures" + chr(92) + "watchlist.bin", 12, TEXT)
text(58, 628, "大小 30.9 MB · 卸载时保留/删除随安装器", 12, MUTED)

# ---------- 中间：运行时引擎 ----------
box(430, 110, 380, 250, BOX2)
text(450, 126, "④ 运行时：hashdb 引擎（Rust）", 16, GREEN, True)
text(450, 158, "启动：按 exe 同级路径定位 watchlist.bin", 13, MUTED)
text(450, 182, "加载：解析名字表 + 大小→哈希索引", 13, MUTED)
text(450, 206, "扫描：文件大小命中才读内容", 13, MUTED)
text(450, 230, "并行（2–8 线程）算 MD5 / SHA256", 13, MUTED)
text(450, 254, "命中 → 写 threats（等级 high）", 13, MUTED)
text(450, 284, "跳过：>32MB、媒体/镜像扩展名", 12, YELLOW)
text(450, 308, "实测：26,127 文件 / 56.7GB → 1.3 秒", 12, GREEN)
text(450, 332, "环境变量：USBAV_HASHDB / USBAV_HASHDB_MAX_BYTES", 11, MUTED)

# ---------- 其他引擎 ----------
box(430, 400, 380, 200, BOX2)
text(450, 416, "⑤ 其他引擎（可并存/可关）", 16, ACCENT, True)
text(450, 446, "heuristic   内置启发式（autorun/双扩展名/根目录 exe）", 12, TEXT)
text(450, 472, "hashlist    本地 SQLite 哈希库（可导入）", 12, TEXT)
text(450, 498, "clamav      可选：tools" + chr(92) + "clamav" + chr(92) + "clamscan.exe + 官方库", 12, TEXT)
text(450, 524, "defender    系统 Defender（大盘默认跳过，可手动深扫）", 12, TEXT)
text(450, 556, "白名单策略：scan.engines", 12, YELLOW)

# ---------- 数据库 ----------
box(430, 640, 380, 150, BOX2)
text(450, 656, "⑥ 结果落库（SQLite）", 16, GREEN, True)
text(450, 686, "服务模式：%PROGRAMDATA%" + chr(92) + "USBAV-Log" + chr(92) + "usbav.db", 12, TEXT)
text(450, 710, "绿色版：<解压目录>" + chr(92) + "data" + chr(92) + "usbav.db", 12, TEXT)
text(450, 736, "表：scan_jobs / threats / insert_events / active_drives", 12, MUTED)
text(450, 760, "审计：audit_log（每个动作留痕）", 12, MUTED)

# ---------- 右侧：消费方 ----------
box(880, 110, 360, 190, BOX2)
text(900, 126, "⑦ 界面与输出", 16, ACCENT, True)
text(900, 156, "设备流水卡片：红/黄威胁标识、杀毒按钮", 12, MUTED)
text(900, 180, "扫描弹窗：进度条 / 威胁明细（红黄字）", 12, MUTED)
text(900, 204, "历史查询：关键词高亮、按卷标/编号检索", 12, MUTED)
text(900, 228, "证据包：xlsx + html + manifest.sha256", 12, MUTED)
text(900, 252, "导出：Excel 台账 / 证据 zip", 12, MUTED)
text(900, 278, "离线可用：不依赖外网", 12, GREEN)

box(880, 340, 360, 150, BOX2)
text(900, 356, "⑧ 更新与运维", 16, ACCENT, True)
text(900, 386, "更新库：下载新 cvd → 跑脚本 → 重新打包", 12, MUTED)
text(900, 410, "应急：把新 watchlist.bin 覆盖到 tools" + chr(92) + "signatures" + chr(92), 12, MUTED)
text(900, 434, "限速/上限：USBAV_HASHDB_MAX_BYTES=64MB", 12, MUTED)
text(900, 462, "许可：ClamAV 库归 Cisco Talos（见 NOTICE.txt）", 12, YELLOW)

# 箭头

arrow(205, 262, 205, 298)
arrow(205, 452, 205, 488)
d.line([370, 560, 405, 560], fill=LINE, width=2)
d.line([405, 560, 405, 300], fill=LINE, width=2)
arrow(405, 300, 428, 300)  # 产物→引擎
arrow(810, 235, 878, 200)  # 引擎→界面

arrow(810, 460, 878, 420)  # 其他引擎→更新

# 图例
text(40, 820, "图例", 14, TEXT, True)
d.rectangle([40, 848, 60, 864], fill=GREEN)
text(70, 848, "已实现并实测", 12, MUTED)
d.rectangle([190, 848, 210, 864], fill=YELLOW)
text(220, 848, "需要注意的边界", 12, MUTED)
d.rectangle([380, 848, 400, 864], fill=RED)
text(410, 848, "需要人工授权（杀毒/删除）", 12, MUTED)

text(40, 884, "数据流总结：官方 cvd → 构建提取 watchlist.bin → 随安装包分发 → hashdb 引擎加载比对 → threats 落库 → 界面/证据包", 12, MUTED)
text(40, 908, "关键路径：<安装目录>" + chr(92) + "tools" + chr(92) + "signatures" + chr(92) + "watchlist.bin；数据库：%PROGRAMDATA%" + chr(92) + "USBAV-Log" + chr(92) + "usbav.db（服务模式）", 12, MUTED)
text(40, 932, "扫描耗时：26,127 文件 / 56.7 GB ≈ 1.3 秒（启发式 + hashdb）；Defender 全盘深扫 5–20 分钟，默认跳过", 12, MUTED)

import os
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
out = os.environ.get("USBAV_TOPO_OUT", os.path.join(REPO, "docs", "assets", "signature-workflow.png"))
img.save(out)
print("saved", out, img.size)
