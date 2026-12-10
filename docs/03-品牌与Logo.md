# 品牌与 Logo

- 标识名称：**USBAV-Log**
- 中文全称：U 盘安全归档与追溯系统
- 设计 / 署名：**梦神**
- 版本：Brand v1.0（2026-12）

![品牌展示](assets/brand-sheet.png)

---

## 一、设计思路

| 元素 | 含义 |
|---|---|
| 盾牌 | 安全防护：U 盘先查毒、再放行 |
| USB 三叉戟 | U 盘本体（圆点 / 方块 / 箭头对应 USB 图标的标准构成） |
| 两条记录线 | 归档与追溯：每次接入都留一条可检索的记录 |
| 圆角方形底板 | 桌面应用图标规范外形，任务栏/开始菜单可辨 |
| 蓝 → 青渐变 | 冷色安全语义；`#2F81F7` 主色，`#22D3EE` 强调色 |

字标 `USBAV`（白/墨）+ `-Log`（渐变）分离，强调「查毒」与「留档」两件事同源。

## 二、颜色规范

| 名称 | 色值 | 用途 |
|---|---|---|
| 品牌蓝 | `#2F81F7` | 主色、按钮、链接 |
| 深蓝 | `#1F6FEB` | 渐变起点、单色替代 |
| 青 | `#22D3EE` | 强调、渐变终点、作者标记点 |
| 墨 | `#0B1220` | 深色底文字 / 浅色底图标内凹 |
| 纸白 | `#F6F8FA` | 浅色底背景 |
| 正文灰 | `#8B98A5` | 副标题、次要信息 |
| 成功 | `#3FB950` | 「安全」结论 |
| 警示 | `#D29922` | 「库过期」「中断」 |
| 危险 | `#F85149` | 「发现威胁」「禁止使用」 |

## 三、文件清单

```
assets/logo/
├─ usbav-log-mark.svg          主标识 512（应用图标、窗口图标源）
├─ usbav-log-mark-small.svg    简化标识 64（≤32px：盾牌 + 勾选）
├─ usbav-log-lockup-dark.svg   深色底横版组合（含字标与署名）
├─ usbav-log-lockup-light.svg  浅色底横版组合
├─ usbav-log-mono.svg          单色版（currentColor，印刷/雕刻/水印）
├─ preview-brand.html          品牌展示页（渲染用，非交付物）
├─ preview-dark.html           深色封面页
└─ png/                        （由 scripts/render-logo.ps1 生成）
   ├─ mark-1024.png            应用图标源（`pnpm tauri icon` 的输入）
   ├─ mark-512.png
   ├─ mark-256.png             README 头部引用
   └─ mark-small-128.png       简化版位图
```

应用内引用：`src/assets/logo-mark.svg`、`src/assets/logo-mark-small.svg`；
应用图标：`src-tauri/icons/`（由 `mark-1024.png` 生成，含 `.ico` / `.icns` / Windows 磁贴尺寸）。

## 四、使用规范

- **最小尺寸**：主标识 ≥ 32px；< 32px 一律用 `mark-small`。
- **留白**：图标四周留白 ≥ 图标宽度的 1/8，不要压边或裁切。
- **禁止**：拉伸变形、加描边、改渐变方向、在花纹背景上直接放主标识、把字标拆开单独使用。
- **署名**：对外材料保留 `by 梦神`；产品关于页、安装包「发布者」、Excel/PDF 报告页脚均标注。
- **深浅切换**：深色界面用 dark 组合，白底文档/合同用 light 组合，单色印刷用 mono。

## 五、重新生成（任意机器可用）

```powershell
# 1) SVG -> PNG（用系统自带 Edge/Chrome 无头渲染，不依赖额外工具）
#    见 scripts/render-logo.ps1

# 2) PNG -> 全平台应用图标（ico/icns/png 各尺寸）
scripts\build-env.bat pnpm tauri icon assets/logo/png/mark-1024.png
```

## 六、署名

- 设计：**梦神**
- 产品：USBAV-Log · USB Antivirus Log & Archive System
- 版权：© 2026 梦神（安装包 `publisher` / `copyright` 字段已同步）
