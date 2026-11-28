<h1 align="center">m3u8-downloader</h1>

<p align="center">
  <a href="README.md">English</a> ·
  <a href="README.zh-CN.md"><strong>简体中文</strong></a>
</p>

<p align="center">
<strong>高性能、工业级流媒体与视频 CLI 下载工具套件。内置 Cloudflare WAF 穿透、域前置与 SNI 防阻断、伪装图片头剥离、AES-128 自动解密、fMP4/CMAF 组装以及 YouTube 播放列表多线程并发下载。</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.9+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/FFmpeg-必须依赖-007808?style=for-the-badge&logo=ffmpeg&logoColor=white" alt="FFmpeg">
  <img src="https://img.shields.io/badge/HLS-TS%20%7C%20fMP4%20%7C%20CMAF-FF6600?style=for-the-badge" alt="HLS Protocols">
  <img src="https://img.shields.io/badge/反反爬虫-TLS指纹伪装%20%7C%20WAF穿透-blueviolet?style=for-the-badge" alt="Anti-Bypass">
  <img src="https://img.shields.io/badge/License-MIT-blue?style=for-the-badge" alt="MIT License">
</p>

<p align="center">
  <a href="#-为什么开发本项目">为什么</a> ·
  <a href="#-核心特性">核心特性</a> ·
  <a href="#-工作原理与架构">工作原理</a> ·
  <a href="#-安装与环境准备">安装</a> ·
  <a href="#-快速上手">用法</a> ·
  <a href="#-项目结构">项目结构</a> ·
  <a href="#-常见问题与故障排查">常见问题</a> ·
  <a href="#开源协议">协议</a>
</p>

---

## 🤔 为什么开发本项目

在下载流媒体网站的视频时，常规下载工具经常会遇到以下痛点：

- **Cloudflare WAF / TLS 指纹拦截：** 传统 `requests` 或 `urllib` 请求因 JA3/JA4 TLS 指纹不匹配直接被返回 `403 Forbidden`。
- **SNI 握手重置与运营商拦截：** 部分 CDN 域名在握手阶段被运营商网关探测阻断（报 `WRONG_VERSION_NUMBER` 等错误）。
- **图片伪装切片：** 很多在线视频将切片上传至图床，并在 `.ts` 分片前插入 PNG / JPG / WebP 等假二进制头，直接合成会导致文件损坏。
- **fMP4 / CMAF 分段格式：** 现代 HLS 采用 `#EXT-X-MAP` 初始化分片与 `.m4s` 格式，传统简单拼接无法正常播放。
- **防盗链验证严格：** 缺少播放页 Referer / Origin 请求头会被拒绝访问。

**m3u8-downloader** 通过全链路自适应方案，无缝解决上述所有流媒体反爬与网络限制。

---

## 📦 核心特性

### 1. `m3u8_download.py`（M3U8 / HLS / fMP4 旗舰下载器）
- 🌐 **网页 M3U8 智能嗅探提取：** 直接输入视频网页 URL，自动解析 HTML、JS 变量、播放器配置（DPlayer、Artplayer 等）、iframe 嵌套及 Base64 编码，一键提取视频流并自动注入原页面 Referer。
- 🖥️ **浏览器动态网络抓包嗅探 (`--browser`)：** 针对高强度动态 JS 加载、混淆加密播放器（JWPlayer、Ployan 等）或防盗链网站，可通过内置浏览器拦截底层网络请求中的 `.m3u8` 流，支持 `--head` 可见窗口交互解决人机验证。
- 🛡️ **真实 Chrome TLS 指纹伪装：** 基于 `curl_cffi` 引擎模拟真实浏览器底层握手指纹，穿透 Cloudflare WAF。
- 🌐 **域前置与 SNI 混淆绕过：** 自动探测运营商握手阻断，并动态切换至无 SNI 或前置 SNI 模式突破 CDN 限制。
- 🖼️ **伪装图片头自动剥离：** 精确识别切片文件前缀，自动剔除伪装的图片头（PNG / JPEG / WebP / BMP），精确定位 MPEG-TS 同步字节（`0x47`）。
- 🧩 **原生支持 fMP4 / CMAF：** 解析 `#EXT-X-MAP:URI=...` 初始化片段，支持 MP4 Box 结构（`ftyp`, `moof`, `mdat`）完美合成。
- 🔐 **AES-128 全自动解密：** 自动下载密钥并执行 CBC 解密。
- 🎬 **多码率与多片源最高画质自适应：** 
  - 若网页中提供多个备选片源，自动对各片源画质进行并发探测评分，只下载最高清晰度片源；
  - 遇到 Master Playlist（自适应码率主播放列表）时，综合比较 `RESOLUTION`（如 4K/1080P/720P）与 `BANDWIDTH` 码率，自动锁死最高清轨。
- ⚡ **多线程并发下载：** 线程池高速拉取切片，实时进度条、下载速率展示与失败重试机制。
- 🎞️ **FFmpeg 极速无损混流：** 最终通过 FFmpeg 合并为带 `+faststart` 的标准 MP4，无需重编码，保留完整画质与音质。

### 2. `ytb.py`（YouTube 单视频与播放列表下载器）
- 🎯 **最高画质自适应合并：** 基于 `yt-dlp` 自动抓取最佳视频轨 + 最佳音频轨并无损混流为 MP4。
- 📋 **播放列表并发下载：** 预先扁平扫描列表，支持多任务并行下载整个合集。
- 📊 **多任务独立进度条：** 线程安全的彩色进度条，直观掌握每个任务的进度与速度。

---

## ⚙️ 工作原理与架构

```mermaid
flowchart TD
    A[输入视频或播放列表链接] --> B{链接协议判断}
    
    B -->|YouTube 网址| Y[ytb.py 下载引擎]
    Y --> Y1[解析视频或列表元数据]
    Y1 --> Y2[多线程并发下载队列]
    Y2 --> Y3[yt-dlp 最佳音视频混流]
    Y3 --> Out[(输出到 downloads/*.mp4)]
    
    B -->|M3U8 或 TXT 清单| M[m3u8_download.py 引擎]
    M --> M1[TLS 与 WAF 状态探测]
    M1 -->|遇到 403 / Cloudflare| M2[动态切换 curl_cffi Chrome 指纹]
    M1 -->|握手受阻| M3[域前置 DomainFrontingAdapter]
    M2 --> M4[解析 Master 列表与切片]
    M3 --> M4
    
    M4 --> M5[提取 #EXT-X-MAP 与 #EXT-X-KEY]
    M5 --> M6[多线程并发拉取切片]
    M6 --> M7[AES-128 自动解密并剥离图片伪装头]
    M7 --> M8[FFmpeg 无损封装输出]
    M8 --> Out
```

---

## 📥 安装与环境准备

### 系统依赖
1. **Python 3.9+**
2. **FFmpeg**：合成音视频必需，需配置进系统环境变量 `PATH`。
   - **Windows:** 使用包管理器安装 `winget install Gyan.FFmpeg` 或从 [gyan.dev](https://www.gyan.dev/ffmpeg/builds/) 下载解压后配置 PATH。
   - **macOS:** `brew install ffmpeg`
   - **Linux (Ubuntu/Debian):** `sudo apt update && sudo apt install ffmpeg`

### 项目安装

```bash
# 克隆仓库
git clone https://github.com/your-username/m3u8-downloader.git
cd m3u8-downloader

# 安装 Python 依赖库
pip install -r requirements.txt
```

---

## 🚀 快速上手

所有下载完成的视频默认存放于 [`downloads/`](file:///d:/lab/m3u8_downloader/downloads) 目录中。

### 1. M3U8 / HLS / 网页视频下载 (`m3u8_download.py`)

#### 直接输入视频网页（自动嗅探 M3U8 与标题）
```bash
# 直接粘贴播放页网址，程序会自动嗅探页面中的 m3u8 并设置防盗链 Referer
python m3u8_download.py "https://example.com/play/12345.html"

# 针对复杂 JS 加密/动态加载流媒体页面（如 YesMovies 等），可启用内置浏览器动态嗅探
python m3u8_download.py "https://example.com/play/12345.html" --browser

# 若页面有验证码遮罩或需手动点击播放，开启可见窗口模式
python m3u8_download.py "https://example.com/play/12345.html" --browser --head
```

#### 基础 M3U8 下载
```bash
python m3u8_download.py "https://example.com/video.m3u8"
```

#### 指定文件名与下载并发线程数
```bash
# 指定输出文件名（无需加 .mp4）以及启用 32 线程并发
python m3u8_download.py "https://example.com/video.m3u8" -o "我的电影" -w 32
```

#### 附带 Referer 防盗链请求头
```bash
python m3u8_download.py "https://example.com/video.m3u8" \
  --header "Referer: https://example.com/play/123" \
  --header "Origin: https://example.com"
```

#### 使用网络代理
```bash
python m3u8_download.py "https://example.com/video.m3u8" --proxy "http://127.0.0.1:7890"
```

#### 交互模式
```bash
python m3u8_download.py
# 按提示直接粘贴播放列表链接回车即可
```

---

### 2. YouTube 下载 (`ytb.py`)

#### 下载单个视频（最高画质）
```bash
python ytb.py "https://www.youtube.com/watch?v=dQw4w9WgXcQ"
```

#### 播放列表多线程并发下载
```bash
# 并行下载播放列表（例如同时下载 5 个视频）
python ytb.py "https://www.youtube.com/playlist?list=PLxxxxxx" -w 5
```

#### 交互模式
```bash
python ytb.py
# 按提示粘贴链接即可
```

---

## 📁 项目结构

```text
m3u8_downloader/
├── m3u8_download.py      # HLS/fMP4/M3U8 核心下载引擎（防阻断、解密、脱壳）
├── ytb.py                # YouTube 单视频及播放列表并发下载器
├── requirements.txt      # Python 依赖清单
├── downloads/            # 视频文件下载输出目录（自动创建）
├── README.md             # 英文说明文档
└── README.zh-CN.md       # 简体中文说明文档
```

---

## ❓ 常见问题与故障排查

<details>
<summary><strong>Q: 遇到 <code>403 Forbidden</code> 或提示 Cloudflare 拦截页面？</strong></summary>

请确保已正确安装 `curl_cffi`（`pip install curl_cffi`）。如果目标站点需要原始播放页防盗链验证，使用 `--header "Referer: https://原网页地址"` 传入即可。
</details>

<details>
<summary><strong>Q: 出现 SSL 报错 <code>WRONG_VERSION_NUMBER</code> 或连接超时？</strong></summary>

这通常是由于本地网络运营商阻断了特定 CDN 的 SNI 握手。`m3u8_download.py` 会尝试自动域前置降级；若仍受限，请使用代理参数 `--proxy http://127.0.0.1:7890` 运行。
</details>

<details>
<summary><strong>Q: 为什么下载进度条提示 <code>[已自动剥离伪装图头]</code>？</strong></summary>

部分网站将切片伪装成 PNG/JPG/WebP/BMP 格式以存储在图床。下载器检测到底层并非纯粹的视频头时，会自动剥离图头并精确定位 TS 流标志（`0x47`），以保证最终 FFmpeg 能够正常无损组装。
</details>

<details>
<summary><strong>Q: 报错：<code>❌ 未找到 ffmpeg，请先安装并添加到 PATH</code></strong></summary>

合成视频必须依赖 FFmpeg。请先安装并在命令行中输入 `ffmpeg -version` 确认其可用。
</details>

---

## 💖 参与贡献

欢迎提出 Issue 反馈问题，或提交 Pull Request 增加更多站点的防盗链自适应规则！

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。

