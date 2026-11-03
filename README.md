<h1 align="center">m3u8-downloader</h1>

<p align="center">
  <a href="README.md"><strong>English</strong></a> ·
  <a href="README.zh-CN.md"><strong>简体中文</strong></a>
</p>

<p align="center">
<strong>High-performance, battle-tested CLI video download suite. Features Cloudflare WAF bypass, domain fronting / SNI anti-blocking, disguised image header stripping, AES-128 decryption, fMP4/CMAF reconstruction, and multi-threaded parallel YouTube downloads.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.9+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/FFmpeg-Required-007808?style=for-the-badge&logo=ffmpeg&logoColor=white" alt="FFmpeg">
  <img src="https://img.shields.io/badge/HLS-TS%20%7C%20fMP4%20%7C%20CMAF-FF6600?style=for-the-badge" alt="HLS Protocols">
  <img src="https://img.shields.io/badge/Bypass-TLS%20Fingerprint%20%7C%20WAF-blueviolet?style=for-the-badge" alt="Anti-Bypass">
  <img src="https://img.shields.io/badge/License-MIT-blue?style=for-the-badge" alt="MIT License">
</p>

<p align="center">
  <a href="#-why">Why</a> ·
  <a href="#-key-features">Key Features</a> ·
  <a href="#-architecture--workflow">How It Works</a> ·
  <a href="#-installation">Installation</a> ·
  <a href="#-usage">Usage</a> ·
  <a href="#-project-structure">Project Structure</a> ·
  <a href="#-faq--troubleshooting">FAQ</a> ·
  <a href="#license">License</a>
</p>

---

## 🤔 Why

Many modern streaming media sites and video hosts implement sophisticated anti-scraping and delivery mechanisms that break conventional download tools:

- **Cloudflare WAF / TLS Fingerprinting:** Traditional `requests` or `urllib` calls fail with `403 Forbidden` due to JA3/JA4 TLS signature mismatches.
- **SNI & ISP-Level DNS/Host Blocking:** Certain CDN edge nodes are blocked at the TLS handshake level by regional ISPs (`WRONG_VERSION_NUMBER` errors).
- **Steganographic Image Headers:** Video segments are intentionally disguised as `.png`, `.jpg`, `.webp`, or `.bmp` image containers on image hosting services.
- **Fragmented MP4 (fMP4 / CMAF):** Streams require `#EXT-X-MAP` initialization parsing and proper atom ordering (`ftyp`, `moof`, `mdat`), failing simple concatenation.
- **Hotlink & Referer Validation:** Strict domain origin checks prevent stream access without valid browser headers.

**m3u8-downloader** solves these issues out of the box with intelligent fallback layers, automated fingerprint impersonation, SNI obfuscation, and lossless FFmpeg remuxing.

---

## 📦 Key Features

### 1. `m3u8_download.py` (M3U8 / HLS / fMP4 Engine)
- 🛡️ **Chrome TLS Impersonation:** Built-in `curl_cffi` engine impersonates realistic Chrome browser TLS fingerprints, bypassing Cloudflare WAF barriers.
- 🌐 **Domain Fronting & SNI Masking:** Automatic detection and handling of ISP handshake resets; supports custom SNI override to bypass CDN domain blocking.
- 🖼️ **Disguised Image Header Stripping:** Auto-scans byte streams and strips injected binary headers (PNG / JPEG / WebP / BMP) down to clean MPEG-TS sync markers (`0x47`).
- 🧩 **Full fMP4 / CMAF Support:** Automatically identifies `#EXT-X-MAP:URI=...` init segments, preserving standard MP4 box trees.
- 🔐 **AES-128 Decryption:** Automated fetch of cipher keys (`#EXT-X-KEY`) and inline CBC mode block decryption.
- 🎬 **Multi-Bitrate Adaptation:** Auto-detects Master Playlists and chooses highest-bandwidth stream variants.
- ⚡ **Multi-Threaded Acceleration:** High-concurrency worker pool with live visual progress metrics and auto-retries.
- 🎞️ **Lossless FFmpeg Remuxing:** Reconstructs audio/video into streaming-ready MP4 (`+faststart`) without re-encoding quality degradation.

### 2. `ytb.py` (YouTube Video & Playlist Suite)
- 🎯 **Best Quality Aggregation:** Uses `yt-dlp` to assemble best video + audio streams into high-definition MP4.
- 📋 **Multi-Threaded Playlist Downloader:** Flat playlist pre-scanning followed by multi-threaded concurrent video downloads.
- 📊 **Detailed Visual Progress:** Real-time percentage bars, transfer rates, and remaining time estimations.

---

## ⚙️ Architecture & Workflow

```mermaid
flowchart TD
    A[Video / Playlist URL] --> B{URL Dispatcher}
    
    B -->|YouTube Link| Y[ytb.py Engine]
    Y --> Y1[Extract Video / Playlist Info]
    Y1 --> Y2[Multi-Threaded Queue]
    Y2 --> Y3[yt-dlp Best Quality Merge]
    Y3 --> Out[(downloads/*.mp4)]
    
    B -->|M3U8 / TXT Link| M[m3u8_download.py Engine]
    M --> M1[Inspect TLS & WAF Protection]
    M1 -->|Cloudflare Blocked| M2[Fallback: curl_cffi Chrome Impersonate]
    M1 -->|Normal / SNI Block| M3[DomainFrontingAdapter]
    M2 --> M4[Parse M3U8 Master & Media Playlists]
    M3 --> M4
    
    M4 --> M5[Parse #EXT-X-MAP & #EXT-X-KEY]
    M5 --> M6[Multi-Threaded Segment Pool]
    M6 --> M7[Decrypt AES-128 & Strip Fake Headers]
    M7 --> M8[FFmpeg Lossless Demux & Remux]
    M8 --> Out
```

---

## 📥 Installation

### Prerequisites
1. **Python 3.9+**
2. **FFmpeg**: Must be installed and available in your system `PATH`.
   - **Windows:** `winget install Gyan.FFmpeg` or `choco install ffmpeg`
   - **macOS:** `brew install ffmpeg`
   - **Linux (Debian/Ubuntu):** `sudo apt update && sudo apt install ffmpeg`

### Quick Setup

```bash
# Clone the repository
git clone https://github.com/your-username/m3u8-downloader.git
cd m3u8-downloader

# Install Python dependencies
pip install -r requirements.txt
```

---

## 🚀 Usage

All downloaded files are automatically placed in the [`downloads/`](file:///d:/lab/m3u8_downloader/downloads) directory.

### 1. M3U8 / HLS Stream Downloader (`m3u8_download.py`)

#### Basic Download
```bash
python m3u8_download.py "https://example.com/playlist.m3u8"
```

#### Custom Output File Name & Concurrency
```bash
# Set file name (without extension) and download with 32 parallel workers
python m3u8_download.py "https://example.com/playlist.m3u8" -o "my_video" -w 32
```

#### Custom Referer / Anti-Hotlink Headers
```bash
python m3u8_download.py "https://example.com/playlist.m3u8" \
  --header "Referer: https://example.com/player.html" \
  --header "Origin: https://example.com"
```

#### Proxy Tunneling
```bash
python m3u8_download.py "https://example.com/playlist.m3u8" --proxy "http://127.0.0.1:7890"
```

#### Interactive Prompt Mode
```bash
python m3u8_download.py
# Paste URL when prompted
```

---

### 2. YouTube Downloader (`ytb.py`)

#### Single Video Download
```bash
python ytb.py "https://www.youtube.com/watch?v=dQw4w9WgXcQ"
```

#### Playlist Download (with Concurrent Threads)
```bash
# Concurrently download videos from a playlist (e.g., 5 threads)
python ytb.py "https://www.youtube.com/playlist?list=PLxxxxxx" -w 5
```

#### Interactive Prompt Mode
```bash
python ytb.py
# Paste URL when prompted
```

---

## 📁 Project Structure

```text
m3u8_downloader/
├── m3u8_download.py      # Core HLS/fMP4/M3U8 downloader with anti-blocking features
├── ytb.py                # YouTube single/playlist concurrent downloader
├── requirements.txt      # Python dependencies specification
├── downloads/            # Output folder for completed videos (auto-created)
├── README.md             # Documentation in English
└── README.zh-CN.md       # Documentation in Simplified Chinese
```

---

## ❓ FAQ & Troubleshooting

<details>
<summary><strong>Q: Encountered <code>403 Forbidden</code> or Cloudflare verification page?</strong></summary>

Ensure `curl_cffi` is installed (`pip install curl_cffi`). If the upstream server requires strict domain validation, pass the original webpage URL via `--header "Referer: https://..."`.
</details>

<details>
<summary><strong>Q: SSL error: <code>WRONG_VERSION_NUMBER</code> or connection timeout?</strong></summary>

This is typically caused by local ISP SNI filtering or CDN blocking. `m3u8_download.py` automatically attempts zero-SNI / domain-fronting fallback. Alternatively, supply an HTTP/SOCKS5 proxy via `--proxy http://127.0.0.1:7890`.
</details>

<details>
<summary><strong>Q: What happens if a video segment is disguised as an image?</strong></summary>

The engine inspects the initial bytes. If PNG, JPEG, WebP, or BMP container metadata is detected, it strips it automatically and locates the MPEG-TS synchronization bytes (`0x47`), ensuring FFmpeg can remux cleanly.
</details>

<details>
<summary><strong>Q: Error: <code>未找到 ffmpeg，请先安装并添加到 PATH</code></strong></summary>

FFmpeg is required to remux the downloaded audio/video segments. Verify by executing `ffmpeg -version` in your terminal.
</details>

---

## 💖 Contributing

Contributions, bug reports, and feature suggestions are welcome! Feel free to open an issue or submit a Pull Request.

---

## License

This project is licensed under the [MIT License](LICENSE).

