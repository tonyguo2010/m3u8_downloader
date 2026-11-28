"""
M3U8 / TXT / 网页视频全能多线程下载器
支持:
  - 网页智能嗅探: 自动从网页 HTML/JS、iframe、播放器配置中提取 m3u8 链接并下载
  - 自动集成真实 Chrome 指纹引擎 (curl_cffi / impersonate) 穿透 Cloudflare WAF / TLS 指纹拦截
  - 域名阻断自动穿透 (Domain Fronting / 自适应 SNI 混淆，绕过 ISP 对特定 CDN 的阻断)
  - 自动识别防盗链并补全 Referer / Origin (如 f4s.top、各大流媒体站点)
  - HLS fMP4 / CMAF (支持 #EXT-X-MAP 初始化分片)
  - 传统 MPEG-TS 及图片伪装切片 (.png/.jpg 等自动检测并剥离图头)
  - AES-128 自动解密
  - 多线程高速并发切片下载 (失败自动重试)
  - 多级码率自适应 (Master Playlist)
  - 代理穿透与本地 FFmpeg 极速无损混流

用法:
    python m3u8_download.py <m3u8链接 或 视频网页链接>
    python m3u8_download.py <链接> --header "Referer: https://播放页网址/"
    python m3u8_download.py <链接> -o "视频名称" -w 16
    python m3u8_download.py <链接> --proxy "http://127.0.0.1:7890"
"""

import sys
import os
import re
import html
import json
import base64
import time
import shutil
import socket
import ssl
import subprocess
import argparse
from pathlib import Path
from urllib.parse import urljoin, urlparse, unquote
from concurrent.futures import ThreadPoolExecutor, as_completed

# ── 修复 Windows 控制台编码 ──
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    os.system("chcp 65001 >nul 2>&1")

try:
    from curl_cffi import requests as c_requests
    HAS_CURL_CFFI = True
except ImportError:
    HAS_CURL_CFFI = False
    import requests as c_requests

import requests
from requests.adapters import HTTPAdapter
import urllib3
urllib3.disable_warnings()

try:
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import unpad
except ImportError:
    AES = None


DOWNLOAD_DIR = Path(__file__).parent / "downloads"
DOWNLOAD_DIR.mkdir(exist_ok=True)


class DomainFrontingAdapter(HTTPAdapter):
    """
    当运营商/防火墙对特定 CDN 域名做 SNI 阻断时，
    通过覆盖 TLS ClientHello 中的 server_hostname (SNI) 实行域前置伪装。
    """
    def __init__(self, sni_override: str | None = None, *args, **kwargs):
        self.sni_override = sni_override
        super().__init__(*args, **kwargs)

    def init_poolmanager(self, *args, **kwargs):
        if self.sni_override:
            kwargs['server_hostname'] = self.sni_override
        return super().init_poolmanager(*args, **kwargs)


def check_ffmpeg() -> str:
    path = shutil.which("ffmpeg")
    if not path:
        print("❌ 未找到 ffmpeg，请先安装并添加到 PATH。")
        sys.exit(1)
    return path


def sanitize_filename(name: str) -> str:
    name = re.sub(r'[\\/:*?"<>|]', "_", name)
    name = name.strip(". ")
    return name or f"video_{int(time.time())}"


def strip_fake_image_header(data: bytes) -> bytes:
    """
    针对 MPEG-TS 检测并剥离伪装图片头 (PNG / JPEG / WebP / BMP 等图床伪装)。
    如果本身是 MP4 Box (ftyp / moof / styp 等)，直接返回。
    """
    if len(data) < 188 * 5:
        return data

    if len(data) > 8:
        box_type = data[4:8]
        if box_type in (b'ftyp', b'moof', b'styp', b'mdat', b'sidx'):
            return data

    if data[0] == 0x47 and data[188] == 0x47 and data[376] == 0x47:
        return data

    search_limit = min(len(data) - 188 * 5, 8192)
    for pos in range(search_limit):
        if data[pos] == 0x47:
            if all(data[pos + 188 * k] == 0x47 for k in range(1, 5)):
                return data[pos:]

    return data


class M3U8Downloader:
    def __init__(self, url: str, output_name: str | None = None,
                 proxy: str | None = None, workers: int = 16,
                 headers: dict | None = None,
                 use_browser: bool = False,
                 headful: bool = False):
        self.raw_url = url.strip()
        self.output_name = sanitize_filename(output_name) if output_name else None
        self.workers = max(1, workers)
        self.proxy = proxy
        self.use_browser = use_browser
        self.headful = headful
        self.detected_fake_header = False

        parsed = urlparse(self.raw_url)
        host = parsed.netloc

        self.default_headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                          "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
            "Accept": "*/*",
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        }

        # 针对已知防盗链站点的智能 Header 补全
        if "f4scdn.com" in host or "f4s.top" in host:
            self.default_headers["Referer"] = "https://f4s.top/"
            self.default_headers["Origin"] = "https://f4s.top"
        elif "strongcalmforce.site" in host or "deepfreespace.site" in host:
            # 常见图床防盗链，若用户未传则优先补充对应的播放器 Referer
            if "Referer" not in self.default_headers:
                self.default_headers["Referer"] = "https://sadie-shop.site/"
            if "Origin" not in self.default_headers:
                ref_origin = urlparse(self.default_headers["Referer"]).netloc
                self.default_headers["Origin"] = f"https://{ref_origin}"

        if headers:
            self.default_headers.update(headers)

        # 初始化标准 Session
        self.session = requests.Session()
        self.session.verify = False
        self.session.headers.update(self.default_headers)

        if self.proxy:
            self.session.proxies = {
                "http": self.proxy,
                "https": self.proxy
            }
        else:
            self._setup_domain_fronting_if_needed(host)

    def _setup_domain_fronting_if_needed(self, host: str):
        if "f4scdn.com" in host:
            print("🛡️ 检测到特定 CDN 节点，启用 SNI 混淆绕过技术...")
            self.session.mount("https://", DomainFrontingAdapter("node.f4s.top"))
            return

        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = socket.socket()
            s.settimeout(3)
            s.connect((host, 443))
            s_ssl = ctx.wrap_socket(s, server_hostname=host)
            s_ssl.close()
        except ssl.SSLError as e:
            if "WRONG_VERSION_NUMBER" in str(e):
                print(f"⚠️ 检测到域名 {host} 遭受网络层 SNI 握手阻断！正在尝试无 SNI 连接...")
                self.session.mount("https://", DomainFrontingAdapter(None))
        except Exception:
            pass

    def fetch_data(self, url: str) -> tuple[int, bytes, str]:
        """优先使用标准 session，若遇到 403 / Cloudflare 防护则自动切换真实浏览器指纹引擎"""
        try:
            resp = self.session.get(url, timeout=15)
            # 遇到 403 或者被 Cloudflare 拦截
            if (resp.status_code == 403 or "cloudflare" in resp.text.lower()) and HAS_CURL_CFFI:
                cf_proxies = {"http": self.proxy, "https": self.proxy} if self.proxy else None
                r = c_requests.get(
                    url,
                    headers=self.default_headers,
                    impersonate="chrome120",
                    proxies=cf_proxies,
                    timeout=15
                )
                return r.status_code, r.content, r.text
            return resp.status_code, resp.content, resp.text
        except requests.exceptions.RequestException:
            if HAS_CURL_CFFI:
                try:
                    cf_proxies = {"http": self.proxy, "https": self.proxy} if self.proxy else None
                    r = c_requests.get(
                        url,
                        headers=self.default_headers,
                        impersonate="chrome120",
                        proxies=cf_proxies,
                        timeout=15
                    )
                    return r.status_code, r.content, r.text
                except Exception as e:
                    return 0, b"", str(e)
            return 0, b"", "请求失败"

    def fetch_text(self, url: str) -> str:
        """获取文本并智能排查 Cloudflare / Referer 拦截"""
        status_code, _, text = self.fetch_data(url)

        if status_code == 403:
            if "attention required! | cloudflare" in text.lower() or "sorry, you have been blocked" in text.lower():
                print("\n" + "=" * 65)
                print("❌ [Cloudflare WAF 拒绝访问 - 403 Forbidden]")
                print("    原因: 该资源受 Cloudflare 高级防盗链保护！")
                print("    说明: 必须携带原始视频播放页面的 Referer 地址才能获取解密流。")
                print("\n💡 解决方法:")
                print("    请在命令末尾加上你提取该 m3u8 的网页网址，例如:")
                print(f"    python m3u8_download.py \"{url}\" --header \"Referer: https://视频播放页网址/\"")
                print("=" * 65 + "\n")
                sys.exit(1)
            else:
                print(f"\n❌ 403 Forbidden: 访问被拒绝。请尝试加上原始网页 Referer: --header \"Referer: https://...\"")
                sys.exit(1)

        # 检测是否被 ISP 劫持为风险提示页
        if "<!doctype html" in text.lower() or "<html" in text.lower():
            if any(kw in text.lower() for kw in ["threat detected", "blocked", "safebrowse", "security blocked"]):
                print("\n" + "=" * 65)
                print("⚠️  [网络拦截警报] 该域名被您的运营商安全网关判定为风险并拦截！")
                print("💡 请使用代理参数运行:")
                print("    python m3u8_download.py \"<链接>\" --proxy http://127.0.0.1:7890")
                print("=" * 65 + "\n")
                sys.exit(1)

        if status_code != 200:
            print(f"\n❌ 请求失败 (HTTP {status_code})")
            sys.exit(1)

        return text

    def extract_m3u8_from_html(self, html_text: str, page_url: str) -> tuple[list[str], str | None]:
        """
        从网页 HTML / JS 代码中智能嗅探提取所有 m3u8 链接及网页标题。
        支持:
          - <video src="...">, <source src="...">
          - JS 变量如 player.src, url: '...', video_url = '...'
          - base64 编码的 m3u8 字符串
          - urlencode 后的 m3u8 参数
          - iframe 嵌套播放页递归探测
        """
        # 1. 提取网页标题作为默认输出文件名
        page_title = None
        title_match = re.search(r'<title[^>]*>(.*?)</title>', html_text, re.IGNORECASE | re.DOTALL)
        if title_match:
            raw_title = title_match.group(1).strip()
            raw_title = re.sub(r'[\r\n\t]+', ' ', raw_title)
            # 常见网页标题后缀清理（如 "视频名称 - 某某影视 - 免费在线观看"）
            raw_title = re.split(r'[-_|—]', raw_title)[0].strip()
            if raw_title:
                page_title = raw_title

        # 2. 正则查找直接出现的 m3u8 / index.txt 链接
        # 排除包含转义符的情况，同时支持转义形式如 https:\/\/
        candidates = []

        # 匹配直接 URL
        patterns = [
            r'''(?i)(?:https?:\\?/\\?/[^"'\s<>\\]+?\.m3u8(?:\?[^"'\s<>\\]*)?)''',
            r'''(?i)(?:https?:\\?/\\?/[^"'\s<>\\]+?index\.txt(?:\?[^"'\s<>\\]*)?)''',
            r'''(?i)(?:/[^"'\s<>\\]+?\.m3u8(?:\?[^"'\s<>\\]*)?)''',
            r'''(?i)(?:/[^"'\s<>\\]+?index\.txt(?:\?[^"'\s<>\\]*)?)''',
            r'''(?i)["']([^"'\s<>]+\.m3u8[^"'\s<>]*)["']''',
            r'''(?i)["']([^"'\s<>]+\/index\.txt[^"'\s<>]*)["']''',
        ]

        for pat in patterns:
            for match in re.finditer(pat, html_text):
                val = match.group(1) if match.groups() else match.group(0)
                # 反转义 \/ -> /
                val = val.replace(r'\/', '/').replace(r'\u0026', '&')
                val = val.strip('"\';,')
                if val and ('.m3u8' in val.lower() or 'index.txt' in val.lower()):
                    full_url = urljoin(page_url, val)
                    if full_url.startswith('http') and full_url not in candidates:
                        candidates.append(full_url)

        # 3. 检查常见播放器配置 (如 DPlayer, Artplayer, MacPlayer, VOD JSON)
        # 匹配 形如 "url": "..." 或 url: '...'
        player_matches = re.finditer(r'''(?i)(?:url|video|source|playurl|link)\s*[:=]\s*["']([^"']+)["']''', html_text)
        for pm in player_matches:
            val = pm.group(1).replace(r'\/', '/').replace(r'\u0026', '&').strip()
            if '.m3u8' in val.lower() or 'index.txt' in val.lower():
                full_url = urljoin(page_url, val)
                if full_url.startswith('http') and full_url not in candidates:
                    candidates.append(full_url)

        # 4. 尝试 URL 解码及 Base64 查找
        # 某些网页将真实 m3u8 url encode 或 base64 存放
        unquoted = unquote(html_text)
        if unquoted != html_text:
            uq_matches = re.finditer(r'''(?i)https?://[^"'\s<>]+\.m3u8(?:\?[^"'\s<>]*)?''', unquoted)
            for m in uq_matches:
                u = m.group(0)
                if u not in candidates:
                    candidates.append(u)

        # 匹配 Base64 (aHR0c...)
        b64_matches = re.finditer(r'''aHR0c[A-Za-z0-9+/=]{20,}''', html_text)
        for bm in b64_matches:
            try:
                dec = base64.b64decode(bm.group(0)).decode('utf-8', errors='ignore')
                if '.m3u8' in dec:
                    m3u8_m = re.search(r'''https?://[^\s"']+\.m3u8[^\s"']*''', dec)
                    if m3u8_m:
                        u = m3u8_m.group(0)
                        if u not in candidates:
                            candidates.append(u)
            except Exception:
                pass

        # 5. 如果没有直接找到 m3u8，检查是否有 iframe 嵌套播放器
        iframe_candidates = []
        iframe_matches = re.findall(r'''<iframe[^>]+src=["']([^"']+)["']''', html_text, re.IGNORECASE)
        for if_src in iframe_matches:
            if if_src.startswith('javascript:') or if_src.startswith('#'):
                continue
            if_url = urljoin(page_url, if_src.replace(r'\/', '/'))
            # 常见内嵌解析器特征
            if any(k in if_url.lower() for k in ['play', 'video', 'm3u8', 'jx', 'parse', 'player', 'dp']):
                print(f"  🔍 发现嵌套播放器 iframe: {if_url}")
                try:
                    status, iframe_data, iframe_text = self.fetch_data(if_url)
                    if status == 200 and iframe_text:
                        # 递归提取
                        sub_m3u8_list, _ = self.extract_m3u8_from_html(iframe_text, if_url)
                        for sm in sub_m3u8_list:
                            if sm not in candidates and sm not in iframe_candidates:
                                iframe_candidates.append(sm)
                except Exception:
                    pass

        candidates.extend(iframe_candidates)
        return candidates, page_title

    def extract_m3u8_via_browser(self, page_url: str) -> tuple[list[str], str | None]:
        """
        使用内置浏览器（Playwright）进行深层网络嗅探。
        适用于动态 JavaScript 加载、混淆播放器（如 JWPlayer/Ployan/ArtPlayer）、
        多重 iframe 嵌套以及需要触发播放才能生成 m3u8 的复杂站点。
        """
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            print("  ⚠️ 未安装 playwright，无法使用浏览器嗅探功能。")
            print("  💡 运行以下命令安装: pip install playwright")
            return [], None

        captured_urls = []
        page_title = None
        mode_desc = "可见窗口交互模式" if self.headful else "无头后台模式"
        print(f"\n🌐 正在启动浏览器动态嗅探引擎 ({mode_desc})...")
        if self.headful:
            print("  👉 提示：如果页面有验证码、遮罩广告或需要选集，请在弹出的浏览器窗口中直接点击播放")

        try:
            with sync_playwright() as p:
                launch_kwargs = {
                    "headless": not self.headful,
                }
                # 优先尝试使用系统已安装的 Google Chrome 或 Microsoft Edge
                import os
                if os.path.exists(r"C:\Program Files\Google\Chrome\Application\chrome.exe"):
                    launch_kwargs["channel"] = "chrome"
                elif os.path.exists(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"):
                    launch_kwargs["channel"] = "msedge"

                if self.proxy:
                    launch_kwargs["proxy"] = {"server": self.proxy}

                try:
                    browser = p.chromium.launch(**launch_kwargs)
                except Exception:
                    # 如果系统 channel 启动失败则直接降级启动自带 chromium
                    launch_kwargs.pop("channel", None)
                    browser = p.chromium.launch(**launch_kwargs)

                context_kwargs = {
                    "user_agent": self.default_headers.get("User-Agent"),
                    "ignore_https_errors": True,
                }
                context = browser.new_context(**context_kwargs)
                page = context.new_page()

                def handle_request(req):
                    u = req.url
                    # 匹配常见的流切片或索引后缀
                    if (".m3u8" in u.lower() or "master.txt" in u.lower() or "/index.txt" in u.lower()) and not u.startswith("data:"):
                        # 过滤掉统计上报
                        if "report" not in u.lower() and "stat" not in u.lower() and "log" not in u.lower():
                            if u not in captured_urls:
                                captured_urls.append(u)
                                print(f"  🎯 [浏览器嗅探] 捕获到流媒体请求: {u}")

                def handle_response(resp):
                    content_type = resp.headers.get("content-type", "").lower()
                    if "application/vnd.apple.mpegurl" in content_type or "application/x-mpegurl" in content_type:
                        u = resp.url
                        if u not in captured_urls and not u.startswith("data:"):
                            captured_urls.append(u)
                            print(f"  🎯 [浏览器嗅探] 捕获到 HLS 响应: {u}")

                page.on("request", handle_request)
                page.on("response", handle_response)

                try:
                    print(f"  ⏳ 正在加载页面: {page_url}")
                    page.goto(page_url, timeout=30000, wait_until="domcontentloaded")
                    page_title = page.title()

                    # 循环等待并尝试触发播放按钮
                    max_wait = 30 if self.headful else 12
                    for step in range(max_wait):
                        if captured_urls:
                            # 已捕获到流，多等 1 秒确保 master playlist 或高码率抓全
                            page.wait_for_timeout(1000)
                            break

                        # 尝试通过 JS 点击常见播放/观看按钮
                        try:
                            page.evaluate('''() => {
                                const selectors = [
                                    '.mod-btn-watch', '#btn-play', '.play', '.btn-play',
                                    '.jw-display-icon-display', '.vjs-big-play-button',
                                    'button.play', '[data-action="play"]'
                                ];
                                for (const s of selectors) {
                                    const el = document.querySelector(s);
                                    if (el) { el.click(); break; }
                                }
                            }''')
                        except Exception:
                            pass

                        page.wait_for_timeout(1000)

                except Exception as e:
                    print(f"  ⚠️ 浏览器页面嗅探提示: {e}")
                finally:
                    browser.close()

        except Exception as e:
            print(f"  ⚠️ 浏览器启动失败: {e}")

        return captured_urls, page_title

    def probe_stream_quality(self, url: str) -> tuple[int, int, str]:
        """
        探测指定 m3u8 片源的画质质量评分。
        返回元组: (score, height, label)
        - 优先从 Master Playlist (#EXT-X-STREAM-INF) 读取 RESOLUTION 与 BANDWIDTH
        - 如果包含 4k/2160p/1080p 等特征关键字，给予对应权重
        - 分数越高代表画质越好
        """
        score = 0
        height = 0
        label = "未知画质"

        # 1. 尝试从 URL 本身的名字做初步语义评分 (例如 1080p.m3u8, 4k.m3u8, 720p.m3u8)
        url_lower = url.lower()
        if any(k in url_lower for k in ["4k", "2160p", "uhd"]):
            score = max(score, 4000)
            height = 2160
            label = "4K UltraHD"
        elif any(k in url_lower for k in ["2k", "1440p"]):
            score = max(score, 2500)
            height = 1440
            label = "2K 1440P"
        elif any(k in url_lower for k in ["1080p", "fhd", "bd", "bluray", "1080"]):
            score = max(score, 1920)
            height = 1080
            label = "1080P 全高清"
        elif any(k in url_lower for k in ["720p", "hd", "720"]):
            score = max(score, 1280)
            height = 720
            label = "720P 高清"
        elif any(k in url_lower for k in ["480p", "sd", "480"]):
            score = max(score, 854)
            height = 480
            label = "480P 标清"
        elif any(k in url_lower for k in ["360p", "360"]):
            score = max(score, 640)
            height = 360
            label = "360P 流畅"

        # 2. 拉取前 4KB 内容快速探测是否包含 Master Playlist 多码率规格
        try:
            status, _, text = self.fetch_data(url)
            if status == 200 and text and "#EXTM3U" in text:
                max_bw = 0
                max_res_h = 0
                for line in text.splitlines():
                    if line.startswith("#EXT-X-STREAM-INF"):
                        # 解析 RESOLUTION=1920x1080
                        res_match = re.search(r'RESOLUTION=\d+x(\d+)', line)
                        if res_match:
                            h = int(res_match.group(1))
                            if h > max_res_h:
                                max_res_h = h
                        # 解析 BANDWIDTH=5000000
                        bw_match = re.search(r'BANDWIDTH=(\d+)', line)
                        if bw_match:
                            bw = int(bw_match.group(1))
                            if bw > max_bw:
                                max_bw = bw

                if max_res_h > 0 or max_bw > 0:
                    calculated_score = (max_res_h * 1000) + (max_bw // 1000)
                    if calculated_score > score:
                        score = calculated_score
                        height = max_res_h or height
                        label = f"{max_res_h}P ({max_bw // 1000}kbps)" if max_res_h else f"{max_bw // 1000}kbps"
        except Exception:
            pass

        return score, height, label

    def select_best_stream(self, stream_urls: list[str]) -> str:
        """从多个候选 m3u8 片源中，自动探测并选取最高画质的片源"""
        if not stream_urls:
            return ""
        if len(stream_urls) == 1:
            return stream_urls[0]

        print(f"\n🎬 发现 {len(stream_urls)} 个候选片源，正在自动探测最高画质版本...")
        candidates_info = []
        for idx, s_url in enumerate(stream_urls, 1):
            score, height, label = self.probe_stream_quality(s_url)
            candidates_info.append((score, height, s_url, label, idx))
            print(f"   [{idx}] 预估画质: {label:<15} (评分: {score:>6})  链接: {s_url}")

        # 按照 score 降序排序
        candidates_info.sort(key=lambda x: x[0], reverse=True)
        best = candidates_info[0]
        print(f"  👉 自动选定最高清片源: [{best[4]}] {best[3]} -> {best[2]}\n")
        return best[2]

    def resolve_target(self, input_url: str) -> tuple[str, str]:
        """
        探测目标链接：
        - 如果输入的是网页或包含 HTML 页面，自动提取其中的 m3u8 地址并设置 Referer
        - 若网页中包含多个片源，自动探测并选用最高画质片源
        - 如果输入的本身就是 m3u8 或 index.txt，直接使用
        返回: (m3u8_url, suggested_title)
        """
        # 判断后缀是否明确是 m3u8 或常见流切片清单
        parsed = urlparse(input_url)
        path_lower = parsed.path.lower()
        if path_lower.endswith('.m3u8') or path_lower.endswith('/index.txt') or path_lower.endswith('.txt'):
            return input_url, None

        # 尝试拉取内容嗅探
        print(f"🔍 正在智能探测输入链接类型: {input_url}")
        status, data, text = self.fetch_data(input_url)

        # 检查返回的内容是否本身就是 HLS 播放列表
        if text and "#EXTM3U" in text:
            print("  ✅ 链接直接返回了 M3U8 播放列表内容")
            return input_url, None

        # 检查是否为 HTML 网页
        is_html = (
            "<!doctype html" in text.lower() or 
            "<html" in text.lower() or 
            "<body" in text.lower() or 
            "<video" in text.lower() or
            "<script" in text.lower()
        )

        if is_html:
            print("  🌐 检测到输入链接为视频播放网页，正在自动提取 M3U8 流地址...")
            extracted_urls, page_title = self.extract_m3u8_from_html(text, input_url)

        # 若静态分析未提取到，或者用户明确启用了 --browser，尝试浏览器动态嗅探
        if is_html and (not extracted_urls or self.use_browser):
            if self.use_browser:
                print("  💡 用户指定了 --browser 参数，正在使用浏览器进行动态网络抓包...")
                b_urls, b_title = self.extract_m3u8_via_browser(input_url)
                if b_urls:
                    extracted_urls.extend(b_urls)
                    page_title = page_title or b_title
            elif not extracted_urls:
                # 静态未提取到，且未显式指定 --browser 时，若系统已安装 playwright 则尝试自动嗅探
                try:
                    import playwright
                    print("  🔍 静态代码中未发现显式流地址，正在自动尝试使用浏览器动态嗅探...")
                    b_urls, b_title = self.extract_m3u8_via_browser(input_url)
                    if b_urls:
                        extracted_urls.extend(b_urls)
                        page_title = page_title or b_title
                except ImportError:
                    pass

        if extracted_urls:
            # 去重保持顺序
            unique_urls = list(dict.fromkeys(extracted_urls))
            # 如果有多个片源，选择最高清版本
            best_url = self.select_best_stream(unique_urls)
            print(f"  🎉 最终选定 M3U8 播放地址: {best_url}")
            if page_title:
                print(f"  🎬 提取到视频标题: {page_title}")
            # 自动将原网页设为 Referer 防止防盗链
            if "Referer" not in self.default_headers:
                self.default_headers["Referer"] = input_url
                self.session.headers["Referer"] = input_url
                print(f"  🔗 自动注入防盗链 Referer: {input_url}")
            if "Origin" not in self.default_headers:
                origin = f"{parsed.scheme}://{parsed.netloc}"
                self.default_headers["Origin"] = origin
                self.session.headers["Origin"] = origin

            # 更新 host 域前置检查
            new_host = urlparse(best_url).netloc
            self._setup_domain_fronting_if_needed(new_host)
            return best_url, page_title

        if is_html:
            print("\n" + "=" * 70)
            print("⚠️  [未能在该网页中嗅探到可用的 M3U8 流媒体地址]")
            print("=" * 70)
            print("📌 原因分析:")
            print("   1. 该站点（如 YesMovies、Ployan 等）使用了高强度的客户端 JS 混淆加密或")
            print("      动态短效 Token，流地址仅在特定浏览器环境播放时动态生成。")
            print("   2. 该站点受 Cloudflare 人机验证防护，后台无头请求被拦截。")
            print("   3. 输入的链接可能为电影简介/选集页，非直接播放流所在页面。")
            print("\n💡 解决方案 (推荐以下两种方式):")
            print("   👉 方案 1: 最简单高效 (开发者工具直取)")
            print("      ① 在电脑浏览器打开视频播放页面并点击播放")
            print("      ② 按 F12 打开开发者工具 -> 点击「Network / 网络」标签页")
            print("      ③ 过滤框输入「m3u8」，复制以 .m3u8 结尾的完整请求链接")
            print("      ④ 直接粘贴运行: python m3u8_download.py \"<m3u8地址>\"")
            print("\n   👉 方案 2: 使用可视化浏览器交互嗅探")
            print(f"      python m3u8_download.py \"{input_url}\" --browser --head")
            print("      （将打开浏览器窗口，手动点击播放后程序会自动拦截流并下载）")
            print("=" * 70 + "\n")
            sys.exit(1)

        return input_url, None

    def parse_playlist(self, url: str) -> tuple[str, list[dict], str | None]:
        """
        解析 m3u8 或 index.txt，返回 (最终播放列表 URL, 分片列表, fMP4 init 分片 URL)。
        每个分片带上自己所属的加密信息 seg["key"]（None 表示不加密），支持中途换密钥。
        """
        content = self.fetch_text(url)
        lines = [line.strip() for line in content.splitlines() if line.strip()]

        if not any(line.startswith("#EXTM3U") for line in lines):
            print("⚠️ 未发现 #EXTM3U 标识，尝试作为分片清单解析...")

        # 检查是否为嵌套 Master 播放列表
        stream_variants = []
        for i, line in enumerate(lines):
            if line.startswith("#EXT-X-STREAM-INF"):
                bandwidth_match = re.search(r'BANDWIDTH=(\d+)', line)
                bw = int(bandwidth_match.group(1)) if bandwidth_match else 0
                res_match = re.search(r'RESOLUTION=\d+x(\d+)', line)
                res_h = int(res_match.group(1)) if res_match else 0
                # 综合评分：分辨率为主，码率为辅
                quality_score = (res_h * 10000000) + bw
                desc = f"{res_h}P" if res_h else ""
                if bw:
                    desc += f" ({bw // 1000}kbps)" if desc else f"{bw // 1000}kbps"

                if i + 1 < len(lines) and not lines[i + 1].startswith("#"):
                    stream_variants.append((quality_score, desc, lines[i + 1]))

        if stream_variants:
            stream_variants.sort(key=lambda x: x[0], reverse=True)
            best_variant = stream_variants[0]
            best_sub_url = urljoin(url, best_variant[2])
            print(f"🎬 发现 Master 播放列表含 {len(stream_variants)} 种码率规格，自动选定最高清规格 [{best_variant[1]}]: {best_sub_url}")
            return self.parse_playlist(best_sub_url)

        # 解析切片、加密信息及 EXT-X-MAP 初始化片段
        segments = []
        current_key = None   # 当前生效的 #EXT-X-KEY，作用于其后的分片，直到下一个 KEY 出现
        init_map_url = None
        media_seq = 0

        for line in lines:
            if line.startswith("#EXT-X-MEDIA-SEQUENCE:"):
                try:
                    media_seq = int(line.split(":", 1)[1].strip())
                except ValueError:
                    media_seq = 0
            elif line.startswith("#EXT-X-MAP"):
                uri_m = re.search(r'URI=["\']?([^"\']+)["\']?', line)
                if uri_m:
                    init_map_url = urljoin(url, uri_m.group(1))
            elif line.startswith("#EXT-X-KEY"):
                method_m = re.search(r'METHOD=([^,\s]+)', line)
                uri_m = re.search(r'URI=["\']?([^"\']+)["\']?', line)
                iv_m = re.search(r'IV=0[xX]([0-9a-fA-F]+)', line)
                method = method_m.group(1) if method_m else "NONE"

                if method == "NONE":
                    # 后续分片不加密
                    current_key = None
                else:
                    iv = None
                    if iv_m:
                        # 补齐为 32 位十六进制 = 16 字节
                        iv = bytes.fromhex(iv_m.group(1).rjust(32, "0")[-32:])
                    current_key = {
                        "method": method,
                        "url": urljoin(url, uri_m.group(1)) if uri_m else None,
                        "iv": iv,
                    }
            elif not line.startswith("#"):
                seg_url = urljoin(url, line)
                segments.append({
                    "url": seg_url,
                    "index": len(segments),
                    # 媒体序列号：未指定 IV 时按 HLS 规范用作解密 IV
                    "seq": media_seq + len(segments),
                    "key": current_key,
                })

        return url, segments, init_map_url

    @staticmethod
    def decrypt_segment(data: bytes, key: bytes, fixed_iv: bytes | None, seq: int) -> bytes:
        """
        AES-128-CBC 解密单个分片。
        每个分片必须新建 cipher：CBC 对象是有状态的，复用会让后续分片
        以上一个分片的最后一个密文块作为 IV，导致开头 16 字节解错（多线程下还会互相干扰）。
        """
        iv = fixed_iv or seq.to_bytes(16, "big")
        plain = AES.new(key, AES.MODE_CBC, iv).decrypt(data)
        try:
            return unpad(plain, AES.block_size)
        except ValueError:
            # 部分站点不规范、没有 PKCS7 填充，保留原样
            return plain

    def fetch_key(self, key_url: str) -> bytes | None:
        """下载 AES-128 密钥（失败重试 3 次），必须正好 16 字节"""
        for attempt in range(3):
            status, key_bytes, _ = self.fetch_data(key_url)
            if status == 200 and len(key_bytes) == 16:
                return key_bytes
            if attempt < 2:
                time.sleep(1)
        print(f"\n❌ 密钥获取失败 (HTTP {status}, {len(key_bytes)} 字节，应为 16 字节): {key_url}")
        return None

    def download_segment(self, seg: dict, save_path: Path, key_bytes_map: dict[str, bytes]) -> bool:
        """下载、解密并自动剥离伪装图片头"""
        key = seg.get("key")
        for _ in range(3):
            try:
                status, data, _ = self.fetch_data(seg["url"])
                if status == 200:
                    if key:
                        # 每个分片使用自己所属的 #EXT-X-KEY（支持中途换密钥）
                        data = self.decrypt_segment(data, key_bytes_map[key["url"]], key["iv"], seg["seq"])

                    clean_data = strip_fake_image_header(data)
                    if len(clean_data) != len(data) and not self.detected_fake_header:
                        self.detected_fake_header = True

                    with open(save_path, "wb") as f:
                        f.write(clean_data)
                    return True
            except Exception:
                time.sleep(1)
        return False

    def run(self):
        ffmpeg_bin = check_ffmpeg()

        print(f"\n{'='*60}")
        print("  🚀 M3U8 / TXT / 网页视频全能下载器")
        print(f"{'='*60}")
        print(f"  🔗 原始输入: {self.raw_url}")
        if self.proxy:
            print(f"  🛡️ 代理通道: {self.proxy}")
        print(f"  ⚡ 线程数:   {self.workers}")

        # 0. 智能解析目标链接（支持网页自动嗅探提取 m3u8）
        target_m3u8_url, suggested_title = self.resolve_target(self.raw_url)
        if suggested_title and not self.output_name:
            self.output_name = sanitize_filename(suggested_title)

        # 1. 解析播放列表
        final_url, segments, init_map_url = self.parse_playlist(target_m3u8_url)
        total = len(segments)
        if total == 0:
            print("❌ 未在链接中找到任何有效的分片。")
            return

        is_fmp4 = bool(init_map_url) or (segments and ".m4s" in segments[0]["url"].lower())
        stream_type = "fMP4 (CMAF)" if is_fmp4 else "MPEG-TS"

        print(f"  📺 流媒体格式: {stream_type}")
        print(f"  📦 发现分片:   共 {total} 个切片")

        # 2. 准备临时分片目录
        timestamp = int(time.time())
        temp_dir = DOWNLOAD_DIR / f"_tmp_{timestamp}"
        temp_dir.mkdir(parents=True, exist_ok=True)

        output_name = self.output_name or f"video_{timestamp}"
        output_file = DOWNLOAD_DIR / f"{output_name}.mp4"

        # 如果是 fMP4，优先下载初始化分片 (init.mp4)
        init_file = temp_dir / "init.mp4"
        if init_map_url:
            print(f"  🧩 正在拉取 fMP4 初始分片: {init_map_url}")
            for _ in range(3):
                status, data, _ = self.fetch_data(init_map_url)
                if status == 200:
                    with open(init_file, "wb") as f:
                        f.write(data)
                    break
                time.sleep(1)
            if not init_file.exists():
                print("❌ 初始化分片下载失败，无法组装 fMP4 视频！")
                shutil.rmtree(temp_dir, ignore_errors=True)
                return

        # 3. 如果有加密，下载所有用到的密钥（播放列表中途可能更换密钥）
        key_bytes_map: dict[str, bytes] = {}
        seg_keys = [seg["key"] for seg in segments if seg.get("key")]
        if seg_keys:
            methods = sorted({k["method"] for k in seg_keys})
            encrypted = len(seg_keys)
            print(f"  🔐 加密类型: {', '.join(methods)}（{encrypted}/{total} 个分片加密）")
            unsupported = [m for m in methods if m != "AES-128"]
            if unsupported:
                print(f"❌ 不支持 {', '.join(unsupported)} 加密（通常是 DRM 保护），无法下载。")
                shutil.rmtree(temp_dir, ignore_errors=True)
                return
            if not AES:
                print("❌ 检测到 AES-128 加密，请先安装 pycryptodome: pip install pycryptodome")
                shutil.rmtree(temp_dir, ignore_errors=True)
                return
            if any(not k["url"] for k in seg_keys):
                print("❌ #EXT-X-KEY 缺少 URI，无法获取密钥。")
                shutil.rmtree(temp_dir, ignore_errors=True)
                return

            key_urls = list(dict.fromkeys(k["url"] for k in seg_keys))
            if len(key_urls) == 1:
                print(f"  🔑 正在拉取密钥: {key_urls[0]}")
            else:
                print(f"  🔑 播放列表中途更换密钥，共 {len(key_urls)} 个，正在拉取...")
            with ThreadPoolExecutor(max_workers=min(self.workers, len(key_urls))) as pool:
                fetched = dict(zip(key_urls, pool.map(self.fetch_key, key_urls)))
            if any(v is None for v in fetched.values()):
                shutil.rmtree(temp_dir, ignore_errors=True)
                return
            key_bytes_map = fetched

        print(f"  📂 最终输出: {output_file}")
        print(f"{'='*60}\n")
        print("  ⏬ 开始并行下载切片...")

        start_time = time.time()
        completed = 0
        failed = []

        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            futures = {}
            for seg in segments:
                ext = ".m4s" if is_fmp4 else ".ts"
                seg_name = f"{seg['index']:05d}{ext}"
                seg_path = temp_dir / seg_name
                future = pool.submit(self.download_segment, seg, seg_path, key_bytes_map)
                futures[future] = seg

            for future in as_completed(futures):
                seg = futures[future]
                ok = future.result()
                if ok:
                    completed += 1
                else:
                    failed.append(seg)

                # 进度条
                pct = completed / total * 100
                bar_len = 25
                filled = int(bar_len * completed // total)
                bar = "█" * filled + "░" * (bar_len - filled)
                elapsed = time.time() - start_time
                speed = completed / elapsed if elapsed > 0 else 0
                msg = f"\r  [{bar}] {completed}/{total} ({pct:.1f}%) | {speed:.1f} 片/秒"
                if self.detected_fake_header:
                    msg += " [已自动剥离伪装图头]"
                print(msg, end="", flush=True)

        print()
        if failed:
            print(f"⚠️ 警告: 有 {len(failed)} 个分片下载失败。")

        # 4. 合成输出
        print("\n  🔄 正在通过 FFmpeg 无损混流为标准 MP4 ...")

        if is_fmp4:
            raw_fmp4 = temp_dir / "raw_merged.mp4"
            with open(raw_fmp4, "wb") as outfile:
                if init_file.exists():
                    with open(init_file, "rb") as inf:
                        outfile.write(inf.read())
                for i in range(total):
                    seg_file = temp_dir / f"{i:05d}.m4s"
                    if seg_file.exists():
                        with open(seg_file, "rb") as inf:
                            outfile.write(inf.read())

            cmd = [
                ffmpeg_bin,
                "-i", str(raw_fmp4),
                "-c", "copy",
                "-movflags", "+faststart",
                "-y",
                str(output_file)
            ]
        else:
            concat_txt = temp_dir / "concat.txt"
            with open(concat_txt, "w", encoding="utf-8") as f:
                for i in range(total):
                    ts_file = temp_dir / f"{i:05d}.ts"
                    if ts_file.exists():
                        f.write(f"file '{ts_file.name}'\n")

            cmd = [
                ffmpeg_bin,
                "-f", "concat",
                "-safe", "0",
                "-i", str(concat_txt),
                "-c", "copy",
                "-bsf:a", "aac_adtstoasc",
                "-movflags", "+faststart",
                "-y",
                str(output_file)
            ]

        result = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)

        # 5. 清理临时分片
        shutil.rmtree(temp_dir, ignore_errors=True)

        if result.returncode == 0 and output_file.exists():
            size_mb = output_file.stat().st_size / (1024 * 1024)
            total_sec = time.time() - start_time
            print(f"\n  🎉 下载并合成成功！")
            print(f"  📄 文件位置: {output_file.resolve()}")
            print(f"  📦 文件大小: {size_mb:.1f} MB")
            print(f"  ⏱️  总耗时:   {total_sec:.1f} 秒\n")
        else:
            print("\n❌ FFmpeg 合成失败:")
            print(result.stderr[-500:])


def main():
    parser = argparse.ArgumentParser(description="M3U8 / TXT / 网页视频全能多线程下载器")
    parser.add_argument("url", nargs="?", help="m3u8 链接、index.txt 链接或包含视频的网页 URL")
    parser.add_argument("-o", "--output", help="输出视频名称（不含 .mp4）")
    parser.add_argument("-w", "--workers", type=int, default=16, help="并行下载线程数（默认 16）")
    parser.add_argument("--proxy", help="代理服务器地址，如 http://127.0.0.1:7890")
    parser.add_argument("--header", action="append", help="自定义请求头，如 'Referer: https://example.com'")
    parser.add_argument("--browser", action="store_true", help="启用内置真实浏览器动态嗅探 M3U8 流（针对复杂 JS 渲染或加密播放器网站）")
    parser.add_argument("--head", action="store_true", help="浏览器嗅探时显示可见窗口（遇到验证码或需选集播放时使用）")

    args = parser.parse_args()
    url = args.url or input("请输入视频网页链接或 m3u8 播放列表链接: ").strip()

    if not url:
        print("❌ 未提供有效链接。")
        sys.exit(1)

    headers = {}
    if args.header:
        for h in args.header:
            if ":" in h:
                k, v = h.split(":", 1)
                headers[k.strip()] = v.strip()

    downloader = M3U8Downloader(
        url=url,
        output_name=args.output,
        proxy=args.proxy,
        workers=args.workers,
        headers=headers,
        use_browser=args.browser,
        headful=args.head
    )
    downloader.run()


if __name__ == "__main__":
    main()
