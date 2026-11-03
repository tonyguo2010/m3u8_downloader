"""
M3U8 / TXT 视频全能多线程下载器
支持:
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
    python m3u8_download.py <链接>
    python m3u8_download.py <链接> --header "Referer: https://播放页网址/"
    python m3u8_download.py <链接> -o "视频名称" -w 16
    python m3u8_download.py <链接> --proxy "http://127.0.0.1:7890"
"""

import sys
import os
import re
import time
import shutil
import socket
import ssl
import subprocess
import argparse
from pathlib import Path
from urllib.parse import urljoin, urlparse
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
                 headers: dict | None = None):
        self.raw_url = url.strip()
        self.output_name = sanitize_filename(output_name) if output_name else None
        self.workers = max(1, workers)
        self.proxy = proxy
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
            print(f"\n❌ 获取播放列表失败 (HTTP {status_code})")
            sys.exit(1)

        return text

    def parse_playlist(self, url: str) -> tuple[str, list[dict], dict | None, str | None]:
        """解析 m3u8 或 index.txt，提取分片列表、加密 Key 及 fMP4 init 分片"""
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
                if i + 1 < len(lines) and not lines[i + 1].startswith("#"):
                    stream_variants.append((bw, lines[i + 1]))

        if stream_variants:
            stream_variants.sort(key=lambda x: x[0], reverse=True)
            best_sub_url = urljoin(url, stream_variants[0][1])
            print(f"🎬 发现多码率列表，自动选用最高画质: {best_sub_url}")
            return self.parse_playlist(best_sub_url)

        # 解析切片、加密信息及 EXT-X-MAP 初始化片段
        segments = []
        key_info = None
        init_map_url = None

        for line in lines:
            if line.startswith("#EXT-X-MAP"):
                uri_m = re.search(r'URI=["\']?([^"\']+)["\']?', line)
                if uri_m:
                    init_map_url = urljoin(url, uri_m.group(1))
            elif line.startswith("#EXT-X-KEY"):
                method_m = re.search(r'METHOD=([^,\s]+)', line)
                uri_m = re.search(r'URI=["\']?([^"\']+)["\']?', line)
                iv_m = re.search(r'IV=0x([0-9a-fA-F]+)', line)

                if method_m and method_m.group(1) != "NONE" and uri_m:
                    key_url = urljoin(url, uri_m.group(1))
                    iv = bytes.fromhex(iv_m.group(1)) if iv_m else None
                    key_info = {
                        "method": method_m.group(1),
                        "url": key_url,
                        "iv": iv,
                        "key_bytes": None
                    }
            elif not line.startswith("#"):
                seg_url = urljoin(url, line)
                segments.append({"url": seg_url, "index": len(segments)})

        return url, segments, key_info, init_map_url

    def download_segment(self, seg: dict, save_path: Path, cipher) -> bool:
        """下载、解密并自动剥离伪装图片头"""
        for _ in range(3):
            try:
                status, data, _ = self.fetch_data(seg["url"])
                if status == 200:
                    if cipher:
                        data = cipher.decrypt(data)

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
        print("  🚀 M3U8 / TXT 全能视频下载器")
        print(f"{'='*60}")
        print(f"  🔗 目标链接: {self.raw_url}")
        if self.proxy:
            print(f"  🛡️ 代理通道: {self.proxy}")
        print(f"  ⚡ 线程数:   {self.workers}")

        # 1. 解析播放列表
        final_url, segments, key_info, init_map_url = self.parse_playlist(self.raw_url)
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

        # 3. 如果有加密，下载密钥
        cipher = None
        if key_info:
            print(f"  🔐 加密类型: {key_info['method']}")
            if key_info['method'] == 'AES-128':
                if not AES:
                    print("❌ 检测到 AES-128 加密，请先安装 pycryptodome: pip install pycryptodome")
                    return
                print(f"  🔑 正在拉取密钥: {key_info['url']}")
                status, key_bytes, _ = self.fetch_data(key_info['url'])
                iv = key_info['iv'] or b'\x00' * 16
                cipher = AES.new(key_bytes, AES.MODE_CBC, iv)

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
                future = pool.submit(self.download_segment, seg, seg_path, cipher)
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
    parser = argparse.ArgumentParser(description="M3U8 / TXT 视频多线程下载器")
    parser.add_argument("url", nargs="?", help="m3u8 链接或 index.txt 链接")
    parser.add_argument("-o", "--output", help="输出视频名称（不含 .mp4）")
    parser.add_argument("-w", "--workers", type=int, default=16, help="并行下载线程数（默认 16）")
    parser.add_argument("--proxy", help="代理服务器地址，如 http://127.0.0.1:7890")
    parser.add_argument("--header", action="append", help="自定义请求头，如 'Referer: https://example.com'")

    args = parser.parse_args()
    url = args.url or input("请输入播放列表链接: ").strip()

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
        headers=headers
    )
    downloader.run()


if __name__ == "__main__":
    main()
