"""
YouTube 视频下载器
使用 yt-dlp 下载最高清晰度的视频（带音频）
支持单个视频和播放列表（播放列表并行下载）

用法:
    python download.py <YouTube网址>
    python download.py                  # 交互模式，手动输入网址

    # 指定并行数（默认 3）
    python download.py <播放列表网址> --workers 5

依赖:
    pip install yt-dlp
"""

import sys
import os
import threading
import time

# ── 统一使用 UTF-8 输出，避免 Windows 控制台/重定向时 GBK 无法编码 emoji ──
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import yt_dlp
except ImportError:
    print("❌ 未安装 yt-dlp，正在自动安装...")
    os.system(f"{sys.executable} -m pip install yt-dlp")
    import yt_dlp


# ── 下载目录 ──
DOWNLOAD_DIR = Path(__file__).parent / "downloads"
DOWNLOAD_DIR.mkdir(exist_ok=True)

# ── 线程锁，防止多线程打印交错 ──
_print_lock = threading.Lock()


def _safe_print(*args, **kwargs):
    """线程安全的 print"""
    with _print_lock:
        print(*args, **kwargs)


def format_duration(seconds: int) -> str:
    """将秒数格式化为 H:MM:SS 或 M:SS"""
    minutes, secs = divmod(seconds, 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours}:{minutes:02d}:{secs:02d}"
    return f"{minutes}:{secs:02d}"


def make_progress_hook(label: str = ""):
    """为每个下载任务创建独立的进度回调"""
    prefix = f"  [{label}]" if label else "  "

    def progress_hook(d):
        if d["status"] == "downloading":
            total = d.get("total_bytes") or d.get("total_bytes_estimate") or 0
            downloaded = d.get("downloaded_bytes", 0)
            speed = d.get("speed")
            eta = d.get("eta")

            if total > 0:
                pct = downloaded / total * 100
                bar_len = 25
                filled = int(bar_len * downloaded // total)
                bar = "█" * filled + "░" * (bar_len - filled)
                info = f"{prefix} ⏬ [{bar}] {pct:5.1f}%"
            else:
                info = f"{prefix} ⏬ {downloaded / 1024 / 1024:.1f} MB"

            if speed:
                info += f"  {speed / 1024 / 1024:.1f} MB/s"
            if eta:
                info += f"  ETA {eta}s"

            _safe_print(info)

        elif d["status"] == "finished":
            _safe_print(f"{prefix} ✅ 下载完成，正在合并音视频...")

    return progress_hook


def get_base_opts(label: str = "", out_dir: Path = None, prefix: str = "") -> dict:
    """返回 yt-dlp 基础选项"""
    out_dir = out_dir or DOWNLOAD_DIR
    return {
        "format": "bestvideo[ext=mp4]+bestaudio[ext=m4a]/bestvideo+bestaudio/best",
        "merge_output_format": "mp4",
        "outtmpl": str(out_dir / f"{prefix}%(title)s [%(id)s].%(ext)s"),
        "progress_hooks": [make_progress_hook(label)],
        "writethumbnail": False,
        "consoletitle": False,
        "quiet": True,
        "no_warnings": True,
    }


# ─────────────────────────────────────────────
# 单个视频下载
# ─────────────────────────────────────────────

def download_single(url: str, label: str = "", out_dir: Path = None, prefix: str = "") -> str:
    """
    下载单个视频，返回视频标题。
    label 用于并行下载时的前缀标识。
    """
    opts = get_base_opts(label, out_dir, prefix)
    opts["noplaylist"] = True

    tag = f"[{label}] " if label else ""

    _safe_print(f"\n{tag}🔗 正在解析: {url}")
    with yt_dlp.YoutubeDL(opts) as ydl:
        info = ydl.extract_info(url, download=False)
        title = info.get("title", "未知标题")
        duration = info.get("duration", 0)
        fmt = info.get("format", "?")

        _safe_print(f"{tag}📹 标题: {title}")
        _safe_print(f"{tag}⏱  时长: {format_duration(duration)}")
        _safe_print(f"{tag}🖥  格式: {fmt}")

        ydl.download([url])

    _safe_print(f"{tag}🎉 完成: {title}")
    return title


def download_with_retry(url: str, label: str = "", out_dir: Path = None,
                        prefix: str = "", retries: int = 3) -> str:
    """下载失败时自动重试，最多重试 retries 次"""
    tag = f"[{label}] " if label else ""
    for attempt in range(retries + 1):
        try:
            return download_single(url, label, out_dir, prefix)
        except Exception as e:
            if attempt >= retries:
                raise
            _safe_print(f"{tag}⚠️ 下载失败: {e}，{2 * (attempt + 1)}s 后第 {attempt + 1}/{retries} 次重试...")
            time.sleep(2 * (attempt + 1))


# ─────────────────────────────────────────────
# 播放列表并行下载
# ─────────────────────────────────────────────

def download_playlist(url: str, max_workers: int = 3):
    """解析播放列表，并行下载所有视频"""
    print(f"\n📋 正在解析播放列表: {url}")

    # 仅提取播放列表信息，不下载
    extract_opts = {
        "quiet": True,
        "no_warnings": True,
        "extract_flat": True,       # 只获取列表条目，不解析每个视频
        "noplaylist": False,
    }

    with yt_dlp.YoutubeDL(extract_opts) as ydl:
        info = ydl.extract_info(url, download=False)

    playlist_title = info.get("title", "未知播放列表")
    entries = info.get("entries", [])
    entries = [e for e in entries if e]  # 过滤掉 None

    if not entries:
        print("❌ 播放列表为空或无法解析。")
        return

    total = len(entries)
    # 播放列表单独存放到子文件夹
    folder_name = yt_dlp.utils.sanitize_filename(playlist_title, restricted=False) or "playlist"
    playlist_dir = DOWNLOAD_DIR / folder_name
    playlist_dir.mkdir(parents=True, exist_ok=True)
    print(f"\n{'='*50}")
    print(f"📋 播放列表: {playlist_title}")
    print(f"📊 共 {total} 个视频，并行下载数: {max_workers}")
    print(f"📂 保存到:   {playlist_dir.resolve()}")
    print(f"{'='*50}\n")

    # 构建每个视频的 URL
    video_tasks = []
    for i, entry in enumerate(entries, 1):
        video_id = entry.get("id") or entry.get("url")
        video_url = entry.get("url", "")
        # 如果是扁平提取，url 可能只是 video_id
        if not video_url.startswith("http"):
            video_url = f"https://www.youtube.com/watch?v={video_id}"
        video_tasks.append((i, total, video_url, entry.get("title", "?")))

    # 打印视频列表
    for i, total_count, _, title in video_tasks:
        print(f"  {i:>{len(str(total_count))}}/{total_count}  {title}")
    print()

    # 并行下载
    succeeded = []
    failed = []

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_map = {}
        for i, total_count, video_url, title in video_tasks:
            label = f"{i}/{total_count}"
            prefix = f"{i:03d}. "
            future = pool.submit(download_with_retry, video_url, label, playlist_dir, prefix)
            future_map[future] = (i, title, video_url)

        for future in as_completed(future_map):
            i, title, video_url = future_map[future]
            try:
                future.result()
                succeeded.append((i, title))
            except Exception as e:
                failed.append((i, title, str(e)))
                _safe_print(f"  ❌ [{i}] 下载失败: {title} — {e}")

    # ── 汇总 ──
    print(f"\n{'='*50}")
    print(f"📊 下载汇总")
    print(f"   ✅ 成功: {len(succeeded)}/{total}")
    if failed:
        print(f"   ❌ 失败: {len(failed)}/{total}")
        for i, title, err in failed:
            print(f"      {i}. {title}: {err}")
    print(f"   📂 保存到: {playlist_dir.resolve()}")
    print(f"{'='*50}\n")


# ─────────────────────────────────────────────
# 入口
# ─────────────────────────────────────────────

def is_playlist_url(url: str) -> bool:
    """判断 URL 是否为播放列表"""
    return "list=" in url and "watch?v=" not in url.split("list=")[0].split("&")[-1:].__repr__() or \
           "/playlist?" in url or \
           "list=" in url


def detect_and_download(url: str, max_workers: int = 3):
    """自动检测 URL 类型并下载"""
    # 先用 extract_flat 探测是否为播放列表
    probe_opts = {
        "quiet": True,
        "no_warnings": True,
        "extract_flat": True,
        "noplaylist": False,
    }

    print(f"\n🔍 正在检测链接类型...")
    with yt_dlp.YoutubeDL(probe_opts) as ydl:
        info = ydl.extract_info(url, download=False)

    result_type = info.get("_type", "video")
    entries = info.get("entries")

    if result_type == "playlist" or (entries is not None and len(list(entries)) > 1):
        download_playlist(url, max_workers)
    else:
        print(f"📂 保存到: {DOWNLOAD_DIR.resolve()}")
        download_with_retry(url)
        print(f"\n🎉 完成！文件已保存到 {DOWNLOAD_DIR.resolve()}\n")


def main():
    import argparse

    parser = argparse.ArgumentParser(description="YouTube 视频下载器（支持播放列表并行下载）")
    parser.add_argument("url", nargs="?", help="YouTube 视频或播放列表网址")
    parser.add_argument("-w", "--workers", type=int, default=3,
                        help="并行下载线程数（默认 3）")
    args = parser.parse_args()

    url = args.url
    if not url:
        url = input("请输入 YouTube 网址: ").strip()

    if not url:
        print("❌ 未提供网址，退出。")
        sys.exit(1)

    detect_and_download(url, max_workers=args.workers)


if __name__ == "__main__":
    main()
