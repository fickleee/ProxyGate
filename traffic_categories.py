"""Classify stored destinations at read time without changing TCP owner records."""
from ipaddress import ip_address
import re


# Match the most specific suffix first, e.g. collector.github.com before github.com.
_SERVICES = {
    "OpenAI": (
        "chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com",
    ),
    "Antigravity": ("jetski-webchannel.googleapis.com", "antigravity.google"),
    "其他 AI": (
        "gemini.google.com", "generativelanguage.googleapis.com", "aistudio.google.com",
        "anthropic.com", "claude.ai", "claude.com", "deepseek.com", "openrouter.ai",
        "x.ai", "grok.com", "perplexity.ai", "githubcopilot.com", "cursor.com",
        "qwen.ai", "dashscope.aliyuncs.com",
    ),
    "云开发 / Colab": (
        "colab.research.google.com", "colab.dev", "colab.google", "colab.googleusercontent.com",
        "github.dev", "codespaces.com", "cloudworkstations.dev", "replit.com", "replit.dev",
    ),
    "GitHub": ("github.com", "githubusercontent.com", "githubassets.com", "ghcr.io"),
    "开发与下载": (
        "pypi.org", "pythonhosted.org", "python.org", "npmjs.org", "npmjs.com",
        "nodejs.org", "unpkg.com", "jsdelivr.net", "cdnjs.cloudflare.com", "brew.sh",
        "huggingface.co", "hf.co", "docker.com", "docker.io", "gcr.io", "pkg.dev",
        "anaconda.com", "anaconda.org", "crates.io", "rust-lang.org", "go.dev",
        "gitlab.com", "bitbucket.org", "visualstudio.com", "jetbrains.com",
    ),
    "存储与协作": (
        "loli.net", "myqcloud.com", "s3.amazonaws.com",
        "drive.google.com", "docs.google.com", "drive.googleusercontent.com",
        "drive.googleapis.com", "storage.googleapis.com", "docs.googleapis.com",
        "dingtalk.com", "dingtalkapps.com", "my.microsoftpersonalcontent.com",
        "mail.google.com", "meet.google.com", "icloud.com", "apple-cloudkit.com",
        "onedrive.com", "onedrive.live.com", "sharepoint.com", "office.com", "office365.com",
        "blob.core.windows.net", "dropbox.com", "dropboxusercontent.com", "figma.com",
        "notion.so", "slack.com", "zoom.us", "feishu.cn", "pan.baidu.com",
    ),
    "浏览器与系统": (
        "chrome.google.com", "chromewebstore.google.com", "update.googleapis.com",
        "optimizationguide-pa.googleapis.com", "content-autofill.googleapis.com",
        "safebrowsing.googleapis.com", "chromium.org", "mozilla.org", "mozilla.net",
        "windowsupdate.com", "update.microsoft.com", "microsoftonline.com",
        "apple.com", "cdn-apple.com", "mzstatic.com", "macperformancemonitor.com",
    ),
    "视频": (
        "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "youtube-nocookie.com",
        "bilibili.com", "b23.tv", "bilivideo.com", "bilivideo.cn", "hdslb.com",
        "douyin.com", "tiktok.com", "tiktokcdn.com", "twitch.tv", "netflix.com", "nflxvideo.net",
    ),
    "网络工具": (
        "tailscale.com", "tailscale.net", "ts.net", "dns.google", "cloudflare-dns.com",
        "ipinfo.io", "ipify.org", "ip.sb", "speedtest.net", "fast.com",
        "ipapi.co", "ippure.com", "icanhazip.com", "ipip.net",
    ),
    "广告与统计": (
        "collector.github.com", "events.data.microsoft.com", "nel.cloudflare.com",
        "csp-reporting.cloudflare.com", "cloudflareinsights.com", "doubleclick.net",
        "google-analytics.com", "googlesyndication.com", "googleadservices.com",
        "googletagmanager.com", "app-measurement.com", "sentry.io", "segment.io", "statsig.com",
        "h-adashx.dingtalkapps.com", "beacons.gvt2.com", "growthbook.io",
    ),
    "地图": ("openstreetmap.org", "maps.google.com", "maps.googleapis.com", "amap.com"),
    "社交媒体": ("xiaohongshu.com", "xhscdn.com", "weibo.com", "weibo.cn", "x.com", "twitter.com"),
    "Google 服务": (
        "google.com", "google.com.hk", "google.cn", "googleapis.com", "googleapis.cn",
        "googleusercontent.com", "gstatic.com", "gvt1.com", "gvt2.com",
    ),
}
_BY_SUFFIX = {name: category for category, names in _SERVICES.items() for name in names}
_GOOGLE_CODE = {"daily-cloudcode-pa.googleapis.com", "cloudcode-pa.googleapis.com", "aicode.googleapis.com"}

# These endpoints suggest a client, but cannot prove which process opened a socket.
_HINTS = {
    "jetski-webchannel.googleapis.com": "Antigravity",
    "codex-cloud-environments.chatgpt.com": "Codex",
    "codex-cloud-backend.chatgpt.com": "Codex",
}


def inferred_app(destination: str) -> str:
    """Return an optional, unverified hint. Generic AI sites and cloud APIs are shared."""
    return _HINTS.get(destination.strip().lower().rstrip("."), "")


def classify(destination: str, app: str) -> str:
    """Return the destination service, keeping missing hosts distinct from other sites."""
    host = destination.strip().lower().rstrip(".")
    if host == "远控通道（未采集域名）":
        return "远控通道"
    if host == "ip 地址":
        return "IP 地址"
    if ":" in host or host.replace(".", "").isdigit():
        try:
            ip_address(host.removeprefix("[").removesuffix("]"))
        except ValueError:
            return "未识别"
        return "IP 地址"
    if not re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*", host):
        return "未识别"
    # Code Assist endpoints are shared. Use the observed app only on these hosts.
    if host in _GOOGLE_CODE:
        return "Antigravity" if app == "Antigravity" else "其他 AI"
    while host:
        if host in _BY_SUFFIX:
            return _BY_SUFFIX[host]
        host = host.partition(".")[2]
    return "其他网站"
