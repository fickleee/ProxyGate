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
        "qwen.ai", "dashscope.aliyuncs.com", "mistral.ai", "cohere.com",
        "together.ai", "groq.com", "fireworks.ai", "replicate.com", "poe.com",
        "moonshot.cn", "kimi.ai", "zhipuai.cn", "minimax.chat", "volces.com",
        "windsurf.com", "codeium.com", "augmentcode.com", "trae.ai",
    ),
    "云开发 / Colab": (
        "colab.research.google.com", "colab.dev", "colab.google", "colab.googleusercontent.com",
        "colab.clients6.google.com", "signaler-pa.clients6.google.com",
        "github.dev", "codespaces.com", "cloudworkstations.dev", "replit.com", "replit.dev",
    ),
    "学术与科研": (
        "overleaf.com", "writefull.ai", "arxiv.org", "scholar.google.com",
        "semanticscholar.org", "openreview.net", "ieee.org", "acm.org",
        "springer.com", "nature.com", "sciencedirect.com", "zotero.org",
        "orcid.org", "biorxiv.org", "medrxiv.org", "aclweb.org",
        "aclanthology.org", "dblp.org", "crossref.org", "doi.org",
    ),
    "GitHub": ("github.com", "githubusercontent.com", "githubassets.com", "ghcr.io"),
    "开发与下载": (
        "pypi.org", "pythonhosted.org", "python.org", "npmjs.org", "npmjs.com",
        "nodejs.org", "unpkg.com", "jsdelivr.net", "cdnjs.cloudflare.com", "brew.sh",
        "huggingface.co", "hf.co", "docker.com", "docker.io", "gcr.io", "pkg.dev",
        "anaconda.com", "anaconda.org", "anaconda.cloud", "conda.org",
        "crates.io", "rust-lang.org", "go.dev", "pytorch.org", "tensorflow.org",
        "kaggle.com", "wandb.ai", "gitlab.com", "bitbucket.org",
        "visualstudio.com", "jetbrains.com", "developers.weixin.qq.com",
        "developer.apple.com", "developer.mozilla.org", "stackoverflow.com",
        "stackexchange.com", "learn.microsoft.com", "cloud.google.com",
        "vercel.com", "netlify.com", "cloudflare.com", "amazonaws.com",
        "supabase.co", "supabase.com", "stripe.com",
    ),
    "存储与协作": (
        "loli.net", "myqcloud.com", "s3.amazonaws.com",
        "drive.google.com", "docs.google.com", "drive.googleusercontent.com",
        "drive.googleapis.com", "storage.googleapis.com", "docs.googleapis.com",
        "dingtalk.com", "dingtalkapps.com", "my.microsoftpersonalcontent.com",
        "storage.live.com", "1drv.ms", "1drv.com", "sharepointonline.com",
        "mail.google.com", "meet.google.com", "icloud.com", "icloud-content.com",
        "apple-cloudkit.com", "onedrive.com", "onedrive.live.com", "sharepoint.com",
        "office.com", "office365.com", "blob.core.windows.net",
        "dropbox.com", "dropboxusercontent.com", "box.com", "figma.com",
        "notion.so", "linear.app", "slack.com", "zoom.us", "feishu.cn",
        "larksuite.com", "pan.baidu.com", "atlassian.com", "atlassian.net",
        "canva.com", "miro.com",
    ),
    "浏览器与系统": (
        "chrome.google.com", "chromewebstore.google.com", "update.googleapis.com",
        "optimizationguide-pa.googleapis.com", "content-autofill.googleapis.com",
        "safebrowsing.googleapis.com", "chromium.org", "mozilla.org", "mozilla.net",
        "windowsupdate.com", "update.microsoft.com", "microsoftonline.com",
        "edge.microsoft.com", "msedge.net", "msftconnecttest.com",
        "apple.com", "cdn-apple.com", "mzstatic.com", "macperformancemonitor.com",
        "digicert.com", "letsencrypt.org", "pki.goog",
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
        "mixpanel.com", "amplitude.com", "posthog.com", "datadoghq.com",
        "bugsnag.com", "hotjar.com", "launchdarkly.com",
    ),
    "地图": ("openstreetmap.org", "maps.google.com", "maps.googleapis.com", "amap.com"),
    "社交媒体": (
        "xiaohongshu.com", "xhscdn.com", "weibo.com", "weibo.cn",
        "x.com", "twitter.com", "weixin.qq.com", "weixin.com", "wechat.com",
        "reddit.com", "redd.it", "discord.com", "discordapp.com",
        "telegram.org", "t.me", "zhihu.com", "douban.com",
        "instagram.com", "threads.net", "linkedin.com", "medium.com", "substack.com",
    ),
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
    if app == "Antigravity" and re.fullmatch(r"antigravity-[a-z0-9-]+\.[a-z0-9-]+\.run\.app", host):
        return "Antigravity"
    if re.fullmatch(r"(?:[a-z0-9-]+\.)?s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com", host):
        return "存储与协作"
    while host:
        if host in _BY_SUFFIX:
            return _BY_SUFFIX[host]
        host = host.partition(".")[2]
    return "其他网站"
