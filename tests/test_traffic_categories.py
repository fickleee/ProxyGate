import unittest

from traffic_categories import classify, inferred_app


class TrafficCategoryTests(unittest.TestCase):
    def test_service_takes_priority_over_process_and_parent_domain(self):
        cases = {
            "API.OpenAI.Com.": "OpenAI",
            "chatgpt.com": "OpenAI",
            "jetski-webchannel.googleapis.com": "Antigravity",
            "gemini.google.com": "其他 AI",
            "colab.research.google.com": "云开发 / Colab",
            "colab.clients6.google.com": "云开发 / Colab",
            "signaler-pa.clients6.google.com": "云开发 / Colab",
            "worker.prod.r.colab.dev": "云开发 / Colab",
            "cn.overleaf.com": "学术与科研",
            "auth.writefull.ai": "学术与科研",
            "arxiv.org": "学术与科研",
            "raw.githubusercontent.com": "GitHub",
            "files.pythonhosted.org": "开发与下载",
            "developers.weixin.qq.com": "开发与下载",
            "ec2.us-east-1.amazonaws.com": "开发与下载",
            "drive.google.com": "存储与协作",
            "storage.live.com": "存储与协作",
            "s3.us-east-1.amazonaws.com": "存储与协作",
            "bucket.s3.ap-northeast-1.amazonaws.com": "存储与协作",
            "optimizationguide-pa.googleapis.com": "浏览器与系统",
            "live.bilibili.com": "视频",
            "cdn.bilivideo.cn": "视频",
            "dns.google": "网络工具",
            "collector.github.com": "广告与统计",
            "szilinkshort.weixin.com": "社交媒体",
            "play.googleapis.com": "Google 服务",
            "unknown.example": "其他网站",
        }
        for host, expected in cases.items():
            with self.subTest(host=host):
                self.assertEqual(classify(host, "Chrome"), expected)
                self.assertEqual(classify(host, "未识别"), expected)

    def test_separate_missing_ip_and_unsampled_hosts(self):
        for host in ("IP 地址", "192.0.2.1", "2001:db8::1", "[::1]"):
            self.assertEqual(classify(host, "Codex"), "IP 地址")
        for host in ("未识别", "", "https://example.github.com", "bad..github.com"):
            self.assertEqual(classify(host, "Chrome"), "未识别")
        self.assertEqual(classify("远控通道（未采集域名）", "Codex 远控（采样）"), "远控通道")

    def test_domain_boundary(self):
        for host in ("notgithub.com", "fakechatgpt.com", "github.com.example", "notcolab.dev"):
            self.assertEqual(classify(host, "Codex"), "其他网站")

    def test_inferred_client_only_from_dedicated_hosts(self):
        self.assertEqual(inferred_app("Jetski-WebChannel.Googleapis.com."), "Antigravity")
        self.assertEqual(inferred_app("codex-cloud-environments.chatgpt.com"), "Codex")
        for host in ("daily-cloudcode-pa.googleapis.com", "aicode.googleapis.com"):
            self.assertEqual(classify(host, "Antigravity"), "Antigravity")
            self.assertEqual(classify(host, "未识别"), "其他 AI")
            self.assertEqual(inferred_app(host), "")
        self.assertEqual(classify("antigravity-updater-000000.us-central1.run.app", "Antigravity"), "Antigravity")
        self.assertEqual(classify("antigravity-updater-000000.us-central1.run.app", "Chrome"), "其他网站")
        self.assertEqual(classify("antigravity-other.sub.us-central1.run.app", "Antigravity"), "其他网站")
        for host in ("chatgpt.com", "ws.chatgpt.com", "api.openai.com", "antigravity.google",
                     "www.googleapis.com", "www.gstatic.com", "raw.githubusercontent.com",
                     "cdn.example", "jetski-webchannel.googleapis.com.example",
                     "other.codex-cloud-environments.chatgpt.com", "IP 地址", "未识别"):
            self.assertEqual(inferred_app(host), "")
