# ProxyGate

把已经打开的 Clash、宝可梦、飞鸟等本地代理统一到一个固定入口，自动检测并选择可用出口，也支持手动优先和失效回退。

## 下载与使用

在本仓库的 **Releases** 页面下载对应平台的文件：

- **macOS**：解压后打开 `ProxyGate.app`。包内已包含原签名的 ProxyBridge 接入组件，无需另外安装或打开它。
- **Windows**：直接打开 `ProxyGate-Windows.exe`，无需安装 Python。系统需要 Microsoft Edge WebView2 Runtime。

先照常打开你的代理软件，再打开 ProxyGate。名称只是标签；手工添加时填写软件的 **HTTP／混合代理端口**。自动发现会检测正在监听的本地端口。关闭窗口后留在托盘，退出界面不停止后台网关。

托盘／状态栏会随当前出口的 OpenAI 与 Google Gemini（含地区资格校验）双目标 HTTPS 探测更新：绿色为双服务均可达且地区符合要求，红色为没有可用出口，黄色为仅单服务可达、Gemini 地区不支持、检测中、失败复核、结果过期或目标服务暂时受限，灰色为网关停止或状态不可读。自动选路优先选择同时支持 OpenAI 与 Google Gemini 的代理，列表中以 OpenAI 与 Google 图标配对勾／叉号、检测地区及各自耗时直观看清每个出口状态。悬停可查看当前出口与状态，隐藏窗口后仍持续更新。图形也随状态变化，便于区分。

Mac 在同一个状态栏图标内上下排列彩色箭头和当前出口的探测耗时；Windows 使用高对比圆角色块与白色大数字。低于一秒为毫秒，达到一秒后以秒标注，悬停可查看完整毫秒值及状态。这是连接本地代理、完成 CONNECT、TLS 握手及收到目标 HTTPS 响应的实测耗时，并非 ICMP ping。数字随每轮真实探测更新，默认约十秒一次；停止、探测复核、失败或结果过期时清空旧数值。

已验证可用的出口短暂探测失败时，会保留原出口并显示黄色，间隔两秒复核，有健康备选则立即切换。已配置的最后一个出口连续三次探测失败时，若代理隧道已建立且仅在 TLS 握手或等待目标响应时出现临时网络错误，最多保留 30 秒并加快复查。证书校验失败立即停用，本地端口不通或明确拒绝不会进入这段保护期。日志记录失败阶段、HTTP 状态或连接错误及恢复情况。Mac 的飞鸟识别核对真实应用标识，不匹配普通命令行中的软件名称。

点击「立即探测」也会经网关主入口和已启用的兼容入口验证 HTTPS。后台约每分钟复查，入口异常时显示黄色提醒，避免只看后端探测就判断整个网关正常。

## 能力与边界

支持软件列表管理、OpenAI 与 Google Gemini 双目标检测（含受限地区如 HK／CN 识别）与双通优先选路、手动切换或出口失效／降级时自动断开旧出口既有长连接、自动与手动选择、终端代理一键开关、停用状态保存、配置导入导出、开机运行、运行诊断以及「设置与接入」页的应用内检查与一键更新（基于官方 GitHub Releases HTTPS 证书校验、`SHA256SUMS.txt` 与验证清单双重哈希校验，并在 macOS 核验包结构及内嵌 ProxyBridge 官方签名、在启动确认前保留旧版自动回滚）。选择主要依据 OpenAI 与 Google Gemini HTTPS 探测的连通性、地区资格与耗时，不代表对所有网站的测速结果。切换不重放已经发送的请求。

Mac 包保留官方组件的原签名；主程序为本机构建，未做 Apple 公证。当前已验证的是既有配置迁移与本机运行，首次扩展授权仍由 macOS 控制。[平台说明](docs/platforms.md)列出了验证范围。

## 源码与构建

`proxygate_core.py` 是共享网关，`runtime.py` 管理用户数据和后台进程，`proxygate_app.py` 提供原生窗口与平台适配；界面在 `web/`，构建和安装工具在 `scripts/`，回归在 `tests/`。

```sh
python -m pip install -r requirements-windows.txt  # Windows
python -m unittest discover -s tests -v
python scripts/build.py
```

Mac 使用 `requirements-macos.txt`。构建脚本可复用已安装 App 中的原签名组件；新环境可先运行 `python scripts/fetch_proxybridge.py`，再把打印出的路径设置为 `PROXYBRIDGE_APP` 后构建。详细步骤见[开发说明](docs/development.md)。

本仓库不包含个人代理规则、账号、令牌、订阅、日志或业务配置。第三方组件的许可证与来源保留在 `third_party/` 和 `assets/trust-source.json`。
