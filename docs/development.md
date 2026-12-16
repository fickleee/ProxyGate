# 开发与发布

使用 Python 3.13，在隔离环境安装对应平台的 requirements 文件。不同系统分别原生构建；PyInstaller 不进行跨系统编译。

```sh
python -m venv .venv
# 激活后，安装 requirements-macos.txt 或 requirements-windows.txt
python -m unittest discover -s tests -v
python scripts/build.py
```

Mac 新构建机先运行 `python scripts/fetch_proxybridge.py`，把输出的官方 App 路径设置为环境变量 `PROXYBRIDGE_APP`。下载固定版本并核对 SHA256，提取后校验原签名，不在构建机激活扩展，也不重新签名官方组件。Mac 输出位于 `build-output.noindex/ProxyGate.app`；Windows 输出位于 `dist/ProxyGate.exe`。

`PROXYGATE_DATA_DIR` 可将运行数据隔离到临时目录。不要把真实配置、profiles、证书私钥、令牌、旧构建或验收日志提交到仓库。

界面和下载文件名只使用产品名及平台。内部构建版本与 Git 标签用于追踪产物、校验和回滚，不展示在主界面。

发布前必须：原生回归通过、打包程序的网关集成检查通过、原生窗口检查通过；所有上传资产来自对应的已验证提交。发布说明要说明未验收的设备、系统和安装场景。第三方组件原许可证必须随包保留。

`scripts/smoke_test.py` 使用临时 TLS 代理验证打包程序，默认以 `--background` 启动隐藏窗口。除选择与转发外，还会验证一次失败后的黄色复核、复核中继续转发及恢复不清空出口，再验证连续三次 HTTP 403 后的红色、429／503 的黄色、停止后的灰色，并记录实际原生图标、悬停文字和失败／恢复日志。所有状态切换仅使用 `PROXYGATE_DATA_DIR` 内的隔离数据，不停用真实代理。

Windows 原生验收还会检查隐藏时暂停轮询、重新显示时恢复读取，以及连续读取状态后 WebView2 没有遗留回调。pywebview 6.2.1 会为无回调的同步调用登记空值，Windows 端仅保存真正的异步回调。升级依赖时复核此适配。GUI 报告由原子替换发布，读写均使用 UTF-8，报告解码失败或进程提前退出时直接报错。

延迟显示验收使用临时 TLS 服务的真实响应延时，检查窗口隐藏时数字从低耗时更新到一秒以上。Mac 核对实际按钮图像、箭头与数值的上下绘制区域、Retina 表示、紧凑宽度和主线程状态；Windows 检查高对比数字图像与原生图标句柄。停止或复核时必须清空旧数字，悬停文字保留完整毫秒值。

Mac 安装器复用内容未变的 LaunchAgent 配置和已有登记，用 `launchctl kickstart -k` 重启；相同签名包重复执行时直接返回，不重写启动文件或重启服务。“重连接入”也保留原登记。首次安装或确实改变后台项目时，系统仍可显示正常的安全提醒。

### 网关负载与本地端口检查

每条连接由一个线程同时收发，每个方向最多暂存 64 KiB。某个方向写满时，另一个方向仍可继续传输。原出口失败且没有健康备选时，复核也检查已配置的备用出口，跳过证书校验失败的线路。Mac 安装器只清除旧网关引擎的 `ProcessType=Background`，保留其他启动设置。

外部守护脚本可以调用 `python scripts/check_local_ports.py`。返回 0 表示正在运行的网关入口和至少一个启用的后端端口可连接，返回 1 表示三次检查均未就绪。失败时分别等待 1 秒、2 秒再检查，忽略网关自己监听的兼容端口。该命令只检查本机，不验证外网，也不会安装守护任务或修改系统代理。
