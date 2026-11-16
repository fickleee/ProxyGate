"""Present the selected exit's OpenAI probe, independently of the GUI window."""


def tray_presentation(status):
    route = ""
    if status and status.get("running") and status.get("picked"):
        route = " · %s:%s" % (status.get("picked_name") or "代理", status["picked"])
    if not status:
        color, message = "gray", "网关状态暂不可读"
    elif not status.get("running"):
        color, message = ("red", "网关启动失败") if status.get("error") else ("gray", "网关已停止")
    elif status.get("error"):
        color, message = "amber", "OpenAI 检测异常"
    elif status.get("probe_age_seconds") is None:
        color, message = "amber", "正在检测 OpenAI 连接"
    elif status["probe_age_seconds"] > max(30, status.get("probe_interval", 10) * 2 + 5):
        color, message = "amber", "OpenAI 检测结果待更新"
    elif not status.get("picked"):
        color, message = "red", "OpenAI 暂无可用出口"
    else:
        result = status.get("results", {}).get("%s:%s" % (status.get("picked_name"), status["picked"]))
        if result is None:
            color, message = "amber", "正在检测 OpenAI 连接"
        elif (status.get("confirmation") or {}).get("port") == status["picked"]:
            pending = status["confirmation"]
            color, message = "amber", "OpenAI 探测待复核 · %s/%s" % (pending["attempt"], pending["limit"])
        elif not result.get("reachable"):
            color, message = "red", "OpenAI 不可达"
        elif result.get("http_status") == 401 or 200 <= (result.get("http_status") or 0) < 300:
            color, message = "green", "OpenAI 网络可达"
        elif result.get("http_status") == 429 or 500 <= (result.get("http_status") or 0) < 600:
            color, message = "amber", "OpenAI 暂时受限 · HTTP %s" % result["http_status"]
        else:
            color, message = "amber", "OpenAI 状态待确认"
    title = "ProxyGate · " + message + route
    # Windows' native tooltip is limited in UTF-16 units, including emoji names.
    return color, title.encode("utf-16-le")[:240].decode("utf-16-le", errors="ignore")
