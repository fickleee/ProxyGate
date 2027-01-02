"""Present the selected exit's OpenAI & Gemini probes, independently of the GUI window."""
import math


def path_warning(status):
    if status.get("degraded"):
        return "目标探测异常，暂留当前出口"
    failed = [str(port) for port, result in status.get("paths", {}).items()
              if not result.get("healthy", result.get("reachable"))]
    return "入口探测异常 · " + ", ".join(failed) if failed else ""


def _valid_http_code(code, allow_401=True):
    if not isinstance(code, int) or isinstance(code, bool):
        return False
    return 200 <= code < 300 or (allow_401 and code == 401) or code == 429 or 500 <= code < 600


def selected_latency(status):
    """Only expose a fresh completed probe for the currently selected exit."""
    if not status or not status.get("running") or not status.get("picked") or status.get("error"):
        return None
    age = status.get("probe_age_seconds")
    cadence = status.get("probe_cadence") or status.get("probe_interval", 10)
    if age is None or age > max(30, cadence * 2 + 5):
        return None
    if path_warning(status) or (status.get("confirmation") or {}).get("port") == status["picked"]:
        return None
    result = status.get("results", {}).get("%s:%s" % (status.get("picked_name"), status["picked"])) or {}
    latency = result.get("latency_ms")
    if not result.get("reachable"):
        return None
    services = result.get("services")
    if isinstance(services, dict) and services:
        oa = services.get("openai") or {}
        gg = services.get("google") or {}
        any_valid = (
            (oa.get("reachable") and _valid_http_code(oa.get("http_status"), allow_401=True))
            or (gg.get("reachable") and _valid_http_code(gg.get("http_status"), allow_401=False))
        )
        if not any_valid:
            return None
    else:
        if not _valid_http_code(result.get("http_status"), allow_401=True):
            return None
    if isinstance(latency, bool) or not isinstance(latency, (int, float)) or not math.isfinite(latency) or latency < 0:
        return None
    return round(latency)


def compact_latency(latency):
    """Fit a measured duration in one Windows notification-area icon."""
    if latency is None:
        return ""
    return str(latency) if latency < 1000 else ("%.1fs" % (latency / 1000))


def _service_presentation(result):
    services = result.get("services")
    if isinstance(services, dict) and ("openai" in services or "google" in services):
        oa = services.get("openai") or {}
        gg = services.get("google") or {}
        oa_ok = bool(oa.get("healthy"))
        gg_ok = bool(gg.get("healthy"))
        oa_reach = bool(oa.get("reachable"))
        gg_reach = bool(gg.get("reachable"))
        oa_rest = bool(oa.get("restricted"))
        gg_rest = bool(gg.get("restricted"))

        if not result.get("reachable") or (not oa_reach and not gg_reach):
            return "red", "OpenAI / Gemini 不可达"
        if oa_ok and gg_ok:
            reg = gg.get("region")
            return "green", ("OpenAI / Gemini (%s) 均可达" % reg if reg else "OpenAI / Gemini 均可达")
        if oa_reach and gg_reach:
            code = oa.get("http_status") if oa_rest else gg.get("http_status")
            if oa_rest and gg_rest:
                return "amber", "OpenAI / Gemini 暂时受限 · HTTP %s" % code
            name = "OpenAI" if oa_rest else "Gemini"
            return "amber", "%s 暂时受限 · HTTP %s" % (name, code)
        if oa_ok:
            if gg.get("failure_kind") == "region":
                reg = gg.get("region")
                if gg.get("stage") == "Google 分流校验":
                    return "amber", ("仅 OpenAI 可达 · Google 分流不支持 %s" % reg if reg else "仅 OpenAI 可达 · Google 分流地区不支持")
                return "amber", ("仅 OpenAI 可达 · Gemini 不支持 %s" % reg if reg else "仅 OpenAI 可达 · Gemini 地区不支持")
            if gg.get("failure_kind") == "captcha":
                if gg.get("stage") == "Google 分流校验":
                    return "amber", "仅 OpenAI 可达 · Google 分流触发风控"
                return "amber", "仅 OpenAI 可达 · Gemini 触发风控"
            return "amber", "仅 OpenAI 可达 · Gemini 不可达"
        if gg_ok:
            return "amber", "仅 Gemini 可达 · OpenAI 不可达"
        if oa_rest or gg_rest:
            name = "OpenAI" if oa_rest else "Gemini"
            code = oa.get("http_status") if oa_rest else gg.get("http_status")
            return "amber", "仅 %s 暂时受限 · HTTP %s" % (name, code)
        return "amber", "服务状态待确认"

    # Legacy single-target status shape (OpenAI only)
    if not result.get("reachable"):
        return "red", "OpenAI 不可达"
    code = result.get("http_status")
    if code == 401 or (isinstance(code, int) and 200 <= code < 300):
        return "green", "OpenAI 网络可达"
    if code == 429 or (isinstance(code, int) and 500 <= code < 600):
        return "amber", "OpenAI 暂时受限 · HTTP %s" % code
    return "amber", "OpenAI 状态待确认"


def tray_presentation(status):
    route = ""
    if status and status.get("running") and status.get("picked"):
        route = " · %s:%s" % (status.get("picked_name") or "代理", status["picked"])
    if not status:
        color, message = "gray", "网关状态暂不可读"
    elif not status.get("running"):
        color, message = ("red", "网关启动失败") if status.get("error") else ("gray", "网关已停止")
    elif status.get("error"):
        color, message = "amber", "服务检测异常"
    elif status.get("probe_age_seconds") is None:
        color, message = "amber", "正在检测服务连接"
    elif status["probe_age_seconds"] > max(30, (status.get("probe_cadence") or status.get("probe_interval", 10)) * 2 + 5):
        color, message = "amber", "服务检测结果待更新"
    elif not status.get("picked"):
        color, message = "red", "暂无可用出口"
    else:
        result = status.get("results", {}).get("%s:%s" % (status.get("picked_name"), status["picked"]))
        if result is None:
            color, message = "amber", "正在检测服务连接"
        elif (status.get("confirmation") or {}).get("port") == status["picked"]:
            pending = status["confirmation"]
            color, message = "amber", "探测待复核 · %s/%s" % (pending["attempt"], pending["limit"])
        elif path_warning(status):
            color, message = "amber", path_warning(status)
        else:
            color, message = _service_presentation(result)
    latency = selected_latency(status)
    measurement = " · HTTPS %d ms" % latency if latency is not None else ""
    title = "ProxyGate · " + message + measurement + route
    # Windows' native tooltip is limited in UTF-16 units, including emoji names.
    return color, title.encode("utf-16-le")[:240].decode("utf-16-le", errors="ignore")
