"""Reply to manager status reads with data, without evaluating a new script per poll."""
import json
import threading

import objc
import WebKit
from Foundation import NSObject
from PyObjCTools import AppHelper


class StatusReader(NSObject, protocols=[objc.protocolNamed("WKScriptMessageHandlerWithReply")]):
    def userContentController_didReceiveScriptMessage_replyHandler_(self, controller, message, reply):
        frame = message.frameInfo()
        if not frame.isMainFrame() or str(frame.request().URL().absoluteString()) != self.page_url:
            reply(None, "页面无法读取代理状态")
            return

        args = ()
        if str(message.name()) == "proxyGateTraffic":
            try:
                period, day, app, category, backend = message.body()
                args = (int(period), str(day), str(app), str(category), str(backend))
            except (TypeError, ValueError):
                reply(None, "无效的流量查询")
                return

        def read():
            try:
                result = self.get_traffic(*args) if args else self.get_status()
                payload = json.dumps(result, ensure_ascii=False)
            except Exception as exc:
                AppHelper.callAfter(reply, None, str(exc))
            else:
                AppHelper.callAfter(reply, payload, None)

        threading.Thread(target=read, daemon=True).start()


def install_status_reader(window, get_status, get_traffic):
    from webview.platforms.cocoa import BrowserView

    controller = BrowserView.instances[window.uid].webview.configuration().userContentController()
    reader = StatusReader.alloc().init()
    reader.page_url = window.real_url
    reader.get_status = get_status
    reader.get_traffic = get_traffic
    for name in ("proxyGateStatus", "proxyGateTraffic"):
        controller.addScriptMessageHandlerWithReply_contentWorld_name_(
            reader, WebKit.WKContentWorld.pageWorld(), name)
