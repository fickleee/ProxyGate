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

        def read():
            try:
                payload = json.dumps(self.get_status(), ensure_ascii=False)
            except Exception as exc:
                AppHelper.callAfter(reply, None, str(exc))
            else:
                AppHelper.callAfter(reply, payload, None)

        threading.Thread(target=read, daemon=True).start()


def install_status_reader(window, get_status):
    from webview.platforms.cocoa import BrowserView

    controller = BrowserView.instances[window.uid].webview.configuration().userContentController()
    reader = StatusReader.alloc().init()
    reader.page_url = window.real_url
    reader.get_status = get_status
    controller.addScriptMessageHandlerWithReply_contentWorld_name_(
        reader, WebKit.WKContentWorld.pageWorld(), "proxyGateStatus")
