"""
    Adds the run's -H headers to the HTTPS requests Chrome makes to the target.

    Plain HTTP gets them in the filtering proxy, but HTTPS passes through that
    as an encrypted tunnel. Chrome's own "extra headers" setting goes to every
    host a page loads from, so it would hand the target's credentials to them.
    Here Chrome pauses each HTTPS request and asks, and only those for the
    target get the headers.
"""
import itertools
import json
import logging
import threading
from collections.abc import Callable, Mapping
from typing import Any
from urllib.request import ProxyHandler, build_opener

log = logging.getLogger(__name__)

# Chrome sets these itself and refuses a request that overrides them
_CHROME_OWNS = {"host", "content-length", "connection", "transfer-encoding", "te", "trailer", "upgrade"}


class TargetHeaders:
    """
        A second DevTools connection to the Chrome Selenium drives. Raises when
        it cannot be set up. If it is lost later, Chrome lets the paused
        requests go on without the headers and on_lost is called.
    """

    def __init__(self, debugger_address: str, headers: Mapping[str, str], is_target: Callable[[str], bool],
                 on_lost: Callable[[], None]) -> None:
        import websocket  # installed with Selenium
        self.headers = {k: str(v) for k, v in headers.items() if k.lower() not in _CHROME_OWNS}
        self.is_target = is_target
        self.on_lost = on_lost
        self.closing = False
        self.ids = itertools.count(1)
        self.ready = threading.Event()

        # Straight to the local Chrome, never through a proxy from the environment
        with build_opener(ProxyHandler({})).open(f"http://{debugger_address}/json/version", timeout=5) as res:
            address = json.load(res)["webSocketDebuggerUrl"]
        self.ws = websocket.create_connection(address, timeout=5, suppress_origin=True, http_no_proxy=["*"])
        self.ws.settimeout(None)
        self.thread = threading.Thread(target=self._listen, daemon=True)
        self.thread.start()
        self._attach()
        if not self.ready.wait(5):
            self.close()
            raise RuntimeError("Chrome did not hand over its page")

    def _send(self, method: str, params: dict[str, Any] | None = None, session: str | None = None) -> int:
        number = next(self.ids)
        message = {"id": number, "method": method, "params": params or {}}
        if session:
            message["sessionId"] = session
        self.ws.send(json.dumps(message))
        return number

    def _attach(self, session: str | None = None) -> None:
        # Every page, and every frame or worker one opens, waits until its
        # requests are being watched
        self._send("Target.setAutoAttach",
                   {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True}, session)

    def _listen(self) -> None:
        watching = None
        try:
            while True:
                raw = self.ws.recv()
                if not raw:
                    raise ConnectionError("Chrome closed the connection")
                message = json.loads(raw)
                params, method = message.get("params") or {}, message.get("method")
                if method == "Target.attachedToTarget":
                    session = params["sessionId"]
                    enabled = self._send("Fetch.enable", {"patterns": [{"urlPattern": "https://*"}]}, session)
                    if params["targetInfo"]["type"] == "page" and not self.ready.is_set():
                        watching = enabled
                    self._attach(session)
                    self._send("Runtime.runIfWaitingForDebugger", session=session)
                elif method == "Fetch.requestPaused":
                    self._resume(params, message.get("sessionId"))
                elif watching and message.get("id") == watching and "error" not in message:
                    self.ready.set()
        except Exception:
            # This thread's only caller is the thread itself: a lost socket or
            # a message it cannot read both mean the headers stop
            if not self.closing:
                log.debug("lost the DevTools connection", exc_info=True)
                self.on_lost()

    def _resume(self, params: dict[str, Any], session: str | None) -> None:
        answer = {"requestId": params["requestId"]}
        request = params["request"]
        if self.is_target(request["url"]):
            ours = {k.lower() for k in self.headers}
            kept = {k: v for k, v in request["headers"].items() if k.lower() not in ours}
            answer["headers"] = [{"name": k, "value": v} for k, v in {**kept, **self.headers}.items()]
        self._send("Fetch.continueRequest", answer, session)

    def close(self) -> None:
        import websocket
        self.closing = True
        try:
            self.ws.close(timeout=1)
        except (OSError, websocket.WebSocketException):
            log.debug("closing the DevTools connection failed", exc_info=True)
