"""Verify CORS and frame policies in Chromium with fixed loopback fixtures."""

import json
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

from benchmark.offline import evaluate_cases, print_report

MARKER = "browser-policy-example"
TOP_PAGE = """<!doctype html><title>Policy fixture</title><script>
window.frameLoaded = false;
addEventListener("message", event => {
    if (event.data === "browser-policy-example") window.frameLoaded = true;
});
</script>"""


@contextmanager
def _serve(routes):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path not in routes:
                self.send_error(404)
                return
            body, headers = routes[self.path]
            encoded = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Cache-Control", "no-store")
            for key, value in headers.items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True
        )
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


def _cors_readable(page, address: str, credentials: str) -> bool:
    return page.evaluate(
        """async ([url, credentials, marker]) => {
            try {
                const response = await fetch(url, {credentials, signal: AbortSignal.timeout(3000)});
                return response.ok && (await response.text()) === marker;
            } catch (error) {
                if (error instanceof TypeError) return false;
                throw error;
            }
        }""",
        [address, credentials, MARKER],
    )


def _frame_loaded(page, address: str, timeout_error) -> bool:
    with page.expect_response(address, timeout=3000) as response:
        page.evaluate(
            """(url) => {
                window.frameLoaded = false;
                const frame = document.createElement("iframe");
                frame.src = url;
                document.body.append(frame);
            }""",
            address,
        )
    if not response.value.ok:
        raise RuntimeError(
            f"Fixture responded with HTTP {response.value.status}: {address}"
        )
    try:
        page.wait_for_function("() => window.frameLoaded", timeout=1000)
    except timeout_error:
        return False
    return True


def verify() -> dict:
    from playwright.sync_api import TimeoutError as BrowserTimeout
    from playwright.sync_api import sync_playwright

    top_routes = {"/": (TOP_PAGE, {})}
    service_routes = {}
    with (
        _serve(top_routes) as top,
        _serve(service_routes) as service,
        sync_playwright() as playwright,
    ):
        frame = f"<script>window.top.postMessage({json.dumps(MARKER)}, {json.dumps(top)})</script>"
        top_routes.update(
            {
                "/frame-xfo": (frame, {"X-Frame-Options": "SAMEORIGIN"}),
                "/frame-block": (
                    frame,
                    {
                        "Content-Security-Policy": "frame-ancestors 'none'",
                        "X-Frame-Options": "SAMEORIGIN",
                    },
                ),
            }
        )
        service_routes.update(
            {
                "/cors-allow": (MARKER, {"Access-Control-Allow-Origin": top}),
                "/cors-wrong-port": (MARKER, {"Access-Control-Allow-Origin": service}),
                "/cors-credentials": (
                    MARKER,
                    {
                        "Access-Control-Allow-Origin": top,
                        "Access-Control-Allow-Credentials": "true",
                    },
                ),
                "/cors-wildcard": (
                    MARKER,
                    {
                        "Access-Control-Allow-Origin": "*",
                        "Access-Control-Allow-Credentials": "true",
                    },
                ),
                "/frame-allow": (
                    frame,
                    {
                        "Content-Security-Policy": f"frame-ancestors {top}",
                        "X-Frame-Options": "DENY",
                    },
                ),
                "/frame-all": (
                    frame,
                    {"Content-Security-Policy": f"frame-ancestors {service} {top}"},
                ),
                "/frame-immediate": (
                    frame,
                    {"Content-Security-Policy": f"frame-ancestors {service}"},
                ),
                "/nested-allow": ('<iframe src="/frame-all"></iframe>', {}),
                "/nested-block": ('<iframe src="/frame-immediate"></iframe>', {}),
            }
        )
        browser = playwright.chromium.launch()
        try:
            page = browser.new_page()
            page.goto(top)
            cors_checks = (
                ("P7Z3-exact-origin", "/cors-allow", "omit", True),
                ("P7Z3-different-port", "/cors-wrong-port", "omit", False),
                ("P7Z3-credentials-require-opt-in", "/cors-allow", "include", False),
                (
                    "P7Z3-credentials-with-exact-origin",
                    "/cors-credentials",
                    "include",
                    True,
                ),
                ("P7Z3-wildcard-with-credentials", "/cors-wildcard", "include", False),
            )
            cases = [
                (case, expected, _cors_readable(page, service + route, credentials))
                for case, route, credentials, expected in cors_checks
            ]
            frame_checks = (
                ("P7Z2-csp-precedence", service + "/frame-allow", True),
                ("P7Z2-csp-deny", top + "/frame-block", False),
                ("P7Z2-xfo-fallback", top + "/frame-xfo", True),
                ("P7Z2-all-ancestors-allowed", service + "/nested-allow", True),
                ("P7Z2-all-ancestors-required", service + "/nested-block", False),
            )
            for case, target, expected in frame_checks:
                page.goto(top)
                cases.append(
                    (case, expected, _frame_loaded(page, target, BrowserTimeout))
                )
        finally:
            browser.close()
    return evaluate_cases("chromium-browser-policy", cases)


if __name__ == "__main__":
    raise SystemExit(print_report(verify()))
