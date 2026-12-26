#!/usr/bin/env python3
"""Tiny loopback-only demo page for exercising VibeSec Browser Lab safely."""

from http.server import BaseHTTPRequestHandler, HTTPServer

HOST = "127.0.0.1"
PORT = 8765

PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>VibeSec Local Training Lab</title>
<style>
body{font:16px/1.5 system-ui,sans-serif;max-width:850px;margin:35px auto;padding:0 18px;background:#101827;color:#e5eefc}
main{background:#17263a;padding:24px;border-radius:14px;border:1px solid #36506b}
label{display:block;margin:12px 0 4px}input,button{font:inherit;padding:9px;border-radius:7px;border:1px solid #52708f}
input{width:min(100%,420px);background:#08111e;color:#fff}button{background:#075985;color:#fff;cursor:pointer}
.notice{padding:10px;border-left:3px solid #38bdf8;background:#0b1c2e}
code{color:#7dd3fc}
</style>
</head>
<body>
<main>
<h1>VibeSec Local Training Lab</h1>
<p class="notice">This page is served only from 127.0.0.1. It is a harmless practice target for Browser Lab controls.</p>
<h2>Page inspection</h2>
<p id="intro">Use VibeSec Inspect DOM to review headings, forms, links, and page metadata.</p>
<ul><li>DOM structure exercise</li><li>Form interaction exercise</li><li>Console event exercise</li></ul>
<h2>Local demo form</h2>
<form id="demoForm">
<label for="demoName">Display name</label>
<input id="demoName" name="displayName" required maxlength="80" placeholder="Type a demo name">
<label for="demoMessage">Message</label>
<input id="demoMessage" name="message" maxlength="160" placeholder="A harmless local message">
<p><button type="submit">Submit local demo</button></p>
</form>
<p id="result" aria-live="polite">No form submission yet.</p>
<h2>Client-side example</h2>
<button id="changeButton" type="button">Change the local status</button>
<p id="status">Status: waiting</p>
<script>
document.getElementById("demoForm").addEventListener("submit", function(event) {
  event.preventDefault();
  const name = document.getElementById("demoName").value;
  document.getElementById("result").textContent = "Local demo accepted for: " + name;
  console.info("VibeSec training form submitted.");
});
document.getElementById("changeButton").addEventListener("click", function() {
  document.getElementById("status").textContent = "Status: changed locally";
  console.info("VibeSec training status changed.");
});
</script>
</main>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in {"/", "/index.html", "/health"}:
            self.send_error(404)
            return
        if self.path == "/health":
            body = b'{"status":"ok","lab":"VibeSec local demo"}'
            content_type = "application/json; charset=utf-8"
        else:
            body = PAGE.encode("utf-8")
            content_type = "text/html; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return


def main():
    server = HTTPServer((HOST, PORT), Handler)
    print("VibeSec Local Training Lab: http://" + HOST + ":" + str(PORT))
    print("Loopback only. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping local demo lab...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
