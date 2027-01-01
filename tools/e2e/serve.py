"""Static server for docs/ that resolves URLs the way GitHub Pages does: /pricing → pricing.html, /app/ → app/index.html.
   python3 tools/e2e/serve.py <port> [directory=docs]
   With API_PORT set, pages and scripts are served with localhost:8001 rewritten to that port (the files on disk don't change)."""
import io, os, sys
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

API_PORT = os.environ.get("API_PORT", "8001")


class Pages(SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def translate_path(self, path):
        p = super().translate_path(path)
        if not os.path.exists(p) and os.path.exists(p + ".html"):
            return p + ".html"
        return p

    def send_head(self):
        path = self.translate_path(self.path)
        if os.path.isdir(path) and self.path.split("?")[0].endswith("/"):
            path = os.path.join(path, "index.html")
        if API_PORT == "8001" or not path.endswith((".html", ".js")) or not os.path.isfile(path):
            return super().send_head()
        with open(path, "rb") as f:
            body = f.read().replace(b"localhost:8001", f"localhost:{API_PORT}".encode())
        self.send_response(200)
        self.send_header("Content-Type", self.guess_type(path))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        return io.BytesIO(body)

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()


if __name__ == "__main__":
    port, root = int(sys.argv[1]), sys.argv[2] if len(sys.argv) > 2 else "docs"
    ThreadingHTTPServer(("127.0.0.1", port), partial(Pages, directory=os.path.abspath(root))).serve_forever()
