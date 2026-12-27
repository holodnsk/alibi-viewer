#!/usr/bin/env python3
"""alibi-viewer: лёгкий веб-просмотрщик проекта с git-статусом и diff.

Запуск:  python3 server.py /path/to/project [--port 8765] [--host 127.0.0.1]
Только стандартная библиотека Python. Редактор (Monaco) грузится в браузер с CDN.
"""
import argparse
import json
import os
import subprocess
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

HERE = Path(__file__).resolve().parent
INDEX = HERE / "static" / "index.html"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
MAX_FILE = 5 * 1024 * 1024

ROOT: Path = Path(".")
ALLOWED_HOSTS: set = set()


def git(*args, check=False, input_text=None):
    return subprocess.run(
        ["git", "-C", str(ROOT), *args],
        capture_output=True, text=True, check=check, input=input_text,
    )


def is_repo() -> bool:
    return git("rev-parse", "--is-inside-work-tree").stdout.strip() == "true"


def has_head() -> bool:
    return git("rev-parse", "--verify", "-q", "HEAD").returncode == 0


def safe_path(rel: str) -> Path:
    if not rel:
        raise ValueError("empty path")
    p = (ROOT / rel).resolve()
    if p != ROOT and ROOT not in p.parents:
        raise ValueError("path outside project")
    if ".git" in p.relative_to(ROOT).parts:
        raise ValueError(".git is off limits")
    return p


def list_files():
    files = {}
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in filenames:
            full = Path(dirpath) / name
            rel = full.relative_to(ROOT).as_posix()
            try:
                files[rel] = full.stat().st_mtime_ns
            except OSError:
                pass
    return files


def git_status():
    """{path: code}; code in M (изменён), A (новый), D (удалён), R (переименован), U (конфликт)."""
    out = {}
    if not is_repo():
        return out
    raw = git("status", "--porcelain=v1", "-z", "--untracked-files=all").stdout
    parts = raw.split("\0")
    i = 0
    while i < len(parts):
        entry = parts[i]
        i += 1
        if len(entry) < 4:
            continue
        xy, path = entry[:2], entry[3:]
        if "R" in xy or "C" in xy:
            i += 1  # следующий элемент — старое имя
        if xy == "??":
            code = "A"
        elif "U" in xy or xy in ("AA", "DD"):
            code = "U"
        elif "D" in xy:
            code = "D"
        elif "R" in xy:
            code = "R"
        elif "A" in xy:
            code = "A"
        else:
            code = "M"
        out[path] = code
    return out


def read_text(p: Path):
    data = p.read_bytes()
    if len(data) > MAX_FILE:
        raise ValueError("file too large")
    if b"\0" in data[:8192]:
        raise ValueError("binary file")
    return data.decode("utf-8", errors="replace")


class Handler(BaseHTTPRequestHandler):
    server_version = "alibi-viewer"

    def log_message(self, fmt, *args):
        pass

    # --- helpers ---
    def send_json(self, obj, status=HTTPStatus.OK):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def fail(self, msg, status=HTTPStatus.BAD_REQUEST):
        self.send_json({"error": msg}, status)

    def host_ok(self):
        # Защита от DNS rebinding: принимаем только обращения к localhost.
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
        if host not in ALLOWED_HOSTS:
            self.fail("bad host", HTTPStatus.FORBIDDEN)
            return False
        return True

    def read_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_FILE * 2:
            raise ValueError("body too large")
        return json.loads(self.rfile.read(n) or b"{}")

    # --- routes ---
    def do_GET(self):
        if not self.host_ok():
            return
        url = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        try:
            if url.path == "/":
                body = INDEX.read_bytes()
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
            elif url.path == "/api/tree":
                repo = is_repo()
                branch = git("branch", "--show-current").stdout.strip() if repo else ""
                self.send_json({
                    "root": ROOT.name,
                    "repo": repo,
                    "branch": branch,
                    "files": list_files(),
                    "status": git_status(),
                })
            elif url.path == "/api/file":
                p = safe_path(q.get("path", ""))
                if not p.is_file():
                    return self.send_json({"exists": False, "content": ""})
                self.send_json({"exists": True, "content": read_text(p),
                                "mtime": p.stat().st_mtime_ns})
            elif url.path == "/api/head":
                rel = safe_path(q.get("path", "")).relative_to(ROOT).as_posix()
                if not (is_repo() and has_head()):
                    return self.send_json({"exists": False, "content": ""})
                r = git("show", f"HEAD:{rel}")
                self.send_json({"exists": r.returncode == 0,
                                "content": r.stdout if r.returncode == 0 else ""})
            else:
                self.fail("not found", HTTPStatus.NOT_FOUND)
        except ValueError as e:
            self.fail(str(e))
        except Exception as e:  # noqa: BLE001
            self.fail(f"{type(e).__name__}: {e}", HTTPStatus.INTERNAL_SERVER_ERROR)

    def do_POST(self):
        if not self.host_ok():
            return
        # Защита от CSRF: обычная форма или чужой сайт не может поставить этот заголовок
        # без CORS-preflight, а preflight мы не разрешаем.
        if self.headers.get("X-Alibi") != "1":
            return self.fail("missing header", HTTPStatus.FORBIDDEN)
        url = urlparse(self.path)
        try:
            data = self.read_body()
            if url.path == "/api/file":
                p = safe_path(data.get("path", ""))
                expected = data.get("mtime")
                if expected and p.is_file() and p.stat().st_mtime_ns != expected:
                    return self.fail("Файл изменён на диске после открытия. Перезагрузите его.",
                                     HTTPStatus.CONFLICT)
                p.parent.mkdir(parents=True, exist_ok=True)
                with open(p, "w", encoding="utf-8", newline="") as f:
                    f.write(data.get("content", ""))
                self.send_json({"ok": True, "mtime": p.stat().st_mtime_ns})
            elif url.path == "/api/commit":
                msg = (data.get("message") or "").strip()
                if not msg:
                    return self.fail("Пустое сообщение коммита")
                if not is_repo():
                    return self.fail("Папка не является git-репозиторием")
                git("add", "-A", check=True)
                r = git("commit", "-F", "-", input_text=msg)
                if r.returncode != 0:
                    return self.fail((r.stdout + r.stderr).strip() or "commit failed")
                self.send_json({"ok": True, "output": r.stdout.strip()})
            else:
                self.fail("not found", HTTPStatus.NOT_FOUND)
        except ValueError as e:
            self.fail(str(e))
        except subprocess.CalledProcessError as e:
            self.fail((e.stderr or str(e)).strip())
        except Exception as e:  # noqa: BLE001
            self.fail(f"{type(e).__name__}: {e}", HTTPStatus.INTERNAL_SERVER_ERROR)


def main():
    global ROOT, ALLOWED_HOSTS
    ap = argparse.ArgumentParser(description="Веб-просмотрщик проекта с git diff")
    ap.add_argument("project", help="папка проекта")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--host", default="127.0.0.1",
                    help="адрес для прослушивания (по умолчанию только localhost)")
    args = ap.parse_args()

    ROOT = Path(args.project).resolve()
    if not ROOT.is_dir():
        sys.exit(f"Нет такой папки: {ROOT}")
    ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1"}

    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"alibi-viewer: {ROOT}")
    print(f"http://localhost:{args.port}  (слушаю {args.host}:{args.port})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
