#!/usr/bin/env python3
"""alibi-viewer: лёгкий веб-просмотрщик проекта с git-статусом и diff.

Запуск:  python3 server.py /path/to/project [--port 8765] [--host 127.0.0.1]
Только стандартная библиотека Python. Редактор (Monaco) грузится в браузер с CDN.

С --host не на localhost сервер работает по HTTPS и пускает только по
одноразовой ссылке из `ssh host alibi-login` (см. auth.py).
"""
import argparse
import json
import os
import ssl
import subprocess
import sys
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import auth

HERE = Path(__file__).resolve().parent
INDEX = HERE / "static" / "index.html"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
MAX_FILE = 5 * 1024 * 1024

ROOT: Path = Path(".")
ALLOWED_HOSTS: set = set()
AUTH = False
LOOPBACK = {"127.0.0.1", "localhost", "::1"}

LOGIN_PAGE = """<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8"><title>alibi-viewer</title>
<style>body{background:#1e1e1e;color:#ccc;font:15px/1.5 -apple-system,Segoe UI,Ubuntu,sans-serif;
display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
div{max-width:560px;padding:24px}code{background:#333;padding:2px 6px;border-radius:3px}</style></head>
<body><div><h2>Нужен вход</h2><p>%s</p><p>Выполните на своём компьютере:</p>
<p><code>ssh root@&lt;хост&gt; alibi-login</code></p>
<p>и откройте ссылку, которую команда напечатает. Ссылка одноразовая и действует 5 минут.</p></div></body></html>"""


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

    timeout = 60

    def log_message(self, fmt, *args):
        pass

    def end_headers(self):
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        if AUTH:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        super().end_headers()

    def cookie(self):
        c = SimpleCookie()
        try:
            c.load(self.headers.get("Cookie") or "")
        except Exception:  # noqa: BLE001
            return ""
        m = c.get(auth.COOKIE)
        return m.value if m else ""

    def send_html(self, html, status=HTTPStatus.OK, headers=()):
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def authed(self, path):
        """True, если можно продолжать; иначе ответ уже отправлен."""
        if not AUTH:
            return True
        if path == "/login":
            q = {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}
            if not auth.consume_login_token(q.get("t", "")):
                self.send_html(LOGIN_PAGE % "Ссылка недействительна: она уже использована или устарела.",
                               HTTPStatus.FORBIDDEN)
                return False
            s = auth.new_session()
            # Не 303: переход из терминала считается межсайтовым, и Strict-cookie на редиректе
            # браузер может не отправить. Переход скриптом со своей страницы — уже same-site.
            self.send_html('<!DOCTYPE html><meta charset="utf-8"><title>alibi-viewer</title>'
                           '<script>location.replace("/")</script><a href="/">Открыть</a>',
                           headers=[("Set-Cookie", f"{auth.COOKIE}={s}; Path=/; HttpOnly; Secure; "
                                                   f"SameSite=Strict; Max-Age={auth.SESSION_TTL}")])
            return False
        if auth.check_session(self.cookie()):
            return True
        if path == "/":
            self.send_html(LOGIN_PAGE % "Вы не вошли или сессия истекла.", HTTPStatus.UNAUTHORIZED)
        else:
            self.fail("unauthorized", HTTPStatus.UNAUTHORIZED)
        return False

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
        if AUTH:  # с входом по сессии DNS rebinding не страшен: cookie чужому домену не уйдёт
            return True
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
        if not self.authed(url.path):
            return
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
                    "auth": AUTH,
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
        if not self.authed(url.path):
            return
        try:
            data = self.read_body()
            if url.path == "/api/logout":
                auth.drop_session(self.cookie())
                self.send_response(HTTPStatus.OK)
                self.send_header("Set-Cookie", f"{auth.COOKIE}=; Path=/; HttpOnly; Secure; "
                                               "SameSite=Strict; Max-Age=0")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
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


class TLSServer(ThreadingHTTPServer):
    """TLS-рукопожатие выполняется в потоке запроса, а не в accept()."""
    daemon_threads = True

    def __init__(self, addr, handler, ctx):
        self.ctx = ctx
        super().__init__(addr, handler)

    def finish_request(self, request, client_address):
        request.settimeout(30)
        try:
            request = self.ctx.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError):
            request.close()
            return
        super().finish_request(request, client_address)


def main():
    global ROOT, ALLOWED_HOSTS, AUTH
    ap = argparse.ArgumentParser(description="Веб-просмотрщик проекта с git diff")
    ap.add_argument("project", help="папка проекта")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--host", default="127.0.0.1",
                    help="адрес для прослушивания (по умолчанию только localhost); "
                         "любой другой включает HTTPS и вход через alibi-login")
    ap.add_argument("--public-host", default="",
                    help="адрес для ссылок alibi-login (по умолчанию тот, на который зашли по ssh)")
    args = ap.parse_args()

    ROOT = Path(args.project).resolve()
    if not ROOT.is_dir():
        sys.exit(f"Нет такой папки: {ROOT}")
    ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1"}

    AUTH = args.host not in LOOPBACK
    runtime = {"port": args.port, "auth": AUTH, "public_host": args.public_host}
    if AUTH:
        auth.ensure_cert()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(auth.CERT, auth.KEY)
        srv = TLSServer((args.host, args.port), Handler, ctx)
        runtime["fingerprint"] = auth.cert_fingerprint()
        auth.cleanup()
    else:
        srv = ThreadingHTTPServer((args.host, args.port), Handler)
    auth.write_runtime(runtime)
    scheme = "https" if AUTH else "http"
    print(f"alibi-viewer: {ROOT}")
    print(f"{scheme}://{args.host}:{args.port}" + ("  (вход: ssh <хост> alibi-login)" if AUTH else ""),
          flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
