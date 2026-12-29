#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
毕设双选系统 · 轻量服务器（零依赖，仅 Python 标准库）

三种用法：
1. 局域网使用（默认）：
    python server.py                 # 默认端口 8787
    python server.py --open          # 启动后自动打开本机浏览器（Windows 可双击「启动服务器.bat」）
    set PORT=9000 && python server.py   (Windows cmd)
    $env:PORT=9000; python server.py    (Windows PowerShell)
   启动后，同一 Wi-Fi / 局域网内的手机、平板、电脑用浏览器访问终端打印的
    http://<本机局域网 IP>:8787/  即可使用同一份数据。

2. 免费云平台部署（Render / 任意支持 Python 的 PaaS / Docker）：
    平台会注入 PORT 环境变量，启动命令直接写 `python server.py` 即可（详见《云端部署指南.md》）。
    免费平台的磁盘是临时的（重启/休眠即清空），请配置 Upstash Redis 免费库做持久化：
      UPSTASH_REDIS_REST_URL    Upstash 控制台里 Redis 数据库的 REST URL
      UPSTASH_REDIS_REST_TOKEN  对应的 REST TOKEN
      UPSTASH_REDIS_KEY         可选，存储键名，默认 bise-shuangxuan:db
    配置后每次保存都会同时写入云端，服务器重启时自动从云端恢复。

3. 临时公网访问（本机运行 + Cloudflare 免费隧道）：见《云端部署指南.md》。

说明：
  - 系统不预置任何学生、题目或志愿。首次启动（没有 data.json / 云端数据时）以空数据启动，
    由导师端「批量导入学生 / 批量导入题目」录入真实数据；之后数据保存在本目录 data.json（及 Upstash）。
  - 只开放以下入口：GET /（index.html）、GET /api/state、POST /api/admin、POST /api/submit，
    不会暴露目录里的其它文件（data.json、server.py 等）。
  - 「导师端」没有密码，请只在可信的范围内使用，不要把地址公开传播。
"""
from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INDEX_FILE = os.path.join(BASE_DIR, "index.html")
DATA_FILE = os.path.join(BASE_DIR, "data.json")
PORT = int(os.environ.get("PORT", "8787") or "8787")
MAX_BODY = 8 * 1024 * 1024

# —— 可选：Upstash Redis 免费云端存储（Render 等免费平台的本地磁盘重启/休眠即清空，需外置存储）——
UPSTASH_URL = (os.environ.get("UPSTASH_REDIS_REST_URL") or os.environ.get("KV_REST_API_URL") or "").strip().rstrip("/")
UPSTASH_TOKEN = (os.environ.get("UPSTASH_REDIS_REST_TOKEN") or os.environ.get("KV_REST_API_TOKEN") or "").strip()
UPSTASH_KEY = (os.environ.get("UPSTASH_REDIS_KEY") or "bise-shuangxuan:db").strip() or "bise-shuangxuan:db"
USE_UPSTASH = bool(UPSTASH_URL and UPSTASH_TOKEN)

LOCK = threading.RLock()
DB = {"rev": 0, "state": None}  # 内存中的权威数据；每次写入都同步落盘（及云端）


def log(*a):
    print("[%s]" % time.strftime("%H:%M:%S"), *a, flush=True)


def empty_state():
    return {
        "version": 1,
        "config": {"maxChoices": 3, "requireFull": False, "showHot": True, "priority": "score", "locked": False, "published": False},
        "topics": [], "students": [], "submissions": {}, "matching": None, "publishedAt": None,
    }


def _as_int(v, default=0):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _clamp(v, lo, hi):
    return lo if v < lo else (hi if v > hi else v)


def clean_state(raw):
    """白名单式归一化：只接受系统需要的字段，防止坏数据写坏 data.json。"""
    if not isinstance(raw, dict):
        return None
    topics_in, students_in = raw.get("topics"), raw.get("students")
    if not isinstance(topics_in, list) or not isinstance(students_in, list):
        return None

    topics, seen_t = [], set()
    for i, t in enumerate(topics_in):
        if not isinstance(t, dict):
            continue
        tid = str(t.get("id") or ("T%02d" % (i + 1)))
        if tid in seen_t:
            continue
        seen_t.add(tid)
        topics.append({
            "id": tid,
            "name": str(t.get("name") or "").strip() or "未命名题目",
            "mentor": str(t.get("mentor") or "").strip(),
            "quota": _clamp(_as_int(t.get("quota"), 1), 1, 50),
            "field": str(t.get("field") or "").strip(),
            "intro": str(t.get("intro") or "").strip(),
        })

    students, seen_s = [], set()
    for s in students_in:
        if not isinstance(s, dict):
            continue
        sid, name = str(s.get("id") or "").strip(), str(s.get("name") or "").strip()
        if not sid or not name or sid in seen_s:
            continue
        seen_s.add(sid)
        try:
            score = float(s.get("score"))
        except (TypeError, ValueError):
            score = 0.0
        if score != score:  # NaN
            score = 0.0
        students.append({"id": sid, "name": name, "cls": str(s.get("cls") or "").strip(), "score": round(_clamp(score, 0.0, 5.0), 2)})  # score = 绩点（0–5.00）

    subs = {}
    raw_subs = raw.get("submissions") if isinstance(raw.get("submissions"), dict) else {}
    for k, v in raw_subs.items():
        sid = str(k)
        if sid not in seen_s or not isinstance(v, dict) or not isinstance(v.get("list"), list):
            continue
        lst = []
        for x in v["list"]:
            x = str(x)
            if x in seen_t and x not in lst:
                lst.append(x)
        if not lst:
            continue
        sa = str(v.get("submittedAt") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        subs[sid] = {"list": lst, "submittedAt": sa, "updatedAt": str(v.get("updatedAt") or sa)}

    cfg_in = raw.get("config") if isinstance(raw.get("config"), dict) else {}
    cfg = {
        "maxChoices": _clamp(_as_int(cfg_in.get("maxChoices"), 3), 1, 6),
        "requireFull": bool(cfg_in.get("requireFull")),
        "showHot": cfg_in.get("showHot") is not False,
        "priority": cfg_in.get("priority") if cfg_in.get("priority") in ("score", "id", "random") else "score",
        "locked": bool(cfg_in.get("locked")),
        "published": bool(cfg_in.get("published")),
    }
    matching = raw.get("matching") if isinstance(raw.get("matching"), dict) else None
    if matching is not None:
        assign_in = matching.get("assign") if isinstance(matching.get("assign"), dict) else {}
        assign = {}
        for s in students:
            t = assign_in.get(s["id"])
            assign[s["id"]] = t if (isinstance(t, str) and t in seen_t) else None
        adj_in = matching.get("adjusted") if isinstance(matching.get("adjusted"), dict) else {}
        adjusted = {k: True for k in adj_in if k in seen_s and assign.get(k)}
        fp = str(matching.get("fingerprint") or "")
        matching = {
            "strategy": matching.get("strategy") if matching.get("strategy") in ("da", "rounds", "fcfs") else "da",
            "at": _as_int(matching.get("at"), 0),
            "assign": assign, "adjusted": adjusted, "fingerprint": fp,
        } if fp else None
    out = {
        "version": 1, "config": cfg, "topics": topics, "students": students, "submissions": subs,
        "matching": matching,
        "publishedAt": raw.get("publishedAt") if isinstance(raw.get("publishedAt"), (int, float)) else None,
    }
    if not matching:
        out["config"]["published"] = False
        out["publishedAt"] = None
    return out


def _write_local():
    tmp = DATA_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(DB, f, ensure_ascii=False, separators=(",", ":"))
        f.flush()
        try:
            os.fsync(f.fileno())
        except OSError:
            pass
    os.replace(tmp, DATA_FILE)


def _upstash_call(path, method="GET", data=None):
    headers = {"Authorization": "Bearer " + UPSTASH_TOKEN}
    if data is not None:
        headers["Content-Type"] = "text/plain; charset=utf-8"
    req = urllib.request.Request(UPSTASH_URL + path, data=data, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read().decode("utf-8"))


def remote_load():
    """从 Upstash Redis 读取数据库；云端还没有数据时返回 None；网络/鉴权/格式异常抛出异常。"""
    j = _upstash_call("/get/" + quote(UPSTASH_KEY, safe=""))
    if isinstance(j, dict) and j.get("error"):
        raise RuntimeError("upstash: %s" % j.get("error"))
    val = j.get("result") if isinstance(j, dict) else None
    if val is None:
        return None
    if isinstance(val, str):
        val = json.loads(val)
    if not isinstance(val, dict):
        raise ValueError("云端数据格式不正确")
    st = clean_state(val.get("state"))
    if not isinstance(val.get("rev"), int) or st is None:
        raise ValueError("云端数据结构不符合预期")
    return {"rev": val["rev"], "state": st}


def remote_save(db):
    """把数据库写入 Upstash Redis（存为 JSON 字符串）；失败抛出异常。"""
    payload = json.dumps(db, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    j = _upstash_call("/set/" + quote(UPSTASH_KEY, safe=""), method="POST", data=payload)
    if isinstance(j, dict) and j.get("error"):
        raise RuntimeError("upstash: %s" % j.get("error"))


def save_db():
    try:
        _write_local()
    except OSError as e:
        if not USE_UPSTASH:
            raise
        log("本地 data.json 写入跳过（%s），改用云端存储" % e)
    if USE_UPSTASH:
        remote_save(DB)


def load_db():
    global DB
    if os.path.exists(DATA_FILE):
        try:
            with open(DATA_FILE, "r", encoding="utf-8") as f:
                saved = json.load(f)
            st = clean_state(saved.get("state")) if isinstance(saved, dict) else None
            if isinstance(saved.get("rev"), int) and st is not None:
                DB = {"rev": saved["rev"], "state": st}
                log("已加载 data.json（版本 %d：%d 学生 / %d 题目 / %d 份志愿）" % (DB["rev"], len(st["students"]), len(st["topics"]), len(st["submissions"])))
                return
            raise ValueError("data.json 结构不符合预期")
        except Exception as e:  # noqa: BLE001
            bad = DATA_FILE + ".broken-%s" % time.strftime("%Y%m%d%H%M%S")
            try:
                os.replace(DATA_FILE, bad)
            except OSError:
                pass
            log("data.json 读取失败（%s），已备份为 %s，将以空数据启动" % (e, os.path.basename(bad)))
    # 本地没有 data.json 时，若配置了 Upstash，则尝试从云端恢复（免费云平台重启后靠它保住数据）
    if USE_UPSTASH:
        try:
            remote = remote_load()
        except Exception as e:  # noqa: BLE001
            log("读取 Upstash 云端存储失败：%s" % e)
            log("为避免用空数据覆盖云端已有数据，服务器不启动。请检查 UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN 及网络后重启。")
            raise SystemExit(1)
        if remote is not None:
            DB = remote
            st = DB["state"]
            try:
                _write_local()
            except OSError:
                pass
            log("已从 Upstash 云端存储恢复（版本 %d：%d 学生 / %d 题目 / %d 份志愿）" % (DB["rev"], len(st["students"]), len(st["topics"]), len(st["submissions"])))
            return
    # 不预置任何虚构数据：没有 data.json（及云端数据）时以空数据启动，由导师端导入真实名单与题目
    DB = {"rev": 0, "state": empty_state()}
    save_db()
    log("未找到%s：已以空数据启动（0 学生 / 0 题目），请到导师端「批量导入学生」「批量导入题目」" % (" data.json / Upstash 云端数据" if USE_UPSTASH else " data.json"))


def now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def handle_admin(body):
    """导师端保存：乐观锁（rev 一致才写入）。返回 (http_status, payload)。"""
    global DB
    if not isinstance(body, dict):
        return 400, {"ok": False, "error": "请求格式不正确"}
    rev = _as_int(body.get("rev"), -1)
    st = clean_state(body.get("state"))
    if st is None:
        return 400, {"ok": False, "error": "数据格式不正确"}
    if rev != DB["rev"]:
        return 409, {"ok": False, "error": "数据已被其他端修改", "rev": DB["rev"], "state": DB["state"]}
    prev = DB
    DB = {"rev": prev["rev"] + 1, "state": st}
    try:
        save_db()
    except Exception:
        DB = prev  # 保存失败（例如云端写入失败）时回滚内存，避免内存与存储不一致
        raise
    return 200, {"ok": True, "rev": DB["rev"]}


def handle_submit(body):
    """学生提交 / 修改志愿：只改 submissions 中对应条目，服务端校验。"""
    global DB
    if not isinstance(body, dict):
        return 400, {"ok": False, "error": "请求格式不正确"}
    if DB["state"] is None:
        return 400, {"ok": False, "error": "系统尚未初始化，请联系老师"}
    st = DB["state"]
    cfg = st["config"]
    sid = str(body.get("sid") or "")
    if cfg.get("locked"):
        return 409, {"ok": False, "error": "填报已截止，不能再修改志愿"}
    if sid not in [s["id"] for s in st["students"]]:
        return 404, {"ok": False, "error": "学生不存在，请刷新页面后重试"}
    raw_list = body.get("list")
    if not isinstance(raw_list, list):
        return 400, {"ok": False, "error": "志愿格式不正确"}
    tids = [t["id"] for t in st["topics"]]
    lst = []
    for x in raw_list:
        x = str(x)
        if x in tids and x not in lst:
            lst.append(x)
    maxc = int(cfg.get("maxChoices") or 3)
    if not lst:
        return 400, {"ok": False, "error": "请至少选择 1 个志愿"}
    if len(lst) > maxc:
        return 400, {"ok": False, "error": "最多填报 %d 个志愿" % maxc}
    if cfg.get("requireFull") and len(lst) < maxc:
        return 400, {"ok": False, "error": "必须填满 %d 个志愿" % maxc}
    new_state = json.loads(json.dumps(st))  # 副本上修改，保存失败可回滚
    prev_sub = new_state["submissions"].get(sid)
    ts = now_iso()
    new_state["submissions"][sid] = {"list": lst, "submittedAt": (prev_sub or {}).get("submittedAt") or ts, "updatedAt": ts}
    prev = DB
    DB = {"rev": prev["rev"] + 1, "state": new_state}
    try:
        save_db()
    except Exception:
        DB = prev
        raise
    return 200, {"ok": True, "rev": DB["rev"], "state": DB["state"]}


class Handler(BaseHTTPRequestHandler):
    server_version = "BiSheShuangXuan/1.0"
    protocol_version = "HTTP/1.1"
    timeout = 30

    def log_message(self, fmt, *args):
        msg = fmt % args
        if "/api/state" in msg:
            return  # 轮询日志太吵，忽略
        log("%s %s" % (self.address_string(), msg))

    def _send(self, status, body, ctype="application/json; charset=utf-8"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store, max-age=0")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            try:
                with open(INDEX_FILE, "rb") as f:
                    data = f.read()
            except OSError:
                return self._send(500, "index.html 缺失：请确认它与 server.py 在同一目录", "text/plain; charset=utf-8")
            return self._send(200, data, "text/html; charset=utf-8")
        if path == "/api/state":
            with LOCK:
                return self._send(200, {"rev": DB["rev"], "state": DB["state"]})
        return self._send(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        if path not in ("/api/admin", "/api/submit"):
            return self._send(404, {"ok": False, "error": "not found"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_BODY:
            return self._send(413 if length > MAX_BODY else 400, {"ok": False, "error": "请求体过大或为空"})
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:  # noqa: BLE001
            return self._send(400, {"ok": False, "error": "JSON 解析失败"})
        with LOCK:
            try:
                if path == "/api/admin":
                    status, payload = handle_admin(body)
                else:
                    status, payload = handle_submit(body)
            except Exception as e:  # noqa: BLE001
                log("保存失败：%s" % e)
                status, payload = 500, {"ok": False, "error": "服务器保存失败，请稍后重试（数据未改动）"}
        return self._send(status, payload)


def lan_ips():
    ips = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith("127."):
            ips.append(ip)
    except Exception:  # noqa: BLE001
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127.") and ip not in ips:
                ips.append(ip)
    except Exception:  # noqa: BLE001
        pass
    if not ips:
        try:
            ip = socket.gethostbyname(socket.gethostname())
            if ip:
                ips.append(ip)
        except Exception:  # noqa: BLE001
            pass
    return ips


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        pass
    load_db()
    try:
        httpd = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    except OSError as e:
        log("端口 %d 启动失败：%s" % (PORT, e))
        log("可换一个端口再启动，例如  set PORT=9000 && python server.py")
        sys.exit(1)
    httpd.daemon_threads = True
    print("=" * 64)
    print("  毕设双选 · 轻量服务器已启动")
    if USE_UPSTASH:
        print("  数据存储   : Upstash Redis 云端持久化（+ 本地 data.json 镜像，重启自动从云端恢复）")
    else:
        print("  数据存储   : 本地文件 %s" % DATA_FILE)
    print("  本机访问   : http://127.0.0.1:%d/" % PORT)
    for ip in lan_ips():
        print("  局域网访问 : http://%s:%d/   ← 手机 / 其他电脑用这个" % (ip, PORT))
    print("  使用提示   : 1) 首次使用：进入导师端「批量导入学生」「批量导入题目」录入真实名单与题目；")
    print("               2) 局域网使用：让学生手机与这台电脑连接同一个 Wi-Fi / 局域网；")
    print("               3) 首次访问若弹出 Windows 防火墙提示，请勾选「专用网络」并允许；")
    print("               4) 按 Ctrl+C 停止服务，数据已保存在 %s 不会丢失。" % ("云端存储" if USE_UPSTASH else "data.json"))
    print("=" * 64)
    if "--open" in sys.argv[1:]:
        try:
            import webbrowser
            threading.Timer(0.8, lambda: webbrowser.open("http://127.0.0.1:%d/" % PORT)).start()
        except Exception:  # noqa: BLE001
            pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n正在停止服务器 …")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()