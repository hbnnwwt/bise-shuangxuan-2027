#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
毕设双选系统 · 轻量服务器（零依赖，仅 Python 标准库）

账号体系（导师 / 学生均使用账号 + 密码登录）：
  - 导师账号：登录后进入「导师端」，可管理题目、学生、志愿汇总、匹配与发布，并可新增其他导师账号。
      首次使用（系统里还没有任何导师账号时）打开网页会进入「创建导师账号」页面；
      也可以在启动前设置环境变量 BISE_ADMIN_USER / BISE_ADMIN_PASSWORD 自动创建第一个导师账号。
  - 学生账号：每位学生自动开通，账号 = 学号，初始密码 = 学号后 6 位（学号不足 6 位时为完整学号）。
      学生登录后可自行修改密码；忘记密码由导师在「学生」页重置为初始密码。
  - 所有接口按角色鉴权：学生只能看到题目、自己的志愿和本人已发布的结果，拿不到其他学生的信息；
    导师端接口与全部志愿数据只有导师账号可访问。密码使用 PBKDF2-HMAC-SHA256 加盐哈希保存。

三种用法：
1. 局域网使用（默认）：
    python server.py                 # 默认端口 8787
    python server.py --open          # 启动后自动打开本机浏览器（Windows 可双击「启动服务器.bat」）
    set PORT=9000 && python server.py   (Windows cmd)
    $env:PORT=9000; python server.py    (Windows PowerShell)

2. 免费云平台部署（Render / 任意支持 Python 的 PaaS / Docker）：
    平台会注入 PORT 环境变量，启动命令直接写 `python server.py` 即可（详见《云端部署指南.md》）。
    免费平台的磁盘是临时的（重启/休眠即清空），请配置 Upstash Redis 免费库做持久化：
      UPSTASH_REDIS_REST_URL    Upstash 控制台里 Redis 数据库的 REST URL
      UPSTASH_REDIS_REST_TOKEN  对应的 REST TOKEN
      UPSTASH_REDIS_KEY         可选，存储键名，默认 bise-shuangxuan:db

3. 临时公网访问（本机运行 + Cloudflare 免费隧道）：见《云端部署指南.md》。

说明：
  - 系统不预置任何学生、题目或志愿。首次启动（没有 data.json / 云端数据时）以空数据启动，
    由导师端「批量导入学生 / 批量导入题目」录入真实数据；之后数据保存在本目录 data.json（及 Upstash）。
  - 只开放以下入口：
      GET  /                         页面
      GET  /api/auth/status          是否已初始化（是否已有导师账号）
      POST /api/auth/setup           创建第一个导师账号（仅当还没有导师账号时可用）
      POST /api/auth/login           账号密码登录
      POST /api/auth/logout          退出登录（客户端丢弃令牌）
      POST /api/auth/change-password 修改自己的密码
      GET  /api/state                按角色返回数据（导师=全部；学生=题目+本人志愿/本人结果）
      POST /api/admin                导师保存（需要导师令牌）
      POST /api/submit               学生提交志愿（需要学生令牌，只能改自己的）
      GET  /api/accounts             导师查看账号列表（需要导师令牌）
      POST /api/accounts             导师管理账号：新增/重置/删除导师，重置学生密码
    不会暴露目录里的其它文件（data.json、server.py 等）。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import base64
import secrets
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INDEX_FILE = os.path.join(BASE_DIR, "index.html")
DATA_FILE = os.path.join(BASE_DIR, "data.json")
PORT = int(os.environ.get("PORT", "8787") or "8787")
MAX_BODY = 8 * 1024 * 1024
FIG_MAX_BYTES = 500 * 1024  # 上传的技术路线图（解码后）上限 500KB
FIG_UP_DIR = os.path.join(BASE_DIR, "assets", "topics", "uploads")
FIG_CACHE = {}

# —— 账号 / 会话参数 ——
PBKDF2_ITER = 120000
TOKEN_TTL = 30 * 24 * 3600  # 登录令牌有效期：30 天
MIN_PW_LEN = 6
MAX_PW_LEN = 72
ADMIN_USER_RE = re.compile(r"^[a-z][a-z0-9_]{2,19}$")  # 导师账号：字母开头，3–20 位小写字母/数字/下划线
LOGIN_MAX_FAILS = 8
LOGIN_LOCK_SECONDS = 300

# —— 可选：Upstash Redis 免费云端存储（Render 等免费平台的本地磁盘重启/休眠即清空，需外置存储）——
UPSTASH_URL = (os.environ.get("UPSTASH_REDIS_REST_URL") or os.environ.get("KV_REST_API_URL") or "").strip().rstrip("/")
UPSTASH_TOKEN = (os.environ.get("UPSTASH_REDIS_REST_TOKEN") or os.environ.get("KV_REST_API_TOKEN") or "").strip()
UPSTASH_KEY = (os.environ.get("UPSTASH_REDIS_KEY") or "bise-shuangxuan:db").strip() or "bise-shuangxuan:db"
USE_UPSTASH = bool(UPSTASH_URL and UPSTASH_TOKEN)

LOCK = threading.RLock()
# 内存中的权威数据；每次写入都同步落盘（及云端）。
# DB = {"rev": int, "state": {...}, "auth": {"secret": str, "admins": {...}, "students": {...}}}
DB = {"rev": 0, "state": None, "auth": None}
LOGIN_FAILS = {}  # 登录失败限流：key -> {"n": 失败次数, "t": 首次时间, "lock": 解锁时间戳}


def log(*a):
    print("[%s]" % time.strftime("%H:%M:%S"), *a, flush=True)


def empty_state():
    return {
        "version": 1,
        "config": {"maxChoices": 3, "requireFull": False, "showHot": True, "maskScore": False, "priority": "score", "locked": False, "published": False},
        "topics": [], "students": [], "submissions": {}, "assignments": {}, "matching": None, "publishedAt": None,
    }


def _as_int(v, default=0):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _clamp(v, lo, hi):
    return lo if v < lo else (hi if v > hi else v)


def now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# =====================================================================
#  数据清洗（state）
# =====================================================================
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
        topic_out = {
            "id": tid,
            "name": str(t.get("name") or "").strip() or "未命名题目",
            "mentor": str(t.get("mentor") or "").strip(),
            "quota": _clamp(_as_int(t.get("quota"), 1), 1, 50),
            "field": str(t.get("field") or "").strip(),
            "intro": str(t.get("intro") or "").strip(),
        }
        fig_in = t.get("fig")
        if isinstance(fig_in, dict):
            fig_ver = max(0, _as_int(fig_in.get("ver"), 0))
            fig_take = str(fig_in.get("take") or "").strip()[:120]
            if fig_ver > 0 or fig_take:
                topic_out["fig"] = {"ver": fig_ver, "take": fig_take}
        topics.append(topic_out)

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

    # 导师直接指定题目：assignments = { 学号: {topicId, title, mentor} }，关联已添加题目并占用该题名额
    topic_map = {t["id"]: t for t in topics}
    assignments = {}
    raw_as = raw.get("assignments") if isinstance(raw.get("assignments"), dict) else {}
    for k, v in raw_as.items():
        sid = str(k)
        if sid not in seen_s:
            continue
        topic_id, title, mentor = "", "", ""
        if isinstance(v, dict):
            topic_id = str(v.get("topicId") or v.get("tid") or "").strip()
            title = str(v.get("title") or "").strip()
            mentor = str(v.get("mentor") or "").strip()
        elif isinstance(v, str):
            title = v.strip()
        else:
            continue
        if topic_id and topic_id not in topic_map:
            topic_id = ""
        # 兼容旧备份：旧记录标题与现有题目完全一致时自动关联；其余旧记录保留标题与导师，待导师重新选择关联题目
        if not topic_id and title:
            for t in topics:
                if t["name"] == title:
                    topic_id = t["id"]
                    break
        if topic_id:
            tt = topic_map[topic_id]
            title = tt["name"]
            mentor = tt["mentor"] or mentor
        if not title:
            continue
        entry = {"title": title[:120], "mentor": mentor[:40]}
        if topic_id:
            entry["topicId"] = topic_id
        assignments[sid] = entry
    # 被导师指定占用的名额数（按题目汇总），用于限制其他学生选择并在学生端只下发数量、不下发他人学号
    reserved = {}
    for a in assignments.values():
        tid = a.get("topicId")
        if tid in topic_map:
            reserved[tid] = reserved.get(tid, 0) + 1

    def topic_open(tid):
        t = topic_map.get(tid)
        if not t:
            return 0
        return max(0, int(t["quota"]) - reserved.get(tid, 0))

    subs = {}
    raw_subs = raw.get("submissions") if isinstance(raw.get("submissions"), dict) else {}
    for k, v in raw_subs.items():
        sid = str(k)
        if sid not in seen_s or sid in assignments or not isinstance(v, dict):
            continue
        lst = []
        raw_list = v.get("list") if isinstance(v.get("list"), list) else []
        for x in raw_list:
            x = str(x)
            if x in seen_t and x not in lst and topic_open(x) > 0:
                lst.append(x)
        # 学生自拟题目：{title, intro, approved?}；title 与 intro 都非空才有效；approved 只能由导师端保存
        self_obj = None
        raw_self = v.get("self")
        if isinstance(raw_self, dict):
            stitle = str(raw_self.get("title") or "").strip()[:80]
            sintro = str(raw_self.get("intro") or "").strip()[:600]
            if stitle and sintro:
                self_obj = {"title": stitle, "intro": sintro}
                if raw_self.get("approved") is True:
                    self_obj["approved"] = True
        if not lst and not self_obj:
            continue
        sa = str(v.get("submittedAt") or now_iso())
        entry = {"list": lst, "submittedAt": sa, "updatedAt": str(v.get("updatedAt") or sa)}
        if self_obj:
            entry["self"] = self_obj
        subs[sid] = entry

    cfg_in = raw.get("config") if isinstance(raw.get("config"), dict) else {}
    cfg = {
        "maxChoices": _clamp(_as_int(cfg_in.get("maxChoices"), 3), 1, 6),
        "requireFull": bool(cfg_in.get("requireFull")),
        "showHot": cfg_in.get("showHot") is not False,
        "maskScore": bool(cfg_in.get("maskScore")),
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
            assign[s["id"]] = t if (isinstance(t, str) and t in seen_t and s["id"] not in assignments and topic_open(t) > 0) else None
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
        "assignments": assignments,
        "reserved": reserved,
        "matching": matching,
        "publishedAt": raw.get("publishedAt") if isinstance(raw.get("publishedAt"), (int, float)) else None,
    }
    if not matching:
        out["config"]["published"] = False
        out["publishedAt"] = None
    return out


# =====================================================================
#  账号与令牌
# =====================================================================
def new_auth():
    return {"secret": secrets.token_hex(32), "admins": {}, "students": {}}


def _clean_pwd(r):
    if not isinstance(r, dict) or r.get("algo") != "pbkdf2_sha256":
        return None
    it = _as_int(r.get("iter"), 0)
    salt, h = str(r.get("salt") or ""), str(r.get("hash") or "")
    if it < 10000 or it > 2000000 or len(salt) != 32 or len(h) != 64:
        return None
    try:
        bytes.fromhex(salt)
        bytes.fromhex(h)
    except ValueError:
        return None
    return {"algo": "pbkdf2_sha256", "iter": it, "salt": salt, "hash": h}


def clean_auth(raw):
    """校验并归一化账号数据；不是合法结构时返回 None。"""
    if not isinstance(raw, dict):
        return None
    secret = raw.get("secret")
    if not isinstance(secret, str) or len(secret) < 32:
        return None
    admins = {}
    ra = raw.get("admins") if isinstance(raw.get("admins"), dict) else {}
    for k, v in ra.items():
        if not isinstance(v, dict):
            continue
        pwd = _clean_pwd(v.get("pwd"))
        u = str(k).strip().lower()
        if not u or pwd is None:
            continue
        admins[u] = {"name": str(v.get("name") or u).strip()[:20] or u, "pwd": pwd, "createdAt": str(v.get("createdAt") or "")}
    students = {}
    rs = raw.get("students") if isinstance(raw.get("students"), dict) else {}
    for k, v in rs.items():
        if not isinstance(v, dict):
            continue
        pwd = _clean_pwd(v.get("pwd")) if v.get("pwd") else None
        students[str(k)] = {"pwd": pwd, "ver": max(0, _as_int(v.get("ver"), 0)), "updatedAt": str(v.get("updatedAt") or "")}
    return {"secret": secret, "admins": admins, "students": students}


def pw_record(password):
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITER)
    return {"algo": "pbkdf2_sha256", "iter": PBKDF2_ITER, "salt": salt.hex(), "hash": dk.hex()}


def pw_check(password, rec):
    if not isinstance(rec, dict):
        return False
    try:
        salt = bytes.fromhex(str(rec.get("salt") or ""))
        want = bytes.fromhex(str(rec.get("hash") or ""))
        it = int(rec.get("iter") or PBKDF2_ITER)
    except (ValueError, TypeError):
        return False
    if len(want) != 32:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, it)
    return hmac.compare_digest(dk, want)


def _pwd_fp(rec):
    return hashlib.sha256((rec["salt"] + ":" + rec["hash"]).encode()).hexdigest()[:16]


def initial_student_password(sid):
    """学生初始密码：学号后 6 位（学号不足 6 位时为完整学号）。"""
    s = str(sid)
    return s[-6:] if len(s) > 6 else s


def pv_admin(auth, username):
    a = auth["admins"].get(username)
    return ("a:" + _pwd_fp(a["pwd"])) if a else None


def pv_student(auth, sid):
    rec = auth["students"].get(sid)
    if not rec:
        return "s:0:default"
    p = _pwd_fp(rec["pwd"]) if rec.get("pwd") else "default"
    return "s:%d:%s" % (int(rec.get("ver") or 0), p)


def _sign(secret, s):
    return base64.urlsafe_b64encode(hmac.new(secret.encode("utf-8"), s.encode("utf-8"), hashlib.sha256).digest()).decode().rstrip("=")


def make_token(auth, role, sub, pv):
    data = {"r": role, "s": sub, "v": pv, "e": int(time.time()) + TOKEN_TTL}
    body = base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode("utf-8")).decode().rstrip("=")
    return body + "." + _sign(auth["secret"], body)


def parse_token(auth, token):
    """校验登录令牌（签名、有效期、密码版本）；有效返回 (role, sub)，否则 None。"""
    if not isinstance(auth, dict) or not token or "." not in token:
        return None
    body, sig = token.rsplit(".", 1)
    if not hmac.compare_digest(sig, _sign(auth["secret"], body)):
        return None
    try:
        d = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode("utf-8"))
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(d, dict) or _as_int(d.get("e"), 0) < time.time():
        return None
    role, sub = d.get("r"), str(d.get("s") or "")
    if role == "admin":
        if sub not in auth["admins"] or pv_admin(auth, sub) != d.get("v"):
            return None
        return ("admin", sub)
    if role == "student":
        if pv_student(auth, sub) != d.get("v"):
            return None
        return ("student", sub)
    return None


def normalize_admin_username(v):
    return str(v or "").strip().lower()


def check_admin_username(u):
    if not ADMIN_USER_RE.match(u or ""):
        return "导师账号需为 3–20 位字母、数字或下划线，且以字母开头"
    return None


def check_password(p):
    if not isinstance(p, str) or len(p) < MIN_PW_LEN:
        return "密码至少 %d 位" % MIN_PW_LEN
    if len(p) > MAX_PW_LEN:
        return "密码最长 %d 位" % MAX_PW_LEN
    return None


# =====================================================================
#  数据库结构 / 持久化
# =====================================================================
def normalize_db(raw):
    """把磁盘/云端读到的 JSON 归一化为 {rev, state, auth}；返回 (db, had_auth)。"""
    if not isinstance(raw, dict):
        return None, False
    st = clean_state(raw.get("state"))
    if not isinstance(raw.get("rev"), int) or st is None:
        return None, False
    auth = clean_auth(raw.get("auth"))
    had_auth = auth is not None
    if auth is None:
        auth = new_auth()  # 旧版数据库没有账号体系：自动升级，生成会话密钥（尚无导师账号）
    sids = {s["id"] for s in st["students"]}
    auth["students"] = {k: v for k, v in auth["students"].items() if k in sids}
    return {"rev": raw["rev"], "state": st, "auth": auth}, had_auth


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
    db, had_auth = normalize_db(val)
    if db is None:
        raise ValueError("云端数据结构不符合预期")
    return db, had_auth


def remote_save(db):
    """把数据库写入 Upstash Redis（存为 JSON 字符串）；失败抛出异常。"""
    payload = json.dumps(db, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    j = _upstash_call("/set/" + quote(UPSTASH_KEY, safe=""), method="POST", data=payload)
    if isinstance(j, dict) and j.get("error"):
        raise RuntimeError("upstash: %s" % j.get("error"))


def _fig_key(tid):
    return "%s:fig:%s" % (UPSTASH_KEY, tid)


def remote_fig_get(tid):
    if not USE_UPSTASH:
        return None
    j = _upstash_call("/get/" + quote(_fig_key(tid), safe=""))
    if isinstance(j, dict) and j.get("error"):
        raise RuntimeError("upstash: %s" % j.get("error"))
    val = j.get("result") if isinstance(j, dict) else None
    if not val or not isinstance(val, str):
        return None
    try:
        return base64.b64decode(val)
    except Exception:  # noqa: BLE001
        return None


def remote_fig_save(tid, data):
    if not USE_UPSTASH:
        return
    payload = base64.b64encode(data).decode("ascii").encode("ascii")
    j = _upstash_call("/set/" + quote(_fig_key(tid), safe=""), method="POST", data=payload)
    if isinstance(j, dict) and j.get("error"):
        raise RuntimeError("upstash: %s" % j.get("error"))


def fig_mime(data):
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if data[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    return ""


def _fig_local_path(tid):
    return os.path.join(FIG_UP_DIR, tid + ".webp")


def get_topic_fig(tid):
    if tid in FIG_CACHE:
        return FIG_CACHE[tid]
    fp = _fig_local_path(tid)
    try:
        with open(fp, "rb") as f:
            data = f.read()
        if data:
            FIG_CACHE[tid] = data
            return data
    except OSError:
        pass
    if USE_UPSTASH:
        try:
            data = remote_fig_get(tid)
        except Exception as e:  # noqa: BLE001
            log("读取题目配图失败（%s）：%s" % (tid, e))
            return None
        if data:
            FIG_CACHE[tid] = data
            try:
                os.makedirs(FIG_UP_DIR, exist_ok=True)
                tmp = _fig_local_path(tid) + ".tmp"
                with open(tmp, "wb") as f:
                    f.write(data)
                os.replace(tmp, _fig_local_path(tid))
            except OSError:
                pass
            return data
    return None


def save_topic_fig(tid, data):
    local_ok = False
    try:
        os.makedirs(FIG_UP_DIR, exist_ok=True)
        tmp = _fig_local_path(tid) + ".tmp"
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, _fig_local_path(tid))
        local_ok = True
    except OSError as e:  # noqa: BLE001
        if not USE_UPSTASH:
            raise RuntimeError("图片写入失败：%s" % e)
    if USE_UPSTASH:
        remote_fig_save(tid, data)
    elif not local_ok:
        raise RuntimeError("图片写入失败")


def handle_topic_fig(body):
    """导师上传单道题的技术路线图：存独立文件/Upstash 键，不进状态 JSON。"""
    if not isinstance(body, dict):
        return 400, {"ok": False, "error": "请求格式不正确"}
    tid = str(body.get("topicId") or "").strip()
    if not re.fullmatch(r"T\d{2,3}", tid):
        return 400, {"ok": False, "error": "题目编号不正确"}
    take = str(body.get("take") or "").strip()[:120]
    data_url = str(body.get("data") or "").strip()
    m = re.match(r"^data:image/(?:webp|png|jpe?g);base64,([A-Za-z0-9+/=\s]+)$", data_url)
    if not m:
        return 400, {"ok": False, "error": "图片格式不正确，请上传 PNG、JPG 或 WebP 图片"}
    try:
        data = base64.b64decode(re.sub(r"\s+", "", m.group(1)), validate=True)
    except Exception:  # noqa: BLE001
        return 400, {"ok": False, "error": "图片数据损坏，请重新选择图片"}
    if len(data) < 100:
        return 400, {"ok": False, "error": "图片内容过小，请重新选择图片"}
    if len(data) > FIG_MAX_BYTES:
        return 400, {"ok": False, "error": "图片压缩后仍超过 500KB，请裁剪后再上传"}
    ctype = fig_mime(data)
    if not ctype:
        return 400, {"ok": False, "error": "不支持的图片内容，请上传 PNG、JPG 或 WebP 图片"}
    try:
        save_topic_fig(tid, data)
    except Exception as e:  # noqa: BLE001
        log("保存题目配图失败（%s）：%s" % (tid, e))
        return 500, {"ok": False, "error": "图片保存失败，请稍后重试"}
    FIG_CACHE[tid] = data
    return 200, {"ok": True, "ver": int(time.time() * 1000), "take": take, "bytes": len(data)}


def save_db():
    try:
        _write_local()
    except OSError as e:
        if not USE_UPSTASH:
            raise
        log("本地 data.json 写入跳过（%s），改用云端存储" % e)
    if USE_UPSTASH:
        remote_save(DB)


def _auth_brief():
    a = DB["auth"] or {}
    return "%d 个导师账号" % len(a.get("admins") or {})


def load_db():
    global DB
    if os.path.exists(DATA_FILE):
        try:
            with open(DATA_FILE, "r", encoding="utf-8") as f:
                saved = json.load(f)
            db, had_auth = normalize_db(saved)
            if db is None:
                raise ValueError("data.json 结构不符合预期")
            DB = db
            st = DB["state"]
            log("已加载 data.json（版本 %d：%d 学生 / %d 题目 / %d 份志愿 / %s）" % (DB["rev"], len(st["students"]), len(st["topics"]), len(st["submissions"]), _auth_brief()))
            if not had_auth:
                save_db()
                log("旧版 data.json 已升级为账号登录版（尚未创建导师账号）")
            return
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
            DB, had_auth = remote
            st = DB["state"]
            try:
                _write_local()
            except OSError:
                pass
            log("已从 Upstash 云端存储恢复（版本 %d：%d 学生 / %d 题目 / %d 份志愿 / %s）" % (DB["rev"], len(st["students"]), len(st["topics"]), len(st["submissions"]), _auth_brief()))
            if not had_auth:
                try:
                    save_db()  # 把新生成的会话密钥写回云端
                    log("云端旧版数据已升级为账号登录版（尚未创建导师账号）")
                except Exception as e:  # noqa: BLE001
                    log("升级写入云端失败（%s），将在下次保存时写入" % e)
            return
    # 不预置任何虚构数据：没有 data.json（及云端数据）时以空数据启动，由导师端导入真实名单与题目
    DB = {"rev": 0, "state": empty_state(), "auth": new_auth()}
    try:
        save_db()
    except Exception as e:  # noqa: BLE001
        log("初始数据写入失败：%s" % e)
    log("未找到%s：已以空数据启动（0 学生 / 0 题目），请打开网页创建导师账号后导入学生与题目" % (" data.json / Upstash 云端数据" if USE_UPSTASH else " data.json"))


def commit_auth(admins=None, students=None):
    """替换账号数据并持久化；保存失败时回滚内存。"""
    global DB
    prev = DB
    auth = {"secret": prev["auth"]["secret"], "admins": prev["auth"]["admins"], "students": prev["auth"]["students"]}
    if admins is not None:
        auth["admins"] = admins
    if students is not None:
        auth["students"] = students
    DB = {"rev": prev["rev"], "state": prev["state"], "auth": auth}
    try:
        save_db()
    except Exception:
        DB = prev
        raise


def ensure_env_admin():
    """启动时按环境变量创建第一个导师账号（已存在同名账号则不改动，不会覆盖用户后来修改的密码）。"""
    u = normalize_admin_username(os.environ.get("BISE_ADMIN_USER"))
    p = os.environ.get("BISE_ADMIN_PASSWORD") or ""
    if not u or not p:
        return
    if check_admin_username(u) or check_password(p):
        log("环境变量 BISE_ADMIN_USER / BISE_ADMIN_PASSWORD 不符合规则，已忽略（账号 3–20 位字母开头，密码至少 6 位）")
        return
    with LOCK:
        if u in DB["auth"]["admins"]:
            return
        try:
            admins = dict(DB["auth"]["admins"])
            admins[u] = {"name": (os.environ.get("BISE_ADMIN_NAME") or u).strip()[:20] or u, "pwd": pw_record(p), "createdAt": now_iso()}
            commit_auth(admins=admins)
            log("已按环境变量创建导师账号：%s" % u)
        except Exception as e:  # noqa: BLE001
            log("按环境变量创建导师账号失败：%s" % e)


# =====================================================================
#  业务处理
# =====================================================================
def student_state(st, sid):
    """学生视角的数据：只含题目、本人信息、本人志愿、热度（可选）与本人已发布的结果。"""
    me = None
    for s in st["students"]:
        if s["id"] == sid:
            me = s
            break
    if me is None:
        return None
    cfg = dict(st["config"])
    asg = st.get("assignments") or {}
    reserved = st.get("reserved")
    if not isinstance(reserved, dict):
        reserved = {}
        for a in asg.values():
            tid = a.get("topicId") if isinstance(a, dict) else ""
            if tid:
                reserved[tid] = reserved.get(tid, 0) + 1
    out = {"version": 1, "config": cfg, "topics": st["topics"], "students": [me],
           "submissions": {}, "assignments": ({sid: asg[sid]} if sid in asg else {}), "reserved": reserved,
           "matching": None, "publishedAt": None}
    sub = st["submissions"].get(sid)
    if sub:
        out["submissions"][sid] = sub
    # 实时热度：仅统计数量，不含任何其他学生信息；导师关闭「向学生展示实时热度」时不下发
    if cfg.get("showHot"):
        first, total = {}, {}
        maxc = int(st["config"].get("maxChoices") or 3)
        tids = {t["id"] for t in st["topics"]}
        for s in st["students"]:
            if s["id"] in asg:
                continue
            sb = st["submissions"].get(s["id"])
            if not sb:
                continue
            lst = [t for t in sb["list"] if t in tids][:maxc]
            for i, t in enumerate(lst):
                total[t] = total.get(t, 0) + 1
                if i == 0:
                    first[t] = first.get(t, 0) + 1
        out["hot"] = {"first": first, "total": total}
    # 已发布结果：只返回本人被录取的题目（含是否调剂），其余学生一律不下发
    m = st.get("matching")
    if cfg.get("published") and isinstance(m, dict) and isinstance(m.get("assign"), dict):
        adj = bool((m.get("adjusted") or {}).get(sid))
        out["matching"] = {
            "strategy": m.get("strategy") if m.get("strategy") in ("da", "rounds", "fcfs") else "da",
            "at": _as_int(m.get("at"), 0),
            "assign": {sid: m["assign"].get(sid)},
            "adjusted": ({sid: True} if adj else {}),
            "fresh": True,
        }
        out["publishedAt"] = st.get("publishedAt")
    else:
        out["config"]["published"] = False
        out["publishedAt"] = None
    return out


def accounts_payload():
    auth = DB["auth"]
    admins = [{"username": u, "name": a.get("name") or u, "createdAt": a.get("createdAt") or ""} for u, a in sorted(auth["admins"].items())]
    return {"ok": True, "admins": admins, "modified": sorted(k for k, v in auth["students"].items() if v.get("pwd"))}


def _login_fail(key, now, msg):
    rec = LOGIN_FAILS.get(key)
    if not rec or now - rec.get("t", now) > 600:
        rec = {"n": 0, "t": now, "lock": 0}
    rec["n"] = int(rec.get("n") or 0) + 1
    if rec["n"] >= LOGIN_MAX_FAILS:
        rec["lock"] = now + LOGIN_LOCK_SECONDS
        rec["n"] = 0
        rec["t"] = now
        LOGIN_FAILS[key] = rec
        return 429, {"ok": False, "error": "密码错误次数过多，请 5 分钟后再试"}
    LOGIN_FAILS[key] = rec
    if len(LOGIN_FAILS) > 2000:
        for k in [k for k, v in LOGIN_FAILS.items() if v.get("lock", 0) < now - 600][:1000]:
            LOGIN_FAILS.pop(k, None)
    return 401, {"ok": False, "error": msg}


def handle_auth_status():
    return 200, {"ok": True, "bootstrapped": bool(DB["auth"]["admins"]), "server": "bise-auth/1"}


def handle_setup(body):
    """创建第一个导师账号：仅当系统里还没有任何导师账号时允许。"""
    if DB["auth"]["admins"]:
        return 403, {"ok": False, "error": "系统已初始化，请直接登录"}
    if not isinstance(body, dict):
        return 400, {"ok": False, "error": "请求格式不正确"}
    username = normalize_admin_username(body.get("username"))
    name = str(body.get("name") or "").strip()[:20] or username
    password = str(body.get("password") or "")
    err = check_admin_username(username) or check_password(password)
    if err:
        return 400, {"ok": False, "error": err}
    admins = {username: {"name": name, "pwd": pw_record(password), "createdAt": now_iso()}}
    commit_auth(admins=admins)
    log("已创建首个导师账号：%s" % username)
    tok = make_token(DB["auth"], "admin", username, pv_admin(DB["auth"], username))
    return 200, {"ok": True, "token": tok, "role": "admin", "user": {"username": username, "name": name}}


def handle_login(body, ip):
    if not isinstance(body, dict):
        return 400, {"ok": False, "error": "请求格式不正确"}
    raw_u = str(body.get("username") or "").strip()
    pw = str(body.get("password") or "")
    if not raw_u or not pw:
        return 400, {"ok": False, "error": "请输入账号和密码"}
    if len(raw_u) > 40 or len(pw) > 128:
        return 400, {"ok": False, "error": "账号或密码错误"}
    key = (ip or "?") + "|" + raw_u.lower()
    now = time.time()
    rec = LOGIN_FAILS.get(key)
    if rec and rec.get("lock") and rec["lock"] > now:
        return 429, {"ok": False, "error": "尝试次数过多，请 %d 秒后再试" % (int(rec["lock"] - now) + 1)}
    auth = DB["auth"]
    # 1) 导师账号
    u_admin = raw_u.lower()
    a = auth["admins"].get(u_admin)
    if a is not None:
        if pw_check(pw, a.get("pwd")):
            LOGIN_FAILS.pop(key, None)
            tok = make_token(auth, "admin", u_admin, pv_admin(auth, u_admin))
            return 200, {"ok": True, "token": tok, "role": "admin", "user": {"username": u_admin, "name": a.get("name") or u_admin}}
        return _login_fail(key, now, "账号或密码错误")
    # 2) 学生账号（账号 = 学号）
    me = None
    for s in DB["state"]["students"]:
        if s["id"] == raw_u:
            me = s
            break
    if me is not None:
        rec_s = auth["students"].get(raw_u)
        if rec_s and rec_s.get("pwd"):
            okpw = pw_check(pw, rec_s["pwd"])
        else:
            okpw = hmac.compare_digest(pw, initial_student_password(raw_u))
        if okpw:
            LOGIN_FAILS.pop(key, None)
            tok = make_token(auth, "student", raw_u, pv_student(auth, raw_u))
            return 200, {"ok": True, "token": tok, "role": "student", "user": {"id": me["id"], "name": me["name"], "cls": me.get("cls") or ""}}
    return _login_fail(key, now, "账号或密码错误")


def handle_change_password(role, sub, body):
    if not isinstance(body, dict):
        return 400, {"ok": False, "error": "请求格式不正确"}
    old = str(body.get("old") or "")
    new = str(body.get("new") or "")
    if not old:
        return 400, {"ok": False, "error": "请输入当前密码"}
    err = check_password(new)
    if err:
        return 400, {"ok": False, "error": err}
    if new == old:
        return 400, {"ok": False, "error": "新密码不能与当前密码相同"}
    auth = DB["auth"]
    if role == "admin":
        a = auth["admins"].get(sub)
        if not a:
            return 401, {"ok": False, "error": "账号不存在，请重新登录"}
        if not pw_check(old, a.get("pwd")):
            return 400, {"ok": False, "error": "当前密码不正确"}
        admins = dict(auth["admins"])
        na = dict(a)
        na["pwd"] = pw_record(new)
        admins[sub] = na
        commit_auth(admins=admins)
        tok = make_token(DB["auth"], "admin", sub, pv_admin(DB["auth"], sub))
        return 200, {"ok": True, "token": tok}
    # 学生
    if sub not in {s["id"] for s in DB["state"]["students"]}:
        return 401, {"ok": False, "error": "账号已失效，请重新登录"}
    rec = auth["students"].get(sub) or {}
    if rec.get("pwd"):
        okold = pw_check(old, rec["pwd"])
    else:
        okold = hmac.compare_digest(old, initial_student_password(sub))
    if not okold:
        return 400, {"ok": False, "error": "当前密码不正确"}
    students = dict(auth["students"])
    students[sub] = {"pwd": pw_record(new), "ver": int(rec.get("ver") or 0) + 1, "updatedAt": now_iso()}
    commit_auth(students=students)
    tok = make_token(DB["auth"], "student", sub, pv_student(DB["auth"], sub))
    return 200, {"ok": True, "token": tok}


def handle_accounts_post(body, actor):
    """导师管理账号：新增 / 重置 / 删除导师账号，重置学生密码。"""
    if not isinstance(body, dict):
        return 400, {"ok": False, "error": "请求格式不正确"}
    act = str(body.get("action") or "")
    admins = DB["auth"]["admins"]
    if act == "addAdmin":
        username = normalize_admin_username(body.get("username"))
        name = str(body.get("name") or "").strip()[:20] or username
        password = str(body.get("password") or "")
        err = check_admin_username(username) or check_password(password)
        if err:
            return 400, {"ok": False, "error": err}
        if username in admins:
            return 409, {"ok": False, "error": "该导师账号已存在"}
        na = dict(admins)
        na[username] = {"name": name, "pwd": pw_record(password), "createdAt": now_iso()}
        commit_auth(admins=na)
        log("导师 %s 新增了导师账号：%s" % (actor, username))
        return 200, {"ok": True}
    if act == "resetAdmin":
        username = normalize_admin_username(body.get("username"))
        password = str(body.get("password") or "")
        if username not in admins:
            return 404, {"ok": False, "error": "导师账号不存在"}
        err = check_password(password)
        if err:
            return 400, {"ok": False, "error": err}
        na = dict(admins)
        a = dict(na[username])
        a["pwd"] = pw_record(password)
        na[username] = a
        commit_auth(admins=na)
        log("导师 %s 重置了导师账号 %s 的密码" % (actor, username))
        out = {"ok": True}
        if username == actor:
            out["token"] = make_token(DB["auth"], "admin", username, pv_admin(DB["auth"], username))
        return 200, out
    if act == "delAdmin":
        username = normalize_admin_username(body.get("username"))
        if username == actor:
            return 400, {"ok": False, "error": "不能删除当前登录的账号"}
        if username not in admins:
            return 404, {"ok": False, "error": "导师账号不存在"}
        if len(admins) <= 1:
            return 400, {"ok": False, "error": "至少保留一个导师账号"}
        na = {k: v for k, v in admins.items() if k != username}
        commit_auth(admins=na)
        log("导师 %s 删除了导师账号：%s" % (actor, username))
        return 200, {"ok": True}
    if act == "resetStudent":
        sid = str(body.get("sid") or "")
        if sid not in {s["id"] for s in DB["state"]["students"]}:
            return 404, {"ok": False, "error": "学生不存在"}
        students = dict(DB["auth"]["students"])
        old = students.get(sid) or {}
        students[sid] = {"pwd": None, "ver": int(old.get("ver") or 0) + 1, "updatedAt": now_iso()}
        commit_auth(students=students)
        return 200, {"ok": True}
    return 400, {"ok": False, "error": "未知操作"}


def handle_admin(body):
    """导师端保存：乐观锁（rev 一致才写入）。返回 (http_status, payload)。"""
    global DB
    if not isinstance(body, dict):
        return 400, {"ok": False, "error": "请求格式不正确"}
    rev = _as_int(body.get("rev"), -1)
    st = clean_state(body.get("state"))
    if st is None:
        return 400, {"ok": False, "error": "数据格式不正确"}
    used = {}
    for a in st.get("assignments", {}).values():
        tid = a.get("topicId")
        if tid:
            used[tid] = used.get(tid, 0) + 1
    for t in st.get("topics", []):
        if used.get(t["id"], 0) > t["quota"]:
            return 400, {"ok": False, "error": "题目「%s」已指定人数超过名额，不能保存" % t["name"]}
    if rev != DB["rev"]:
        return 409, {"ok": False, "error": "数据已被其他端修改", "rev": DB["rev"], "state": DB["state"]}
    prev = DB
    sids = {s["id"] for s in st["students"]}
    auth = prev["auth"]
    kept = {k: v for k, v in auth["students"].items() if k in sids}
    if len(kept) != len(auth["students"]):
        auth = {"secret": auth["secret"], "admins": auth["admins"], "students": kept}
    DB = {"rev": prev["rev"] + 1, "state": st, "auth": auth}
    try:
        save_db()
    except Exception:
        DB = prev  # 保存失败（例如云端写入失败）时回滚内存，避免内存与存储不一致
        raise
    return 200, {"ok": True, "rev": DB["rev"]}


def handle_submit(body, sid):
    """学生提交 / 修改志愿：sid 来自登录令牌，只改 submissions 中本人条目，服务端校验。"""
    global DB
    if not isinstance(body, dict):
        return 400, {"ok": False, "error": "请求格式不正确"}
    if DB["state"] is None:
        return 400, {"ok": False, "error": "系统尚未初始化，请联系老师"}
    st = DB["state"]
    cfg = st["config"]
    sid = str(sid or "")
    if cfg.get("locked"):
        return 409, {"ok": False, "error": "填报已截止，不能再修改志愿"}
    if sid not in [s["id"] for s in st["students"]]:
        return 401, {"ok": False, "error": "学生账号不存在，请联系导师"}
    if sid in (st.get("assignments") or {}):
        return 409, {"ok": False, "error": "你已被导师指定题目，无需填报志愿"}
    prev_raw = st["submissions"].get(sid)
    if isinstance(prev_raw, dict) and isinstance(prev_raw.get("self"), dict) and prev_raw["self"].get("approved"):
        return 409, {"ok": False, "error": "你的自拟题目已通过导师审核，不能再修改填报"}
    raw_list = body.get("list")
    if raw_list is None:
        raw_list = []
    if not isinstance(raw_list, list):
        return 400, {"ok": False, "error": "志愿格式不正确"}
    tids = [t["id"] for t in st["topics"]]
    lst = []
    for x in raw_list:
        x = str(x)
        if x in tids and x not in lst:
            lst.append(x)
    # 已被导师指定占满名额的题目，其他学生不能再选择
    reserved = {}
    for a in (st.get("assignments") or {}).values():
        tid = a.get("topicId") if isinstance(a, dict) else ""
        if tid:
            reserved[tid] = reserved.get(tid, 0) + 1
    topic_map = {t["id"]: t for t in st["topics"]}
    for x in lst:
        t = topic_map.get(x)
        if t and reserved.get(x, 0) >= int(t.get("quota") or 0):
            return 409, {"ok": False, "error": "题目「%s」已被导师指定，名额已满，不能选择" % t["name"]}
    maxc = int(cfg.get("maxChoices") or 3)
    if len(lst) > maxc:
        return 400, {"ok": False, "error": "最多填报 %d 个志愿" % maxc}
    # 自拟题目：可选；填写后 title 与 intro 均必填
    self_obj = None
    raw_self = body.get("self")
    if raw_self is not None:
        if not isinstance(raw_self, dict):
            return 400, {"ok": False, "error": "自拟题目格式不正确"}
        stitle = str(raw_self.get("title") or "").strip()
        sintro = str(raw_self.get("intro") or "").strip()
        if stitle or sintro:
            if not stitle:
                return 400, {"ok": False, "error": "请填写自拟题目名称"}
            if not sintro:
                return 400, {"ok": False, "error": "请填写自拟题目介绍"}
            if len(stitle) > 80:
                return 400, {"ok": False, "error": "自拟题目名称最多 80 字"}
            if len(sintro) > 600:
                return 400, {"ok": False, "error": "自拟题目介绍最多 600 字"}
            self_obj = {"title": stitle, "intro": sintro}
    if not lst and not self_obj:
        return 400, {"ok": False, "error": "请至少选择 1 个志愿，或填写自拟题目"}
    # 已申请自拟题目时，普通志愿可少填（作为备选），不强求填满；仅填普通志愿时沿用原有规则
    if not self_obj and cfg.get("requireFull") and len(lst) < maxc:
        return 400, {"ok": False, "error": "必须填满 %d 个志愿" % maxc}
    new_state = json.loads(json.dumps(st))  # 副本上修改，保存失败可回滚
    prev_sub = new_state["submissions"].get(sid)
    ts = now_iso()
    entry = {"list": lst, "submittedAt": (prev_sub or {}).get("submittedAt") or ts, "updatedAt": ts}
    if self_obj:
        entry["self"] = self_obj
    new_state["submissions"][sid] = entry
    prev = DB
    DB = {"rev": prev["rev"] + 1, "state": new_state, "auth": prev["auth"]}
    try:
        save_db()
    except Exception:
        DB = prev
        raise
    return 200, {"ok": True, "rev": DB["rev"], "state": student_state(DB["state"], sid)}


class Handler(BaseHTTPRequestHandler):
    server_version = "BiSheShuangXuan/2.0"
    protocol_version = "HTTP/1.1"
    timeout = 30

    def log_message(self, fmt, *args):
        msg = fmt % args
        if "/api/state" in msg and " 200 " in msg:
            return  # 轮询日志太吵，忽略
        log("%s %s" % (self.address_string(), msg))

    def _send(self, status, body, ctype="application/json; charset=utf-8", cache="no-store, max-age=0"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if status == 401:
            self.send_header("WWW-Authenticate", 'Bearer realm="bise"')
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _bearer(self):
        h = self.headers.get("Authorization") or ""
        if h[:7].lower() == "bearer ":
            return h[7:].strip()
        return ""

    def _auth(self):
        tok = self._bearer()
        if not tok:
            return None
        return parse_token(DB["auth"], tok)

    def _client_ip(self):
        xff = (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
        return xff or (self.client_address[0] if self.client_address else "")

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
        if path.startswith("/assets/topics/"):
            fn = path[len("/assets/topics/"):]
            fm = re.fullmatch(r"(T\d{2,3})\.webp", fn)
            if not fm:
                return self._send(404, {"ok": False, "error": "not found"})
            tid = fm.group(1)
            qv = parse_qs(urlparse(self.path).query).get("v", [""])[0]
            data = get_topic_fig(tid) if qv else None
            if data is None:
                fp = os.path.join(BASE_DIR, "assets", "topics", fn)
                try:
                    with open(fp, "rb") as f:
                        data = f.read()
                except OSError:
                    return self._send(404, {"ok": False, "error": "not found"})
            return self._send(200, data, fig_mime(data) or "application/octet-stream", cache="public, max-age=31536000, immutable")
        if path == "/api/auth/status":
            with LOCK:
                status, payload = handle_auth_status()
            return self._send(status, payload)
        if path == "/api/state":
            with LOCK:
                auth = self._auth()
                if not auth:
                    return self._send(401, {"ok": False, "error": "请先登录"})
                role, sub = auth
                if role == "admin":
                    a = DB["auth"]["admins"].get(sub) or {}
                    return self._send(200, {"rev": DB["rev"], "state": DB["state"], "role": "admin", "user": {"username": sub, "name": a.get("name") or sub}})
                st = student_state(DB["state"], sub)
                if st is None:
                    return self._send(401, {"ok": False, "error": "该学生账号已不在名单中，请联系导师"})
                me = st["students"][0]
                return self._send(200, {"rev": DB["rev"], "state": st, "role": "student", "user": {"id": me["id"], "name": me["name"], "cls": me.get("cls") or ""}})
        if path == "/api/accounts":
            with LOCK:
                auth = self._auth()
                if not auth:
                    return self._send(401, {"ok": False, "error": "请先登录"})
                if auth[0] != "admin":
                    return self._send(403, {"ok": False, "error": "只有导师账号可以查看账号列表"})
                return self._send(200, accounts_payload())
        return self._send(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        if path not in ("/api/auth/login", "/api/auth/setup", "/api/auth/logout", "/api/auth/change-password", "/api/admin", "/api/submit", "/api/accounts", "/api/topic-fig"):
            return self._send(404, {"ok": False, "error": "not found"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > MAX_BODY:
            return self._send(413, {"ok": False, "error": "请求体过大"})
        if length <= 0:
            body = {}
        else:
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception:  # noqa: BLE001
                return self._send(400, {"ok": False, "error": "JSON 解析失败"})
        with LOCK:
            try:
                status, payload = self._route_post(path, body)
            except Exception as e:  # noqa: BLE001
                log("保存失败（%s）：%s" % (path, e))
                status, payload = 500, {"ok": False, "error": "服务器保存失败，请稍后重试（数据未改动）"}
        return self._send(status, payload)

    def _route_post(self, path, body):
        if path == "/api/auth/login":
            return handle_login(body, self._client_ip())
        if path == "/api/auth/setup":
            return handle_setup(body)
        if path == "/api/auth/logout":
            return 200, {"ok": True}
        auth = self._auth()
        if path == "/api/auth/change-password":
            if not auth:
                return 401, {"ok": False, "error": "请先登录"}
            return handle_change_password(auth[0], auth[1], body)
        if path == "/api/admin":
            if not auth:
                return 401, {"ok": False, "error": "请先登录"}
            if auth[0] != "admin":
                return 403, {"ok": False, "error": "只有导师账号可以执行此操作"}
            return handle_admin(body)
        if path == "/api/submit":
            if not auth:
                return 401, {"ok": False, "error": "请先登录"}
            if auth[0] != "student":
                return 403, {"ok": False, "error": "请使用学生账号登录后提交志愿"}
            return handle_submit(body, auth[1])
        if path == "/api/topic-fig":
            if not auth:
                return 401, {"ok": False, "error": "请先登录"}
            if auth[0] != "admin":
                return 403, {"ok": False, "error": "只有导师账号可以上传题目配图"}
            return handle_topic_fig(body)
        if path == "/api/accounts":
            if not auth:
                return 401, {"ok": False, "error": "请先登录"}
            if auth[0] != "admin":
                return 403, {"ok": False, "error": "只有导师账号可以管理账号"}
            return handle_accounts_post(body, auth[1])
        return 404, {"ok": False, "error": "not found"}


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
    ensure_env_admin()
    try:
        httpd = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    except OSError as e:
        log("端口 %d 启动失败：%s" % (PORT, e))
        log("可换一个端口再启动，例如  set PORT=9000 && python server.py")
        sys.exit(1)
    httpd.daemon_threads = True
    n_admins = len(DB["auth"]["admins"])
    print("=" * 64)
    print("  毕设双选 · 轻量服务器已启动（账号密码登录版）")
    if USE_UPSTASH:
        print("  数据存储   : Upstash Redis 云端持久化（+ 本地 data.json 镜像，重启自动从云端恢复）")
    else:
        print("  数据存储   : 本地文件 %s" % DATA_FILE)
    print("  导师账号   : %s" % ("已创建 %d 个" % n_admins if n_admins else "尚未创建 —— 首次打开网页会进入「创建导师账号」页面"))
    print("  本机访问   : http://127.0.0.1:%d/" % PORT)
    for ip in lan_ips():
        print("  局域网访问 : http://%s:%d/   ← 学生手机 / 其他电脑用这个" % (ip, PORT))
    print("  使用提示   : 1) 首次使用：打开网页创建导师账号，再导入学生名单与题目；")
    print("               2) 学生账号 = 学号，初始密码 = 学号后 6 位（登录后可自行修改）；")
    print("               3) 导师可在「账号」页新增其他导师账号，在「学生」页重置学生密码；")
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