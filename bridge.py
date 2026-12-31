#!/usr/bin/env python3
"""WeCom (企业微信) self-built app <-> Gemini bridge. Zero dependencies.

Flow that actually works end-to-end:
  GET  /wechat/webhook  verify msg_signature, decrypt echostr, return it
  POST /wechat/webhook  verify signature, decrypt XML, dedupe MsgId,
                        return 200 immediately (WeCom ~5s deadline),
                        then in a thread: ask Gemini -> actively send the
                        reply via WeCom message/send API (access_token).

Config via environment (see .env.example / README). Secrets never logged.
"""
import base64, hashlib, hmac, json, os, struct, threading, time, urllib.request, urllib.error
import xml.etree.ElementTree as ET
from collections import OrderedDict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote

from aes import cbc_encrypt, cbc_decrypt

# ---------- WeCom message crypto (WXBizMsgCrypt equivalent) ----------
class WeComCrypto:
    def __init__(self, token, encoding_aes_key, corp_id):
        self.token, self.corp_id = token, corp_id
        key = encoding_aes_key.strip()
        self.key = base64.b64decode(key + "=" * (-len(key) % 4))
        if len(self.key) != 32:
            raise ValueError("EncodingAESKey must decode to 32 bytes")
        self.iv = self.key[:16]

    @staticmethod
    def signature(token, timestamp, nonce, encrypt):
        return hashlib.sha1("".join(sorted([token, timestamp, nonce, encrypt])).encode()).hexdigest()

    def verify(self, sig, timestamp, nonce, encrypt):
        return hmac.compare_digest(self.signature(self.token, timestamp, nonce, encrypt), sig or "")

    def decrypt(self, encrypt_b64):
        raw = cbc_decrypt(self.key, self.iv, base64.b64decode(encrypt_b64))
        pad = raw[-1]
        if not 1 <= pad <= 32:
            raise ValueError("bad padding")
        raw = raw[:-pad]
        msg_len = struct.unpack(">I", raw[16:20])[0]
        msg = raw[20:20 + msg_len]
        corp = raw[20 + msg_len:].decode()
        if self.corp_id and corp != self.corp_id:
            raise ValueError("corp id mismatch")
        return msg.decode()

    def encrypt(self, plaintext):
        data = plaintext.encode()
        body = os.urandom(16) + struct.pack(">I", len(data)) + data + self.corp_id.encode()
        pad = 32 - len(body) % 32
        body += bytes([pad]) * pad
        return base64.b64encode(cbc_encrypt(self.key, self.iv, body)).decode()

    def encrypt_reply_xml(self, reply_xml, timestamp, nonce):
        enc = self.encrypt(reply_xml)
        sig = self.signature(self.token, timestamp, nonce, enc)
        return (f"<xml><Encrypt><![CDATA[{enc}]]></Encrypt>"
                f"<MsgSignature><![CDATA[{sig}]]></MsgSignature>"
                f"<TimeStamp>{timestamp}</TimeStamp><Nonce><![CDATA[{nonce}]]></Nonce></xml>")

# ---------- Gemini ----------
class Gemini:
    def __init__(self, api_key, model="gemini-3.5-flash-lite", proxy="", timeout=60):
        self.api_key, self.model, self.timeout = api_key, model, timeout
        handlers = []
        if proxy:
            handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        self.opener = urllib.request.build_opener(*handlers)

    def ask(self, history, prompt):
        contents = [{"role": r, "parts": [{"text": t}]} for r, t in history]
        contents.append({"role": "user", "parts": [{"text": prompt}]})
        url = (f"https://generativelanguage.googleapis.com/v1beta/models/"
               f"{quote(self.model)}:generateContent")
        req = urllib.request.Request(url, method="POST",
            data=json.dumps({"contents": contents}).encode(),
            headers={"Content-Type": "application/json", "x-goog-api-key": self.api_key})
        with self.opener.open(req, timeout=self.timeout) as resp:
            data = json.load(resp)
        parts = data["candidates"][0]["content"]["parts"]
        return "".join(p.get("text", "") for p in parts).strip() or "(空回复)"

# ---------- WeCom active send ----------
class WeComSender:
    def __init__(self, corp_id, secret, agent_id, opener=None):
        self.corp_id, self.secret, self.agent_id = corp_id, secret, int(agent_id)
        self.opener = opener or urllib.request.build_opener()
        self._token, self._exp, self._lock = "", 0, threading.Lock()

    def _get_json(self, url):
        with self.opener.open(url, timeout=15) as r:
            return json.load(r)

    def access_token(self, force=False):
        with self._lock:
            if force or time.time() > self._exp - 300:
                d = self._get_json("https://qyapi.weixin.qq.com/cgi-bin/gettoken"
                    f"?corpid={quote(self.corp_id)}&corpsecret={quote(self.secret)}")
                if d.get("errcode"):
                    raise RuntimeError(f"gettoken err {d.get('errcode')}")
                self._token, self._exp = d["access_token"], time.time() + d.get("expires_in", 7200)
            return self._token

    def send_text(self, user_id, text):
        for chunk in _chunks(text, 1800):
            for attempt in (0, 1):
                url = ("https://qyapi.weixin.qq.com/cgi-bin/message/send"
                       f"?access_token={quote(self.access_token(force=attempt == 1))}")
                body = {"touser": user_id, "msgtype": "text", "agentid": self.agent_id,
                        "text": {"content": chunk}, "safe": 0}
                req = urllib.request.Request(url, method="POST", data=json.dumps(body).encode(),
                                             headers={"Content-Type": "application/json"})
                with self.opener.open(req, timeout=15) as r:
                    d = json.load(r)
                if not d.get("errcode"):
                    break
                if d.get("errcode") in (40014, 42001) and attempt == 0:
                    continue
                raise RuntimeError(f"send err {d.get('errcode')}")

def _chunks(text, limit):
    out, cur = [], ""
    for line in text.splitlines(True):
        while len(line.encode()) > limit:
            if cur:
                out.append(cur); cur = ""
            cut = line.encode()[:limit].decode(errors="ignore")
            out.append(cut); line = line[len(cut):]
        if len((cur + line).encode()) > limit:
            out.append(cur); cur = line
        else:
            cur += line
    if cur:
        out.append(cur)
    return out or [""]

# ---------- Bridge core (transport-independent, unit-testable) ----------
class Bridge:
    def __init__(self, crypto, gemini, sender=None, allow_users=(), history_turns=6):
        self.crypto, self.gemini, self.sender = crypto, gemini, sender
        self.allow = set(allow_users)
        self.history, self.history_turns = {}, history_turns
        self.seen, self.lock = OrderedDict(), threading.Lock()

    def handle_get(self, q):
        enc = q.get("echostr", [""])[0]
        if not self.crypto.verify(q.get("msg_signature", [""])[0],
                                   q.get("timestamp", [""])[0], q.get("nonce", [""])[0], enc):
            return 403, "bad signature"
        return 200, self.crypto.decrypt(enc)

    def handle_post(self, q, body, spawn=True):
        """Returns (status, response_text). Async: ack first, reply later."""
        try:
            enc = ET.fromstring(body).findtext("Encrypt") or ""
        except ET.ParseError:
            return 400, "bad xml"
        if not self.crypto.verify(q.get("msg_signature", [""])[0],
                                   q.get("timestamp", [""])[0], q.get("nonce", [""])[0], enc):
            return 403, "bad signature"
        try:
            msg = ET.fromstring(self.crypto.decrypt(enc))
        except Exception:
            return 400, "decrypt failed"
        if msg.findtext("MsgType") != "text":
            return 200, ""
        user, content = msg.findtext("FromUserName") or "", (msg.findtext("Content") or "").strip()
        msg_id = msg.findtext("MsgId") or f"{user}:{msg.findtext('CreateTime')}:{content}"
        with self.lock:
            if msg_id in self.seen:
                return 200, ""          # WeCom retry: already handled
            self.seen[msg_id] = 1
            while len(self.seen) > 2000:
                self.seen.popitem(last=False)
        if self.allow and user not in self.allow:
            return 200, ""
        if not content:
            return 200, ""
        if content in ("/clear", "清空", "重置"):
            self.history.pop(user, None)
            self._send(user, "已清空上下文。")
            return 200, ""
        if spawn:
            threading.Thread(target=self._work, args=(user, content), daemon=True).start()
            return 200, ""
        self._work(user, content)
        return 200, ""

    def _send(self, user, text):
        if self.sender:
            self.sender.send_text(user, text)

    def _work(self, user, content):
        try:
            hist = list(self.history.get(user, ()))
            reply = self.gemini.ask(hist, content)
            dq = self.history.setdefault(user, deque(maxlen=self.history_turns * 2))
            dq.append(("user", content)); dq.append(("model", reply))
        except Exception as e:  # never leak keys/stack to chat
            reply = f"出错了（{type(e).__name__}），稍后再试。"
        try:
            self._send(user, reply)
        except Exception:
            pass

# ---------- HTTP ----------
def make_handler(bridge):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass
        def _reply(self, code, text):
            b = text.encode()
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers(); self.wfile.write(b)
        def do_GET(self):
            u = urlparse(self.path)
            if u.path == "/health":
                return self._reply(200, "ok")
            if u.path != "/wechat/webhook":
                return self._reply(404, "not found")
            code, text = bridge.handle_get(parse_qs(u.query))
            self._reply(code, text)
        def do_POST(self):
            u = urlparse(self.path)
            if u.path != "/wechat/webhook":
                return self._reply(404, "not found")
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            code, text = bridge.handle_post(parse_qs(u.query), body)
            self._reply(code, text)
    return H

def from_env(env=os.environ):
    need = ["WECOM_TOKEN", "WECOM_ENCODING_AES_KEY", "WECOM_CORP_ID", "GEMINI_API_KEY"]
    missing = [k for k in need if not env.get(k)]
    if missing:
        raise SystemExit("缺少环境变量: " + ", ".join(missing) + "（见 README）")
    crypto = WeComCrypto(env["WECOM_TOKEN"], env["WECOM_ENCODING_AES_KEY"], env["WECOM_CORP_ID"])
    gemini = Gemini(env["GEMINI_API_KEY"], env.get("GEMINI_MODEL", "gemini-3.5-flash-lite"),
                    env.get("PROXY_URL", ""))
    sender = None
    if env.get("WECOM_SECRET") and env.get("WECOM_AGENT_ID"):
        sender = WeComSender(env["WECOM_CORP_ID"], env["WECOM_SECRET"], env["WECOM_AGENT_ID"])
    else:
        print("警告: 未配 WECOM_SECRET/WECOM_AGENT_ID，异步主动回复不可用")
    allow = [u.strip() for u in env.get("ALLOW_USERS", "").split(",") if u.strip()]
    return Bridge(crypto, gemini, sender, allow)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    print(f"listening on 127.0.0.1:{port}  webhook=/wechat/webhook health=/health")
    ThreadingHTTPServer(("0.0.0.0", port), make_handler(from_env())).serve_forever()
