import base64, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from aes import AES, cbc_encrypt, cbc_decrypt
from bridge import Bridge, WeComCrypto

TOKEN, CORP = "testtoken", "ww1234567890abcdef"
AES_KEY = base64.b64encode(bytes(range(32))).decode().rstrip("=")  # 43 chars like real key

class FakeGemini:
    def ask(self, history, prompt):
        return f"echo:{prompt} (hist={len(history)})"
class FakeSender:
    def __init__(self): self.sent = []
    def send_text(self, user, text): self.sent.append((user, text))

def signed(crypto, enc, ts="1700000000", nonce="abc"):
    return {"msg_signature": [WeComCrypto.signature(TOKEN, ts, nonce, enc)],
            "timestamp": [ts], "nonce": [nonce]}

class TestAES(unittest.TestCase):
    def test_nist_aes256(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        ct = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
        self.assertEqual(AES(key).encrypt_block(pt), ct)
        self.assertEqual(AES(key).decrypt_block(ct), pt)
    def test_cbc_roundtrip(self):
        key, iv, data = bytes(range(32)), bytes(range(16)), b"x" * 64
        self.assertEqual(cbc_decrypt(key, iv, cbc_encrypt(key, iv, data)), data)

class TestCrypto(unittest.TestCase):
    def setUp(self): self.c = WeComCrypto(TOKEN, AES_KEY, CORP)
    def test_roundtrip(self):
        self.assertEqual(self.c.decrypt(self.c.encrypt("<xml>你好</xml>")), "<xml>你好</xml>")
    def test_bad_corp_rejected(self):
        other = WeComCrypto(TOKEN, AES_KEY, "wwOTHER")
        with self.assertRaises(ValueError):
            self.c.decrypt(other.encrypt("hi"))

class TestBridge(unittest.TestCase):
    def setUp(self):
        self.c = WeComCrypto(TOKEN, AES_KEY, CORP)
        self.sender = FakeSender()
        self.b = Bridge(self.c, FakeGemini(), self.sender)
    def test_get_verify(self):
        enc = self.c.encrypt("echo-plain-123")
        q = signed(self.c, enc); q["echostr"] = [enc]
        self.assertEqual(self.b.handle_get(q), (200, "echo-plain-123"))
        q["msg_signature"] = ["0" * 40]
        self.assertEqual(self.b.handle_get(q)[0], 403)
    def _post(self, content="你好", msg_id="1", user="zhangsan"):
        xml = (f"<xml><ToUserName>{CORP}</ToUserName><FromUserName>{user}</FromUserName>"
               f"<CreateTime>1700000000</CreateTime><MsgType>text</MsgType>"
               f"<Content>{content}</Content><MsgId>{msg_id}</MsgId>"
               f"<AgentID>1000002</AgentID></xml>")
        enc = self.c.encrypt(xml)
        body = f"<xml><Encrypt><![CDATA[{enc}]]></Encrypt></xml>".encode()
        return self.b.handle_post(signed(self.c, enc), body, spawn=False)
    def test_post_async_reply_and_dedupe(self):
        self.assertEqual(self._post(), (200, ""))
        self.assertEqual(self.sender.sent, [("zhangsan", "echo:你好 (hist=0)")])
        self._post()  # WeCom retry, same MsgId
        self.assertEqual(len(self.sender.sent), 1)
        self._post("第二句", msg_id="2")
        self.assertIn("hist=2", self.sender.sent[-1][1])
    def test_bad_signature_no_reply(self):
        xml = "<xml><MsgType>text</MsgType></xml>"
        enc = self.c.encrypt(xml)
        q = signed(self.c, enc); q["msg_signature"] = ["f" * 40]
        code, _ = self.b.handle_post(q, f"<xml><Encrypt>{enc}</Encrypt></xml>".encode(), spawn=False)
        self.assertEqual(code, 403); self.assertEqual(self.sender.sent, [])
    def test_allowlist(self):
        self.b = Bridge(self.c, FakeGemini(), self.sender, allow_users=["boss"])
        self._post(user="stranger")
        self.assertEqual(self.sender.sent, [])

if __name__ == "__main__":
    unittest.main()
