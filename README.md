# 📴 企业微信 × Gemini 免费算力桥

在企业微信自建应用里发消息，Gemini 免费额度回复。**零第三方依赖**（纯 Python 标准库，AES 自带实现），手机 Termux / Ubuntu / 任意小机器都能跑。

> 注意：这是**企业微信**自建应用（企业成员给应用发消息），不是个人微信。个人微信没有官方机器人接口。

## 为什么这个能跑通

很多现成脚本卡在第一步：企业微信回调是**加密 XML**，保存回调 URL 时要验签 + 解密 `echostr`。本项目完整实现了：

- ✅ `msg_signature` SHA1 验签
- ✅ EncodingAESKey AES-256-CBC 解密 / 加密（WXBizMsgCrypt 等价实现，NIST 向量测试）
- ✅ GET 验证原样返回解密后的 echostr
- ✅ POST 先回 200（避开约 5 秒被动回复超时），后台调 Gemini，再用 `message/send` 主动发回
- ✅ MsgId 去重（企业微信重试不重复回复）、access_token 缓存与失效重试、长回复自动分段
- ✅ 每用户多轮上下文（默认 6 轮），发 `清空` 重置；可选用户白名单

## 准备（企业微信后台）

1. 企业微信管理后台 → 应用管理 → 自建应用，记下 **AgentId** 和 **Secret**；「我的企业」里记下 **CorpID**。
2. 应用 → 接收消息 → 设置 API 接收：自己编一个 **Token**，点随机生成 **EncodingAESKey**，URL 先空着（下一步填）。
3. Gemini 免费 key：Google AI Studio 申请（免费档，注意别刷量）。

## 运行

```bash
cp .env.example .env   # 填好下面变量，然后 export 或用 systemd EnvironmentFile
export WECOM_TOKEN=... WECOM_ENCODING_AES_KEY=... WECOM_CORP_ID=...
export WECOM_SECRET=... WECOM_AGENT_ID=...
export GEMINI_API_KEY=...
python3 bridge.py      # 监听 8000，健康检查 GET /health
```

把 8000 端口穿透成**固定域名** HTTPS（Cloudflare Tunnel 绑定自有域名 / cpolar 固定域名等；`trycloudflare.com` 临时域名每次重启会变，只适合测试），把

```
https://你的域名/wechat/webhook
```

填回企业微信后台「接收消息」URL 并保存——保存成功即验签解密通了。然后在企业微信里给应用发一句话试试。

手机上跑：装 Termux 或 Ubuntu 环境，`python3 bridge.py` 即可；注意关电池优化保活，网络要能连 Google（连不上就设 `PROXY_URL=http://127.0.0.1:7890` 之类）。

## 配置

| 变量 | 必填 | 说明 |
|---|---|---|
| `WECOM_TOKEN` | ✅ | 后台接收消息里自设的 Token |
| `WECOM_ENCODING_AES_KEY` | ✅ | 后台生成的 43 位 EncodingAESKey |
| `WECOM_CORP_ID` | ✅ | 企业 CorpID |
| `WECOM_SECRET` / `WECOM_AGENT_ID` | ✅（异步回复） | 自建应用 Secret / AgentId |
| `GEMINI_API_KEY` | ✅ | AI Studio 免费 key |
| `GEMINI_MODEL` | | 默认 `gemini-3.5-flash-lite`（免费档可用） |
| `PROXY_URL` | | 连不上 Google 时的代理 |
| `ALLOW_USERS` | | 逗号分隔的企业微信 UserID 白名单，空=全员可用 |
| `PORT` | | 默认 8000 |

密钥只放环境变量，不要提交到仓库。免费额度共用时控制频率，别后台乱跑，防 key 被封。

## 测试

```bash
python3 -m unittest discover -s tests -v   # 8 项：AES 向量、加解密、验签、去重、白名单
```

## 作者

B站Candy涛哥320 · MIT License
