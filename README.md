# KIWI 云端中继 · 一键部署到 Cloudflare Workers

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/mmmWhale/kiwi-cloudflare-worker)

> 如需在 Cloudflare 控制台手动粘贴单文件源码，也可直接查看公开 Gist：[cloudflare_worker_relay.js](https://gist.github.com/mmmWhale/95d16984528f15f3b36d9753ebea9504)。

**零命令行、零服务器费用、端到端 AES-256-GCM 加密**——30 秒拥有属于你自己的 KIWI 多端同步与 7×24 云端 AI 额度巡检中继。

## 3 步上手（全程浏览器 + 手机扫码）

1. **点击上方「Deploy to Cloudflare」按钮**
   - 登录你的免费 Cloudflare 账号（Free 计划每天 100,000 次免费请求，KIWI 每 15 分钟巡检仅约 96 次/天）。
   - Cloudflare 会自动为你创建 Workers、绑定专属 `KIWI_KV` 存储空间并开启每 15 分钟定时任务（Cron）。
2. **打开部署完成后的 Worker 网址（如 `https://kiwi-quota-relay.<你的子域>.workers.dev`）**
   - 点击网页上的 **「一键生成加密密钥与配对二维码」**（服务端仅生成并展示一次，刷新后自动锁定保护）。
3. **打开手机 KIWI 扫码（或直接点击网页「一键打开本机 KIWI 自动配对」）**
   - 一次性自动填好双向同步地址、额度拉取地址、Bearer Token 与端到端加密密钥。
   - 随后即可在 iOS `KIWI` 或 macOS `KIWI Studio` 内点一下 **「一键云端隔离 OAuth 授权」** 开启 7×24 免挂机自动巡检。

## 安全与隐私架构
- **端到端加密**：快照在设备端与 Worker 间使用 `HKDF-SHA256 + AES-256-GCM` 加密，KV 中仅保存密文。
- **只写凭据保险箱**：`/api/v1/headless-auth` 仅支持 `PUT` / `DELETE`，`GET` 永远返回 `405`，任何人都无法读出原始 OAuth 令牌。
- **纯本地二维码生成**：配对二维码由网页内嵌的纯 JS 编码器在你的浏览器本地绘制，密钥绝不经过任何第三方二维码接口。
