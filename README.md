# telegram-verify-bot (Cloudflare Worker)

防垃圾广告双向私聊验证机器人，基于 Cloudflare Workers + KV (`lan`)。

## 安全与防广告特性
- 按钮 `callback_data` 不泄露答案，答案仅保存在服务端 KV 并校验
- 6 选 1 最多 2 次机会，超限自动写入 `isblocked-<uid>` 永久拉黑
- 默认时区 `Asia/Shanghai`（与题目 UTC+8 一致）
- 未验证前发送转发消息/图文媒体/外链，或任意阶段命中广告黑词/转发广告，自动拉黑并向管理员推送一行简报（支持 `/unblock <UID>`）

## Cloudflare Workers Git 自动构建
1. 将本仓库推至 GitHub 私有库（例如 `vsyy/telegram-verify-bot`）；
2. 在 Cloudflare `Workers 和 Pages → telegram-verify-bot → 设置 → 构建 → Git 存储库` 点击 **GitHub** 绑定本仓库；
3. 保留 Cloudflare 面板中原有的环境变量（`BOT_TOKEN`、`BOT_SECRET`、`ADMIN_UID`）与 KV 绑定（`lan`），之后每次 `git push` 自动构建部署。
