# GPL Mods Cloudflare Email Routing & AI Mailbox Stack

This worker implements a zero-cost, free-tier email routing, storage, AI understanding, and auto-reply backend integrated with the GPL Mods Admin Mailbox (`/admin/mailbox`).

| Component | Technology | Free Allowance |
| :--- | :--- | :--- |
| **Incoming Email** | Cloudflare Email Routing | Free unlimited routing |
| **Backend** | Cloudflare Workers | Free tier (100k req/day) |
| **AI Engine** | Cloudflare Workers AI | 10,000 Neurons/day (`@cf/meta/llama-3.1-8b-instruct`) |
| **Email Replies** | `message.reply()` (`EmailMessage`) | Supported natively |
| **Database** | Cloudflare D1 | Free tier (5M reads / 100k writes/day) |
| **Knowledge Storage** | Cloudflare R2 | Free allowance (10GB/month) |

## Deployment Steps

```bash
cd cloudflare-worker/email-worker
npx wrangler d1 create gplmods-mailbox-db
npx wrangler d1 execute gplmods-mailbox-db --file=./schema.sql
npx wrangler r2 bucket create gplmods-email-knowledge
npx wrangler secret put WEBHOOK_SECRET
npx wrangler deploy
```

Then in Cloudflare Dashboard -> **Email -> Email Routing -> Routes**, bind `support@`, `dmca@`, `verify@`, and catch-all addresses to Send to Worker **`gplmods-email-mailbox-worker`**, and set `CLOUDFLARE_EMAIL_WEBHOOK_SECRET` in the Express server `.env` to match `WEBHOOK_SECRET`.
