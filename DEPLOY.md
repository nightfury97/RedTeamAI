# Triển khai (Docker + Cloudflare Tunnel)

## Chạy cục bộ
```bash
docker compose up -d        # đọc .env (gitignored) cho Basic auth + API keys
# UI: http://localhost:3007   (Basic auth)
```

## Public (đã deploy)
- URL: **https://redteam.baga.vn** — có **HTTP Basic auth**.
- Cổng host: `3007` → container `8666` (bind `127.0.0.1` + Tailscale `100.65.192.47`).
- Tunnel: Cloudflare Tunnel trên `cloudflared-vm` → origin `100.65.192.47:3007`.
- Thông tin đăng nhập nằm trong `.env` (`BASIC_AUTH_USER` / `BASIC_AUTH_PASS`) — **không commit**.

## Cập nhật sau khi sửa code
```bash
docker compose build && docker compose up -d
```

## Secrets (.env — gitignored)
| Biến | Dùng để |
|---|---|
| `BASIC_AUTH_USER` / `BASIC_AUTH_PASS` | Đăng nhập UI |
| `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` | AI planner/analyzer (hoặc nhập trong UI) |
| `OPENWEBUI_TOKEN` | Token API cho target chatbot ai.baga.vn |

## Lưu ý
- `/api/health` được miễn Basic auth (cho Docker healthcheck) — chỉ trả về số đếm, không nhạy cảm.
- Container ở `network_mode: bridge` (daemon đã hết dải địa chỉ network). Mục tiêu `*.baga.vn`
  là public nên quét được bình thường; mục tiêu **local trên host** cần dùng `host.docker.internal`
  thay cho `localhost` trong URL (container không phải là host).
- Gỡ route: `CF_TOKEN=... ~/.claude/skills/deploy-baga-tunnel/tunnel.sh remove redteam`.
