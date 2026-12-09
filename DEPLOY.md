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

## Triển khai qua Dokploy (từ 09/12/2026)
- Compose app `redteamai-compose` (Dokploy, cicd.baga.vn), nguồn GitHub `nightfury97/RedTeamAI` nhánh `main`, auto-deploy khi push.
- Secrets (BASIC_AUTH_*, API keys, ...) đặt ở tab Environment của Dokploy, **không** nằm trong repo.
- Cấu hình sống và kết quả quét nằm ngoài thư mục clone: biến `REDTEAM_DATA_DIR` (VM101: `/home/hoanghiep/redteamai-data/{config,runs}`). Sửa `scope.yaml`, `targets.yaml` ở đó, không sửa trong thư mục clone của Dokploy.
- Không đặt `container_name` cố định (gây xung đột tên khi Dokploy tạo lại, lỗi deploy 05/12).
