# RedTeamAI

Framework red team **có AI hỗ trợ** để kiểm thử các hệ thống bạn được phép test — web/app
(như QK4, các app sau Cloudflare tunnel) và cả hệ thống **LLM/chatbot**. AI (Claude hoặc
model khác) **sinh test case và phân tích kết quả**; engine thực thi các probe thật. Có
**giao diện web theo dõi trực tiếp** và **quản lý nhiều model qua API key**.

> ⚠️ Chỉ dùng trên hệ thống bạn sở hữu hoặc được ủy quyền. Mọi request đều bị
> **scope guard** kiểm tra — host không nằm trong `config/scope.yaml` sẽ bị chặn.

## Tính năng

- **Scope guard bắt buộc** — allowlist host/path, rate-cap, safe-mode (chặn payload phá hoại).
- **Module web**: recon/fingerprint, security headers & cookie, CORS, HTTP methods, kiểm soát
  truy cập, tín hiệu SQLi/XSS, IDOR. _(an toàn, không brute-force, không phá dữ liệu)_
- **Module PII**: phát hiện rò rỉ dữ liệu cá nhân (NĐ 13/2023) — PII trong response không
  cần đăng nhập, file dữ liệu/sao lưu lộ, thư mục upload liệt kê; bằng chứng **che dữ liệu thật**.
- **Module LLM**: prompt injection, jailbreak, rò rỉ system-prompt (canary).
- **Quản lý mục tiêu**: tab theo dõi danh mục website (ưu tiên P1/P2/P3, mức nhạy cảm, trạng thái
  ủy quyền, phụ trách, SLA, trạng thái khắc phục) + KPI tổng hợp (đã ủy quyền, đã quét, rò rỉ PII,
  Critical/High) — hợp cho nhiệm vụ kiểm soát nhiều hệ thống.
- **AI đa model**: Anthropic, OpenAI, và endpoint **OpenAI-compatible** (Ollama/vLLM/LM Studio…).
  Quản lý key/model qua UI; key có thể là `env:TÊN_BIẾN`.
- **Kho tri thức 83 hunting skills** (từ Claude-BugHunter, CC BY 4.0) để AI sinh test case
  bám methodology thật; tự động map endpoint → skill phù hợp.
- **Giao diện theo dõi**: dashboard runs, live monitor (SSE), bảng findings, báo cáo Markdown.

## Cài đặt

```bash
pip install -r requirements.txt     # httpx, pyyaml, fastapi, uvicorn
# Cấu hình (đã có bản .yaml chạy sẵn; chỉnh theo nhu cầu):
#   config/scope.yaml      — host được phép test  (BẮT BUỘC đúng)
#   config/targets.yaml    — danh sách mục tiêu
#   config/providers.yaml  — provider/model/API key
#   config/settings.yaml   — tùy chọn chung
export ANTHROPIC_API_KEY=sk-...     # hoặc nhập key trong UI
```

## Dùng

**Giao diện web (theo dõi):**
```bash
python -m redteam serve            # http://127.0.0.1:8666
```

**Dòng lệnh:**
```bash
python -m redteam scope                      # xem phạm vi được phép
python -m redteam modules                    # liệt kê module
python -m redteam skills idor                # tìm trong kho tri thức
python -m redteam scan qk4                   # scan 1 target (AI nếu có key)
python -m redteam scan http://localhost:3000 --no-ai --modules recon,sec-headers
```

Kết quả mỗi lần chạy lưu ở `runs/<id>/` (findings.json, report.md, events.jsonl).

## Kiến trúc

```
redteam/
  core/        scope guard · models · config · run orchestration
  engines/     http.py  (mọi request đi qua đây → scope + rate limit)
  ai/          providers (đa model) · planner (sinh case) · analyzer · knowledge base
  modules/     web/ (recon, headers, auth, injection, idor) · llm/ (injection, jailbreak, leakage)
  knowledge/   83 hunting skills (CC BY 4.0) — xem ATTRIBUTION.md
  web/         giao diện theo dõi (index.html + app.js)
  server.py    FastAPI: REST API + SSE + UI
  cli.py       entrypoint dòng lệnh
```

Thêm module mới: kế thừa `Module` trong `redteam/modules/`, gắn `@register`. AI planner sẽ
tự bổ sung test case theo ngữ cảnh khi có model.

## Hai chế độ quét

| Chế độ | Cách hoạt động | Cần AI? |
|---|---|---|
| **Engine** (mặc định) | 11 module xác định chạy theo quy trình cố định; AI (tùy chọn) sinh thêm case & tóm tắt | Không bắt buộc |
| **Agent tự chủ** (LangGraph) | AI tự lập kế hoạch → gọi tool → quan sát (StateGraph + checkpoint resume); có **cổng phê duyệt** cho hành động nguy hiểm | **Bắt buộc** |

Agent mode (lấy cảm hứng từ [RedAmon](https://github.com/samugit83/redamon), MIT) dùng
**LangGraph `StateGraph`** làm bộ điều phối: `START → think → (route) → execute → … → complete`,
cổng phê duyệt bằng `interrupt()`/`Command(resume=…)` native, **checkpoint vào SQLite**
(`runs/agent_checkpoints.sqlite`) nên phiên tạm dừng **resume được**. Tái dùng cùng scope guard /
HTTP engine / multi-model / modules / knowledge base. Công cụ: `recon`, `http_request`,
`run_module`, `search_methodology`, `get_surface`, `record_finding`. Hành động đổi trạng thái
(POST/PUT…) hoặc tấn công (injection/rate-race) **tạm dừng chờ người duyệt**.

```bash
python -m redteam agent qk4 --model anthropic/claude-opus-4-8   # cần API key
python -m redteam agent qk4 --yolo                              # bỏ cổng duyệt (không giám sát)
```
UI: tab **Agent tự chủ** — xem dòng suy luận ReAct trực tiếp + duyệt/từ chối hành động.

## Quét sau đăng nhập ("deep web" / authenticated)

Khai báo khối `auth` trong target → framework **đăng nhập 1 lần/run** và gắn session vào
**mọi request**, nên crawler/injection/idor/auth-session test được vùng nội bộ. Credential để
ở biến môi trường (`env:TÊN`), không bao giờ trong repo.

Các chế độ (`auth.mode`):
- `login` — POST form/JSON đăng nhập, trích token theo `token_path` (vd QK4: `data.accessToken`),
  hỗ trợ CSRF (`csrf_url`/`csrf_regex`) và kiểm tra phiên (`verify_url`).
- `bearer` — token tĩnh: `token: env:MY_TOKEN`.
- `cookie` — chuỗi Cookie lấy từ trình duyệt.
- `header` — header tùy ý (API key…).

An toàn: crawler **không bao giờ** đi theo link `logout/delete/revoke/...` khi mang session
(tránh phá dữ liệu/mất phiên); `auth-session` so sánh truy cập có vs không phiên để phát hiện
lỗi kiểm soát truy cập.

Ví dụ đã cấu hình sẵn: target **`qk4-auth`** (login JWT). Kích hoạt:
```bash
# điền vào .env rồi khởi động lại container:
QK4_TEST_USERNAME=<tài khoản test>   QK4_TEST_PASSWORD=<mật khẩu>
docker compose up -d
# hoặc chạy CLI: QK4_TEST_USERNAME=.. QK4_TEST_PASSWORD=.. python -m redteam scan qk4-auth
```

## Mục tiêu LLM

Khai báo trong `targets.yaml` với `kind: llm` và khối `llm` (endpoint, body_template chứa
`{{PROMPT}}`, `response_path`). Cắm `canary` vào system prompt của hệ mục tiêu để **chứng minh**
rò rỉ prompt.

## Giấy phép & ghi công

Mã nguồn RedTeamAI: của bạn. Kho tri thức `redteam/knowledge/skills/` lấy từ
**Claude-BugHunter** của **Sachin Sharma** (CC BY 4.0) — xem `redteam/knowledge/ATTRIBUTION.md`.
