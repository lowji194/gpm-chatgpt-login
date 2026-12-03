# GPM ChatGPT Web Auto-Login & FlareSolverr Adapter

Adapter HTTP chuẩn `/v1` (tương thích FlareSolverr) kết hợp **GPMLogin** và **Playwright CDP** để tự động:
- Quản lý profile trình duyệt bền vững (persistent profile) theo từng tài khoản ChatGPT.
- Vượt kiểm tra Cloudflare / xác thực phiên trình duyệt và trích xuất cookie + `accessToken`.
- Đăng nhập tự động bằng Email/Password + 2FA TOTP.
- Hỗ trợ khôi phục mật khẩu qua mã OTP Hotmail (tùy chọn cấu hình `HOTMAIL_API_URL`) và tự động tạo mật khẩu mới khi gặp lỗi sai mật khẩu.
- Đồng bộ proxy riêng theo từng profile trước khi chạy.

---

## Yêu cầu hệ thống
- Python `>= 3.11`
- `playwright` (`pip install -r requirements.txt`)
- GPMLogin đang chạy và mở API (cục bộ hoặc qua tunnel/proxy)

---

## Cài đặt nhanh

```bash
git clone https://github.com/lowji194/gpm-chatgpt-login.git
cd gpm-chatgpt-login
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Chỉnh sửa `.env` cho phù hợp với môi trường của bạn (địa chỉ `GPM_API_BASE`, tùy chọn `GPM_SSH_HOST` nếu GPMLogin chạy trên máy Windows khác, và `HOTMAIL_API_URL` nếu dùng tính năng khôi phục OTP).

Khởi chạy dịch vụ:

```bash
python server.py
```

---

## Endpoints chính

- `GET /health` — Kiểm tra trạng thái adapter.
- `POST /v1` — Endpoint tương thích FlareSolverr (`cmd: "request.get"`, hỗ trợ truyền thông tin tài khoản, proxy, chế độ đồng bộ hoặc đăng nhập lại).
