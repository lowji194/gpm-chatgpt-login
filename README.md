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

---

## Ủng hộ phát triển

<div align="center">

<a href="https://theloi.io.vn/pay/"><picture><source media="(prefers-color-scheme: dark)" srcset="https://theloi.io.vn/pay/embed/header-dark.svg?lang=vi"><img src="https://theloi.io.vn/pay/embed/header-light.svg?lang=vi" alt="Ủng hộ phát triển mã nguồn mở" width="100%"></picture></a>

<a href="https://theloi.io.vn/pay/?tier=banh-mi"><picture><source media="(prefers-color-scheme: dark)" srcset="https://theloi.io.vn/pay/embed/banh-mi-dark.svg?lang=vi"><img src="https://theloi.io.vn/pay/embed/banh-mi-light.svg?lang=vi" alt="Mời cái bánh mì – 10.000đ" width="48%"></picture></a>
<a href="https://theloi.io.vn/pay/?tier=ca-phe"><picture><source media="(prefers-color-scheme: dark)" srcset="https://theloi.io.vn/pay/embed/ca-phe-dark.svg?lang=vi"><img src="https://theloi.io.vn/pay/embed/ca-phe-light.svg?lang=vi" alt="Mời cốc cà phê – 25.000đ" width="48%"></picture></a>

<a href="https://theloi.io.vn/pay/?tier=pho"><picture><source media="(prefers-color-scheme: dark)" srcset="https://theloi.io.vn/pay/embed/pho-dark.svg?lang=vi"><img src="https://theloi.io.vn/pay/embed/pho-light.svg?lang=vi" alt="Mời bát phở – 50.000đ" width="48%"></picture></a>
<a href="https://theloi.io.vn/pay/?tier=bua-an"><picture><source media="(prefers-color-scheme: dark)" srcset="https://theloi.io.vn/pay/embed/bua-an-dark.svg?lang=vi"><img src="https://theloi.io.vn/pay/embed/bua-an-light.svg?lang=vi" alt="Mời bữa ăn ngon – 100.000đ" width="48%"></picture></a>

<a href="https://theloi.io.vn/pay/?tier=tuy-tam"><picture><source media="(prefers-color-scheme: dark)" srcset="https://theloi.io.vn/pay/embed/tuy-tam-dark.svg?lang=vi"><img src="https://theloi.io.vn/pay/embed/tuy-tam-light.svg?lang=vi" alt="Ủng hộ tùy tâm" width="48%"></picture></a>

<a href="https://theloi.io.vn/pay/"><picture><source media="(prefers-color-scheme: dark)" srcset="https://theloi.io.vn/pay/embed/footer-dark.svg?lang=vi"><img src="https://theloi.io.vn/pay/embed/footer-light.svg?lang=vi" alt="VietQR, PayPal và USDT" width="100%"></picture></a>

</div>
