# wbterm — WinBox M2 CLI Terminal, HTTP REST API & Rust Library

Tool lintas-platform (Linux x86_64/ARM64/ARM32/ARMv6/ARMv7 & Windows x86_64) untuk mengakses terminal MikroTik RouterOS lewat protokol **WinBox M2** (`8291`/custom port) tanpa SSH.

## Binary (`dist/`)
- `wbterm-linux-x86_64` — Linux x86_64
- `wbterm-linux-arm64` — Linux ARM64 / aarch64 (static musl)
- `wbterm-linux-arm32` — Linux ARM32 / armhf universal (kompatibel ARMv6 & ARMv7, static musl)
- `wbterm-linux-armv6` — Linux ARMv6 / armhf (static musl)
- `wbterm-linux-armv7` — Linux ARMv7 / armhf (static musl)
- `wbterm-windows-x86_64.exe` — Windows x86_64

---

## 1. Mode CLI Interaktif
```bash
# Linux
./dist/wbterm-linux-x86_64 admin@192.168.88.1:8291

# Windows (PowerShell / CMD)
.\dist\wbterm-windows-x86_64.exe admin@192.168.88.1:8291
```
Keluar dari sesi: ketik `/quit`, tekan `Ctrl+D`, atau `Enter` lalu `~.`.

## 2. Mode One-Shot CLI (`--cmd` & `--json`)
Cocok dipanggil dari bash, PHP `exec()`, Python `subprocess`, atau Node.js `child_process`:
```bash
./dist/wbterm-linux-x86_64 admin@192.168.88.1:8291 -p password -c "/radius monitor 0 once" --json
```

## 3. Mode HTTP REST API (`--serve`)
Jalankan sebagai service API lokal/jaringan agar bisa dipanggil oleh aplikasi apa saja (PHP, Python, Node.js, Go, Flutter, dll.):
```bash
./dist/wbterm-linux-x86_64 --serve 127.0.0.1:8788 --api-token RAHASIA123
```

### Endpoint
- `GET /health` — cek status service
- `POST /api/exec` — eksekusi 1 perintah (`command`) atau banyak perintah sekaligus (`commands`)

Contoh `curl` (1 perintah):
```bash
curl -s -X POST http://127.0.0.1:8788/api/exec \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer RAHASIA123" \
  -d '{
    "host": "192.168.88.1",
    "port": 8291,
    "user": "admin",
    "password": "password",
    "command": "/radius monitor 0 once"
  }'
```

Contoh `curl` (multi-perintah dalam 1 koneksi):
```bash
curl -s -X POST http://127.0.0.1:8788/api/exec \
  -H "Content-Type: application/json" \
  -H "X-API-Key: RAHASIA123" \
  -d '{
    "host": "192.168.88.1",
    "port": 8291,
    "user": "admin",
    "password": "password",
    "commands": ["/system identity print", "/radius monitor 0 once"]
  }'
```

## 4. Pemakaian sebagai Rust Library Crate
Tambahkan di `Cargo.toml` proyek Rust lain:
```toml
[dependencies]
wbterm = { path = "/mnt/data/rust/winbox-terminal" }
```
Lalu panggil langsung:
```rust
let res = wbterm::exec_command(
    "192.168.88.1", 8291, "admin", "password",
    "/system resource print", 10, 500
)?;
println!("{}", res.output.unwrap_or_default());
```

## Build Ulang Semua Target
```bash
./build-all.sh
```

---

## Disclaimer & Lisensi
- Proyek ini adalah **client independen (unofficial)** dan tidak berafiliasi dengan, didukung oleh, atau disponsori oleh **MikroTik / Mikrotikls SIA**.
- **MikroTik**, **RouterOS**, dan **WinBox** adalah merek dagang (*trademark*) milik **Mikrotikls SIA**.
- Source code proyek ini dirilis di bawah **MIT License** (lihat [LICENSE](LICENSE)).
- Daftar lengkap lisensi library pihak ketiga yang dikompilasi ke dalam binary tersedia di [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
