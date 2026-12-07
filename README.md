# wbterm — WinBox M2, MAC-WinBox & RoMON CLI Terminal, HTTP REST API & Rust Library

Tool lintas-platform (Linux x86_64/ARM64/ARM32/ARMv6/ARMv7 & Windows x86_64) untuk mengakses terminal MikroTik RouterOS lewat protokol **WinBox M2** (`8291`/custom port), **MAC-WinBox** (UDP `20561`), **MNDP Neighbor Discovery** (UDP `5678`), serta **RoMON Agent** tanpa perlu SSH langsung ke IP router.

## Binary (`dist/`)
- `wbterm-linux-x86_64` — Linux x86_64
- `wbterm-linux-arm64` — Linux ARM64 / aarch64 (static musl)
- `wbterm-linux-arm32` — Linux ARM32 / armhf universal (kompatibel ARMv6 & ARMv7, static musl)
- `wbterm-linux-armv6` — Linux ARMv6 / armhf (static musl)
- `wbterm-linux-armv7` — Linux ARMv7 / armhf (static musl)
- `wbterm-windows-x86_64.exe` — Windows x86_64

---

## 1. Mode CLI Interaktif (IP atau MAC Address)
```bash
# Linux (via IP)
./dist/wbterm-linux-x86_64 admin@192.168.88.1:8291

# Linux (via MAC Address / MAC-WinBox UDP 20561)
./dist/wbterm-linux-x86_64 admin@AA:BB:CC:DD:EE:FF

# Pilih interface lokal tertentu jika komputer punya banyak NIC
./dist/wbterm-linux-x86_64 admin@AA:BB:CC:DD:EE:FF --bind 192.168.88.10

# Windows (PowerShell / CMD)
.\dist\wbterm-windows-x86_64.exe admin@192.168.88.1:8291
.\dist\wbterm-windows-x86_64.exe admin@AA:BB:CC:DD:EE:FF
```
Jika dijalankan tanpa argumen (double-click / interaktif), Anda bisa ketik `scan` pada prompt host untuk memindai neighbor lalu memilih nomor perangkat yang ingin diakses via MAC.
Keluar dari sesi: ketik `/quit`, tekan `Ctrl+D`, atau `Enter` lalu `~.`.

## 1b. Scan Neighbor MikroTik (MNDP UDP 5678)
```bash
# Tampilkan tabel neighbor (MAC, IP, Identity, Version, Board, Interface)
./dist/wbterm-linux-x86_64 --neighbors

# Format JSON (durasi scan 5 detik)
./dist/wbterm-linux-x86_64 --neighbors --scan-secs 5 --json

# Scan lewat interface lokal tertentu
./dist/wbterm-linux-x86_64 --neighbors --bind 192.168.88.10
```
Catatan: MAC-WinBox & MNDP bekerja dalam satu segmen Layer-2 yang sama dan memerlukan MAC WinBox aktif di RouterOS (`/tool mac-server mac-winbox`).

## 1c. Akses via RoMON Agent (`--romon-agent` & `--romon-discover`)
Terhubung ke router di balik jaringan RoMON melalui RoMON Agent (agent bisa berupa IP maupun MAC address):
```bash
# Scan daftar RoMON peers melalui RoMON Agent
./dist/wbterm-linux-x86_64 --romon-agent admin@192.168.88.1 --romon-discover

# Terminal interaktif ke router tujuan lewat RoMON Agent
./dist/wbterm-linux-x86_64 --romon-agent admin@192.168.88.1 admin@AA:BB:CC:DD:EE:FF

# One-shot command lewat RoMON Agent (password agent & router tujuan bisa dibedakan)
./dist/wbterm-linux-x86_64 \
  --romon-agent admin@192.168.88.1 \
  --romon-agent-password PASS_AGENT \
  admin@AA:BB:CC:DD:EE:FF \
  -p PASS_TARGET \
  -c "/system identity print" --json
```
Catatan: Mode RoMON menjalankan `/tool romon ssh` melalui sesi WinBox M2 pada RoMON Agent, sehingga service SSH perlu aktif di router tujuan (`/ip service enable ssh`).

## 2. Mode One-Shot CLI (`--cmd` & `--json`)
Cocok dipanggil dari bash, PHP `exec()`, Python `subprocess`, atau Node.js `child_process`:
```bash
# Via IP
./dist/wbterm-linux-x86_64 admin@192.168.88.1:8291 -p password -c "/radius monitor 0 once" --json

# Via MAC Address (MAC-WinBox)
./dist/wbterm-linux-x86_64 admin@AA:BB:CC:DD:EE:FF -p password -c "/system identity print" --json
```

## 3. Mode HTTP REST API (`--serve`)
Jalankan sebagai service API lokal/jaringan agar bisa dipanggil oleh aplikasi apa saja (PHP, Python, Node.js, Go, Flutter, dll.):
```bash
./dist/wbterm-linux-x86_64 --serve 127.0.0.1:8788 --api-token RAHASIA123
```

### Endpoint
- `GET /health` — cek status service
- `GET /api/neighbors?secs=3` — scan perangkat MikroTik neighbor (MNDP UDP 5678)
- `POST /api/romon/discover` — scan daftar RoMON peers melalui RoMON Agent
- `POST /api/exec` — eksekusi 1 perintah (`command`) atau banyak perintah sekaligus (`commands`); field `host` mendukung IP, hostname, **MAC address**, maupun **RoMON ID** (dengan menambahkan field `romon_agent`)

Contoh `curl` (scan neighbor MNDP):
```bash
curl -s "http://127.0.0.1:8788/api/neighbors?secs=3" \
  -H "Authorization: Bearer RAHASIA123"
```

Contoh `curl` (eksekusi via MAC Address / MAC-WinBox):
```bash
curl -s -X POST http://127.0.0.1:8788/api/exec \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer RAHASIA123" \
  -d '{
    "host": "AA:BB:CC:DD:EE:FF",
    "user": "admin",
    "password": "password",
    "command": "/system identity print"
  }'
```

Contoh `curl` (1 perintah via IP):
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
// Eksekusi via IP atau MAC Address (MAC-WinBox terdeteksi otomatis)
let res = wbterm::exec_command(
    "192.168.88.1", 8291, "admin", "password",
    "/system resource print", 10, 500
)?;
println!("{}", res.output.unwrap_or_default());

// Scan neighbor MikroTik via MNDP (UDP 5678)
let neighbors = wbterm::discover_neighbors(3, None)?;
for n in neighbors {
    println!("{} ({:?}) - {:?}", n.mac, n.ipv4, n.identity);
}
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
