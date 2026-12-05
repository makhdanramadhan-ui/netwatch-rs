![Demo TUI netwatch-rs](docs/demo.gif)

> GIF di atas direkam dari sesi TUI asli saat replay `sample_scan.pcap`; rekaman terminal sumbernya ada di [`docs/demo.cast`](docs/demo.cast).

# netwatch-rs

Monitor paket jaringan real-time dan mini-IDS berbasis aturan yang berjalan di terminal. `netwatch-rs` menangkap paket dari interface langsung atau membaca file `.pcap`, membedah header Ethernet/IPv4/IPv6/TCP/UDP/ICMP dan query DNS, lalu menampilkan statistik, top talkers, dan alert anomaly di TUI `ratatui`.

Proyek ini dibuat untuk mendemonstrasikan pemahaman parsing paket Layer 2–4 dan DNS, desain pipeline capture yang tidak memblokir UI, serta deteksi anomali berbasis *sliding window* tanpa ketergantungan ML.

## Fitur

- Capture live lewat `pcap`, termasuk loopback `DLT_NULL` di Windows, dan replay offline `.pcap` (classic pcap, little/big endian, mikro/nanodetik).
- Parser aman untuk Ethernet, loopback `DLT_NULL`, Raw IP, Linux SLL, IPv4, IPv6, TCP flags, UDP, ICMP/ICMPv6, nama domain dari DNS query port 53, TLS ClientHello SNI di port TCP mana saja (termasuk yang terpecah di beberapa segmen TCP), serta header `Host` HTTP/1.x plaintext.
- Reassembly fragmen IPv4 dan IPv6 (dengan batas ukuran datagram, batas memori/entri global, timeout 30 detik, dan deteksi fragmen tumpang tindih).
- Statistik 60 detik: PPS, throughput, sparkline, distribusi protokol, statistik fragmen, top talkers, dan top domains (`DNS`, `SNI`, `HTTP`).
- Mini-IDS: port scan, SYN spike tanpa pasangan ACK, DNS query burst, fragmen IP tumpang tindih, serta mode baseline adaptif (`--adaptive`) berbasis EWMA per host.
- Timestamp otomatis memakai zona waktu lokal OS (zona Windows dipetakan menurut wilayah pengguna, termasuk `WIB`, `WITA`, dan `WIT`), dengan opsi `--utc` atau `--tz <IANA>`.
- TUI interaktif: filter protokol, pause, tab alert, dan ekspor JSON/CSV (ISO 8601 dengan offset zona waktu + field epoch).
- Pipeline capture → bounded channel → reassembly + parser/stats/detector → state → TUI.

## Mulai cepat

### Replay offline (tanpa sudo/root)

```bash
cargo run --release -- --pcap tests/fixtures/sample_scan.pcap
cargo run --release -- --pcap tests/fixtures/sample_scan.pcap --export session.json
```

File fixture berisi 25 paket sintetis: port scan 20 port dari `10.0.0.99`, tiga DNS query, dan dua paket TCP balasan. Jalankan perintah di atas di terminal interaktif untuk melihat TUI. Jika stdout bukan TTY (misalnya di CI), aplikasi otomatis mencetak ringkasan teks dan keluar setelah replay selesai.

### Capture live

```bash
cargo run --release -- --interface eth0
```

`--interface` opsional; tanpa flag aplikasi memilih interface non-loopback pertama. Di Linux, izin raw capture biasanya memerlukan `sudo` atau capability `cap_net_raw,cap_net_admin`. Di Windows, install [Npcap](https://npcap.com/) terlebih dahulu.

## Opsi CLI

| Opsi | Fungsi |
| --- | --- |
| `-i, --interface NAME` | Interface live yang dipakai. |
| `--pcap FILE` | Replay file pcap offline; tidak memerlukan hak raw capture. |
| `-e, --export FILE` | Ekspor laporan saat keluar. `.csv` menulis alert; ekstensi lain menulis JSON lengkap. |
| `--utc` | Paksa tampilan dan ekspor timestamp memakai UTC. |
| `--tz IANA` | Override zona waktu lokal dengan nama IANA (mis. `Asia/Jakarta`). |
| `--config FILE` | File konfigurasi TOML untuk threshold detektor (lihat `netwatch.example.toml`). |
| `--adaptive` | Aktifkan baseline adaptif EWMA per host (alert saat melebihi `baseline + k*sigma` dan ambang statis). |
| `--port-scan-ports N`, `--port-scan-window SECS` | Ambang dan window deteksi port scan. |
| `--syn-spike-count N`, `--syn-spike-window SECS` | Ambang dan window deteksi SYN spike. |
| `--dns-burst-count N`, `--dns-burst-window SECS` | Ambang dan window deteksi DNS burst. |
| `--cooldown SECS` | Cooldown antar alert untuk aturan dan IP yang sama. |
| `--adaptive-k K`, `--adaptive-warmup-samples N`, `--adaptive-alpha ALPHA` | Parameter baseline adaptif (`mean + k*sigma`, jumlah sampel pemanasan, faktor EWMA). |

## Kontrol keyboard

| Tombol | Aksi |
| --- | --- |
| `q` / `Esc` | Keluar dan hentikan capture. |
| `p` / `Spasi` | Pause/resume tampilan; mesin capture tetap berjalan. |
| `f` | Ganti filter: ALL → TCP → UDP → DNS → ICMP. |
| `a` | Tampilkan tab Security Alerts. |
| `e` | Ketik nama file ekspor (JSON atau CSV), lalu Enter. |

## Aturan deteksi

| Aturan | Ambang bawaan | Window | Severity |
| --- | --- | --- | --- |
| Port Scan | lebih dari 15 port tujuan unik per IP sumber | 5 detik | WARN |
| SYN Spike | lebih dari 50 SYN tanpa pasangan ACK | 1 detik | CRIT |
| DNS Burst | lebih dari 50 query DNS per host | 10 detik | WARN |
| Fragment Overlap | fragmen IPv4/IPv6 tumpang tindih (pola teardrop) | per datagram | WARN |

Pasangan ACK dicari dari arah sebaliknya pada 4-tuple yang sama. Alert diberi cooldown 10 detik per aturan dan per IP agar satu insiden tidak membanjiri panel. Semua ambang dapat diatur lewat flag CLI atau file TOML (`--config`), dengan prioritas `flag > file > default`. Pada mode `--adaptive`, sistem mempelajari rata-rata dan varians EWMA per host selama fase pemanasan; alertnya diberi awalan `[ADAPTIVE]` dan memuat nilai observed serta baseline.

## Arsitektur

```text
[interface / .pcap]
        |
        v
capture thread --bounded mpsc (4096)--> parser + stats + detector
        |                                      |
        |                                      v
        +------------------------------> Arc<AppState> (RwLock)
                                               |
                                               v
                                    TUI ratatui/crossterm (10 FPS)
```

Capture memakai `try_send`: jika antrean penuh, paket dihitung sebagai drop, bukan memblokir loop penangkapan. UI hanya membaca snapshot state, sehingga render tidak pernah menahan parser.

## Performance benchmark

Pengukuran parser sintetis: `cargo test --release --test detector_tests parser_throughput -- --ignored --nocapture` memproses 100.000 frame Ethernet/IPv4/UDP.

```text
parser throughput: 22,878,060 packets/s (100,000 synthetic frames, release build, Windows x86_64, 2026-12-05)
```

Angka ini hanya mengukur parser, bukan kapasitas capture live dari interface.

## Known limitations

- Hanya membaca header dan metadata plaintext (DNS query, TLS ClientHello SNI, HTTP/1.x `Host`); tidak melakukan dekripsi TLS.
- QUIC SNI (UDP/443 terenkripsi) belum diparsing.
- Deteksi berbasis rule, threshold, dan baseline statistik EWMA, bukan model ML.
- Live capture pada Windows memerlukan driver Npcap; mode `--pcap` tetap bekerja tanpa driver.

## Build dan test

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

GitHub Actions menjalankan tiga perintah tersebut plus smoke test replay fixture. Dependensi utama: `pcap`, `etherparse`, `ratatui`, `crossterm`, `clap`, `serde`, dan `serde_json`.

## Simulasi lokal

```bash
python scripts/simulate_attack.py --mode all
python scripts/simulate_attack.py --mode scan --ports 20
python scripts/simulate_attack.py --mode dns --count 60
```

Skrip hanya mengirim trafik ke `127.0.0.1` atau `::1` dan menolak host lain.

## Lisensi

MIT. Lihat `LICENSE`.
