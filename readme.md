# ECC-Pay: Secure E-Payroll & Salary Claim System

> **Laporan Sementara & Dokumentasi Final Project — Mata Kuliah Kriptografi**  
> **Topik:** Penerapan *Elliptic Curve Cryptography* (ECC) pada Sistem Penerbitan, Verifikasi, dan Klaim Gaji Karyawan  
> **Arsitektur:** Single-File Python Desktop GUI (`ecc_pay_app.py`) dengan *In-Memory SQLite* & *RAM Keystore*

---

## 1. Latar Belakang

Proses distribusi slip gaji dan pengambilan gaji (*payroll*) merupakan transaksi finansial internal yang sangat sensitif. Sistem *e-payroll* konvensional masih rentan terhadap berbagai ancaman keamanan, antara lain:
1. **Kebocoran Kredensial & *Replay Attack*:** Login berbasis password statis rentan terhadap *phishing*, *credential stuffing*, maupun penyadapan sesi.
2. **Manipulasi Data Gaji (*Database Tampering*):** Administrator database atau penyerang yang memperoleh akses ke basis data dapat mengubah nominal gaji atau nomor rekening tujuan.
3. **Kebocoran Kerahasiaan Slip Gaji:** Data rincian gaji, tunjangan, potongan, dan rekening yang disimpan dalam bentuk *plaintext* dapat dibaca oleh pihak tidak berwenang.
4. **Klaim Ganda & Penyangkalan (*Double-Claim & Repudiation*):** Tanpa bukti kriptografis yang sah, karyawan dapat mengklaim gaji dua kali atau menyangkal telah menerima gaji pada periode tertentu.

Untuk menyelesaikan seluruh permasalahan tersebut dalam satu sistem terpadu, **ECC-Pay** menerapkan tiga skema utama **Elliptic Curve Cryptography (ECC)** di atas kurva standar **NIST P-256 (`secp256r1`)**, dilengkapi modul aritmetika kurva eliptik *from scratch* dan visualisasi interaktif.

---

## 2. Skema ECC yang Digunakan

Seluruh operasi kriptografi menggunakan kurva **NIST P-256 (`secp256r1`)** di atas medan hingga prima $\mathbb{F}_p$ dengan persamaan Weierstrass pendek:

$$E(\mathbb{F}_p): y^2 \equiv x^3 + ax + b \pmod p$$

dengan $p = 2^{256} - 2^{224} + 2^{192} + 2^{96} - 1$ (keamanan setara 128-bit simetris / RSA-3072). Setiap pengguna menerapkan prinsip ***Key Separation*** (dua pasang kunci terpisah: satu untuk tanda tangan digital, satu untuk enkripsi).

| Tahap Proses Gaji | Skema ECC | Implementasi | Jaminan Keamanan |
| :--- | :--- | :--- | :--- |
| **Autentikasi Login (HR & Karyawan)** | **ECDSA-SHA256** (*Challenge-Response*) | `cryptography` (P-256) | Login tanpa password & anti-*replay attack* |
| **Enkripsi Nominal Gaji** | **ECC ElGamal** + *Koblitz Encoding* | *From scratch* (P-256) | *Confidentiality* langsung di atas titik kurva |
| **Enkripsi Slip Gaji JSON Lengkap** | **Ephemeral ECDH** + HKDF-SHA256 + AES-256-GCM | `cryptography` (P-256) | *Confidentiality*, *Authenticated Encryption*, *Forward Secrecy* |
| **Otorisasi Slip oleh HR** | **ECDSA-SHA256** (*Digital Signature*) | `cryptography` (P-256) | *Integrity*, *Authenticity*, *Non-Repudiation* |
| **Klaim Gaji & Struk Terima** | **ECDSA-SHA256** (*Signed Receipt*) | `cryptography` (P-256) | Anti-klaim ganda & *Non-Repudiation* |
| **Visualizer Aritmetika Kurva** | *Point Add, Point Double, Double-and-Add* | *From scratch* ($E(\mathbb{F}_{97})$ & P-256) | Pembuktian transparansi matematika ECC |

### Ringkasan Alur Matematika Inti
1. **Aritmetika Titik (*From Scratch*):**
   * *Point Addition* ($P + Q$): $\lambda = (y_2 - y_1)(x_2 - x_1)^{-1} \bmod p$
   * *Point Doubling* ($2P$): $\lambda = (3x_1^2 + a)(2y_1)^{-1} \bmod p$
   * Koordinat hasil: $x_3 = (\lambda^2 - x_1 - x_2) \bmod p$, $y_3 = (\lambda(x_1 - x_3) - y_1) \bmod p$
   * *Scalar Multiplication* ($kP$): algoritma biner *Double-and-Add* dengan kompleksitas $O(\log_2 k)$.
2. **ECC ElGamal + Koblitz Encoding (Nominal Gaji $m$):**
   * *Encoding*: $m \mapsto P_m = (x, y) \in E(\mathbb{F}_p)$ dengan $x = m \cdot K + j$ ($K = 256$).
   * *Enkripsi*: pilih $k \in [1, n-1]$, hitung $C_1 = kG$ dan $C_2 = P_m + kQ_{\text{emp}}$.
   * *Dekripsi*: hitung $S = d_{\text{emp}}C_1$, pulihkan $P_m = C_2 + (-S)$, lalu $m = \lfloor x_{P_m} / K \rfloor$.
3. **Ephemeral ECDH + AES-256-GCM (Slip JSON):**
   * HR membangkitkan kunci *ephemeral* baru per slip $(k_{\text{eph}}, R = k_{\text{eph}}G)$, menghitung $Z = k_{\text{eph}}Q_{\text{emp}}$, menurunkan $K_{\text{AES}} = \text{HKDF-SHA256}(x_Z)$, dan mengenkripsi JSON slip dengan *Associated Data* (`employee_id|period`).

---

## 3. Desain Sistem & Arsitektur

Aplikasi dirancang dalam **1 file Python tunggal (`ecc_pay_app.py`)** agar ringkas, portabel, dan *zero-setup*:
* **Antarmuka Desktop GUI Beranimasi (`Tkinter`):**
  * **Pop-Up Animasi Proses Kriptografi (`CryptoProcessPopup`):** Memvisualisasikan perpindahan paket data antar-node dan progres *step-by-step* saat Registrasi, Login ECDSA, Penerbitan Gaji, Dekripsi Slip, dan Klaim Gaji.
  * **Visualizer Kurva Eliptik:** Plot 99 titik $E(\mathbb{F}_{97}): y^2 \equiv x^3 + 2x + 3 \pmod{97}$ dengan animasi $P+Q$, $2P$, dan $k \cdot G$, ditambah validasi silang NIST P-256 *from-scratch* vs `cryptography`.
  * **Live Encrypted SQLite Inspector:** Menampilkan isi tabel `payrolls`, `users`, dan `claim_receipts` secara langsung untuk membuktikan data tersimpan dalam bentuk *ciphertext*.
* **RAM Keystore (`RamKeyStore`):** Seluruh *private key* hanya disimpan di memori (RAM) selama sesi berlangsung tanpa meninggalkan file `.pem` di disk.
* **In-Memory SQLite (`:memory:`):** Menggunakan SQLite penuh dengan relasi *foreign key* dan *unique constraint* (`UNIQUE(employee_id, period)` pada tabel `payrolls` serta `UNIQUE(payroll_id)` pada tabel `claim_receipts`).

---

## 4. Analisis Keamanan & Hasil Simulasi Serangan

Sistem diuji menggunakan modul **Simulasi 5 Skenario Serangan Otomatis** pada sandbox terisolasi:

| No | Skenario Serangan | Vektor Serangan | Mekanisme Pertahanan ECC | Status |
| :-: | :--- | :--- | :--- | :-: |
| 1 | **Database Tampering** | Mengubah koordinat `elgamal_c2_x` (+1) langsung via SQL `UPDATE` | Verifikasi tanda tangan digital **ECDSA-SHA256 HR** | **TERBLOKIR** |
| 2 | **HR Signature Forgery** | Menandatangani slip menggunakan *private key* P-256 palsu | Verifikasi menggunakan *Public Key* ECDSA HR terdaftar | **TERBLOKIR** |
| 3 | **Unauthorized Decryption** | Karyawan `budi` mencoba mendekripsi slip milik `andi` | **Ephemeral ECDH + AES-GCM** (`InvalidTag`) & **ECC ElGamal** (output acak) | **TERBLOKIR** |
| 4 | **Login Replay Attack** | Mengirim ulang *signature challenge* login yang sudah pernah sah | *Single-use Nonce* (`used = 1` & batas TTL) di `auth_challenges` | **TERBLOKIR** |
| 5 | **Double-Claim Attack** | Mengklaim ulang slip pada periode yang sudah berstatus `CLAIMED` | *Status guard*, *UNIQUE constraint* DB, & *ECDSA Signed Receipt* | **TERBLOKIR** |

---

## 5. Hasil Pengujian & Benchmark Performa

Pengujian perbandingan **ECC NIST P-256 (256-bit)** vs **RSA-3072 (3072-bit)** pada tingkat keamanan setara **128-bit** menunjukkan efisiensi signifikan ECC:

| Metrik Pengujian | ECC NIST P-256 | RSA-3072 | Keunggulan ECC |
| :--- | :---: | :---: | :---: |
| **Ukuran Kunci (128-bit equiv.)** | 256 bit | 3072 bit | **12,0x lebih ringkas** |
| **Ukuran Public Key (DER)** | 91 Byte | 422 Byte | **4,6x lebih kecil** |
| **Ukuran Signature** | ~71 Byte | 384 Byte | **5,4x lebih kecil** |
| **Key Generation** | ~0,07 ms | ~402,16 ms | **>5.000x lebih cepat** |
| **Digital Signature (Sign)** | ~0,08 ms | ~5,43 ms | **~68x lebih cepat** |

*(Catatan: Angka latensi dapat sedikit bervariasi sesuai spesifikasi CPU; gunakan menu **Benchmark ECC vs RSA** di dalam aplikasi untuk merekam angka terbaru pada perangkat pengujian).*

---

## 6. Cara Instalasi & Menjalankan

### Prasyarat
* Python 3.9+ (Tkinter dan SQLite sudah termasuk bawaan Python).
* Library `cryptography`, `customtkinter`.

### Langkah Menjalankan
```bash
# Buat .venv
python -m venv .venv

# Masuk .venv
.\.venv\Scripts\Activate.ps1

# Install dependency
pip install cryptography
pip install customtkinter

# Run
python ecc_pay_app.py
```

### Akun Demo Bawaan (Auto-Seeded di RAM)
Saat aplikasi pertama kali dibuka, data demo langsung tersedia otomatis:
* **HR:** `hr_admin` (Rina Kusuma)
* **Karyawan:** `andi` (Andi Pratama) & `budi` (Budi Santoso)
* **Slip Gaji Siap Uji:** Periode `2026-12` untuk `andi` dan `budi` (berstatus `ISSUED`).

---

## 7. Alur Singkat Demo Aplikasi (Untuk Video ≤ 5 Menit)

1. **Dashboard & SQLite Inspector (0:00 – 0:45):** Tunjukkan statistik RAM Keystore dan tabel `payrolls` yang berisi *ciphertext* ElGamal, AES-GCM, dan *signature* HR.
2. **Portal HR (0:45 – 1:30):** Login sebagai `hr_admin` tanpa password (pop-up animasi ECDSA) dan terbitkan 1 slip gaji baru.
3. **Portal Karyawan & Audit (1:30 – 2:45):** Login sebagai `andi`, verifikasi & dekripsi slip (ElGamal + ECDH/AES-GCM), lakukan klaim gaji, lalu cek bukti *non-repudiation* di menu **Audit Struk Klaim**.
4. **Demo Matematika ECC (2:45 – 3:30):** Putar animasi *Point Addition*, *Point Doubling*, *Scalar Multiplication* $k \cdot G$ di $E(\mathbb{F}_{97})$, dan jalankan validasi silang NIST P-256.
5. **Simulasi 5 Serangan & Benchmark (3:30 – 4:45):** Jalankan animasi 5 serangan (5/5 terblokir) dan grafik batang perbandingan ECC P-256 vs RSA-3072.