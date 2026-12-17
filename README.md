# Laporan Final Project Kriptografi

**Kelas:** Kriptografi A
**Nama Program:** ECC-Pay Secure E-Payroll & Salary.
**Detail Program:** Pembagian Slip Gaji dari HRD ke Karyawan yang terenkripsi   
**Algoritma Utama:** Elliptic Curve Cryptography (ECC) pada kurva NIST P-256 (`secp256r1`)

---

## 1. Anggota Kelompok 6

| Nama | NRP |
|:---:|:---:|
| Nabilah Anindya Paramesti | 5027241006 |
| Imam Mahmud Dalil Fauzan | 5027241100 |
| Naufal Ardhana | 5027241118 |

### Screenshot Program

<table>
  <tr>
    <td colspan="2" align="center"><img src="images/Picture2.png" alt="Screenshot 7"></td>
  </tr>
  <tr>
    <td align="center"><img src="images/Picture1.png" alt="Screenshot 1"></td>
    <td align="center"><img src="images/Picture2.png" alt="Screenshot 7"></td>
  </tr>
  <tr>
    <td align="center"><img src="images/Picture3.png" alt="Screenshot 3"></td>
    <td align="center"><img src="images/Picture4.png" alt="Screenshot 4"></td>
  </tr>
  <tr>
    <td align="center"><img src="images/Picture5.png" alt="Screenshot 5"></td>
    <td align="center"><img src="images/Picture6.png" alt="Screenshot 6"></td>
  </tr>
</table>

---

## 2. Latar Belakang

Pengelolaan penggajian secara elektronik (*e-payroll*) melibatkan data yang bersifat sensitif, seperti identitas karyawan, rincian gaji, tunjangan, potongan, dan nomor rekening. Apabila data tersebut tidak dilindungi dengan baik, proses penerbitan dan penerimaan gaji dapat menghadapi sejumlah risiko keamanan.

Permasalahan yang menjadi dasar pengembangan ECC-Pay meliputi:

1. **Kebocoran kredensial dan *replay attack*.** Autentikasi yang hanya mengandalkan kata sandi berisiko disalahgunakan melalui pencurian kredensial atau pengiriman ulang data autentikasi yang pernah digunakan.
2. **Manipulasi data penggajian.** Pihak yang memperoleh akses ke basis data berpotensi mengubah nominal gaji, rincian penghasilan, atau informasi rekening penerima.
3. **Kebocoran informasi slip gaji.** Penyimpanan rincian penggajian dalam bentuk teks biasa (*plaintext*) dapat membuka informasi pribadi dan finansial kepada pihak yang tidak berwenang.
4. **Klaim gaji ganda dan penyangkalan transaksi.** Tanpa mekanisme pencatatan serta bukti kriptografis, sistem sulit memastikan bahwa klaim hanya dilakukan oleh karyawan yang berhak dan sulit membuktikan bahwa suatu klaim telah dilakukan.

Berdasarkan permasalahan tersebut, dikembangkan **ECC-Pay**, yaitu prototipe sistem penerbitan, verifikasi, dan klaim gaji yang menerapkan beberapa skema kriptografi berbasis ECC pada kurva NIST P-256. Sistem ini menggunakan ECDSA untuk autentikasi dan tanda tangan digital, ECC ElGamal untuk melindungi nominal gaji, serta ECDH yang dipadukan dengan HKDF-SHA256 dan AES-256-GCM untuk mengenkripsi keseluruhan data slip gaji.

Tujuan pengembangan ECC-Pay adalah membangun prototipe yang dapat menjaga kerahasiaan data penggajian, memverifikasi keaslian slip, membatasi klaim hanya kepada karyawan yang berhak, mencegah penggunaan ulang proses autentikasi, serta menyediakan bukti klaim yang dapat diverifikasi secara kriptografis.

---

## 3. Desain Sistem

### 3.1. Arsitektur Sistem

ECC-Pay dibangun sebagai aplikasi desktop dalam satu berkas Python, yaitu `ecc_pay_app.py`. Sistem terdiri atas beberapa komponen utama berikut.

| Komponen | Fungsi |
|---|---|
| **Desktop GUI** | Menyediakan halaman dashboard, registrasi pengguna, portal HR, portal karyawan, audit struk klaim, visualisasi matematika ECC, simulasi serangan, dan benchmark. Antarmuka dibuat menggunakan Tkinter dan CustomTkinter. |
| **Payroll Service** | Menangani proses registrasi, autentikasi, penerbitan slip gaji, verifikasi, dekripsi, klaim, dan audit. |
| **RAM Keystore** | Menyimpan *private key* pengguna selama aplikasi berjalan. Setiap pengguna memiliki pasangan kunci ECDSA dan pasangan kunci enkripsi yang terpisah (*key separation*). |
| **In-Memory SQLite** | Menyimpan data pengguna, *challenge* autentikasi, data slip gaji terenkripsi, dan struk klaim selama sesi aplikasi berlangsung. |
| **Modul Kriptografi ECC** | Menjalankan ECDSA, ECC ElGamal, ECDH, HKDF-SHA256, AES-256-GCM, serta operasi matematika kurva eliptik. |

Basis data menggunakan empat tabel utama, yaitu `users`, `auth_challenges`, `payrolls`, dan `claim_receipts`. Relasi antartabel dilindungi dengan *foreign key*. Sistem juga menerapkan batasan unik pada kombinasi karyawan dan periode gaji (`UNIQUE(employee_id, period)`) serta pada identitas slip dalam tabel struk klaim (`UNIQUE(payroll_id)`).

### 3.2. Skema Kriptografi

Seluruh skema ECC utama menggunakan kurva **NIST P-256 (`secp256r1`)**. Sistem menerapkan pemisahan pasangan kunci agar kunci untuk tanda tangan digital tidak digunakan untuk fungsi enkripsi.

| Proses | Algoritma | Penerapan dalam Sistem |
|---|---|---|
| Autentikasi HR dan karyawan | ECDSA-SHA256 | Pengguna membuktikan kepemilikan kunci melalui mekanisme *challenge-response* berbasis *nonce*. |
| Enkripsi nominal gaji | ECC ElGamal dan Koblitz Encoding | Nominal gaji dikodekan menjadi titik pada kurva, kemudian dienkripsi menggunakan kunci publik karyawan. |
| Enkripsi slip gaji lengkap | Ephemeral ECDH, HKDF-SHA256, AES-256-GCM | Kunci bersama diturunkan menggunakan HKDF-SHA256, kemudian digunakan untuk mengenkripsi data slip berformat JSON. |
| Verifikasi penerbitan slip | ECDSA-SHA256 | HR menandatangani data payroll terenkripsi agar perubahan data dapat terdeteksi dan sumber penerbitnya dapat diverifikasi. |
| Bukti klaim gaji | ECDSA-SHA256 | Karyawan menandatangani data struk klaim sebagai bukti kriptografis atas proses klaim. |
| Visualisasi matematika ECC | Point Addition, Point Doubling, Scalar Multiplication | Operasi kurva eliptik diperlihatkan melalui implementasi matematika mandiri, termasuk kurva kecil \(E(\mathbb{F}_{97})\). |

### 3.3. Alur Kerja Sistem

Proses sistem dimulai dari registrasi pengguna. Ketika pengguna didaftarkan sebagai HR atau karyawan, aplikasi membangkitkan dua pasangan kunci P-256, yaitu pasangan kunci ECDSA dan pasangan kunci enkripsi. *Private key* disimpan di RAM Keystore, sedangkan *public key* disimpan pada basis data SQLite.

Setelah registrasi, proses penggajian berjalan melalui tahapan berikut.

1. **Autentikasi HR.** Sistem membuat *nonce* acak sebagai *challenge*. HR menandatangani *challenge* menggunakan ECDSA-SHA256. Sistem memverifikasi tanda tangan, masa berlaku *nonce*, dan status penggunaannya. *Nonce* yang telah digunakan tidak dapat dipakai kembali.
2. **Penerbitan slip gaji.** HR memasukkan gaji pokok, tunjangan, potongan, periode, dan rekening karyawan. Sistem menghitung gaji bersih dengan rumus gaji pokok ditambah tunjangan dikurangi potongan.
3. **Enkripsi data penggajian.** Nominal gaji dienkripsi menggunakan ECC ElGamal. Rincian slip gaji dalam format JSON dienkripsi menggunakan Ephemeral ECDH, HKDF-SHA256, dan AES-256-GCM.
4. **Penandatanganan oleh HR.** Data payroll yang telah dienkripsi disusun dalam format kanonis, kemudian ditandatangani menggunakan kunci privat ECDSA milik HR.
5. **Penyimpanan data.** Sistem menyimpan ciphertext, informasi kunci publik ephemeral, *nonce* enkripsi, tanda tangan HR, dan status slip ke basis data SQLite.
6. **Verifikasi dan dekripsi oleh karyawan.** Karyawan melakukan autentikasi, memilih slip miliknya, lalu sistem memverifikasi tanda tangan HR. Setelah tanda tangan valid, sistem mendekripsi nominal dengan ElGamal dan rincian slip dengan AES-256-GCM. Nominal hasil dekripsi dibandingkan dengan nilai `net_salary` pada data JSON.
7. **Klaim dan audit.** Jika slip valid, karyawan dapat melakukan klaim. Sistem memeriksa kepemilikan slip dan statusnya, membuat struk yang ditandatangani dengan ECDSA milik karyawan, kemudian mengubah status slip menjadi `CLAIMED`. Struk dapat diperiksa kembali melalui fitur audit.

### 3.4. Diagram Alur Sistem

```mermaid
flowchart TD
    Start(["Mulai"]) --> A["Registrasi User (HR / Karyawan)"]
    A --> B["Generate 2 Pasangan Kunci P-256\n(ECDSA & Enkripsi)"]
    B --> C[("Simpan Private Key\ndi RAM Keystore")]
    B --> D[("Simpan Public Key & Profil\ndi SQLite")]

    C --> E["HR Meminta Login\n(Sistem Buat Nonce)"]
    D --> E
    E --> F["HR Tanda Tangani Challenge\ndengan ECDSA-SHA256"]
    F --> G{"Signature Valid &\nNonce Belum Dipakai?"}
    G -- "Tidak" --> X1(["Login Ditolak"])
    G -- "Ya" --> H["HR Input Data Gaji &\nHitung Gaji Bersih"]

    H --> I["Enkripsi Nominal\n(ECC ElGamal + Koblitz)"]
    H --> J["Enkripsi Slip JSON\n(ECDH + HKDF + AES-256-GCM)"]
    I --> K["HR Tanda Tangani Paket Payroll\ndengan ECDSA-SHA256"]
    J --> K
    K --> L[("Simpan Ciphertext & Signature\nStatus: ISSUED")]

    L --> M["Karyawan Login ECDSA &\nPilih Slip Gaji"]
    M --> N{"Tanda Tangan HR\nValid?"}
    N -- "Tidak" --> X2(["Dekripsi Ditolak\n(Data Dimanipulasi)"])
    N -- "Ya" --> O["Dekripsi Nominal (ElGamal) &\nDekripsi Slip (AES-256-GCM)"]
    O --> P{"Nominal ElGamal ==\nnet_salary JSON?"}
    P -- "Tidak" --> X3(["Proses Ditolak\n(Data Tidak Konsisten)"])
    P -- "Ya" --> Q{"Status Masih ISSUED &\nMilik Karyawan?"}
    Q -- "Tidak" --> X4(["Klaim Ditolak\n(Anti-Double-Claim)"])
    Q -- "Ya" --> R["Buat Struk & Tanda Tangani\ndengan ECDSA Karyawan"]
    R --> S[("Simpan Struk & Ubah Status\nMenjadi CLAIMED")]
    S --> T["Audit Verifikasi Tanda Tangan\nHR & Karyawan"]
    T --> End(["Selesai"])
```

---

## 4. Analisis Keamanan

Analisis keamanan dilakukan dengan melihat mekanisme perlindungan yang diterapkan pada setiap tahapan sistem serta hasil simulasi serangan yang tersedia di dalam aplikasi.

### 4.1. Mekanisme Perlindungan

| Aspek Keamanan | Mekanisme yang Digunakan | Analisis |
|---|---|---|
| **Kerahasiaan data** | ECC ElGamal serta Ephemeral ECDH, HKDF-SHA256, dan AES-256-GCM | Nominal gaji dan rincian slip tidak disimpan sebagai data terbuka. AES-GCM juga memverifikasi keaslian ciphertext melalui *authentication tag*. |
| **Integritas data** | Tanda tangan digital ECDSA-SHA256 dan AES-GCM | Perubahan terhadap data payroll menyebabkan verifikasi tanda tangan HR gagal. Perubahan ciphertext slip juga dapat terdeteksi ketika proses dekripsi AES-GCM dilakukan. |
| **Autentikasi** | ECDSA *challenge-response* | Pengguna harus menghasilkan tanda tangan yang sesuai dengan *nonce* yang diterbitkan sistem. |
| **Pencegahan replay attack** | *Single-use nonce* dan batas waktu 120 detik | *Nonce* yang telah digunakan ditandai pada basis data sehingga pengiriman ulang *challenge* yang sama ditolak. |
| **Pembatasan hak akses** | Pemeriksaan role dan kepemilikan slip | Penerbitan gaji dibatasi untuk pengguna dengan role HR, sedangkan klaim dibatasi untuk karyawan yang memiliki slip tersebut. |
| **Pencegahan klaim ganda** | Pemeriksaan status, *unique constraint*, dan struk bertanda tangan | Slip yang telah berstatus `CLAIMED` tidak dapat diklaim kembali. Basis data juga membatasi satu struk untuk satu payroll. |
| **Bukti transaksi** | ECDSA *signed receipt* dan fitur audit | Tanda tangan karyawan pada struk dapat diverifikasi kembali bersama tanda tangan HR pada data payroll. |

### 4.2. Hasil Analisis terhadap Potensi Serangan

1. **Database tampering.** Sistem menguji perubahan koordinat ciphertext ElGamal secara langsung melalui perintah SQL. Perubahan tersebut membuat tanda tangan ECDSA HR tidak valid sehingga proses dekripsi ditolak.
2. **HR signature forgery.** Sistem menguji penggunaan kunci privat palsu untuk menandatangani data payroll. Verifikasi dengan *public key* HR yang terdaftar menolak tanda tangan tersebut.
3. **Unauthorized decryption.** Karyawan lain mencoba mendekripsi slip yang bukan miliknya. Proses AES-GCM gagal melalui kesalahan `InvalidTag`, sedangkan hasil dekripsi ElGamal tidak sama dengan nominal gaji yang sebenarnya.
4. **Login replay attack.** Sistem menerima autentikasi pertama dengan *nonce* yang valid, tetapi menolak penggunaan kembali *nonce* yang sama.
5. **Double-claim attack.** Klaim pertama menghasilkan struk dan mengubah status slip menjadi `CLAIMED`. Klaim berikutnya ditolak oleh pemeriksaan status.

### 4.3. Batasan Keamanan Sistem

Meskipun mekanisme kriptografi telah diterapkan, ECC-Pay masih merupakan prototipe akademik dan belum dapat dianggap sebagai sistem penggajian siap produksi. Beberapa batasan yang perlu diperhatikan adalah:

- **Pengelolaan kunci masih berada dalam satu proses aplikasi.** Pada implementasi saat ini, aplikasi mengambil *private key* dari RAM Keystore untuk menandatangani *challenge*. Dengan demikian, mekanisme tersebut mendemonstrasikan proses ECDSA, tetapi belum membuktikan autentikasi pengguna melalui perangkat atau layanan penandatangan eksternal yang terpisah.
- **Penyimpanan kunci di RAM memiliki risiko tersendiri.** Penyimpanan ini menghindari terbentuknya berkas *private key* di disk, tetapi tidak melindungi kunci dari kompromi proses aplikasi, akses memori, atau perangkat yang telah dikuasai penyerang.
- **Basis data bersifat sementara.** SQLite menggunakan mode `:memory:`, sehingga data pengguna, payroll, dan struk klaim akan hilang ketika aplikasi ditutup atau sesi basis data direset. Karena itu, sistem belum menyediakan arsip audit permanen.
- **Sebagian operasi ECC dibuat sendiri menggunakan Python.** Implementasi ECC ElGamal dan aritmetika titik ditujukan untuk demonstrasi akademik. Kode tersebut belum melalui audit keamanan dan tidak dapat diasumsikan memiliki karakteristik *constant-time* seperti implementasi kriptografi produksi yang telah diaudit.
- **Jaminan *forward secrecy* perlu dibatasi.** Penggunaan kunci ECDH ephemeral untuk setiap slip mengurangi penggunaan ulang kunci sementara. Namun, karena kunci privat penerima bersifat jangka panjang, implementasi ini belum memberikan jaminan *forward secrecy* penuh dalam pengertian kriptografi yang ketat.
- **Pengujian belum mencakup seluruh ancaman.** Lima simulasi serangan hanya menguji skenario yang telah diprogram. Pengujian tersebut belum menggantikan *penetration testing*, pengujian serangan terhadap memori, analisis *side-channel*, pengujian jaringan, maupun pengujian beban dan konkurensi.
- **Klaim bukan transfer dana melalui bank.** Fungsi klaim pada prototipe ini mencatat status klaim dan menghasilkan struk digital. Sistem belum terintegrasi dengan layanan perbankan untuk mengeksekusi transfer uang secara nyata.

Dengan demikian, mekanisme ECC-Pay menunjukkan penerapan prinsip kerahasiaan, integritas, autentikasi, dan pencatatan bukti klaim pada tingkat prototipe. Penggunaan pada lingkungan produksi masih memerlukan penguatan pengelolaan kunci, penyimpanan permanen, kontrol akses, dan pengujian keamanan yang lebih luas.

---

## 5. Hasil Pengujian

### 5.1. Pengujian Fungsional

Pengujian terhadap modul inti dilakukan untuk memastikan rangkaian proses penggajian dapat berjalan sesuai rancangan.

| No. | Skenario Pengujian | Hasil yang Diperoleh | Status |
|:---:|---|---|:---:|
| 1 | Registrasi HR dan karyawan | Sistem berhasil membuat akun dan membangkitkan pasangan kunci ECDSA serta kunci enkripsi P-256. | **Berhasil** |
| 2 | Penerbitan slip gaji | Data uji gaji pokok Rp10.000.000, tunjangan Rp2.500.000, dan potongan Rp500.000 menghasilkan gaji bersih Rp12.000.000. | **Berhasil** |
| 3 | Verifikasi tanda tangan HR | Tanda tangan digital HR dinyatakan valid sebelum data slip diproses lebih lanjut. | **Berhasil** |
| 4 | Dekripsi nominal dan slip | Hasil dekripsi ElGamal dan nilai `net_salary` pada slip JSON sama-sama menunjukkan Rp12.000.000. | **Berhasil** |
| 5 | Klaim gaji | Sistem berhasil membuat struk klaim dan mengubah status payroll menjadi `CLAIMED`. | **Berhasil** |
| 6 | Audit struk klaim | Tanda tangan HR dan tanda tangan karyawan pada struk berhasil diverifikasi. | **Berhasil** |
| 7 | Visualisasi matematika ECC | Kurva \(E(\mathbb{F}_{97})\) menghasilkan 99 titik affine dan perkalian skalar P-256 sesuai dengan hasil pembanding dari pustaka `cryptography`. | **Berhasil** |

### 5.2. Pengujian Simulasi Serangan

Pengujian keamanan menjalankan lima skenario serangan pada basis data dan RAM Keystore yang terisolasi.

| No. | Skenario Serangan | Mekanisme Pertahanan | Hasil |
|:---:|---|---|:---:|
| 1 | Database Tampering | Verifikasi tanda tangan ECDSA-SHA256 HR | **Terblokir** |
| 2 | HR Signature Forgery | Verifikasi tanda tangan dengan *public key* HR terdaftar | **Terblokir** |
| 3 | Unauthorized Decryption | Ephemeral ECDH, AES-256-GCM, dan ECC ElGamal | **Terblokir** |
| 4 | Login Replay Attack | *Single-use nonce* dan pemeriksaan masa berlaku | **Terblokir** |
| 5 | Double-Claim Attack | Pemeriksaan status `CLAIMED` dan *unique constraint* | **Terblokir** |

**Ringkasan:** kelima skenario serangan yang diprogram berhasil diblokir (5 dari 5 skenario). Hasil ini menunjukkan bahwa mekanisme pertahanan bekerja terhadap skenario uji yang telah ditentukan, bukan bukti bahwa sistem kebal terhadap seluruh jenis serangan.

### 5.3. Pengujian Performa ECC dan RSA

Benchmark membandingkan ECC NIST P-256 dengan RSA-3072. Kedua ukuran kunci tersebut lazim digunakan sebagai pasangan pembanding dengan tingkat keamanan teoretis yang kurang lebih setara, yaitu sekitar 128-bit.

| Metrik | ECC NIST P-256 | RSA-3072 |
|---|---:|---:|
| Ukuran kunci | 256 bit | 3.072 bit |
| Ukuran *public key* DER | 91 byte | 422 byte |
| Ukuran tanda tangan | 71 byte | 384 byte |
| Rata-rata *key generation* | 0,019 ms | 290,404 ms |
| Rata-rata proses *signing* | 0,062 ms | 1,107 ms |
| Rata-rata proses *verification* | 0,105 ms | 0,062 ms |

Pengukuran tambahan pada proses enkripsi ECC-Pay menghasilkan rata-rata berikut:

| Proses | Rata-rata Waktu |
|---|---:|
| Ephemeral ECDH + AES-256-GCM (enkripsi) | 0,153 ms |
| Ephemeral ECDH + AES-256-GCM (dekripsi) | 0,127 ms |
| ECC ElGamal + Koblitz Encoding (enkripsi) | 17,822 ms |
| ECC ElGamal + Koblitz Encoding (dekripsi) | 8,812 ms |

**Keterangan pengujian benchmark:**

- Angka merupakan rata-rata dari tiga kali pemanggilan fungsi benchmark pada lingkungan eksekusi pengujian.
- Lingkungan pengukuran: Linux x86-64, Python 3.13.5, dan 5 vCPU. Identitas model CPU tidak tersedia.
- Hasil waktu dapat berubah mengikuti perangkat, versi pustaka, dan kondisi sistem. Oleh karena itu, angka tersebut merupakan hasil pengukuran pada lingkungan pengujian ini, bukan nilai performa tetap untuk semua perangkat.
- Pada pengukuran ini, ECC menghasilkan ukuran *public key* dan tanda tangan yang lebih kecil. Waktu *key generation* dan *signing* ECC juga lebih rendah, sedangkan RSA menunjukkan waktu *verification* yang lebih rendah pada pengujian tersebut.
- Implementasi ECC ElGamal dibuat dari awal menggunakan Python sehingga waktu enkripsi dan dekripsinya lebih tinggi dibandingkan operasi ECDH dan AES-GCM yang memanfaatkan pustaka kriptografi.

### 5.4. Kesimpulan Hasil Pengujian

Berdasarkan pengujian modul inti, ECC-Pay berhasil menjalankan proses registrasi, penerbitan slip, verifikasi tanda tangan HR, dekripsi data gaji, klaim, dan audit struk. Lima skenario serangan yang disimulasikan juga berhasil diblokir. Hasil benchmark memperlihatkan keunggulan ECC dalam ukuran kunci dan tanda tangan serta pada waktu *key generation* dan *signing* di lingkungan pengujian, meskipun RSA lebih cepat pada proses verifikasi dalam pengukuran tersebut.

Hasil ini mendukung kelayakan ECC-Pay sebagai prototipe pembelajaran penerapan kriptografi pada sistem penggajian. Namun, pengujian antarmuka grafis secara menyeluruh dan pengujian keamanan tingkat produksi masih diperlukan sebelum sistem dapat diterapkan pada lingkungan operasional sebenarnya.

*Catatan ruang lingkup: hasil pengujian fungsional dan simulasi serangan di atas berasal dari eksekusi modul inti aplikasi. Pengujian GUI dan animasi secara end-to-end tidak dilakukan pada lingkungan penyusunan laporan ini karena dependensi `customtkinter` tidak tersedia.*
