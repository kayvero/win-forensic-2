# Windows Forensics 2 — TryHackMe Writeup (Penjelasan Lengkap)

> Room ini adalah bagian dari path **SOC Level 1 — Digital Forensics and Incident Response (DFIR)**.
> Link room: https://tryhackme.com/room/windowsforensics2
>
> Fokus room ini: memahami **file system** yang dipakai Windows (FAT & NTFS), lalu belajar cari **artefak forensik** — bukti digital yang nunjukin program apa yang pernah dijalankan, file apa yang pernah dibuka, dan device USB apa yang pernah dicolok ke komputer korban/tersangka.

Kalau di room **Windows Forensics 1** kita fokus ke **Registry**, di room ini kita belajar tempat-tempat lain di luar registry yang nyimpen jejak digital.

---

## Daftar Isi
1. [Konsep Dasar: Kenapa File System Penting buat Forensik](#1-konsep-dasar)
2. [Task 2 — File System FAT (FAT12/16/32, exFAT)](#2-task-2)
3. [Task 3 — File System NTFS & Master File Table](#3-task-3)
4. [Task 4 — Recovery File yang Dihapus (Autopsy)](#4-task-4)
5. [Task 5 — Evidence of Execution (Bukti Program Dijalankan)](#5-task-5)
6. [Task 6 — File/Folder Knowledge (Bukti File Dibuka)](#6-task-6)
7. [Task 7 — Forensik USB Device](#7-task-7)
8. [Rangkuman Tools yang Dipakai](#8-rangkuman-tools)
9. [Cheat Sheet Lokasi Artefak Penting](#9-cheat-sheet)

---

## 1. Konsep Dasar

Sebelum masuk ke tools, penting paham konsep dasarnya dulu:

- **Storage device** (HDD, SSD, USB, SD card) pada dasarnya cuma kumpulan bit (0 dan 1) mentah.
- Supaya bit-bit itu bisa jadi "file" dan "folder" yang bisa kita pahami, dibutuhkan **file system** — semacam sistem aturan/organisasi yang menentukan bagaimana data disusun di disk.
- Karena setiap file system punya cara nyimpen data yang beda, **jejak forensik yang bisa digali juga beda** tergantung file system apa yang dipakai.

Dua file system utama yang dibahas di room ini:
- **FAT** (File Allocation Table) — lebih tua, lebih simpel, dipakai di USB/SD card.
- **NTFS** (New Technology File System) — dipakai Windows modern (dari Windows XP ke atas), jauh lebih canggih dan "kaya" data forensiknya.

---

## 2. Task 2 — File System FAT

### Bagaimana FAT Bekerja
FAT punya 3 komponen utama:

| Komponen | Fungsi |
|---|---|
| **Cluster** | Unit penyimpanan terkecil. Satu file = kumpulan beberapa cluster yang berisi potongan data file tersebut. |
| **Directory** | Menyimpan info identitas file: nama file, cluster awal (starting cluster), dan panjang nama file. |
| **File Allocation Table** | Semacam linked list yang mencatat status tiap cluster dan menunjuk ke cluster berikutnya dalam rantai file. |

Jadi alurnya: **Directory** kasih tahu "file A dimulai dari cluster nomor sekian", terus **FAT** yang nyambungin cluster-cluster berikutnya sampai file itu selesai dibaca semua.

### Varian FAT

Angka di belakang "FAT" (12/16/32) menunjukkan **berapa bit dipakai untuk mengalamatkan cluster**. Makin banyak bit, makin banyak cluster yang bisa dialamatkan, makin besar juga volume yang bisa didukung.

| Atribut | FAT12 | FAT16 | FAT32 |
|---|---|---|---|
| Bit pengalamatan | 12 | 16 | 28 (bukan 32, karena beberapa bit dipakai administratif) |
| Maks jumlah cluster | 4.096 | 65.536 | 268.435.456 |
| Ukuran cluster | 512B–8KB | 2KB–32KB | 4KB–32KB |
| Maks ukuran volume | 32MB | 2GB | 2TB |

**Catatan penting:** meski FAT32 secara teori bisa sampai 2TB, **Windows sendiri membatasi format FAT32 cuma sampai 32GB** (tapi kalau volume FAT32 lebih besar diformat dari OS lain, Windows tetap bisa membacanya).

FAT12 sudah sangat jarang ditemui sekarang. FAT16/32 masih ada di USB drive, SD card, kamera digital — tapi keterbatasannya adalah **ukuran file maksimal cuma 4GB per file**.

### exFAT — Solusi untuk File Besar
Karena file foto/video dari kamera modern makin besar, FAT32 (limit 4GB/file) jadi masalah. NTFS terlalu "berat" (butuh fitur security dll yang gak perlu di kamera). Makanya lahir **exFAT**:
- Cluster size: 4KB–32MB
- Maks ukuran file & volume: **128 Petabyte**
- Overhead lebih ringan dari FAT biasa
- Maks 2.796.202 file per direktori
- Sekarang jadi **default untuk SD card di atas 32GB**

### Jawaban Task 2
| No | Pertanyaan | Jawaban |
|---|---|---|
| 2.1 | Berapa bit pengalamatan di FAT32? | `28` |
| 2.2 | Maks ukuran file di FAT32? | `4 GB` |
| 2.3 | File system yang dipakai kamera digital & SD card? | `exFAT` |

---

## 3. Task 3 — File System NTFS

NTFS diperkenalkan tahun 1993 bareng Windows NT 3.1, tapi baru populer sejak Windows XP. NTFS jauh lebih canggih dari FAT karena punya fitur-fitur berikut:

### Fitur-Fitur Kunci NTFS

**1. Journaling**
NTFS mencatat log semua perubahan metadata di `$LOGFILE`. Ini membantu sistem **pulih dari crash** atau kegagalan saat defragmentasi — makanya NTFS disebut *journaling file system*.

**2. Access Control**
Beda dari FAT yang gak punya kontrol user, NTFS bisa menentukan **siapa pemilik file** dan **permission** (izin akses) tiap user terhadap file/folder tersebut.

**3. Volume Shadow Copy**
Fitur untuk melacak perubahan file dari waktu ke waktu, supaya user bisa restore versi file sebelumnya.
⚠️ **Penting buat forensik/IR**: ransomware sering **menghapus shadow copy** korban duluan supaya korban gak bisa restore data tanpa bayar tebusan. Jadi cek shadow copy = salah satu indikator insiden ransomware.

**4. Alternate Data Streams (ADS)**
Satu file NTFS bisa punya **lebih dari satu "stream" data** yang disembunyikan di balik file utama. Contoh pemakaian normal: Internet Explorer/browser lain pakai ADS **Zone Identifier** buat menandai "file ini didownload dari internet". Tapi ADS juga sering **disalahgunakan malware** untuk menyembunyikan kode jahat di dalam file yang kelihatan normal.

### Master File Table (MFT)
Kalau FAT punya "File Allocation Table", NTFS punya versi yang jauh lebih canggih: **Master File Table (MFT)**. MFT ini semacam database terstruktur yang mencatat semua objek (file & folder) yang ada di volume.

File-file penting di dalam MFT (dari sudut pandang forensik):

| File | Fungsi |
|---|---|
| `$MFT` | Record pertama di volume. Menyimpan lokasi cluster semua objek yang ada di volume — semacam "direktori induk" semua file. |
| `$LOGFILE` | Log transaksi file system, untuk menjaga integritas data kalau terjadi crash. |
| `$UsnJrnl` | *Update Sequence Number Journal* — mencatat semua file yang pernah berubah dan **alasan perubahannya**. Sering disebut "change journal". |

### Tool: MFTECmd.exe (Eric Zimmerman's Tools)
Tool ini dipakai untuk parsing file-file MFT di atas.

```bash
# Parsing $MFT
MFTECmd.exe -f <path-ke-file-$MFT> --csv <path-simpan-hasil-csv>

# Parsing $Boot (info boot sector volume)
MFTECmd.exe -f <path-ke-file-$Boot> --csv <path-simpan-hasil-csv>
```

> Catatan: MFTECmd **belum mendukung parsing `$LOGFILE`** sampai saat walkthrough ini dibuat.

Hasil CSV-nya bisa dibuka pakai **EZviewer** (satu paket dengan EZtools).

### Jawaban Task 3
| No | Pertanyaan | Cara Dapat Jawaban | Jawaban |
|---|---|---|---|
| 3.1 | Ukuran file `.\Windows\Security\logs\SceSetupLog.etl` | Parse `$MFT`, cari nama file di CSV hasil | `49152` |
| 3.2 | Ukuran cluster volume triage | Parse `$Boot`, cek kolom cluster size | `4096` |

---

## 4. Task 4 — Recovery File yang Dihapus

### Konsep: Kenapa File yang Dihapus Bisa Dikembalikan?

Ini konsep paling penting di digital forensic recovery:

> Saat kamu **"menghapus"** file, sebenarnya file system **cuma menghapus entry/pointer** yang nunjuk ke lokasi file itu di tabel (FAT) atau MFT (NTFS). Data asli file tersebut **masih ada secara fisik di disk**, sampai suatu saat cluster/lokasi tersebut ditimpa (overwrite) oleh data baru.

Jadi selama belum ke-overwrite, file yang "dihapus" itu masih **bisa direcover** — dan ini juga berlaku untuk data yang ada di ruang **unallocated** (ruang yang dianggap kosong oleh file system, padahal masih ada sisa data lama).

### Disk Image
Sebelum melakukan analisis, forensik investigator biasanya bikin **disk image** — salinan bit-per-bit dari drive asli. Tujuannya:
1. **Barang bukti asli gak tersentuh/terkontaminasi** selama proses investigasi.
2. Disk image bisa dicopy & dianalisis di komputer lain **tanpa perlu hardware khusus**.

### Tool: Autopsy
Autopsy dipakai buat membuka disk image (`usb.001` di case ini) dan mencari file yang sudah dihapus.

**Alur kerja singkat di Autopsy:**
1. Buat **New Case** → isi nama case → Finish
2. Pilih tipe data source: **Disk Image or VM File**
3. Arahkan ke path file image (`usb.001`)
4. Di jendela ingest modules, klik **Deselect All** (biar prosesnya cepat, karena modul-modul itu gak dibutuhkan buat task ini)
5. Setelah loading, expand **Data Sources** → klik nama device-nya
6. File yang sudah dihapus akan ditandai dengan **ikon X**
7. Untuk recovery: klik kanan file → **Extract File(s)** → pilih lokasi simpan

### Jawaban Task 4
| No | Pertanyaan | Jawaban |
|---|---|---|
| 4.1 | Nama file xlsx lain yang dihapus | `TryHackme.xlsx` |
| 4.2 | Nama file TXT yang dihapus | `TryHackMe2.txt` |
| 4.3 | Isi file TXT tersebut (setelah direcover) | `THM-4n6–2–4` |

---

## 5. Task 5 — Evidence of Execution (Bukti Eksekusi Program)

Ini bagian intinya buat jawab pertanyaan: **"program/aplikasi apa saja yang pernah dijalankan di komputer ini, kapan, dan berapa kali?"**

### a) Windows Prefetch Files
- **Lokasi:** `C:\Windows\Prefetch`
- **Ekstensi:** `.pf`
- **Fungsi asli (bukan buat forensik):** Windows nyimpen info program yang sering dijalankan biar loading-nya lebih cepat.
- **Info forensik yang bisa digali:**
  - Kapan terakhir kali program dijalankan (last run time)
  - Berapa kali program itu dijalankan (run count)
  - File dan device handle apa saja yang dipakai program tersebut

**Tool:** `PECmd.exe` (Prefetch Parser, bagian dari Eric Zimmerman's Tools)

```bash
# Parsing satu file prefetch
PECmd.exe -f <path-ke-file-prefetch> --csv <path-simpan-csv>

# Parsing seluruh folder prefetch
PECmd.exe -d <path-ke-folder-prefetch> --csv <path-simpan-csv>
```

### b) Windows 10 Timeline
- **Lokasi:** `C:\Users\<username>\AppData\Local\ConnectedDevicesPlatform\{randomfolder}\ActivitiesCache.db`
- Ini adalah database **SQLite** yang menyimpan aplikasi & file yang baru-baru dipakai user, **termasuk berapa lama aplikasi tersebut "in focus"** (aktif di layar/digunakan).

**Tool:** `WxTCmd.exe`

```bash
WxTCmd.exe -f <path-ke-ActivitiesCache.db> --csv <path-simpan-csv>
```

### c) Windows Jump Lists
- **Lokasi:** `C:\Users\<username>\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations`
- Jump list adalah fitur yang muncul kalau kamu klik kanan icon aplikasi di taskbar — nunjukin file-file yang baru dibuka pakai aplikasi itu.
- Info yang bisa digali: aplikasi apa yang dijalankan, kapan pertama & terakhir kali dijalankan (terhadap suatu AppID).

**Tool:** `JLECmd.exe`

```bash
JLECmd.exe -f <path-ke-file-jumplist> --csv <path-simpan-csv>
# atau -d untuk seluruh folder
```

### Jawaban Task 5
| No | Pertanyaan | Tool yang Dipakai | Jawaban |
|---|---|---|---|
| 5.1 | Berapa kali `gkape.exe` dijalankan? | `PECmd.exe` | `2` |
| 5.2 | Kapan terakhir kali `gkape.exe` dijalankan? | `PECmd.exe` | `12/01/2021 13:04` |
| 5.3 | Berapa lama `Notepad.exe` in-focus (dibuka jam 10:56, 30/11/2021)? | `WxTCmd.exe` | `00:00:41` |
| 5.4 | Program apa yang dipakai buka `ChangeLog.txt`? | `JLECmd.exe` | `Notepad.exe` |

---

## 6. Task 6 — File/Folder Knowledge (Bukti File Pernah Dibuka)

Kalau task 5 fokus ke "program apa yang dijalankan", task 6 ini fokus ke **"file/folder apa yang pernah dibuka user"**.

### a) Shortcut Files (.lnk)
Setiap kali kamu buka file (baik lokal maupun remote), Windows otomatis bikin **shortcut file** untuk file itu.

- **Lokasi:**
  - `C:\Users\<username>\AppData\Roaming\Microsoft\Windows\Recent\`
  - `C:\Users\<username>\AppData\Roaming\Microsoft\Office\Recent\`
- **Info penting:**
  - **Tanggal pembuatan** shortcut = kapan file **pertama kali** dibuka
  - **Tanggal modifikasi** shortcut = kapan file **terakhir kali** diakses

**Tool:** `LECmd.exe` (Lnk Explorer)

```bash
LECmd.exe -f <path-ke-shortcut-file> --csv <path-simpan-csv>
```

### b) IE/Edge History
- **Lokasi:** `C:\Users\<username>\AppData\Local\Microsoft\Windows\WebCache\WebCacheV*.dat`
- Menariknya, history IE/Edge **bukan cuma nyatet website yang dikunjungi**, tapi juga **file lokal yang dibuka** (baik lewat browser atau tidak). File yang diakses biasanya muncul dengan prefix `file:///*`.
- Cara analisis: pakai **Autopsy** dengan pilih data source **Logical Files**, lalu di ingest modules **cuma centang "Recent Activity"**.

### c) Jump Lists (lagi)
Sama seperti di Task 5, jump list juga bisa dipakai untuk identifikasi **file terakhir yang dibuka**, bukan cuma program yang dijalankan.

### Jawaban Task 6
| No | Pertanyaan | Jawaban |
|---|---|---|
| 6.1 | Kapan folder `regripper` terakhir dibuka? | `12/1/2021 13:01` |
| 6.2 | Kapan folder tersebut pertama kali dibuka? | `12/1/2021 12:31` |

---

## 7. Task 7 — Forensik USB Device

Ini bagian buat jawab: **"USB apa yang pernah dicolok ke komputer ini, dan kapan?"**

### a) Setupapi.dev.log
- **Lokasi:** `C:\Windows\inf\setupapi.dev.log`
- Setiap kali ada device baru yang dicolok, Windows mencatat info setup device tersebut di log ini.
- Info yang tercatat: **serial number device** dan **waktu pertama/terakhir device tersebut terhubung**.

### b) Shortcut Files (lagi)
Shortcut file juga bisa jadi bukti tidak langsung tentang USB device — karena shortcut untuk file yang dibuka dari USB drive bisa menyimpan info **volume name, tipe volume, dan serial number** drive tersebut.

### Jawaban Task 7
| No | Pertanyaan | Jawaban |
|---|---|---|
| 7.1 | Artefak apa yang menunjukkan waktu koneksi pertama & terakhir removable drive? | `setupapi.dev.log` |

---

## 8. Rangkuman Tools

Semua tools di bawah ini adalah bagian dari **Eric Zimmerman's Tools (EZtools)** kecuali Autopsy:

| Tool | Fungsi | Contoh Command |
|---|---|---|
| `MFTECmd.exe` | Parsing `$MFT` dan `$Boot` (NTFS) | `MFTECmd.exe -f $MFT --csv output/` |
| `PECmd.exe` | Parsing Prefetch files (`.pf`) | `PECmd.exe -d C:\Windows\Prefetch --csv output/` |
| `WxTCmd.exe` | Parsing Windows 10 Timeline (`ActivitiesCache.db`) | `WxTCmd.exe -f ActivitiesCache.db --csv output/` |
| `JLECmd.exe` | Parsing Jump Lists | `JLECmd.exe -d AutomaticDestinations --csv output/` |
| `LECmd.exe` | Parsing Shortcut files (`.lnk`) | `LECmd.exe -f file.lnk --csv output/` |
| `EZviewer` | Viewer buat baca hasil CSV dari semua tools di atas | — |
| `Autopsy` | GUI forensic suite: analisis disk image, recovery file terhapus, web history | — |

---

## 9. Cheat Sheet Lokasi Artefak Penting

Ini rangkuman paling berguna buat dijadiin quick reference pas lagi investigasi beneran:

| Artefak | Lokasi | Bukti Apa yang Didapat |
|---|---|---|
| **Prefetch** | `C:\Windows\Prefetch\*.pf` | Program dijalankan, kapan, berapa kali |
| **Windows 10 Timeline** | `C:\Users\<user>\AppData\Local\ConnectedDevicesPlatform\{folder}\ActivitiesCache.db` | Program/file dipakai + durasi fokus |
| **Jump Lists** | `C:\Users\<user>\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations` | Program dijalankan + file yang dibuka |
| **Shortcut Files (.lnk)** | `C:\Users\<user>\AppData\Roaming\Microsoft\Windows\Recent\` dan `...\Microsoft\Office\Recent\` | File/folder yang dibuka + info USB drive |
| **IE/Edge History (WebCache)** | `C:\Users\<user>\AppData\Local\Microsoft\Windows\WebCache\WebCacheV*.dat` | File lokal & remote yang diakses |
| **Setupapi.dev.log** | `C:\Windows\inf\setupapi.dev.log` | Waktu koneksi pertama/terakhir USB device |
| **$MFT** | Root volume NTFS | Semua metadata file di volume |
| **$LOGFILE** | Root volume NTFS | Log transaksi filesystem (crash recovery) |
| **$UsnJrnl** | `$Extend` record NTFS | Riwayat perubahan file + alasan perubahan |

---

## Catatan Pribadi / Insight Tambahan

- **Kaitan dengan ransomware:** fitur Volume Shadow Copy di NTFS penting banget dicek pas incident response, karena penghapusan shadow copy oleh attacker adalah salah satu **indicator of compromise (IoC)** khas ransomware.
- **ADS (Alternate Data Stream)** juga worth dicurigai kalau lagi cari malware yang "menempel" di file normal — file kelihatan biasa tapi ada stream tersembunyi di baliknya.
- Room ini adalah lanjutan dari **Windows Forensics 1** (yang fokus ke Registry) dan sebelum lanjut ke room **Linux Forensics** dan **KAPE** (buat otomasi pengumpulan artefak).

---

*Diringkas & diterjemahkan dari walkthrough asli oleh [jcm3 di Medium](https://tryhackme.com/room/windowsforensics2), disusun ulang untuk catatan belajar pribadi.*
