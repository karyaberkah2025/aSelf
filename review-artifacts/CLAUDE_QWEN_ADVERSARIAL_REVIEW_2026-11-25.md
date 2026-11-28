# FRONTIER — Owner-Supplied Qwen and Claude Adversarial Reviews
Date received: 2026-11-25
Repository target: `karyaberkah2025/aSelf`
Purpose: preserve the original reviewer inputs verbatim for later comparison against source changes and runtime evidence.

> Review provenance: Qwen explicitly classified its pass as `METADATA_AND_NARRATIVE_ONLY`; the patch/source/logs had not been supplied to Qwen at that time. Claude's response was also a review of the discussion and described evidence, not an independent execution of the source. Their proposals are hypotheses until checked against source or experiment.

---

## Qwen — FRONTIER adversarial pass

**FRONTIER — QWEN ADVERSARIAL PASS: REKONSILIASI SOLUSI HISTORIS**  
**Reviewer:** Qwen — Independent Adversarial Reviewer  
**Tanggal:** Tuesday, November 24, 2026  
**Kelas bukti:** `METADATA_AND_NARRATIVE_ONLY` — patch `e928093d…`, register, index, dan log masih belum saya terima sebagai teks.

### 1. KOREKSI YANG SAYA TERIMA — TANPA PEMBELAAN

Empat koreksi Anda benar. Saya mencatatnya sebagai kesalahan saya, bukan sebagai perbedaan interpretasi.

| ID | Koreksi Anda | Penilaian saya |
| --- | --- | --- |
| **Q-701** | Snippet bytecode saya mengumpulkan **semua** assignment AST se-modul, lalu mengurangkannya dari **semua** `LOAD_GLOBAL`. Assignment lokal di `g()` menutupi global hilang di `f()`. | **CONFIRMED — bug saya.** Contoh yang Anda berikan adalah counterexample yang tepat. Snippet itu **tidak boleh dipakai**. Ia juga tidak menangkap `UnboundLocalError` (`LOAD_FAST`). |
| **Q-101** | Hitungan agregat tidak membuktikan seluruh node ID lama tetap ada. | **CONFIRMED — saya overclaim.** Aritmetika saya *konsisten dengan* tanpa-regresi, tetapi tidak *membuktikannya*. Diff himpunan node ID adalah bukti yang benar. |
| **Q-907** | `importorskip()` berada dalam autouse fixture; import modul under test dilakukan setelah jeepney berhasil. | **DISPROVED.** Kekhawatiran saya tentang efek samping import saat collection tidak cocok dengan struktur aktual. Saya tarik. |
| **Q-901** | Repo private, owner ID cocok dengan profil aktif. | **DISPROVED** untuk skenario publik. Turun ke `ACCEPT_WITH_LIMITS`; permukaan collaborator/token/app tetap dalam threat model. |

Saya juga menerima koreksi **cakupan**: usulan desain baru saya (memfd, dan seterusnya) melampaui apa yang dibutuhkan. Tugas saya adalah **menyerang solusi yang sudah ada**, bukan menggantinya. Strategi "lanjutkan RT-75/RT2-02/RT90, jangan teliti ulang" adalah **ENDORSE**.

**Perbaikan Q-701 yang benar secara scope** (untuk diferensial, bukan pengganti pyflakes):
1. Hitung binding **hanya dari statement level modul** — jangan turun ke badan `FunctionDef`/`ClassDef`.
2. Per code object fungsi, kumpulkan `LOAD_GLOBAL`; kurangi dengan binding modul ∪ builtins.
3. Untuk `LOAD_FAST`: analisis terpisah per fungsi (definite-assignment), bukan pengurangan global.

**Dan blocker pyflakes dapat dilepas dengan mesin yang sudah Anda bangun:** pyflakes adalah paket Python murni tanpa dependensi runtime. Jalur instalasi wheel hash-locked yang sudah Anda buat untuk jeepney **berlaku sama persis** untuk pyflakes. Tidak perlu mesin baru, tidak perlu jaringan berbayar, tidak perlu VM. Status `BLOCKED` di sini adalah pilihan penjadwalan, bukan keterbatasan teknis.

### 2. YANG NAIK MENJADI TERBUKTI

- **Q-905 CONFIRMED dengan reproduksi.** `git apply --check` PASS pada arsip awal, FAIL dengan `already exists in working directory` saat path register `c24966d4` hadir. Ini reproduksi deterministik, bukan inferensi. **ENDORSE.**
- **Q-904 tetap UNKNOWN.** Byte patch 30-file tidak tersedia → jangan klaim superset. Konsekuensinya harus dinyatakan eksplisit: **perbaikan yang ada di patch lama berisiko hilang tanpa terdeteksi.**
- **Pelabelan `MODEL_ONLY` untuk lease dan `BLOCKED` untuk startup recovery: ENDORSE.** Ini disiplin bukti yang benar.
- **Rencana membekukan verifier, kriteria lulus, hash, dan baseline node ID sebelum menjalankan kandidat: ENDORSE.** Itu ratchet yang saya minta, dan ia menutup Q-101 secara permanen.

### 3. TEMUAN BARU — DERIVASI DARI DETAIL RT90 YANG BARU DIUNGKAP

#### Q-1001 — Jendela fast-exit-before-Ref adalah cacat identitas, bukan cacat timing (CRITICAL · INFERRED)

Anda承认 bahwa `SystemdUnitPin` dibuat **setelah** `StartUnit` sukses. Saya naikkan framing-nya:

> **Identitas yang dibaca kembali setelah side effect tidak akan pernah bebas race.** `InvocationID` adalah identitas *milik systemd*, diobservasi *belakangan*. Workload yang keluar cepat dapat menghapus objek sebelum observasi pertama terjadi.

Durable lease dan pre-stop WAL **tidak menolong** di sini, karena keduanya berada di jalur *stop* — sementara kasus ini tidak pernah mencapai stop.

**Perbaikan struktural yang saya usulkan untuk diaudit, bukan untuk langsung diimplementasi:** identitas harus **dipilih controller dan diketahui sebelum side effect**, lalu disuntikkan ke unit. Nama unit ber-nonce kriptografis + slice induk yang dibuat dan di-pin controller → path cgroup deterministik → `(st_dev, st_ino)` tercatat di durable intent **sebelum** `StartUnit`. Rekonsiliasi pasca-crash then mencocokkan nonce, bukan membaca properti systemd yang mungkin sudah lenyap.

Ini menerapkan prinsip Phase B ("intent durable sebelum side effect") pada **identitas**, bukan hanya pada **urutan**. Perlu validasi terhadap semantik slice/Delegate systemd255 — **UNKNOWN**, wajib probe.

#### Q-1002 — Korelasi `JobRemoved`: pengujian sender adalah batas keamanan (HIGH · NEEDS_EVIDENCE)

Nama unik D-Bus ditetapkan bus daemon dan **tidak dapat dipalsukan klien lain**. Tetapi antarmuka dan member sinyal **dapat ditiru** oleh klien mana pun yang punya akses system bus.

Maka: jika korelasi hanya memeriksa interface + member + job path, penyerang dapat menyuntikkan `JobRemoved` palsu dengan `result` yang menguntungkan → **false clean**.

**Wajib diaudit pada RT90:** apakah match rule mengikat `sender` ke nama systemd, dan apakah `NameOwnerChanged` ditangani (restart systemd mengubah nama unik). Juga: **enumerasi seluruh nilai `result`** dari sumber systemd versi target — `canceled`, `timeout`, `dependency`, `skipped` **tidak boleh** diperlakukan sebagai selesai bersih.

#### Q-1003 — Buffer sinyal sebelum kunci korelasi diketahui (MEDIUM-HIGH · INFERRED)

`AddMatch` sebelum `StopUnit` sudah benar. Tetapi job path baru diketahui dari **nilai kembali** `StopUnit`. `JobRemoved` untuk job itu dapat tiba di antara keduanya.

Jika handler membuang sinyal untuk path yang belum terdaftar → kehilangan bukti → timeout → BLOCKED (aman, tetapi cacat liveness yang nanti akan "diperbaiki" dengan melonggarkan gate). **Wajib: buffer sejak `AddMatch` dipasang, korelasikan setelah path diketahui, dengan batas memori eksplisit.**

#### Q-1004 — `cgroup.procs` kosong mencampur "tidak ada proses hidup" dengan "tidak ada zombie yang belum di-reap" (HIGH · NEEDS_EVIDENCE)

SIGKILL tidak me-reap. Zombie tetap tercatat sampai induknya me-reap; jika induk berada di luar envelope, zombie dapat bertahan tanpa batas.

Konsekuensi dua arah:
- Predikat "procs kosong" dapat **gagal permanen** untuk workload yang sebenarnya sudah mati → BLOCKED abadi → tekanan untuk melonggarkan gate.
- `pids.current` dan `cgroup.events:populated` mungkin memiliki akuntansi zombie yang **berbeda** dari `cgroup.procs`.Jika ketiganya dipakai sebagai bukti silang tanpa memahami perbedaan itu, "bukti silang" dapat menghasilkan kesepakatan palsu.

**Probe wajib di VM:** buat zombie di dalam cgroup, baca `cgroup.procs`, `pids.current`, `cgroup.events`, `cgroup.threads`. Catat matriksnya. **UNKNOWN** sampai diukur.

**Predikat yang benar:** semua pidfd yang ditangkap telah menandakan exit **DAN** tidak ada PID baru muncul — bukan sekadar kekosongan direktori.

#### Q-1005 — `cgroup.kill` sekali tulis bukan bukti terminasi subtree (HIGH · INFERRED)

Sweep kill tidak atomik terhadap fork baru. Anak yang lahir setelah sweep selamat. **Perbaikan harus berupa loopbounded sampai populasi nol, dengan fail-closed saat batas terlampaui** — bukan satu kali tulis.

**UNKNOWN yang wajib di-probe:** ketersediaan `cgroup.kill` pada cgroup threaded dan pada root hierarchy.

#### Q-1006 — Pewarisan FD membatalkan seluruh pembatasan DAC (HIGH · INFERRED)

Rencana Anda: "batasi kemampuan UID worker untuk memindahkan proses ke luar otoritasnya."

> **Izin path tidak berlaku pada FD yang sudah terbuka.** Satu FD cgroup di luar envelope yang bocor melintasi batas exec memberi worker hak tulis terlepas dari DAC, kepemilikan, atau mode.

Maka pembatasan UID **tidak cukup**. Wajib: audit seluruh FD yang melintasi batas exec; assert CLOEXEC pada semua kecuali yang sengaja di-pin; yang di-pin sebaiknya `O_PATH` atau read-only bila memungkinkan. Perhatikan juga transfer via `SCM_RIGHTS`.

Ini murah, statis, dan berdampak besar — layak masuk P0.

#### Q-1007 — Positive control probe meninggalkan permukaan serangan residual (MEDIUM-HIGH · INFERRED)

`systemd_delegated_migration_probe.py` membuat **sibling yang sengaja writable**. Itu adalah pelemahan DAC yang disengaja.

Jika probe gagal di tengah, sibling writable **tertinggal** → jalur escape nyata permane n.

**Wajib:** hierarki disposable yang dibuat probe sendiri, teardown `try/finally`, sweep sisa saat startup, dan **larangan menyentuh cgroup produksi**. Probe ini hanya boleh berjalan di VM disposable.

#### Q-1008 — Adopsi saat recovery adalah keputusan otorisasi, bukan heuristik (HIGH · INFERRED)

"Adopsi run yang masih memiliki backend owner sah" — jika kriteria adopsi berbasis prefiks nama + keberadaan entri WAL, maka pihak yang dapat membuat unit atau menulis entri WAL dapat menyebabkan **adopsi unit asing**. Sebaliknya, predikat orphan yang salah menyebabkan **penghentian workload sah**.

**Wajib:** adopsi hanya bila rantai hash intent valid **DAN** nonce controller cocok **DAN** identitas cgroup cocok dengan catatan ter-pin. Sisanya → **karantina**, bukan adopsi, bukan kill. Penghentian hanya untuk unit yang terbukti dibuat controller ini.

Tambahkan keadaan ketiga: **unit ber-nonce kami tetapi intent hilang**. Jika prinsip intent-before-side-effect benar, keadaan ini mustahil; jika terobservasi, itu indikasi kehilangan WAL → **fail-closed + alert**, bukan kill diam-diam.

#### Q-1009 — Hash per-record tidak menolak pemotongan ekor WAL (MEDIUM-HIGH · INFERRED)

"WAL immutable dengan hash dan fsync" menolak korupsi per-record, tetapi **tidak menolak truncation atau reordering**. Memotong ekor menghapus bukti bahwa unit pernah dimulai → orphan menjadi tak dapat diatribusikan — persis kegagalan yang sedang kita perbaiki.

**Wajib:** rantai hash antar-record + nomor urut monotonik + penanda commit yang di-fsync terpisah, plus fsync direktori induk. Dan nyatakan **mekanisme penegakan "immutable"** — izin berkas bukan batasnya; izin direktori induklah batasnya.

#### Q-1010 — "main tidak disentuh" ≠ "main dilindungi" (MEDIUM · CONFIRMED)

Anda menyatakan proteksi branch belum terverifikasi via API. Semua pernyataan sebelumnya adalah tentang *tidak menyentuh*, bukan tentang *proteksi aktif*. Keduanya klaim berbeda.

Verifikasi proteksi bersifat **read-only** dan tidak memerlukan otorisasi baru. Lakukan, lalu catat hasilnya sebagai VERIFIED atau UNKNOWN — jangan biarkan ambiguitas ini bertahan.

#### Q-1011 — Run historis membuktikan serangan, bukan perbaikan (MEDIUM · CONFIRMED)

`44784974364`, `44999220852`, `45100918947` membuktikan serangan dapat direproduksi **terhadap source historis**. Mereka **tidak** membuktikan patch sekarang menanganinya.

Wajib: jalankan ulang negative control yang sama terhadap source rekonsiliasi di lab, dan simpan log historis sebagai artefak `HISTORICAL` terpisah dengan hash **beserta kontennya** (Q-903). Pengambilan log bersifat read-only → diizinkan.

### 4. KOREKSI ATAS URUTAN PRIORITAS ANDA

Rencana Anda benar arahnya. Tiga cacat penjadwalan:

1. **Pemecahan patch harus mendahului perbaikan TCB**, bukan sejajar. Jika tidak, perbaikan C-01 kembali mendarat di dalam monolit 36-file yang tidak dapat di-bisect.
2. **Pyflakes tidak boleh dijadwalkan di fase VM.** Ia pemeriksa statis tanpa dependensi. Jalankan sekarang via wheel hash-locked.
3. **Fast-exit-before-Ref masuk daftar kualifikasi, tetapi tidak masuk P0 engineering.** Ia cacat *urutan* dari keluarga yang sama dengan U-001 dan harus diperbaiki bersama C-01, bukan diuji belakangan.

Tambahan yang belum ada di P0 Anda: **Q-1002** (sender pinning), **Q-1006** (audit FD), **Q-1009** (truncation WAL).

### 5. MATRIKS KUALIFIKASI — SETIAP BARIS WAJIB PUNYA DUA KELAS

| Skenario | Harapan | Kontrol pembanding |
| --- | --- | --- |
| InvocationID tetap ada | MATCH | — |
| InvocationID lenyap + bukti cleanup lengkap | EXPECTED_ABSENT | tanpa bukti lengkap → BLOCKED |
| InvocationID berbeda | MISMATCH | — |
| Timeout / AccessDenied / connection loss | **BLOCKED** | bukan EXPECTED_ABSENT |
| Fast-exit sebelum Ref | rekonsiliasi via nonce | tanpa nonce → karantina |
| Unit name reuse (ABA) | lease single-use menolak | lease dipakai ulang → BLOCKED |
| Migrasi ke sibling (RT2-02) | terdeteksi | sibling writable → positive control |
| Descendant keluar process group (RT-75) | terdeteksi | fork-storm → loop kill |
| Zombie-only cgroup | klasifikasi benar | proses hidup → BLOCKED |
| `JobRemoved` palsu dari klien lain | ditolak | sinyal asli → diterima |
| `result` = canceled/timeout/dependency | bukan clean | done → clean |
| Systemd restart / NameOwnerChanged | fail-closed | — |
| Adopsi unit asing saat recovery | karantina | unit sah → adopsi |
| WAL dipotong ekornya | terdeteksi | WAL utuh → valid |

**Aturan tetap:** guard yang hanya diuji pada satu kelas input tidak dapat dibedakan dari guard yang macet permanen. Setiap baris wajib punya kelas yang seharusnya **ditolak** dan kelas yang seharusnya **diterima**.

### 6. STATUS & YANG SAYA BUTUHKAN

**Phase 11.1 tetap PARTIAL / BLOCKED.** Saya sependapat: prioritas pertama adalah menyatukan kembali RT90 ke source aktif dengan memperbaiki defect yang sudah ditemukan — bukan membuat workflow.

🚫 **Tidak ada GitHub Actions tanpa otorisasi eksplisit Owner.** `workflow_dispatch` adalah pemicu, bukan lab — ia tidak menjamin runner memiliki cgroup/systemd/AppArmor yang dibutuhkan. 🧪 Pengujian hanya di lab terisolasi masing-masing; probe migrasi hanya di VM disposable. 🔒 Bukti otoritatif tetap dedicated runner, unprivileged UID, dengan **assert jumlah skip**. 🛡️ `dongOw` protected. 👤 **Owner approver final — saya tidak menyetujui apa pun atas nama Owner.**

---

## Claude — review and requested actions

Laporan ini lebih matang. Koreksinya terhadap snippet Qwen benar, dan reproduksi masalah basis patch (Q-905) juga benar. Tapi ada lubang logika di urutan kerjanya.

### Celah

1. **Urutannya terbalik.** GPT mau menyelesaikan empat blok P0 dulu, baru menjalankan eksperimen systemd255 di atas source hasil rekonsiliasi. Padahal eksperimen InvocationID menguji **perilaku systemd**, bukan kodemu, jadi bisa dijalankan sekarang dengan skrip probe berdiri sendiri. Hasilnya menentukan bentuk logika pasca-stop. Kalau dibalik, kerja empat blok itu bisa terbuang karena asumsinya salah.
2. **"Actions bukan pengganti lab" bertentangan dengan riwayatmu sendiri.** Bukti historis (Run #575 dengan 5 VM, run `45100918947` untuk name reuse, `45091386168`) berasal dari run Actions. Jadi runner itu terbukti cukup untuk jenis uji ini. Yang sebenarnya dibutuhkan adalah otorisasi Owner, bukan lab baru.
3. **Bukti lama tidak boleh dipakai ulang.** GPT bilang RT-75 dan RT2-02 tidak perlu diulang "kecuali source berubah". Source **sudah** berubah (controller, probe migrasi, pohon campuran), jadi pengecualiannya berlaku. Dua negative control itu murah, jalankan ulang di pohon baru.
4. **Sinyal bisa datang sebelum balasan.** Memasang `AddMatch` sebelum Start itu benar. Tapi `JobRemoved` bisa tiba sebelum job path dari balasan Start terbaca. Tampung semua sinyal untuk unit itu, lalu korelasikan setelah job path diketahui.
5. **Jalur adopsi orphan adalah yang paling riskan.** Default-nya harus fail-closed: bunuh dan gagalkan. Adopsi hanya boleh bila InvocationID, inode cgroup, dan lease durable cocok semuanya.
6. **Patch yang hilang itu sudah terjadi.** Byte patch 30-file lama sudah tidak ada, persis risiko yang saya sebut. Setiap potongan yang selesai harus langsung di-push ke branch review, jangan ditunda sampai semuanya rampung.

### Yang perlu dilakukan

- **Verifikasi sendiri repo-nya.** Pastikan `karyaberkah2025/aSelf` muncul di daftar repo akunmu saat login. Jangan hanya percaya klaim GPT.
- **Cek perlindungan `main` sendiri.** GPT sendiri bilang belum terverifikasi. Lihat di Settings → Branches (atau Rules) repo itu.
- **Beri otorisasi Owner yang sempit** untuk satu run probe saja. Rumusannya kira-kira: "Saya izinkan satu run `workflow_dispatch` di branch review untuk probe InvocationID, tanpa secret, tanpa menyentuh `main`."

### Kerangka workflow probe (isi bagian `<...>`)

```yaml
name: invocation-probe
on: workflow_dispatch
permissions:
  contents: read
jobs:
  probe:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@<SHA_COMMIT_YANG_DI-PIN>
      - run: systemctl --version | head -1
      - run: sudo python3 <PATH_SKRIP_PROBE>
```

Pin `actions/checkout` ke SHA commit lengkap, jangan ke tag. Skrip probe harus mencetak linimasa InvocationID, LoadState, ActiveState, Result, dan JobRemoved untuk skenario yang sudah kita sepakati.

Setelah hasil probe ada, desain pasca-stop bisa ditetapkan berdasarkan fakta, lalu patch TCB dipecah dan di-push per potongan. Kalau hasil probe sudah keluar, tempel ke sini dan saya bantu bacanya.
