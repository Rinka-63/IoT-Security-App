"""
main_app.py
===========
TAHAP 7-9 — Integrasi GUI (Tkinter) dengan Firewall dan Blockchain,
            Dashboard Statistik, dan Grafik Matplotlib.

Aplikasi ini adalah PROTOTYPE SIMULASI untuk mendukung penelitian:
"Sistem Keamanan Jaringan IoT Menggunakan Blockchain dan Firewall
untuk Mencegah Serangan Cyber"

Struktur GUI (ttk.Notebook dengan 4 tab):
    1. Dashboard          -> statistik ALLOW / BLOCK / Total aktivitas
    2. Perangkat & Simulasi -> daftar perangkat, simulasi akses, simulasi serangan
    3. Log Blockchain      -> riwayat seluruh block + verifikasi integritas
    4. Grafik              -> visualisasi Matplotlib (distribusi ALLOW vs BLOCK)

Catatan:
    - Tidak terhubung ke perangkat IoT fisik / jaringan nyata (full simulasi).
    - Modul logika (Firewall, Blockchain) dipisah di file firewall.py dan
      blockchain.py agar mudah dijelaskan dan diuji terpisah saat sidang.
"""

import random
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

from firewall import Firewall
from blockchain import Blockchain

import pandas as pd
import matplotlib
matplotlib.use("TkAgg")
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg


# ----------------------------------------------------------------------
# Palet warna sederhana agar konsisten di seluruh GUI
# ----------------------------------------------------------------------
COLOR_BG = "#F4F6F8"
COLOR_CARD = "#FFFFFF"
COLOR_ALLOW = "#1E8E3E"     # hijau
COLOR_ALLOW_BG = "#E6F4EA"
COLOR_BLOCK = "#C5221F"     # merah
COLOR_BLOCK_BG = "#FCE8E6"
COLOR_PRIMARY = "#1A73E8"   # biru aksen
COLOR_TEXT_MUTED = "#5F6368"

DEFAULT_DEVICES = ["Sensor01", "Camera01", "Lamp01", "Thermostat01", "SmartLock01"]


class IoTSecurityApp:
    """Kelas utama aplikasi: mengatur window, state, dan seluruh tab GUI."""

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Simulasi Keamanan Jaringan IoT — Blockchain & Firewall")
        self.root.title("VERSI DATASET AKTIF")
        print("VERSI DATASET AKTIF")
        self.root.geometry("1200x900")
        self.root.state("zoomed")
        self.root.configure(bg=COLOR_BG)
        self.root.minsize(900, 620)

        # ------------------------------------------------------------
        # State inti: instance Firewall dan Blockchain
        # Keduanya dibuat sekali saat aplikasi dijalankan, lalu dipakai
        # bersama oleh seluruh tab (Dashboard, Simulasi, Log, Grafik).
        # ------------------------------------------------------------
        self.firewall = Firewall(DEFAULT_DEVICES.copy())
        self.blockchain = Blockchain()

        # Menyimpan status terakhir tiap perangkat untuk pewarnaan di tabel
        self.device_status = {device: None for device in DEFAULT_DEVICES}

        # Menyimpan hasil akurasi terakhir dari mode dataset (None jika
        # belum pernah memuat dataset yang memiliki kolom label)
        self.last_accuracy_value = None

        self._build_layout()
        self._refresh_all()

    # ==================================================================
    # LAYOUT UTAMA
    # ==================================================================
    def _build_layout(self):
        """Membangun header judul dan notebook (tab container)."""
        header = tk.Frame(self.root, bg=COLOR_BG)
        header.pack(fill="x", padx=20, pady=(16, 8))

        tk.Label(
            header,
            text="Simulasi Sistem Keamanan Jaringan IoT",
            font=("Segoe UI", 16, "bold"),
            bg=COLOR_BG,
            fg="#202124",
        ).pack(anchor="w")
        tk.Label(
            header,
            text="Pendekatan berlapis: Firewall (filtering) + Blockchain (pencatatan immutable)",
            font=("Segoe UI", 10),
            bg=COLOR_BG,
            fg=COLOR_TEXT_MUTED,
        ).pack(anchor="w")

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TNotebook.Tab", font=("Segoe UI", 10, "bold"), padding=[14, 8])

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=16, pady=8)

        # Frame untuk setiap tab
        self.tab_dashboard = tk.Frame(self.notebook, bg=COLOR_BG)
        self.tab_devices = tk.Frame(self.notebook, bg=COLOR_BG)
        self.tab_blockchain = tk.Frame(self.notebook, bg=COLOR_BG)
        self.tab_chart = tk.Frame(self.notebook, bg=COLOR_BG)

        self.notebook.add(self.tab_dashboard, text="  Dashboard  ")
        self.notebook.add(self.tab_devices, text="  Perangkat & Simulasi  ")
        self.notebook.add(self.tab_blockchain, text="  Log Blockchain  ")
        self.notebook.add(self.tab_chart, text="  Grafik  ")

        self._build_tab_dashboard()
        self._build_tab_devices()
        self._build_tab_blockchain()
        self._build_tab_chart()

    # ==================================================================
    # TAB 2: PERANGKAT & SIMULASI  (dibangun lebih dulu karena inti logika)
    # ==================================================================
    def _build_tab_devices(self):

        # Canvas + Scrollbar
        canvas = tk.Canvas(self.tab_devices, bg=COLOR_BG, highlightthickness=0)

        def _on_mousewheel(event):
            canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

        canvas.bind_all("<MouseWheel>", _on_mousewheel)

        scrollbar = ttk.Scrollbar(
            self.tab_devices,
            orient="vertical",
            command=canvas.yview
        )

        canvas.configure(yscrollcommand=scrollbar.set)

        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)

        container = tk.Frame(canvas, bg=COLOR_BG)

        canvas.create_window(
            (0, 0),
            window=container,
            anchor="nw"
        )

        def on_configure(event):
            canvas.configure(scrollregion=canvas.bbox("all"))

        container.bind("<Configure>", on_configure)

        # Baris atas: panel kiri (daftar perangkat) + panel kanan (simulasi manual)
        row_top = tk.Frame(container, bg=COLOR_BG)
        row_top.pack(fill="both", expand=True)

        # --- Panel kiri: daftar perangkat ---
        left_panel = tk.Frame(row_top, bg=COLOR_CARD, bd=0, highlightbackground="#DADCE0", highlightthickness=1)
        left_panel.pack(side="left", fill="both", expand=True, padx=(0, 8))

        tk.Label(left_panel, text="Daftar Perangkat IoT (Whitelist)", font=("Segoe UI", 11, "bold"),
                 bg=COLOR_CARD, anchor="w").pack(fill="x", padx=14, pady=(12, 6))

        columns = ("device", "status")
        self.tree_devices = ttk.Treeview(left_panel, columns=columns, show="headings", height=10)
        self.tree_devices.heading("device", text="Perangkat")
        self.tree_devices.heading("status", text="Status Terakhir")
        self.tree_devices.column("device", width=200)
        self.tree_devices.column("status", width=120, anchor="center")
        self.tree_devices.pack(fill="both", expand=True, padx=14, pady=(0, 8))

        self.tree_devices.tag_configure("allow", background=COLOR_ALLOW_BG, foreground=COLOR_ALLOW)
        self.tree_devices.tag_configure("block", background=COLOR_BLOCK_BG, foreground=COLOR_BLOCK)
        self.tree_devices.tag_configure("neutral", foreground=COLOR_TEXT_MUTED)

        # --- Tambah perangkat baru ke whitelist ---
        add_frame = tk.Frame(left_panel, bg=COLOR_CARD)
        add_frame.pack(fill="x", padx=14, pady=(0, 14))
        self.entry_new_device = tk.Entry(add_frame, font=("Segoe UI", 10))
        self.entry_new_device.pack(side="left", fill="x", expand=True, padx=(0, 6))
        tk.Button(add_frame, text="+ Tambah ke Whitelist", command=self._add_device,
                  bg="#E8EAED", relief="flat", padx=8).pack(side="left")

        # --- Panel kanan: simulasi akses & serangan ---
        right_panel = tk.Frame(row_top, bg=COLOR_CARD, bd=0, highlightbackground="#DADCE0", highlightthickness=1)
        right_panel.pack(side="left", fill="both", expand=True, padx=(8, 0))

        tk.Label(right_panel, text="Simulasi Akses Perangkat", font=("Segoe UI", 11, "bold"),
                 bg=COLOR_CARD, anchor="w").pack(fill="x", padx=14, pady=(12, 6))

        tk.Label(right_panel, text="Pilih perangkat terdaftar:", bg=COLOR_CARD,
                 font=("Segoe UI", 9), fg=COLOR_TEXT_MUTED, anchor="w").pack(fill="x", padx=14)
        self.combo_device = ttk.Combobox(right_panel, values=self.firewall.get_registered_devices(), state="readonly")
        self.combo_device.pack(fill="x", padx=14, pady=(2, 10))
        if self.firewall.get_registered_devices():
            self.combo_device.current(0)

        tk.Button(right_panel, text="Simulasikan Akses (perangkat terdaftar)",
                  command=self._simulate_access_registered,
                  bg=COLOR_PRIMARY, fg="white", relief="flat", pady=6).pack(fill="x", padx=14, pady=(0, 14))

        ttk.Separator(right_panel, orient="horizontal").pack(fill="x", padx=14, pady=4)

        tk.Label(right_panel, text="Atau masukkan ID perangkat manual\n(boleh asing/tidak terdaftar):",
                 bg=COLOR_CARD, font=("Segoe UI", 9), fg=COLOR_TEXT_MUTED, justify="left", anchor="w").pack(fill="x", padx=14, pady=(10, 2))
        self.entry_manual_device = tk.Entry(right_panel, font=("Segoe UI", 10))
        self.entry_manual_device.pack(fill="x", padx=14, pady=(2, 10))
        tk.Button(right_panel, text="Simulasikan Akses (manual)",
                  command=self._simulate_access_manual,
                  bg="#E8EAED", relief="flat", pady=6).pack(fill="x", padx=14)

        ttk.Separator(right_panel, orient="horizontal").pack(fill="x", padx=14, pady=14)

        tk.Label(right_panel, text="Simulasi Serangan Otomatis", font=("Segoe UI", 11, "bold"),
                 bg=COLOR_CARD, anchor="w").pack(fill="x", padx=14, pady=(0, 4))
        tk.Label(right_panel,
                 text="Menjalankan beberapa percobaan akses oleh\nperangkat tidak dikenal secara berurutan.",
                 bg=COLOR_CARD, font=("Segoe UI", 9), fg=COLOR_TEXT_MUTED, justify="left", anchor="w").pack(fill="x", padx=14, pady=(0, 8))
        tk.Button(right_panel, text="Jalankan Simulasi Serangan",
                  command=self._simulate_attack,
                  bg=COLOR_BLOCK, fg="white", relief="flat", pady=8).pack(fill="x", padx=14, pady=(0, 14))

        # --- Status terakhir (label besar, indikator visual) ---
        self.label_last_status = tk.Label(right_panel, text="Belum ada aktivitas",
                                           font=("Segoe UI", 11, "bold"), bg=COLOR_CARD, fg=COLOR_TEXT_MUTED)
        self.label_last_status.pack(fill="x", padx=14, pady=(4, 14))

        # ==============================================================
        # Baris bawah: card Mode Dataset (Tahap 11)
        # Fitur ini memuat dataset CSV (hasil dataset_generator.py atau
        # file CSV lain dengan kolom device_id, ip_address, request_count)
        # lalu memproses SETIAP barisnya melalui Firewall + Blockchain
        # secara otomatis (looping), berbeda dengan simulasi manual di
        # atas yang memproses satu perangkat per klik.
        # ==============================================================
        row_bottom = tk.Frame(container, bg=COLOR_BG)
        row_bottom.pack(fill="x", pady=(12, 0))

        dataset_card = tk.Frame(row_bottom, bg=COLOR_CARD, highlightbackground="#DADCE0", highlightthickness=1)
        dataset_card.pack(fill="x")

        tk.Label(dataset_card, text="Mode Dataset — Muat Data dari File CSV", font=("Segoe UI", 11, "bold"),
                 bg=COLOR_CARD, anchor="w").pack(fill="x", padx=14, pady=(12, 2))
        tk.Label(dataset_card,
                 text="Memuat file CSV berisi banyak baris aktivitas perangkat (device_id, ip_address, "
                      "request_count) lalu memprosesnya satu per satu melalui Firewall dan Blockchain "
                      "secara otomatis. Cocok untuk menunjukkan pengujian sistem berskala lebih besar.",
                 bg=COLOR_CARD, font=("Segoe UI", 9), fg=COLOR_TEXT_MUTED, justify="left",
                 wraplength=860, anchor="w").pack(fill="x", padx=14, pady=(0, 10))

        dataset_btn_row = tk.Frame(dataset_card, bg=COLOR_CARD)
        dataset_btn_row.pack(fill="x", padx=14, pady=(0, 6))

        tk.Button(dataset_btn_row, text="📂 Muat Dataset CSV...", command=self._load_dataset_csv,
                  bg=COLOR_PRIMARY, fg="white", relief="flat", padx=12, pady=6).pack(side="left", padx=(0, 8))
        tk.Button(dataset_btn_row, text="💾 Ekspor Riwayat ke CSV...", command=self._export_blockchain_csv,
                  bg="#E8EAED", relief="flat", padx=12, pady=6).pack(side="left")

        self.label_dataset_status = tk.Label(dataset_card, text="Belum ada dataset yang dimuat.",
                                              font=("Segoe UI", 10), bg=COLOR_CARD, fg=COLOR_TEXT_MUTED,
                                              justify="left", anchor="w", wraplength=860)
        self.label_dataset_status.pack(fill="x", padx=14, pady=(0, 14))

    def _on_mousewheel(event):
        canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

        canvas.bind_all("<MouseWheel>", _on_mousewheel)
    # ------------------------------------------------------------------
    # Aksi: memuat dataset CSV dan memproses seluruh barisnya
    # ------------------------------------------------------------------
    def _load_dataset_csv(self):
        """
        Membuka dialog pemilihan file, membaca CSV dengan pandas, lalu
        memproses SETIAP baris melalui Firewall.check_access_from_dataset()
        dan mencatat hasilnya ke Blockchain.

        File CSV yang valid harus memiliki kolom: device_id, ip_address,
        request_count. Kolom 'label' bersifat opsional -- jika tersedia,
        akan digunakan untuk menghitung akurasi sistem (lihat _show_accuracy_report).
        """
        filepath = filedialog.askopenfilename(
            title="Pilih file dataset CSV",
            filetypes=[("CSV files", "*.csv"), ("Semua file", "*.*")]
        )
        if not filepath:
            return  # pengguna membatalkan dialog

        try:
            df = pd.read_csv(filepath)
        except Exception as e:
            messagebox.showerror("Gagal Membaca File", f"Tidak dapat membaca file CSV:\n{e}")
            return

        kolom_wajib = {"device_id", "ip_address", "request_count"}
        if not kolom_wajib.issubset(set(df.columns)):
            messagebox.showerror(
                "Format Tidak Sesuai",
                f"File CSV harus memiliki kolom: {', '.join(kolom_wajib)}.\n"
                f"Kolom yang ditemukan: {', '.join(df.columns)}"
            )
            return

        memiliki_label = "label" in df.columns
        prediksi_status = []

        for _, row in df.iterrows():
            device_id = str(row["device_id"])
            ip_address = str(row["ip_address"])
            try:
                request_count = int(row["request_count"])
            except (ValueError, TypeError):
                request_count = 0

            result = self.firewall.check_access_from_dataset(device_id, ip_address, request_count)
            self.blockchain.add_block(result.device_id, result.status, result.reason,
                                       ip_address=result.ip_address, request_count=result.request_count)
            self.device_status[result.device_id] = result.status
            prediksi_status.append(result.status)

        df["firewall_status"] = prediksi_status
        self._refresh_all()

        jumlah_allow = sum(1 for s in prediksi_status if s == "ALLOW")
        jumlah_block = sum(1 for s in prediksi_status if s == "BLOCK")

        info_text = (
            f"Dataset '{filepath.split('/')[-1]}' berhasil dimuat: {len(df)} baris diproses "
            f"({jumlah_allow} ALLOW, {jumlah_block} BLOCK)."
        )

        # Jika dataset memiliki kolom label (ground truth), hitung akurasi sistem
        if memiliki_label:
            akurasi, jumlah_cocok = self._compute_accuracy(df)
            info_text += f" Akurasi terhadap label dataset: {akurasi:.1f}% ({jumlah_cocok}/{len(df)} baris cocok)."
            self.last_accuracy_value = akurasi
            self._refresh_dashboard()  # perbarui kartu akurasi di dashboard

        self.label_dataset_status.configure(text=info_text, fg=COLOR_PRIMARY)
        messagebox.showinfo("Dataset Selesai Diproses", info_text)

    @staticmethod
    def _compute_accuracy(df: pd.DataFrame):
        """
        Menghitung akurasi keputusan firewall dibandingkan dengan kolom
        'label' (ground truth) pada dataset.

        Pemetaan yang digunakan:
            label "Normal" -> seharusnya menghasilkan status "ALLOW"
            label "Attack" -> seharusnya menghasilkan status "BLOCK"

        PENTING: label pada dataset TIDAK digunakan oleh firewall untuk
        memutuskan ALLOW/BLOCK -- firewall memutuskan secara independen
        berdasarkan whitelist dan ambang batas request_count (lihat
        firewall.py). Kolom label hanya dipakai DI SINI, setelah proses
        selesai, untuk mengukur seberapa sesuai keputusan firewall dengan
        kondisi yang sebenarnya pada dataset simulasi.
        """
        expected = df["label"].map({"Normal": "ALLOW", "Attack": "BLOCK"})
        cocok = (df["firewall_status"] == expected)
        akurasi = cocok.mean() * 100
        return akurasi, int(cocok.sum())

    # ------------------------------------------------------------------
    # Aksi: mengekspor seluruh riwayat blockchain saat ini ke file CSV
    # ------------------------------------------------------------------
    def _export_blockchain_csv(self):
        """Menyimpan seluruh riwayat block (kecuali genesis) ke file CSV
        yang dipilih pengguna, menggunakan Blockchain.export_to_csv()."""
        if len(self.blockchain.get_activity_blocks()) == 0:
            messagebox.showwarning("Tidak Ada Data", "Belum ada aktivitas yang tercatat untuk diekspor.")
            return

        filepath = filedialog.asksaveasfilename(
            title="Simpan riwayat blockchain sebagai CSV",
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")]
        )
        if not filepath:
            return

        jumlah = self.blockchain.export_to_csv(filepath)
        self.label_dataset_status.configure(
            text=f"Berhasil mengekspor {jumlah} baris riwayat ke '{filepath.split('/')[-1]}'.",
            fg=COLOR_ALLOW
        )
        messagebox.showinfo("Ekspor Berhasil", f"{jumlah} baris riwayat blockchain berhasil disimpan.")

    # ------------------------------------------------------------------
    # Aksi: simulasi akses perangkat terdaftar (dari combobox)
    # ------------------------------------------------------------------
    def _simulate_access_registered(self):
        device_id = self.combo_device.get()
        if not device_id:
            messagebox.showwarning("Peringatan", "Pilih perangkat terlebih dahulu.")
            return
        self._process_access_attempt(device_id)

    # ------------------------------------------------------------------
    # Aksi: simulasi akses manual (input bebas, boleh perangkat asing)
    # ------------------------------------------------------------------
    def _simulate_access_manual(self):
        device_id = self.entry_manual_device.get().strip()
        if not device_id:
            messagebox.showwarning("Peringatan", "Masukkan ID perangkat terlebih dahulu.")
            return
        self._process_access_attempt(device_id)
        self.entry_manual_device.delete(0, tk.END)

    # ------------------------------------------------------------------
    # Aksi: tambah perangkat baru ke whitelist
    # ------------------------------------------------------------------
    def _add_device(self):
        device_id = self.entry_new_device.get().strip()
        if not device_id:
            messagebox.showwarning("Peringatan", "Masukkan ID perangkat yang ingin ditambahkan.")
            return
        added = self.firewall.add_device(device_id)
        if added:
            self.device_status[device_id] = None
            self.entry_new_device.delete(0, tk.END)
            self.combo_device.configure(values=self.firewall.get_registered_devices())
            self._refresh_device_table()
            messagebox.showinfo("Berhasil", f"Perangkat '{device_id}' ditambahkan ke whitelist.")
        else:
            messagebox.showerror("Gagal", f"Perangkat '{device_id}' sudah terdaftar atau tidak valid.")

    # ------------------------------------------------------------------
    # FUNGSI INTI: menjalankan satu rangkaian Firewall -> Blockchain -> Refresh GUI
    # Inilah representasi langsung dari alur sistem (Tahap 3, Alur Utama)
    # ------------------------------------------------------------------
    def _process_access_attempt(self, device_id: str):
        # 1) FIREWALL: periksa apakah perangkat terdaftar
        result = self.firewall.check_access(device_id)

        # 2) BLOCKCHAIN: catat hasil keputusan firewall (ALLOW maupun BLOCK)
        self.blockchain.add_block(result.device_id, result.status, result.reason)

        # Simpan status terakhir perangkat ini (untuk tabel & warna)
        self.device_status[result.device_id] = result.status

        # 3) Perbarui seluruh tampilan GUI yang bergantung pada data ini
        self._refresh_all()

        # Tampilkan status terakhir secara mencolok di panel simulasi
        if result.status == "ALLOW":
            self.label_last_status.configure(
                text=f"✓ {result.device_id} — ALLOW\n{result.reason}",
                fg=COLOR_ALLOW, bg=COLOR_ALLOW_BG
            )
        else:
            self.label_last_status.configure(
                text=f"✗ {result.device_id} — BLOCK\n{result.reason}",
                fg=COLOR_BLOCK, bg=COLOR_BLOCK_BG
            )

    # ------------------------------------------------------------------
    # Aksi: simulasi serangan otomatis (beberapa perangkat asing acak)
    # ------------------------------------------------------------------
    def _simulate_attack(self):
        attacker_prefixes = ["Unknown", "Spoofed_Device", "Intruder", "Rogue_Node", "Malicious_Bot"]
        jumlah_serangan = 5

        for _ in range(jumlah_serangan):
            fake_id = f"{random.choice(attacker_prefixes)}_{random.randint(10, 99)}"
            self._process_access_attempt(fake_id)

        messagebox.showinfo(
            "Simulasi Serangan Selesai",
            f"{jumlah_serangan} percobaan akses oleh perangkat tidak dikenal telah "
            f"dijalankan.\nSeluruhnya diblokir oleh firewall dan tercatat di blockchain."
        )

    # ------------------------------------------------------------------
    # Refresh tabel daftar perangkat (kolom kiri tab Perangkat & Simulasi)
    # ------------------------------------------------------------------
    def _refresh_device_table(self):
        self.tree_devices.delete(*self.tree_devices.get_children())
        for device_id in self.firewall.get_registered_devices():
            status = self.device_status.get(device_id)
            if status == "ALLOW":
                tag = "allow"
            elif status == "BLOCK":
                tag = "block"
            else:
                tag = "neutral"
                status = "-"
            self.tree_devices.insert("", "end", values=(device_id, status), tags=(tag,))

    # ==================================================================
    # Placeholder yang akan diisi di tahap berikutnya
    # (didefinisikan di sini agar _build_layout tidak error;
    #  implementasi penuh menyusul di Tahap 8 dan 9)
    # ==================================================================
    # ==================================================================
    # TAB 1: DASHBOARD STATISTIK
    # ==================================================================
    def _build_tab_dashboard(self):
        container = tk.Frame(self.tab_dashboard, bg=COLOR_BG)
        container.pack(fill="both", expand=True, padx=12, pady=12)

        tk.Label(container, text="Ringkasan Statistik Keamanan", font=("Segoe UI", 12, "bold"),
                 bg=COLOR_BG, anchor="w").pack(fill="x", pady=(0, 10))

        # --- Baris kartu statistik ---
        cards_row = tk.Frame(container, bg=COLOR_BG)
        cards_row.pack(fill="x", pady=(0, 16))

        self.card_allow_value = self._build_stat_card(cards_row, "Perangkat Aman (ALLOW)", "0", COLOR_ALLOW, COLOR_ALLOW_BG)
        self.card_block_value = self._build_stat_card(cards_row, "Perangkat Diblokir (BLOCK)", "0", COLOR_BLOCK, COLOR_BLOCK_BG)
        self.card_total_value = self._build_stat_card(cards_row, "Total Aktivitas Tercatat", "0", COLOR_PRIMARY, "#E8F0FE")
        self.card_accuracy_value = self._build_stat_card(cards_row, "Akurasi vs Dataset", "-", "#8A2BE2", "#F1E9FB")

        # --- Panel ringkasan tambahan (rasio keberhasilan blokir) ---
        summary_card = tk.Frame(container, bg=COLOR_CARD, highlightbackground="#DADCE0", highlightthickness=1)
        summary_card.pack(fill="x")

        tk.Label(summary_card, text="Analisis Ringkas (diolah dengan Pandas)", font=("Segoe UI", 11, "bold"),
                 bg=COLOR_CARD, anchor="w").pack(fill="x", padx=14, pady=(12, 4))
        self.label_summary_text = tk.Label(summary_card, text="Belum ada data aktivitas.",
                                            font=("Segoe UI", 10), bg=COLOR_CARD, fg=COLOR_TEXT_MUTED,
                                            justify="left", anchor="w")
        self.label_summary_text.pack(fill="x", padx=14, pady=(0, 14))

    def _build_stat_card(self, parent, label_text, initial_value, fg_color, bg_color):
        """Membuat satu kartu statistik. Mengembalikan widget Label nilainya
        agar mudah diperbarui ulang oleh _refresh_dashboard()."""
        card = tk.Frame(parent, bg=bg_color, highlightbackground="#DADCE0", highlightthickness=1)
        card.pack(side="left", fill="both", expand=True, padx=6)

        tk.Label(card, text=label_text, font=("Segoe UI", 9), bg=bg_color,
                 fg=COLOR_TEXT_MUTED, anchor="w").pack(fill="x", padx=14, pady=(14, 2))
        value_label = tk.Label(card, text=initial_value, font=("Segoe UI", 26, "bold"),
                                bg=bg_color, fg=fg_color, anchor="w")
        value_label.pack(fill="x", padx=14, pady=(0, 14))
        return value_label

    def _refresh_dashboard(self):
        """
        Menghitung statistik dari data blockchain menggunakan Pandas,
        sesuai metodologi penelitian (poin 9.a.2: analisis dengan Pandas).
        """
        # Ambil seluruh block KECUALI genesis (hanya aktivitas nyata)
        records = [
            {"device_id": b.device_id, "status": b.status}
            for b in self.blockchain.get_activity_blocks()
        ]

        if not records:
            self.card_allow_value.configure(text="0")
            self.card_block_value.configure(text="0")
            self.card_total_value.configure(text="0")
            self.label_summary_text.configure(text="Belum ada data aktivitas. Jalankan simulasi akses terlebih dahulu.")
            return

        df = pd.DataFrame(records)
        total = len(df)
        jumlah_allow = int((df["status"] == "ALLOW").sum())
        jumlah_block = int((df["status"] == "BLOCK").sum())
        persentase_block = (jumlah_block / total * 100) if total > 0 else 0

        self.card_allow_value.configure(text=str(jumlah_allow))
        self.card_block_value.configure(text=str(jumlah_block))
        self.card_total_value.configure(text=str(total))

        if self.last_accuracy_value is not None:
            self.card_accuracy_value.configure(text=f"{self.last_accuracy_value:.1f}%")
        else:
            self.card_accuracy_value.configure(text="-")

        # Perangkat asing yang paling sering mencoba menyerang (jika ada pengulangan)
        blocked_devices = df[df["status"] == "BLOCK"]["device_id"]
        if not blocked_devices.empty:
            top_offender = blocked_devices.value_counts().idxmax()
            top_offender_count = int(blocked_devices.value_counts().max())
            offender_text = f"Perangkat paling sering diblokir: {top_offender} ({top_offender_count}x)."
        else:
            offender_text = "Belum ada percobaan akses yang diblokir."

        summary = (
            f"Dari total {total} aktivitas, firewall berhasil menahan {jumlah_block} "
            f"percobaan akses tidak sah ({persentase_block:.1f}% dari seluruh aktivitas). "
            f"{offender_text}"
        )
        self.label_summary_text.configure(text=summary)

    def _build_tab_blockchain(self):
        container = tk.Frame(self.tab_blockchain, bg=COLOR_BG)
        container.pack(fill="both", expand=True, padx=12, pady=12)

        card = tk.Frame(container, bg=COLOR_CARD, highlightbackground="#DADCE0", highlightthickness=1)
        card.pack(fill="both", expand=True)

        header = tk.Frame(card, bg=COLOR_CARD)
        header.pack(fill="x", padx=14, pady=(12, 6))
        tk.Label(header, text="Riwayat Log Blockchain", font=("Segoe UI", 11, "bold"),
                 bg=COLOR_CARD, anchor="w").pack(side="left")
        tk.Button(header, text="Verifikasi Integritas Chain", command=self._verify_blockchain,
                  bg=COLOR_PRIMARY, fg="white", relief="flat", padx=10, pady=4).pack(side="right")

        columns = ("index", "waktu", "perangkat", "status", "alasan", "hash")
        self.tree_blockchain = ttk.Treeview(card, columns=columns, show="headings", height=14)
        headers = {
            "index": ("#", 30),
            "waktu": ("Waktu", 140),
            "perangkat": ("Perangkat", 140),
            "status": ("Status", 70),
            "alasan": ("Alasan", 230),
            "hash": ("Hash Block (ringkas)", 140),
        }
        for col, (label, width) in headers.items():
            self.tree_blockchain.heading(col, text=label)
            self.tree_blockchain.column(col, width=width, anchor="w" if col != "index" else "center")

        scrollbar = ttk.Scrollbar(card, orient="vertical", command=self.tree_blockchain.yview)
        self.tree_blockchain.configure(yscrollcommand=scrollbar.set)

        self.tree_blockchain.pack(side="left", fill="both", expand=True, padx=(14, 0), pady=(0, 12))
        scrollbar.pack(side="left", fill="y", pady=(0, 12), padx=(0, 14))

        self.tree_blockchain.tag_configure("allow", foreground=COLOR_ALLOW)
        self.tree_blockchain.tag_configure("block", foreground=COLOR_BLOCK)
        self.tree_blockchain.tag_configure("info", foreground=COLOR_TEXT_MUTED)

        self.label_integrity = tk.Label(self.tab_blockchain, text="", font=("Segoe UI", 10, "bold"),
                                         bg=COLOR_BG, anchor="w")
        self.label_integrity.pack(fill="x", padx=12, pady=(0, 8))

    def _refresh_blockchain_table(self):
        self.tree_blockchain.delete(*self.tree_blockchain.get_children())
        for block in self.blockchain.chain:
            if block.status == "ALLOW":
                tag = "allow"
            elif block.status == "BLOCK":
                tag = "block"
            else:
                tag = "info"
            self.tree_blockchain.insert("", "end", values=(
                block.index, block.timestamp, block.device_id, block.status,
                block.reason, block.hash[:16] + "..."
            ), tags=(tag,))

    # ------------------------------------------------------------------
    # Aksi: verifikasi integritas blockchain (membuktikan sifat immutable)
    # ------------------------------------------------------------------
    def _verify_blockchain(self):
        valid, message = self.blockchain.verify_chain()
        if valid:
            self.label_integrity.configure(text=f"✓ {message}", fg=COLOR_ALLOW)
            messagebox.showinfo("Verifikasi Integritas Blockchain", message)
        else:
            self.label_integrity.configure(text=f"✗ {message}", fg=COLOR_BLOCK)
            messagebox.showerror("Verifikasi Integritas Blockchain", message)

    # ==================================================================
    # TAB 4: GRAFIK VISUALISASI (MATPLOTLIB)
    # ==================================================================
    def _build_tab_chart(self):
        container = tk.Frame(self.tab_chart, bg=COLOR_BG)
        container.pack(fill="both", expand=True, padx=12, pady=12)

        header = tk.Frame(container, bg=COLOR_BG)
        header.pack(fill="x", pady=(0, 8))
        tk.Label(header, text="Visualisasi Distribusi Status Akses", font=("Segoe UI", 12, "bold"),
                 bg=COLOR_BG, anchor="w").pack(side="left")
        tk.Button(header, text="Perbarui Grafik", command=self._refresh_chart,
                  bg=COLOR_PRIMARY, fg="white", relief="flat", padx=10, pady=4).pack(side="right")

        chart_card = tk.Frame(container, bg=COLOR_CARD, highlightbackground="#DADCE0", highlightthickness=1)
        chart_card.pack(fill="both", expand=True)

        # Figure Matplotlib dengan 2 subplot: bar chart dan pie chart
        self.figure = plt.Figure(figsize=(8.5, 4.2), dpi=100)
        self.ax_bar = self.figure.add_subplot(1, 2, 1)
        self.ax_pie = self.figure.add_subplot(1, 2, 2)
        self.figure.subplots_adjust(wspace=0.4)

        self.chart_canvas = FigureCanvasTkAgg(self.figure, master=chart_card)
        self.chart_canvas.get_tk_widget().pack(fill="both", expand=True, padx=14, pady=14)

        self._draw_chart()  # gambar awal (kosong/placeholder)

    def _refresh_chart(self):
        """Dipanggil oleh tombol 'Perbarui Grafik' maupun otomatis dari _refresh_all()."""
        self._draw_chart()

    def _draw_chart(self):
        """
        Menggambar ulang grafik berdasarkan data terbaru di blockchain.

        Subplot kiri : bar chart jumlah ALLOW vs BLOCK
        Subplot kanan: pie chart persentase ALLOW vs BLOCK
        """
        records = [b.status for b in self.blockchain.get_activity_blocks()]

        self.ax_bar.clear()
        self.ax_pie.clear()

        if not records:
            self.ax_bar.text(0.5, 0.5, "Belum ada data\nJalankan simulasi akses",
                              ha="center", va="center", fontsize=10, color=COLOR_TEXT_MUTED)
            self.ax_bar.axis("off")
            self.ax_pie.axis("off")
            self.chart_canvas.draw()
            return

        df = pd.DataFrame({"status": records})
        jumlah_allow = int((df["status"] == "ALLOW").sum())
        jumlah_block = int((df["status"] == "BLOCK").sum())

        # --- Bar chart ---
        categories = ["ALLOW", "BLOCK"]
        values = [jumlah_allow, jumlah_block]
        bar_colors = [COLOR_ALLOW, COLOR_BLOCK]

        bars = self.ax_bar.bar(categories, values, color=bar_colors, width=0.5)
        self.ax_bar.set_title("Jumlah Aktivitas per Status", fontsize=10)
        self.ax_bar.set_ylabel("Jumlah")
        self.ax_bar.bar_label(bars, padding=3, fontsize=9)
        self.ax_bar.spines["top"].set_visible(False)
        self.ax_bar.spines["right"].set_visible(False)

        # --- Pie chart ---
        if jumlah_allow + jumlah_block > 0:
            self.ax_pie.pie(
                values,
                labels=categories,
                colors=bar_colors,
                autopct="%1.1f%%",
                startangle=90,
                textprops={"fontsize": 9},
            )
        self.ax_pie.set_title("Persentase Distribusi", fontsize=10)

        self.figure.tight_layout()
        self.chart_canvas.draw()

    def _refresh_all(self):
        self._refresh_device_table()
        self._refresh_blockchain_table()
        self._refresh_dashboard()
        self._refresh_chart()


if __name__ == "__main__":
    root = tk.Tk()
    app = IoTSecurityApp(root)
    root.mainloop()
