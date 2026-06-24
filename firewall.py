"""
firewall.py
============
TAHAP 5 — Implementasi Firewall (Whitelist Filtering + Deteksi Anomali Request)

Konsep:
    Firewall pada penelitian ini berperan sebagai LAPISAN PERTAMA pertahanan,
    dengan DUA mekanisme pemeriksaan:

    1. Whitelist filtering -> memeriksa apakah ID perangkat terdaftar.
       Jika tidak terdaftar -> BLOCK.
    2. Deteksi anomali volume request -> memeriksa apakah jumlah request
       (request_count) suatu perangkat melebihi ambang batas wajar dalam
       suatu periode. Jumlah request yang sangat tinggi adalah indikasi
       umum serangan flooding/DDoS pada jaringan IoT, sesuai dengan
       landasan teori penelitian mengenai serangan DDoS yang membanjiri
       lalu lintas data ke jaringan/server.

    Kedua mekanisme ini merepresentasikan fungsi firewall yang lebih
    realistis: bukan hanya "siapa boleh masuk" (whitelist), tetapi juga
    "apakah perilakunya wajar" (rate-based anomaly detection).

Catatan akademik:
    Ini BUKAN firewall jaringan tingkat OS/paket data sungguhan, melainkan
    representasi fungsional dari konsep filtering berbasis whitelist dan
    deteksi anomali sederhana, sesuai batasan masalah pada proposal
    penelitian.
"""

from dataclasses import dataclass
from typing import List, Optional


# Ambang batas default jumlah request yang dianggap wajar dalam satu
# periode pengamatan. Nilai ini dapat disesuaikan sesuai karakteristik
# dataset yang digunakan (lihat dataset_generator.py).
DEFAULT_REQUEST_THRESHOLD = 100


@dataclass
class FirewallResult:
    """Hasil pemeriksaan firewall untuk satu percobaan akses."""
    device_id: str
    status: str            # "ALLOW" atau "BLOCK"
    reason: str             # alasan keputusan, untuk ditampilkan di GUI/log
    ip_address: str = ""    # opsional, diisi jika data berasal dari dataset
    request_count: Optional[int] = None  # opsional, diisi jika data berasal dari dataset


class Firewall:
    """
    Firewall berbasis whitelist DENGAN tambahan deteksi anomali request.

    Atribut:
        whitelist (set[str]): kumpulan ID perangkat yang terdaftar dan
            diizinkan mengakses jaringan.
        request_threshold (int): ambang batas jumlah request; jika
            request_count suatu perangkat melebihi nilai ini, perangkat
            akan diblokir meskipun ID-nya terdaftar di whitelist.
    """

    def __init__(self, registered_devices: List[str] = None,
                 request_threshold: int = DEFAULT_REQUEST_THRESHOLD):
        # Gunakan set agar pengecekan keanggotaan (in) berjalan O(1)
        self.whitelist = set(registered_devices) if registered_devices else set()
        self.request_threshold = request_threshold

    # ------------------------------------------------------------------
    # Manajemen whitelist
    # ------------------------------------------------------------------
    def add_device(self, device_id: str) -> bool:
        """
        Menambahkan perangkat baru ke whitelist.
        Mengembalikan True jika berhasil ditambahkan, False jika sudah ada.
        """
        device_id = device_id.strip()
        if not device_id or device_id in self.whitelist:
            return False
        self.whitelist.add(device_id)
        return True

    def remove_device(self, device_id: str) -> bool:
        """Menghapus perangkat dari whitelist (mis. untuk skenario revoke akses)."""
        if device_id in self.whitelist:
            self.whitelist.remove(device_id)
            return True
        return False

    def is_registered(self, device_id: str) -> bool:
        """Mengecek apakah sebuah ID perangkat terdaftar di whitelist."""
        return device_id in self.whitelist

    def get_registered_devices(self) -> List[str]:
        """Mengembalikan daftar perangkat terdaftar, terurut alfabetis."""
        return sorted(self.whitelist)

    # ------------------------------------------------------------------
    # Fungsi inti (LAMA): pemeriksaan akses berdasarkan whitelist saja
    # Dipertahankan agar fitur simulasi manual pada GUI (Tahap 7) tetap
    # berjalan tanpa perubahan, karena simulasi manual tidak memiliki
    # data request_count/ip_address.
    # ------------------------------------------------------------------
    def check_access(self, device_id: str) -> FirewallResult:
        """
        Memeriksa satu percobaan akses perangkat HANYA berdasarkan whitelist.

        Logika:
            1. Jika device_id ada di whitelist -> ALLOW
            2. Jika tidak ada -> BLOCK

        Digunakan oleh simulasi akses manual dan simulasi serangan acak
        pada GUI, di mana tidak ada data jumlah request yang tersedia.
        """
        device_id = device_id.strip()

        if not device_id:
            return FirewallResult(
                device_id="(kosong)",
                status="BLOCK",
                reason="ID perangkat tidak valid / kosong"
            )

        if self.is_registered(device_id):
            return FirewallResult(
                device_id=device_id,
                status="ALLOW",
                reason="Perangkat terdaftar pada whitelist"
            )
        else:
            return FirewallResult(
                device_id=device_id,
                status="BLOCK",
                reason="Perangkat tidak dikenal / tidak terdaftar"
            )

    # ------------------------------------------------------------------
    # Fungsi inti (BARU): pemeriksaan akses dari satu baris dataset
    # Mengombinasikan whitelist filtering DAN deteksi anomali request_count.
    # Digunakan ketika memuat dataset CSV (Tahap 11 - Mode Dataset).
    # ------------------------------------------------------------------
    def check_access_from_dataset(self, device_id: str, ip_address: str = "",
                                   request_count: int = 0) -> FirewallResult:
        """
        Memeriksa satu baris data (biasanya berasal dari dataset CSV) dengan
        DUA tahap pemeriksaan secara berurutan:

            Tahap 1 - Whitelist check:
                Jika device_id TIDAK terdaftar -> langsung BLOCK.

            Tahap 2 - Anomaly check (hanya jika Tahap 1 lolos):
                Jika request_count > request_threshold -> BLOCK
                (terindikasi perilaku flooding/DDoS meskipun device_id
                terdaftar -- misalnya perangkat sah yang disusupi/dibajak
                untuk dijadikan bagian botnet, sesuai landasan teori
                penelitian mengenai serangan DDoS pada IoT).

            Jika kedua tahap lolos -> ALLOW.

        device_id yang tidak terdaftar TIDAK dicek terhadap request_count
        karena sudah pasti BLOCK pada Tahap 1 (tidak ada gunanya
        memeriksa anomali pada perangkat yang sudah jelas tidak sah).
        """
        device_id = device_id.strip()

        if not device_id:
            return FirewallResult(
                device_id="(kosong)", status="BLOCK",
                reason="ID perangkat tidak valid / kosong",
                ip_address=ip_address, request_count=request_count
            )

        # Tahap 1: whitelist check
        if not self.is_registered(device_id):
            return FirewallResult(
                device_id=device_id, status="BLOCK",
                reason="Perangkat tidak dikenal / tidak terdaftar pada whitelist",
                ip_address=ip_address, request_count=request_count
            )

        # Tahap 2: anomaly check (rate-based, indikasi DDoS/flooding)
        if request_count is not None and request_count > self.request_threshold:
            return FirewallResult(
                device_id=device_id, status="BLOCK",
                reason=(f"Terdaftar pada whitelist, namun jumlah request "
                        f"({request_count}) melebihi ambang batas wajar "
                        f"({self.request_threshold}) -- terindikasi anomali/DDoS"),
                ip_address=ip_address, request_count=request_count
            )

        # Lolos kedua pemeriksaan
        return FirewallResult(
            device_id=device_id, status="ALLOW",
            reason="Perangkat terdaftar dan volume request masih wajar",
            ip_address=ip_address, request_count=request_count
        )


# ----------------------------------------------------------------------
# Pengujian mandiri modul (jalankan: python firewall.py)
# Ini membantu memverifikasi modul bekerja benar SEBELUM diintegrasikan
# ke GUI, sesuai prinsip pengembangan modular pada NF-03.
# ----------------------------------------------------------------------
if __name__ == "__main__":
    fw = Firewall(["Sensor01", "Camera01", "Lamp01", "Thermostat01"])

    print("=== Pengujian check_access() (mode manual, whitelist saja) ===")
    test_cases = ["Sensor01", "Camera01", "Unknown_X92", "Spoofed_Device_17", ""]
    for device in test_cases:
        result = fw.check_access(device)
        print(f"Perangkat: {result.device_id:<20} Status: {result.status:<6} Alasan: {result.reason}")

    print("\n=== Pengujian check_access_from_dataset() (mode dataset, whitelist + anomali) ===")
    dataset_cases = [
        ("Sensor01", "192.168.1.10", 25),    # terdaftar, request wajar -> ALLOW
        ("Camera01", "192.168.1.11", 180),    # terdaftar, request TINGGI -> BLOCK (anomali)
        ("Unknown_X92", "10.0.0.99", 15),     # tidak terdaftar -> BLOCK (whitelist)
        ("Lamp01", "192.168.1.13", 40),       # terdaftar, request wajar -> ALLOW
    ]
    for device_id, ip, count in dataset_cases:
        result = fw.check_access_from_dataset(device_id, ip, count)
        print(f"Perangkat: {result.device_id:<15} IP: {result.ip_address:<15} "
              f"Request: {result.request_count:<5} Status: {result.status:<6} Alasan: {result.reason}")
