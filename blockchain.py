"""
blockchain.py
=============
TAHAP 6 — Implementasi Blockchain Sederhana (Single-Node, In-Memory)

Konsep:
    Blockchain berperan sebagai LAPISAN KEDUA pertahanan: mencatat SETIAP
    keputusan firewall (baik ALLOW maupun BLOCK) secara permanen dan
    tidak mudah diubah diam-diam (immutable).

    Setiap "block" memuat hash dari block sebelumnya (previous_hash).
    Jika isi sebuah block diubah, hash-nya akan berubah, sehingga
    keterhubungan rantai (chain) menjadi tidak valid -> inilah yang
    membuktikan sifat "ketahanan data terhadap perubahan setelah
    terekam" sesuai landasan teori proposal.

Catatan akademik:
    Ini adalah model BLOCKCHAIN SEDERHANA untuk tujuan ilustrasi/edukasi:
    single-node, in-memory, tanpa mekanisme konsensus multi-node, mining,
    atau smart contract. Tujuannya membuktikan KONSEP hash-chaining dan
    deteksi manipulasi data, bukan implementasi blockchain produksi.
"""

import hashlib
import json
from dataclasses import dataclass, asdict, field
from datetime import datetime
from typing import List, Tuple


@dataclass
class Block:
    """
    Representasi satu block dalam chain.

    Field:
        index          : urutan block (0 = genesis block)
        timestamp      : waktu pencatatan (format string agar mudah ditampilkan)
        device_id      : ID perangkat yang mencoba akses
        status         : "ALLOW" atau "BLOCK" (hasil dari modul Firewall)
        reason         : alasan keputusan firewall
        previous_hash  : hash dari block sebelumnya (kunci dari konsep chain)
        hash           : hash SHA-256 dari seluruh isi block ini
        ip_address     : alamat IP perangkat (opsional, diisi jika data
                         berasal dari dataset CSV; default string kosong
                         untuk aktivitas dari simulasi manual)
        request_count  : jumlah request perangkat dalam periode pengamatan
                         (opsional, diisi jika data berasal dari dataset CSV;
                         default None untuk aktivitas dari simulasi manual)
    """
    index: int
    timestamp: str
    device_id: str
    status: str
    reason: str
    previous_hash: str
    hash: str = field(default="")
    ip_address: str = field(default="")
    request_count: int = field(default=None)

    def compute_hash(self) -> str:
        """
        Menghitung SHA-256 dari isi block (tanpa field 'hash' itu sendiri).
        Data diserialisasi ke JSON dengan urutan key konsisten (sort_keys=True)
        agar hash selalu deterministik untuk isi yang sama.

        Field ip_address dan request_count IKUT dihitung dalam hash, sehingga
        jika salah satu nilai tersebut diubah secara tidak sah, hash block
        akan berubah dan terdeteksi tidak valid oleh verify_chain().
        """
        block_content = {
            "index": self.index,
            "timestamp": self.timestamp,
            "device_id": self.device_id,
            "status": self.status,
            "reason": self.reason,
            "previous_hash": self.previous_hash,
            "ip_address": self.ip_address,
            "request_count": self.request_count,
        }
        block_string = json.dumps(block_content, sort_keys=True)
        return hashlib.sha256(block_string.encode()).hexdigest()


class Blockchain:
    """
    Rantai block (chain) sederhana yang disimpan di memori (list of Block).

    Setiap pemanggilan add_block() akan:
        1. Membuat block baru dengan previous_hash = hash block terakhir
        2. Menghitung hash block baru tersebut
        3. Menambahkannya ke dalam chain
    """

    GENESIS_PREVIOUS_HASH = "0" * 64  # representasi "tidak ada block sebelumnya"

    def __init__(self):
        self.chain: List[Block] = []
        self._create_genesis_block()

    def _create_genesis_block(self):
        """
        Membuat block pertama (genesis block) sebagai titik awal chain.
        Genesis block tidak merepresentasikan aktivitas perangkat nyata,
        hanya penanda awal rantai.
        """
        genesis = Block(
            index=0,
            timestamp=self._now(),
            device_id="GENESIS",
            status="INFO",
            reason="Block awal sistem (inisialisasi blockchain)",
            previous_hash=self.GENESIS_PREVIOUS_HASH,
        )
        genesis.hash = genesis.compute_hash()
        self.chain.append(genesis)

    @staticmethod
    def _now() -> str:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def get_latest_block(self) -> Block:
        return self.chain[-1]

    # ------------------------------------------------------------------
    # Fungsi inti: pencatatan aktivitas
    # ------------------------------------------------------------------
    def add_block(self, device_id: str, status: str, reason: str,
                   ip_address: str = "", request_count: int = None) -> Block:
        """
        Mencatat satu aktivitas (hasil pemeriksaan firewall) sebagai block baru.

        Dipanggil dari GUI setelah Firewall.check_access() atau
        Firewall.check_access_from_dataset() menghasilkan keputusan
        ALLOW/BLOCK. Block baru otomatis terhubung ke block sebelumnya
        melalui previous_hash.

        Parameter ip_address dan request_count bersifat OPSIONAL (default
        kosong) agar pemanggilan dari simulasi manual (Tahap 7) yang tidak
        memiliki data tersebut tetap berfungsi tanpa perubahan.
        """
        previous_block = self.get_latest_block()
        new_block = Block(
            index=previous_block.index + 1,
            timestamp=self._now(),
            device_id=device_id,
            status=status,
            reason=reason,
            previous_hash=previous_block.hash,
            ip_address=ip_address,
            request_count=request_count,
        )
        new_block.hash = new_block.compute_hash()
        self.chain.append(new_block)
        return new_block

    # ------------------------------------------------------------------
    # Fungsi verifikasi integritas (membuktikan sifat immutable)
    # ------------------------------------------------------------------
    def verify_chain(self) -> Tuple[bool, str]:
        """
        Memverifikasi integritas seluruh chain dengan cara:
            1. Menghitung ulang hash setiap block dari isinya
            2. Membandingkan dengan hash yang tersimpan
            3. Memastikan previous_hash setiap block cocok dengan hash
               block sebelumnya

        Mengembalikan tuple (is_valid: bool, message: str).

        Fungsi ini mendemonstrasikan langsung klaim teori bahwa
        blockchain "sulit diubah" -- jika ada satu field saja yang
        diubah secara manual pada salah satu block, fungsi ini akan
        mendeteksinya.
        """
        for i in range(1, len(self.chain)):
            current = self.chain[i]
            previous = self.chain[i - 1]

            # Cek 1: apakah hash block ini masih sesuai isinya?
            recalculated_hash = current.compute_hash()
            if current.hash != recalculated_hash:
                return False, (
                    f"Manipulasi terdeteksi pada block ke-{current.index} "
                    f"(hash tidak sesuai dengan isi data)"
                )

            # Cek 2: apakah keterhubungan chain masih valid?
            if current.previous_hash != previous.hash:
                return False, (
                    f"Manipulasi terdeteksi pada block ke-{current.index} "
                    f"(previous_hash tidak cocok dengan block sebelumnya)"
                )

        return True, "Blockchain valid — tidak ada manipulasi terdeteksi"

    # ------------------------------------------------------------------
    # Utilitas untuk GUI / statistik
    # ------------------------------------------------------------------
    def get_activity_blocks(self) -> List[Block]:
        """Mengembalikan seluruh block KECUALI genesis block (hanya aktivitas nyata)."""
        return self.chain[1:]

    def to_dict_list(self) -> List[dict]:
        """Mengonversi seluruh chain menjadi list of dict, untuk ditampilkan
        di tabel GUI atau diproses dengan pandas (Tahap 8)."""
        return [asdict(block) for block in self.chain]

    def export_to_csv(self, filepath: str, include_genesis: bool = False) -> int:
        """
        Mengekspor riwayat blockchain ke file CSV menggunakan pandas.

        Parameter:
            filepath        : path file CSV tujuan
            include_genesis : jika True, block genesis (index 0) ikut diekspor

        Mengembalikan jumlah baris (block) yang diekspor.

        Fungsi ini melengkapi siklus "Muat Dataset -> Proses -> Ekspor Hasil",
        sehingga hasil pemrosesan firewall+blockchain terhadap suatu dataset
        dapat disimpan kembali sebagai bukti/lampiran hasil penelitian.
        """
        import pandas as pd

        blocks = self.chain if include_genesis else self.get_activity_blocks()
        records = [asdict(block) for block in blocks]
        df = pd.DataFrame(records)
        df.to_csv(filepath, index=False)
        return len(records)

    def tamper_block_for_demo(self, index: int, new_status: str = "ALLOW") -> bool:
        """
        FUNGSI KHUSUS DEMO/PENGUJIAN:
        Mengubah isi sebuah block secara paksa TANPA menghitung ulang hash-nya,
        untuk mensimulasikan skenario "serangan manipulasi data".

        Tujuan: membuktikan bahwa verify_chain() dapat mendeteksi perubahan ini.
        Fungsi ini SENGAJA tidak dipakai pada alur normal aplikasi -- hanya
        dipanggil dari menu pengujian/demo integritas jika diperlukan.
        """
        for block in self.chain:
            if block.index == index:
                block.status = new_status  # hash TIDAK diperbarui -> akan terdeteksi tidak valid
                return True
        return False


# ----------------------------------------------------------------------
# Pengujian mandiri modul (jalankan: python blockchain.py)
# ----------------------------------------------------------------------
if __name__ == "__main__":
    bc = Blockchain()

    print("=== Pengujian Modul Blockchain (mode manual, tanpa ip/request) ===")
    bc.add_block("Sensor01", "ALLOW", "Perangkat terdaftar pada whitelist")
    bc.add_block("Unknown_X92", "BLOCK", "Perangkat tidak dikenal / tidak terdaftar")
    bc.add_block("Camera01", "ALLOW", "Perangkat terdaftar pada whitelist",
                 ip_address="192.168.1.11", request_count=42)

    for block in bc.chain:
        print(f"[{block.index}] {block.device_id:<15} {block.status:<6} "
              f"ip={block.ip_address or '-':<15} req={block.request_count} "
              f"hash={block.hash[:12]}... prev={block.previous_hash[:12]}...")

    valid, message = bc.verify_chain()
    print(f"\nVerifikasi awal -> {valid} | {message}")

    # Simulasi manipulasi data untuk membuktikan deteksi
    print("\n--- Simulasi manipulasi block ke-2 (mengubah BLOCK menjadi ALLOW) ---")
    bc.tamper_block_for_demo(index=2, new_status="ALLOW")
    valid, message = bc.verify_chain()
    print(f"Verifikasi setelah manipulasi -> {valid} | {message}")

    # Pengujian export CSV
    print("\n--- Pengujian export_to_csv() ---")
    jumlah = bc.export_to_csv("/tmp/test_export_blockchain.csv")
    print(f"Berhasil mengekspor {jumlah} baris ke /tmp/test_export_blockchain.csv")
