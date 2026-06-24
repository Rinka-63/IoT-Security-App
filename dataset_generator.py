"""
dataset_generator.py
=====================
TAHAP 11 — Pembuat Dataset Simulasi Aktivitas Perangkat IoT

Tujuan:
    Menghasilkan file dataset CSV yang merepresentasikan data sekunder
    aktivitas lalu lintas jaringan IoT, sesuai dengan metodologi penelitian
    (Bab III, poin 9.a.2 - Sumber Data): "Dataset yang digunakan merupakan
    data penelitian sebelumnya tentang aktivitas perangkat IoT, berisi
    informasi terkait akses perangkat dan status aktivitas untuk pengujian
    keamanan."

PENTING - Kejujuran akademik:
    Dataset yang dihasilkan skrip ini adalah DATA SIMULASI, bukan data hasil
    pengukuran sungguhan dari jaringan IoT nyata. Dataset disusun berdasarkan
    karakteristik umum lalu lintas jaringan IoT dan pola serangan (mis. akses
    tidak sah, flooding/DDoS) yang dijelaskan pada tinjauan pustaka dan
    landasan teori penelitian ini, BUKAN hasil pengukuran dari perangkat
    fisik. Hal ini sesuai dengan batasan masalah penelitian: "Hasil penelitian
    hanya berfokus pada pencegahan serangan cyber di jaringan IoT, bukan
    pada pengembangan hardware IoT secara menyeluruh."

    Kalimat yang SEBAIKNYA digunakan saat melaporkan sumber dataset ini:
        "Dataset simulasi disusun berdasarkan karakteristik lalu lintas
        jaringan IoT dan skenario serangan yang diperoleh dari studi
        literatur."
    Hindari kalimat yang menyiratkan dataset ini adalah data pengukuran
    nyata dari perangkat IoT fisik.

Struktur kolom dataset:
    device_id      : ID perangkat (gabungan perangkat terdaftar & asing/penyerang)
    ip_address     : alamat IP simulasi perangkat tersebut
    request_count  : jumlah request yang dikirim perangkat dalam satu periode
                     pengamatan simulasi
    label          : label REFERENSI/GROUND TRUTH ("Normal" atau "Attack"),
                     dipakai HANYA untuk mengukur akurasi sistem setelah
                     diproses -- BUKAN dipakai oleh firewall untuk memutuskan
                     ALLOW/BLOCK (firewall tetap memutuskan secara independen
                     berdasarkan whitelist + ambang batas request, lihat
                     firewall.py).

Cara menjalankan:
    python dataset_generator.py
    -> menghasilkan file dataset_iot.csv di folder yang sama
"""

import csv
import random


# Perangkat yang SAH/terdaftar (akan dimasukkan ke whitelist firewall saat
# dataset ini diproses). Harus konsisten dengan DEFAULT_DEVICES di main_app.py
LEGITIMATE_DEVICES = ["Sensor01", "Camera01", "Lamp01", "Thermostat01", "SmartLock01"]

# Pola ID perangkat asing/penyerang (TIDAK akan terdaftar di whitelist)
ATTACKER_PREFIXES = ["Unknown", "Spoofed_Device", "Intruder", "Rogue_Node", "Malicious_Bot"]


def random_ip(subnet_normal: bool = True) -> str:
    """
    Menghasilkan alamat IP simulasi.
    subnet_normal=True  -> meniru rentang IP jaringan lokal wajar (192.168.1.x)
    subnet_normal=False -> meniru rentang IP asing/luar (10.x.x.x atau acak)
    """
    if subnet_normal:
        return f"192.168.1.{random.randint(2, 250)}"
    else:
        return f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"


def generate_normal_row():
    """
    Menghasilkan satu baris data NORMAL:
    - device_id diambil dari perangkat yang terdaftar (LEGITIMATE_DEVICES)
    - request_count rendah-wajar (mensimulasikan pola pemakaian normal,
      misalnya sensor mengirim data secara periodik dalam jumlah kecil)
    - label = "Normal"
    """
    device_id = random.choice(LEGITIMATE_DEVICES)
    ip_address = random_ip(subnet_normal=True)
    request_count = random.randint(5, 80)   # wajar, di bawah ambang batas firewall (100)
    label = "Normal"
    return device_id, ip_address, request_count, label


def generate_attack_row():
    """
    Menghasilkan satu baris data SERANGAN (Attack), dengan DUA jenis skenario
    yang mencerminkan dua mekanisme deteksi pada firewall (lihat firewall.py):

    Skenario A - Perangkat asing (tidak terdaftar pada whitelist):
        device_id berupa ID acak dari ATTACKER_PREFIXES. Akan diblokir oleh
        firewall pada tahap whitelist check, berapapun request_count-nya.

    Skenario B - Perangkat sah namun volume request abnormal tinggi:
        device_id berasal dari LEGITIMATE_DEVICES, tetapi request_count
        sangat tinggi (>100) -- mensimulasikan perangkat sah yang disusupi
        dan dijadikan bagian botnet untuk serangan flooding/DDoS, sesuai
        landasan teori penelitian mengenai serangan DDoS pada IoT.
    """
    if random.random() < 0.5:
        # Skenario A: perangkat asing
        device_id = f"{random.choice(ATTACKER_PREFIXES)}_{random.randint(10, 99)}"
        ip_address = random_ip(subnet_normal=False)
        request_count = random.randint(50, 300)  # bervariasi, tidak relevan karena pasti BLOCK
    else:
        # Skenario B: perangkat sah tapi request abnormal (indikasi DDoS/flooding)
        device_id = random.choice(LEGITIMATE_DEVICES)
        ip_address = random_ip(subnet_normal=True)
        request_count = random.randint(120, 500)  # di atas ambang batas firewall (100)

    label = "Attack"
    return device_id, ip_address, request_count, label


def generate_dataset(total_rows: int = 200, attack_ratio: float = 0.35, seed: int = 42):
    """
    Menghasilkan dataset lengkap berisi campuran baris Normal dan Attack.

    Parameter:
        total_rows    : jumlah total baris yang dihasilkan
        attack_ratio  : proporsi baris yang berlabel "Attack" (0.0 - 1.0)
        seed          : seed random agar dataset dapat direproduksi ulang
                        dengan hasil yang identik (penting untuk pengujian
                        yang dapat diulang/reproducible research)

    Mengembalikan list of tuple (device_id, ip_address, request_count, label),
    dengan urutan baris diacak (shuffle) agar tidak terkelompok berurutan
    Normal-semua lalu Attack-semua (lebih realistis).
    """
    random.seed(seed)

    jumlah_attack = int(total_rows * attack_ratio)
    jumlah_normal = total_rows - jumlah_attack

    rows = [generate_normal_row() for _ in range(jumlah_normal)]
    rows += [generate_attack_row() for _ in range(jumlah_attack)]

    random.shuffle(rows)
    return rows


def save_dataset_to_csv(rows, filepath: str = "dataset_iot.csv"):
    """Menyimpan dataset (list of tuple) ke file CSV dengan header kolom."""
    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["device_id", "ip_address", "request_count", "label"])
        writer.writerows(rows)


# ----------------------------------------------------------------------
# Eksekusi mandiri (jalankan: python dataset_generator.py)
# ----------------------------------------------------------------------
if __name__ == "__main__":
    dataset = generate_dataset(total_rows=200, attack_ratio=0.35, seed=42)
    save_dataset_to_csv(dataset, "dataset_iot.csv")

    jumlah_normal = sum(1 for row in dataset if row[3] == "Normal")
    jumlah_attack = sum(1 for row in dataset if row[3] == "Attack")

    print("=== Dataset Berhasil Dibuat ===")
    print(f"Total baris     : {len(dataset)}")
    print(f"Label Normal    : {jumlah_normal}")
    print(f"Label Attack    : {jumlah_attack}")
    print(f"Disimpan sebagai: dataset_iot.csv")
    print()
    print("Contoh 5 baris pertama:")
    print(f"{'device_id':<20}{'ip_address':<16}{'request_count':<16}{'label'}")
    for row in dataset[:5]:
        print(f"{row[0]:<20}{row[1]:<16}{row[2]:<16}{row[3]}")
