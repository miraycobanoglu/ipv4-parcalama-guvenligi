__version__ = "2.2.0"
import os
import sys
import json
import time
import random
import platform
import resource
import subprocess
import tracemalloc
import numpy as np
import pandas as pd
import scapy
import scipy
import matplotlib
from fragment_core import POLICIES, TRAFFIC_CATEGORIES, generate_traffic_case, evaluate_policy

FRAG_SIZES = [8, 16, 24, 32, 48, 64]
BATCH_SIZE = 5000
N_RUNS = 10
BASE_SEED = 20261201


def get_load_avg():
    try:
        return [round(x, 3) for x in os.getloadavg()]
    except Exception:
        return None


def get_cpu_model():
    try:
        if platform.system() == "Darwin":
            return subprocess.check_output(
                ["sysctl", "-n", "machdep.cpu.brand_string"], text=True
            ).strip()
        return platform.processor() or platform.machine()
    except Exception:
        return platform.processor() or platform.machine()


def get_total_ram_gb():
    try:
        if platform.system() == "Darwin":
            mem_bytes = int(
                subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True).strip()
            )
            return round(mem_bytes / (1024 ** 3), 2)
    except Exception:
        pass
    return None


def get_process_rss_mb():
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if platform.system() == "Darwin":
        return round(rss / (1024 ** 2), 2)
    return round(rss / 1024.0, 2)


def measure_system_resources():
    cpu_count = os.cpu_count() or 1
    load_initial = get_load_avg()

    rng = random.Random(BASE_SEED)
    batch = [
        generate_traffic_case(
            TRAFFIC_CATEGORIES[i % len(TRAFFIC_CATEGORIES)],
            FRAG_SIZES[(i // len(TRAFFIC_CATEGORIES)) % len(FRAG_SIZES)],
            50000 + i,
            rng,
        )[0]
        for i in range(BATCH_SIZE)
    ]

    for pol in POLICIES:
        for b in batch[:200]:
            evaluate_policy(pol, b)

    run_records = []
    run_loads = []

    for run_id in range(1, N_RUNS + 1):
        order_rng = random.Random(BASE_SEED + run_id)
        pol_order = list(POLICIES)
        order_rng.shuffle(pol_order)

        load_before = get_load_avg()
        for pol in pol_order:
            tracemalloc.start()
            tw0, tc0 = time.perf_counter(), time.process_time()
            for b in batch:
                evaluate_policy(pol, b)
            tc1, tw1 = time.process_time(), time.perf_counter()
            _, peak_b = tracemalloc.get_traced_memory()
            tracemalloc.stop()

            ws = tw1 - tw0
            cs = tc1 - tc0
            cpu_ratio_single_core = min((cs / ws) * 100.0, 100.0) if ws > 0 else 0.0
            cpu_share_total_system = cpu_ratio_single_core / cpu_count

            run_records.append({
                "Tekrar_ID": run_id,
                "Politika": pol,
                "Test_Grubu_Sayisi": len(batch),
                "Toplam_Sure_sn": round(ws, 6),
                "Grup_Basi_Sure_ms": round((ws / len(batch)) * 1000.0, 6),
                "Throughput_grup_sn": round(len(batch) / ws, 2),
                "CPU_Suresi_sn": round(cs, 6),
                "Tek_Cekirdek_CPU_Orani_%": round(cpu_ratio_single_core, 2),
                "Sistem_Geneli_CPU_Payi_%": round(cpu_share_total_system, 2),
                "Python_Yigin_Tepe_Bellek_KB": round(peak_b / 1024.0, 2),
                "Surec_Tepe_RSS_MB": get_process_rss_mb(),
            })
        load_after = get_load_avg()
        run_loads.append({
            "Tekrar_ID": run_id,
            "loadavg_oncesi": load_before,
            "loadavg_sonrasi": load_after,
        })

    load_final = get_load_avg()

    df_runs = pd.DataFrame(run_records)
    df_runs.to_csv("results/kaynak_tuketimi_tekrarlar.csv", index=False)

    summary_rows = []
    for pol in POLICIES:
        sub = df_runs[df_runs["Politika"] == pol]
        q25_s, q75_s = np.percentile(sub["Toplam_Sure_sn"], [25, 75])
        q25_t, q75_t = np.percentile(sub["Throughput_grup_sn"], [25, 75])
        summary_rows.append({
            "Politika": pol,
            "Tekrar_Sayisi": N_RUNS,
            "Test_Grubu_Sayisi": BATCH_SIZE,
            "Toplam_Sure_Ort_sn": round(float(sub["Toplam_Sure_sn"].mean()), 5),
            "Toplam_Sure_SS_sn": round(float(sub["Toplam_Sure_sn"].std(ddof=1)), 5),
            "Toplam_Sure_Medyan_sn": round(float(sub["Toplam_Sure_sn"].median()), 5),
            "Toplam_Sure_IQR_sn": round(float(q75_s - q25_s), 5),
            "Throughput_Ort_grup_sn": round(float(sub["Throughput_grup_sn"].mean()), 1),
            "Throughput_SS_grup_sn": round(float(sub["Throughput_grup_sn"].std(ddof=1)), 1),
            "Throughput_Medyan_grup_sn": round(float(sub["Throughput_grup_sn"].median()), 1),
            "Throughput_IQR_grup_sn": round(float(q75_t - q25_t), 1),
            "CPU_Suresi_Ort_sn": round(float(sub["CPU_Suresi_sn"].mean()), 5),
            "Tek_Cekirdek_CPU_Orani_Ort_%": round(float(sub["Tek_Cekirdek_CPU_Orani_%"].mean()), 2),
            "Sistem_Geneli_CPU_Payi_Ort_%": round(float(sub["Sistem_Geneli_CPU_Payi_%"].mean()), 2),
            "Python_Yigin_Tepe_Bellek_Ort_KB": round(float(sub["Python_Yigin_Tepe_Bellek_KB"].mean()), 2),
            "Python_Yigin_Tepe_Bellek_Maks_KB": round(float(sub["Python_Yigin_Tepe_Bellek_KB"].max()), 2),
            "Surec_Tepe_RSS_MB": round(float(sub["Surec_Tepe_RSS_MB"].max()), 2),
        })

    df_summary = pd.DataFrame(summary_rows)
    df_summary.to_csv("results/kaynak_tuketimi_ozet.csv", index=False)

    rep = {
        "surum": __version__,
        "tarih_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tekrar_sayisi": N_RUNS,
        "test_grubu_tekrar_basi": BATCH_SIZE,
        "parca_boyutlari": FRAG_SIZES,
        "kategoriler": TRAFFIC_CATEGORIES,
        "olcum_metodolojisi": {
            "cpu_hesaplama": "Tek is parcacikli Python surecinde CPU suresi (time.process_time) / duvar saati suresi (time.perf_counter) orani tek cekirdek doygunlugunu (en fazla %100), bunun mantiksal cekirdek sayisina bolumu sistem geneli CPU payini verir.",
            "bellek_kapsami": "Python_Yigin_Tepe_Bellek_KB yalnizca politika degerlendirme dongusu sirasinda tracemalloc ile izlenen Python yigin (heap) artisini; Surec_Tepe_RSS_MB ise Python yorumlayicisi ve kutuphaneler dahil surecin os/ru_maxrss tepe yerlesik bellegini gosterir."
        },
        "ortam_bilgileri": {
            "isletim_sistemi": platform.platform(),
            "islemci": get_cpu_model(),
            "mimari": platform.machine(),
            "mantiksal_cekirdek": cpu_count,
            "toplam_ram_gb": get_total_ram_gb(),
            "python_surumu": sys.version.split()[0],
            "kutuphaneler": {
                "scapy": getattr(scapy, "__version__", "bilinmiyor"),
                "pandas": pd.__version__,
                "numpy": np.__version__,
                "scipy": scipy.__version__,
                "matplotlib": matplotlib.__version__,
            }
        },
        "sistem_yuku_baslangic_loadavg": load_initial,
        "sistem_yuku_bitis_loadavg": load_final,
        "tekrar_bazli_sistem_yuku": run_loads,
        "ozet_sonuclar": summary_rows,
    }
    with open("results/sistem_yuku_ve_kaynak_raporu.json", "w", encoding="utf-8") as f:
        json.dump(rep, f, ensure_ascii=False, indent=2)

    print(df_summary.to_string(index=False))
    print("Sistem yuku (baslangic -> bitis):", load_initial, "->", load_final)
    print("Ortam:", rep["ortam_bilgileri"])


if __name__ == "__main__":
    measure_system_resources()
