__version__ = "2.1.0"
import os, json, time, random, platform, tracemalloc
import pandas as pd
from fragment_core import POLICIES, TRAFFIC_CATEGORIES, generate_traffic_case, evaluate_policy

FRAG_SIZES = [8, 16, 24, 32, 48, 64]

def get_load_avg():
    try: return [round(x, 3) for x in os.getloadavg()]
    except Exception: return None

def measure_system_resources():
    rng = random.Random(20261201)
    load_before = get_load_avg()
    batch = [generate_traffic_case(TRAFFIC_CATEGORIES[i % len(TRAFFIC_CATEGORIES)], FRAG_SIZES[(i // len(TRAFFIC_CATEGORIES)) % len(FRAG_SIZES)], 50000 + i, rng)[0] for i in range(5000)]

    rows = []
    for pol in POLICIES:
        for b in batch[:200]: evaluate_policy(pol, b)
        tracemalloc.start()
        tw0, tc0 = time.perf_counter(), time.process_time()
        for b in batch: evaluate_policy(pol, b)
        tc1, tw1 = time.process_time(), time.perf_counter()
        _, peak_b = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        ws, cs = tw1 - tw0, tc1 - tc0
        rows.append({"Politika": pol, "Test_Grubu_Sayisi": len(batch), "Toplam_Sure_sn": round(ws, 5), "Throughput_grup_sn": round(len(batch)/ws, 1), "CPU_Suresi_sn": round(cs, 5), "CPU_Kullanimi_%": round((cs/ws)*100.0, 2), "Tepe_Bellek_KB": round(peak_b/1024.0, 2)})

    load_after = get_load_avg()
    df_res = pd.DataFrame(rows)
    df_res.to_csv("results/kaynak_tuketimi_ozet.csv", index=False)
    rep = {"surum": __version__, "test_grubu": len(batch), "parca_boyutlari": FRAG_SIZES, "kategoriler": TRAFFIC_CATEGORIES, "sistem_yuku_oncesi_loadavg": load_before, "sistem_yuku_sonrasi_loadavg": load_after, "isletim_sistemi": platform.platform(), "cekirdek": os.cpu_count(), "sonuclar": rows}
    json.dump(rep, open("results/sistem_yuku_ve_kaynak_raporu.json", "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print(df_res.to_string(index=False))
    print("Sistem yuku (once -> sonra):", load_before, "->", load_after)

if __name__ == "__main__":
    measure_system_resources()
