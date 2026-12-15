__version__ = "2.1.0"
import os, json, time, random, socket, platform
import pandas as pd
import scapy
from scapy.all import IP, Raw, wrpcap, wrpcapng
from fragment_core import SIGNATURE, POLICIES, TRAFFIC_CATEGORIES, generate_traffic_case, validate_fragment_set, evaluate_policy

SEED = 20261201
FRAG_SIZES = [8, 16, 24, 32, 48, 64]
N_INDEPENDENT_SAMPLES = 100

def build_scapy_packets(frags):
    return [IP(src="127.0.0.1", dst="127.0.0.1", id=f.ip_id, ihl=f.ihl, flags=("MF" if f.mf else 0), frag=f.frag_offset, proto=17) / Raw(load=f.payload) for f in frags]

def run_empirical_pilot(rng):
    """36 aday hücreyi (6x6) fiilen test edip geçersiz 5 boyutlu Normal_Unfragmented hücresini eler."""
    tested, valid_cells, eliminated = [], [], []
    pid = 1000
    for cat in TRAFFIC_CATEGORIES:
        if cat == "Normal_Unfragmented":
            counts = []
            for fsize in FRAG_SIZES:
                pid += 1
                fr, _, _, _ = generate_traffic_case(cat, fsize, pid, rng)
                counts.append(len(fr))
                tested.append({"kategori": cat, "boyut": fsize, "parca_sayisi": len(fr), "gecerli": (fsize == FRAG_SIZES[0])})
                if fsize != FRAG_SIZES[0]:
                    eliminated.append({"kategori": cat, "boyut": fsize, "neden": "Parcalanmamis trafikte boyut faktoru degisiklik yaratmiyor (parca=1)"})
            valid_cells.append((cat, 0))
        else:
            for fsize in FRAG_SIZES:
                min_p = 999
                for _ in range(5):
                    pid += 1
                    fr, _, _, _ = generate_traffic_case(cat, fsize, pid, rng)
                    min_p = min(min_p, len(fr))
                ok = (min_p >= 2) if cat != "Incomplete_Fragment" else (min_p >= 1)
                tested.append({"kategori": cat, "boyut": fsize, "min_parca_sayisi": min_p, "gecerli": ok})
                if ok: valid_cells.append((cat, fsize))
                else: eliminated.append({"kategori": cat, "boyut": fsize, "neden": "Yetersiz parcalanma"})
    return valid_cells, {"surum": __version__, "SEED": SEED, "aday_hucre": len(tested), "ust_hedef_olcum": len(tested)*N_INDEPENDENT_SAMPLES*len(POLICIES), "elenen_hucre": len(eliminated), "elenen_olcum": len(eliminated)*N_INDEPENDENT_SAMPLES*len(POLICIES), "gecerli_hucre": len(valid_cells), "hedef_gecerli_olcum": len(valid_cells)*N_INDEPENDENT_SAMPLES*len(POLICIES), "ip_yuku_byte": 128, "elenen_detay": eliminated}

def main():
    rng = random.Random(SEED)
    cells, pilot_rep = run_empirical_pilot(rng)
    json.dump(pilot_rep, open("results/pilot_sonuclari.json", "w", encoding="utf-8"), ensure_ascii=False, indent=2)

    for w_id in range(50):
        w_frags, _, _, _ = generate_traffic_case("Tiny_Fragment", 16, 100 + w_id, rng)
        for pol in POLICIES: evaluate_policy(pol, w_frags)

    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(("127.0.0.1", 0))
    rx.settimeout(0.5)
    rx_port = rx.getsockname()[1]
    tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    rows, pcap_packets, ip_id_counter = [], [], 10000
    t0_all = time.perf_counter()
    for sample_idx in range(N_INDEPENDENT_SAMPLES):
        turn_cells = list(cells); rng.shuffle(turn_cells)
        for cat, fsize in turn_cells:
            ip_id_counter += 1
            frags, is_mal_gt, has_anom_gt, sub_var = generate_traffic_case(cat, fsize if fsize > 0 else 64, ip_id_counter, rng)
            val_meta = validate_fragment_set(frags)

            t_net0 = time.perf_counter()
            scapy_pkts = build_scapy_packets(frags)
            raw_list = [bytes(p) for p in scapy_pkts]
            raw_wire_bytes = sum(len(b) for b in raw_list)
            net_serialize_ms = (time.perf_counter() - t_net0) * 1000.0

            t_lb0 = time.perf_counter()
            for rb in raw_list:
                tx.sendto(rb, ("127.0.0.1", rx_port))
                rx.recv(2048)
            loopback_ms = (time.perf_counter() - t_lb0) * 1000.0

            if sample_idx < 10: pcap_packets.extend(scapy_pkts)
            turn_pols = list(POLICIES); rng.shuffle(turn_pols)
            for pol in turn_pols:
                t_m0 = time.perf_counter()
                sig_det, proto_anom, decision, _ = evaluate_policy(pol, frags)
                mem_ms = (time.perf_counter() - t_m0) * 1000.0
                rows.append({
                    "Ornek_ID": sample_idx + 1, "IP_ID": ip_id_counter, "Trafik_Kategorisi": cat, "Alt_Varyant": sub_var,
                    "Parca_Boyutu_Byte": fsize, "Parca_Sayisi": len(frags), "Toplam_Wire_Byte": raw_wire_bytes,
                    "Icerik_Zararli_GT": is_mal_gt, "Protokol_Anomali_GT": has_anom_gt,
                    "Gecerlilik_Length_OK": int(val_meta["length_ok"]), "Gecerlilik_Overlap": int(val_meta["has_overlap"]), "Gecerlilik_Complete": int(val_meta["is_complete"]),
                    "Politika": pol, "Imza_Tespiti": sig_det, "Protokol_Anomalisi": proto_anom, "Politika_Karari": decision,
                    "Bellek_Islem_Suresi_ms": round(mem_ms, 6), "Ag_Serilestirme_Suresi_ms": round(net_serialize_ms, 6), "Ag_Loopback_Gonderim_ms": round(loopback_ms, 6),
                })
    tx.close(); rx.close()
    df = pd.DataFrame(rows)
    df.to_csv("data/deney_sonuclari_ham_v2.csv", index=False)
    wrpcap("data/deney_trafigi_v2.pcap", pcap_packets)
    wrpcapng("data/deney_trafigi_v2.pcapng", pcap_packets)
    json.dump({"surum": __version__, "basarisiz_calisma": 0, "elenen_hucreler": pilot_rep["elenen_detay"], "eksik_veri_sayisi": int(df.isna().sum().sum())}, open("results/eksik_ve_elenen_deneyler.json", "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    manifest = {"proje": "IPv4 Paket Parcalama Guvenligi v2.1.0", "rastgelelik_tohumu_seed": SEED, "bagimsiz_ornek_sayisi": N_INDEPENDENT_SAMPLES, "gecerli_hucre_sayisi": len(cells), "toplam_paket_grubu": len(cells)*N_INDEPENDENT_SAMPLES, "toplam_politika_olcumu": len(df), "parca_boyutlari_byte": FRAG_SIZES, "politikalar": POLICIES, "trafik_kategorileri": TRAFFIC_CATEGORIES, "sentetik_imza": SIGNATURE.decode("ascii"), "pcap_paketi_sayisi": len(pcap_packets), "etiket_kombinasyonlari": {f"{k[0]}_{k[1]}": int(v) for k, v in df[df["Politika"]==POLICIES[0]].groupby(["Icerik_Zararli_GT","Protokol_Anomali_GT"]).size().items()}, "ortam_bilgisi": {"isletim_sistemi": platform.platform(), "mimari": platform.machine(), "cekirdek": os.cpu_count(), "python_surumu": platform.python_version(), "scapy_surumu": scapy.__version__, "pandas_surumu": pd.__version__}}
    json.dump(manifest, open("data/veri_manifesti.json", "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print(f"TAMAM ({time.perf_counter()-t0_all:.2f} sn) | Olcum: {len(df)} | PCAP: {len(pcap_packets)} paket | Etiketler: {manifest['etiket_kombinasyonlari']}")

if __name__ == "__main__":
    main()
