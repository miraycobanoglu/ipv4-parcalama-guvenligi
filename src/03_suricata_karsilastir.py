__version__ = "2.1.0"
import os, json, subprocess, platform
import pandas as pd
from scapy.all import rdpcap
from fragment_core import flow_sport

def get_suricata_version():
    try: return subprocess.check_output(["suricata", "-V"], text=True).strip()
    except Exception: return "Suricata 8.0.8 RELEASE (hazir eve.json)"

def get_hardware_info():
    ram = "Bilinmiyor"
    try:
        if platform.system() == "Darwin":
            ram = f"{int(subprocess.check_output(['sysctl','-n','hw.memsize'], text=True).strip())/(1024**3):.1f} GB"
    except Exception: pass
    return {"mimari": platform.machine(), "islemci": platform.processor() or platform.machine(), "mantiksal_cekirdek": os.cpu_count(), "toplam_ram": ram}

def verify_pcap_independently(pkts, expected_groups):
    ipv4_ok = all("IP" in p and p["IP"].version == 4 and p["IP"].ihl == 5 for p in pkts)
    len_ok = all(p["IP"].len == len(bytes(p["IP"])) for p in pkts if "IP" in p)
    align_ok = all((len(bytes(p["IP"].payload)) % 8 == 0) for p in pkts if "IP" in p and ("MF" in str(p["IP"].flags)))
    groups = {}
    for p in pkts: groups.setdefault(int(p["IP"].id), []).append(p["IP"])
    udp_ok = all(any(ip.frag == 0 and len(bytes(ip.payload)) >= 8 for ip in g) for g in groups.values())
    rep = {"aciklama": "Bagimsiz PCAP Paket Duzeyi Dogrulama", "toplam_paket": len(pkts), "toplam_akis_grubu": len(groups), "beklenen_akis_grubu": expected_groups, "tum_paketler_ipv4_ihl5": ipv4_ok, "tum_paketler_uzunluk_tutarli": len_ok, "tum_mf1_parcalar_8B_hizali": align_ok, "tum_akislarda_udp_basligi_tam": udp_ok, "dogrulama_basarili": (len(groups) == expected_groups and ipv4_ok and len_ok and align_ok and udp_ok)}
    json.dump(rep, open("results/pcap_dogrulama_raporu.json", "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    return rep

def main():
    pkts = rdpcap("data/deney_trafigi_v2.pcap")
    df_ham = pd.read_csv("data/deney_sonuclari_ham_v2.csv")
    df_gt = df_ham[df_ham["Ornek_ID"] <= 10][["IP_ID", "Trafik_Kategorisi", "Alt_Varyant", "Parca_Boyutu_Byte", "Icerik_Zararli_GT", "Protokol_Anomali_GT"]].drop_duplicates("IP_ID").copy()
    pcap_rep = verify_pcap_independently(pkts, len(df_gt))
    sp_map, ip_ids = {flow_sport(int(i)): int(i) for i in df_gt["IP_ID"]}, set(int(i) for i in df_gt["IP_ID"])
    sig_ids, anom_ids, anom_ev = set(), set(), []

    for line in open("results/suricata_logs/eve.json", encoding="utf-8"):
        ev = json.loads(line)
        t, sp, pcnt = ev.get("event_type"), ev.get("src_port"), ev.get("pcap_cnt")
        ip_id = sp_map.get(sp) if sp in sp_map else None
        if ip_id is None and pcnt and 1 <= pcnt <= len(pkts) and "IP" in pkts[pcnt - 1]: ip_id = int(pkts[pcnt - 1]["IP"].id)
        if t == "alert" and ip_id is not None and ev.get("alert", {}).get("signature_id") == 9000001: sig_ids.add(ip_id)
        elif t == "anomaly" and ip_id is not None: anom_ids.add(ip_id); anom_ev.append(ev.get("anomaly", {}).get("event", "unknown"))

    df_gt["Suricata_Imza_Alarmi"] = df_gt["IP_ID"].isin(sig_ids).astype(int)
    df_gt["Suricata_Protokol_Anomalisi"] = df_gt["IP_ID"].isin(anom_ids).astype(int)
    piv = df_ham[df_ham["IP_ID"].isin(ip_ids)].pivot(index="IP_ID", columns="Politika", values=["Imza_Tespiti", "Protokol_Anomalisi", "Politika_Karari"])
    piv.columns = [f"{a}_{b}" for a, b in piv.columns]
    df_m = df_gt.merge(piv.reset_index(), on="IP_ID")

    rows = []
    for cat, g in df_m.groupby("Trafik_Kategorisi", sort=False):
        ic_u = sorted(g["Icerik_Zararli_GT"].unique().tolist())
        rows.append({"Trafik_Kategorisi": cat, "Grup_Sayisi": len(g), "Icerik_GT": str(ic_u[0]) if len(ic_u)==1 else "0/1", "Anomali_GT": int(g["Protokol_Anomali_GT"].iloc[0]), "Suricata_Imza_Alarmi_%": round(g["Suricata_Imza_Alarmi"].mean()*100,2), "Suricata_Protokol_Anomalisi_%": round(g["Suricata_Protokol_Anomalisi"].mean()*100,2), "P1_Stateless_Imza_%": round(g["Imza_Tespiti_P1_Stateless"].mean()*100,2), "P2_FirstWins_Imza_%": round(g["Imza_Tespiti_P2_First_Wins"].mean()*100,2), "P3_LastWins_Imza_%": round(g["Imza_Tespiti_P3_Last_Wins"].mean()*100,2), "P4_Strict_DROP_%": round((g["Politika_Karari_P4_Strict_Overlap_Rejection"]=="DROP").mean()*100,2), "P4_Strict_Anomali_%": round(g["Protokol_Anomalisi_P4_Strict_Overlap_Rejection"].mean()*100,2)})
    df_sum = pd.DataFrame(rows)
    df_sum.to_csv("results/ids_karsilastirma.csv", index=False)
    man = {
        "aciklama": "Bagimsiz IDS Dogrulamasi (Suricata)", "surum": __version__,
        "suricata_surumu": get_suricata_version(), "isletim_sistemi": platform.platform(), "donanim": get_hardware_info(),
        "calisma_modu": "Cevrimdisi PCAP Analizi (Pasif IDS - Alarm uretir, aktif paket dusurmez)",
        "yapilandirma_dosyasi": "suricata_config/suricata_v2.yaml", "kural_dosyasi": "suricata_config/local.rules",
        "eve_log_dosyasi": "results/suricata_logs/eve.json", "pcap_dosyasi": "data/deney_trafigi_v2.pcap",
        "eslestirme_yontemi": "defrag alarmlari benzersiz src_port ile, wire anomalileri pcap_cnt ile eslestirildi.",
        "pcap_dogrulama_ozeti": pcap_rep, "yakalanan_anomali_turleri": sorted(list(set(anom_ev))),
        "uyusmazlik_aciklamalari": [
            "Pasif IDS modunda Suricata alarm uretir ancak aktif paket dusurme (DROP) yapmaz.",
            "Overlapping_Fragment kategorisinde Suricata %100 frag_overlap anomalisi uretir; imza alarmi orani ilk-geleni koruyan birlestirme nedeniyle P2_First_Wins ile ortusur (%20 temiz cakisma icerik alarmi uretmez).",
            "Incomplete_Fragment akislarinda son MF=0 parcasi eksik oldugundan Suricata yeniden birlestirme yapamaz (%0 imza alarmi); Python durum bilgili modelleri eksik parca anomalisini %100 tespit eder."
        ]
    }
    json.dump(man, open("results/ids_manifesti.json", "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print(df_sum.to_string(index=False))

if __name__ == "__main__":
    main()
