__version__ = "2.1.0"
import json
import numpy as np
import pandas as pd
from scipy import stats
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

plt.rcParams["font.family"] = "DejaVu Sans"
plt.rcParams["axes.unicode_minus"] = False

POLICIES = [
    "P1_Stateless",
    "P2_First_Wins",
    "P3_Last_Wins",
    "P4_Strict_Overlap_Rejection",
]

POL_SHORT = {
    "P1_Stateless": "P1: Stateless",
    "P2_First_Wins": "P2: First-Wins",
    "P3_Last_Wins": "P3: Last-Wins",
    "P4_Strict_Overlap_Rejection": "P4: Strict Overlap Rej.",
}

def compute_confusion(y_true: np.ndarray, y_pred: np.ndarray) -> dict:
    tp = int(np.sum((y_true == 1) & (y_pred == 1)))
    fp = int(np.sum((y_true == 0) & (y_pred == 1)))
    tn = int(np.sum((y_true == 0) & (y_pred == 0)))
    fn = int(np.sum((y_true == 1) & (y_pred == 0)))
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return {
        "TP": tp, "FP": fp, "TN": tn, "FN": fn,
        "Precision_%": round(precision * 100, 2),
        "Recall_%": round(recall * 100, 2),
        "F1_Skoru_%": round(f1 * 100, 2),
        "FPR_%": round(fpr * 100, 2),
    }

def bootstrap_ci(values: np.ndarray, stat_fn=np.median, n_boot: int = 2000, seed: int = 2026) -> tuple:
    rng = np.random.default_rng(seed)
    n = len(values)
    boot_stats = np.empty(n_boot)
    for i in range(n_boot):
        sample = rng.choice(values, size=n, replace=True)
        boot_stats[i] = stat_fn(sample)
    return float(np.percentile(boot_stats, 2.5)), float(np.percentile(boot_stats, 97.5))

def holm_correction(p_values: list) -> list:
    m = len(p_values)
    indexed = sorted(enumerate(p_values), key=lambda x: x[1])
    corrected = [0.0] * m
    prev = 0.0
    for rank, (orig_idx, p) in enumerate(indexed):
        adj = min(1.0, max(prev, p * (m - rank)))
        corrected[orig_idx] = adj
        prev = adj
    return corrected

def main():
    df = pd.read_csv("data/deney_sonuclari_ham_v2.csv")
    df["Politika_Engel_Pred"] = (df["Politika_Karari"] == "DROP").astype(int)
    df["Guvenlik_Olayi_GT"] = ((df["Icerik_Zararli_GT"] == 1) | (df["Protokol_Anomali_GT"] == 1)).astype(int)

    # 1. İçerik/Tehdit Engelleme ve İmza Tespiti Karışıklık Matrisleri
    content_rows = []
    anomaly_rows = []
    for pol in POLICIES:
        sub = df[df["Politika"] == pol]
        # Politika koruma kararı (DROP vs ALLOW) — Gerçek zararlı trafik (Icerik_Zararli_GT)
        cm_dec = compute_confusion(sub["Guvenlik_Olayi_GT"].values, sub["Politika_Engel_Pred"].values)
        cm_dec["Politika"] = pol
        cm_dec["Degerlendirme_Turu"] = "Politika_Koruma_Karari (DROP)"
        content_rows.append(cm_dec)

        # Saf imza tespiti (Imza_Tespiti) — Tamamlanmış zararlı içerik üzerinde
        cm_sig = compute_confusion(sub["Icerik_Zararli_GT"].values, sub["Imza_Tespiti"].values)
        cm_sig["Politika"] = pol
        cm_sig["Degerlendirme_Turu"] = "Saf_Imza_Tespiti"
        content_rows.append(cm_sig)

        # Protokol anomalisi karışıklık matrisi (Protokol_Anomalisi vs Protokol_Anomali_GT)
        cm_anom = compute_confusion(sub["Protokol_Anomali_GT"].values, sub["Protokol_Anomalisi"].values)
        cm_anom["Politika"] = pol
        anomaly_rows.append(cm_anom)

    df_content_cm = pd.DataFrame(content_rows)[
        ["Politika", "Degerlendirme_Turu", "TP", "FP", "TN", "FN", "Precision_%", "Recall_%", "F1_Skoru_%", "FPR_%"]
    ]
    df_anom_cm = pd.DataFrame(anomaly_rows)[
        ["Politika", "TP", "FP", "TN", "FN", "Precision_%", "Recall_%", "F1_Skoru_%", "FPR_%"]
    ]
    df_content_cm.to_csv("results/icerik_tespit_metrikleri.csv", index=False)
    df_anom_cm.to_csv("results/anomali_tespit_metrikleri.csv", index=False)

    # 2. Bağımsız örnek düzeyinde (Ornek_ID = 1..100) Gecikme ve %95 Bootstrap CI
    # Her bağımsız içerik örneğinin (Ornek_ID) ortalama bellek işlem süresi alınarak n=100 bağımsız birim oluşturulur
    indep_df = (
        df.groupby(["Politika", "Ornek_ID"], as_index=False)["Bellek_Islem_Suresi_ms"]
        .mean()
    )

    lat_rows = []
    for pol in POLICIES:
        vals = indep_df[indep_df["Politika"] == pol]["Bellek_Islem_Suresi_ms"].values
        med = float(np.median(vals))
        q25, q75 = float(np.percentile(vals, 25)), float(np.percentile(vals, 75))
        iqr = q75 - q25
        p95 = float(np.percentile(vals, 95))
        p99 = float(np.percentile(vals, 99))
        mean_v = float(np.mean(vals))
        ci_low, ci_high = bootstrap_ci(vals, stat_fn=np.median, n_boot=2000, seed=2026)
        lat_rows.append({
            "Politika": pol,
            "Bagimsiz_Ornek_n": len(vals),
            "Ortalama_ms": round(mean_v, 5),
            "Medyan_ms": round(med, 5),
            "IQR_ms": round(iqr, 5),
            "P95_ms": round(p95, 5),
            "P99_ms": round(p99, 5),
            "Medyan_95GA_Alt_ms": round(ci_low, 5),
            "Medyan_95GA_Ust_ms": round(ci_high, 5),
        })

    df_lat = pd.DataFrame(lat_rows)
    df_lat.to_csv("results/gecikme_bootstrap_ozet.csv", index=False)

    # 3. Eşleştirilmiş Friedman ve Holm-Düzeltmeli Wilcoxon Testleri (n = 100 bağımsız örnek birimi)
    piv = indep_df.pivot(index="Ornek_ID", columns="Politika", values="Bellek_Islem_Suresi_ms")[POLICIES]
    friedman_stat, friedman_p = stats.friedmanchisquare(
        piv["P1_Stateless"], piv["P2_First_Wins"], piv["P3_Last_Wins"], piv["P4_Strict_Overlap_Rejection"]
    )
    n_samples = len(piv)
    k_groups = len(POLICIES)
    kendalls_w = float(friedman_stat / (n_samples * (k_groups - 1)))

    pairs = []
    raw_ps = []
    for i in range(k_groups):
        for j in range(i + 1, k_groups):
            p1_name, p2_name = POLICIES[i], POLICIES[j]
            x = piv[p1_name].values
            y = piv[p2_name].values
            w_stat, p_val = stats.wilcoxon(x, y)
            # Etki büyüklüğü: r = Z / sqrt(N) yaklaşık hesabı
            diff = x - y
            diff_nz = diff[diff != 0]
            n_nz = len(diff_nz)
            z_approx = stats.norm.ppf(p_val / 2.0) if p_val > 0 else -8.0
            eff_r = abs(float(z_approx)) / np.sqrt(n_nz) if n_nz > 0 else 0.0
            pairs.append({
                "Karsilastirma": f"{POL_SHORT[p1_name]} vs {POL_SHORT[p2_name]}",
                "Orneklem_Birimi": "Bagimsiz_Ornek_ID (n=100)",
                "Friedman_Chi2": round(float(friedman_stat), 4),
                "Friedman_p": f"{friedman_p:.3e}",
                "Kendalls_W": round(kendalls_w, 4),
                "Wilcoxon_W": float(w_stat),
                "Ham_p": p_val,
                "Etki_Buyuklugu_r": round(min(1.0, eff_r), 4),
            })
            raw_ps.append(float(p_val))

    adj_ps = holm_correction(raw_ps)
    for idx, row in enumerate(pairs):
        row["Holm_Duzeltmeli_p"] = f"{adj_ps[idx]:.3e}"
        row["Ham_p"] = f"{row['Ham_p']:.3e}"
        row["Anlamli_alpha_0_05"] = "Evet" if adj_ps[idx] < 0.05 else "Hayir"

    df_hyp = pd.DataFrame(pairs)
    df_hyp.to_csv("results/hipotez_testleri.csv", index=False)

    # 4. Grafikler (Yüksek çözünürlüklü 300 DPI)
    colors = ["#D9534F", "#F0AD4E", "#5BC0DE", "#1A2B4C"]

    # Şekil 1: F1-Skoru ve FPR Karşılaştırması
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.4), dpi=300)
    dec_sub = df_content_cm[df_content_cm["Degerlendirme_Turu"] == "Politika_Koruma_Karari (DROP)"]
    x_pos = np.arange(len(POLICIES))
    ax1.bar(x_pos, dec_sub["F1_Skoru_%"], color=colors, width=0.55)
    ax1.set_xticks(x_pos)
    ax1.set_xticklabels([POL_SHORT[p] for p in POLICIES], rotation=15, ha="right", fontsize=9)
    ax1.set_ylim(0, 112)
    ax1.set_ylabel("F1-Skoru (%)")
    ax1.set_title("(a) Tehdit Engelleme F1-Skoru (%)")
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    for i, v in enumerate(dec_sub["F1_Skoru_%"]):
        ax1.text(i, v + 2, f"%{v:.1f}", ha="center", fontweight="bold", fontsize=9)

    anom_sub = df_anom_cm
    ax2.bar(x_pos, anom_sub["F1_Skoru_%"], color=colors, width=0.55)
    ax2.set_xticks(x_pos)
    ax2.set_xticklabels([POL_SHORT[p] for p in POLICIES], rotation=15, ha="right", fontsize=9)
    ax2.set_ylim(0, 112)
    ax2.set_ylabel("Anomali F1-Skoru (%)")
    ax2.set_title("(b) Protokol Anomalisi Tespiti F1-Skoru (%)")
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    for i, v in enumerate(anom_sub["F1_Skoru_%"]):
        ax2.text(i, v + 2, f"%{v:.1f}", ha="center", fontweight="bold", fontsize=9)

    plt.tight_layout()
    plt.savefig("results/grafikler/sekil1_politikalar_f1_fpr.png", dpi=300)
    plt.close()

    # Şekil 2: 6 Trafik Kategorisi x 4 Politika Koruma Başarısı (DROP %) Isı Haritası
    cat_order = [
        "Normal_Unfragmented",
        "Normal_Fragmented",
        "Tiny_Fragment",
        "Out_of_Order",
        "Overlapping_Fragment",
        "Incomplete_Fragment",
    ]
    mat = np.zeros((len(cat_order), len(POLICIES)))
    for r_i, cat in enumerate(cat_order):
        for c_i, pol in enumerate(POLICIES):
            sub = df[(df["Trafik_Kategorisi"] == cat) & (df["Politika"] == pol)]
            mat[r_i, c_i] = (sub["Politika_Karari"] == "DROP").mean() * 100.0

    fig, ax = plt.subplots(figsize=(8.8, 4.6), dpi=300)
    im = ax.imshow(mat, cmap="YlGnBu", aspect="auto", vmin=0, vmax=100)
    ax.set_xticks(np.arange(len(POLICIES)))
    ax.set_xticklabels([POL_SHORT[p] for p in POLICIES], fontsize=9.5, fontweight="bold")
    ax.set_yticks(np.arange(len(cat_order)))
    ax.set_yticklabels(cat_order, fontsize=9.5)
    for r_i in range(len(cat_order)):
        for c_i in range(len(POLICIES)):
            val = mat[r_i, c_i]
            txt_color = "white" if val > 55 else "black"
            ax.text(c_i, r_i, f"%{val:.1f}", ha="center", va="center", color=txt_color, fontweight="bold", fontsize=9)
    cbar = plt.colorbar(im, ax=ax)
    cbar.set_label("Paket Reddetme / Engelleme Oranı (DROP %)")
    ax.set_title("Trafik Kategorilerine Göre Politika Karar Matrisi (N = 12.400)")
    plt.tight_layout()
    plt.savefig("results/grafikler/sekil2_kategori_tespit_matrisi.png", dpi=300)
    plt.close()

    # Şekil 3: Parça Boyutuna Göre Medyan Bellek İşlem Süresi ve %95 Bootstrap GA
    frag_sizes = [8, 16, 24, 32, 48, 64]
    fig, ax = plt.subplots(figsize=(8.5, 4.5), dpi=300)
    for idx, pol in enumerate(POLICIES):
        meds, lows, highs = [], [], []
        for fs in frag_sizes:
            sub_fs = (
                df[(df["Politika"] == pol) & (df["Parca_Boyutu_Byte"] == fs)]
                .groupby("Ornek_ID")["Bellek_Islem_Suresi_ms"]
                .mean()
                .values
            )
            m = float(np.median(sub_fs))
            lo, hi = bootstrap_ci(sub_fs, stat_fn=np.median, n_boot=1000, seed=2026 + fs)
            meds.append(m)
            lows.append(m - lo)
            highs.append(hi - m)
        ax.errorbar(
            frag_sizes, meds, yerr=[lows, highs],
            marker="o", capsize=4, linewidth=2, color=colors[idx], label=POL_SHORT[pol]
        )
    ax.set_xticks(frag_sizes)
    ax.set_xlabel("IPv4 Parça Boyutu (Bayt)")
    ax.set_ylabel("Medyan Bellek İşlem Süresi (ms) [±%95 GA]")
    ax.set_title("Parça Boyutuna Göre Hesaplama Maliyeti ve %95 Bootstrap Güven Aralıkları")
    ax.grid(True, linestyle="--", alpha=0.4)
    ax.legend()
    plt.tight_layout()
    plt.savefig("results/grafikler/sekil3_gecikme_bootstrap_ci.png", dpi=300)
    plt.close()

    # Şekil 4: Suricata 8.0.8 vs Python Politikaları Karşılaştırması
    df_ids = pd.read_csv("results/ids_karsilastirma.csv")
    order_ids = [
        "Normal_Unfragmented",
        "Normal_Fragmented",
        "Tiny_Fragment",
        "Out_of_Order",
        "Overlapping_Fragment",
        "Incomplete_Fragment",
    ]
    df_ids = df_ids.set_index("Trafik_Kategorisi").reindex(order_ids).reset_index()
    fig, ax = plt.subplots(figsize=(10.2, 4.7), dpi=300)
    x = np.arange(len(df_ids))
    w = 0.16
    ax.bar(x - 2*w, df_ids["Suricata_Imza_Alarmi_%"], width=w, label="Suricata 8.0.8 İmza (%)", color="#2563EB")
    ax.bar(x - w,   df_ids["Suricata_Protokol_Anomalisi_%"], width=w, label="Suricata 8.0.8 Anomali (%)", color="#E67E22")
    ax.bar(x,       df_ids["P1_Stateless_Imza_%"], width=w, label="Python P1 Stateless İmza (%)", color="#D9534F")
    ax.bar(x + w,   df_ids["P2_FirstWins_Imza_%"], width=w, label="Python P2 First-Wins İmza (%)", color="#10B981")
    ax.bar(x + 2*w, df_ids["P4_Strict_DROP_%"], width=w, label="Python P4 Strict DROP (%)", color="#1A2B4C")
    ax.set_xticks(x)
    ax.set_xticklabels([c.replace("_", "\n") for c in df_ids["Trafik_Kategorisi"]], fontsize=8.8)
    ax.set_ylim(0, 118)
    ax.set_ylabel("Oran (%)")
    ax.set_title("Suricata 8.0.8 (Çevrimdışı PCAP) ve Python Politikalarının Karşılaştırılması")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(ncol=3, loc="upper left", fontsize=8.2, frameon=True)
    plt.tight_layout()
    plt.savefig("results/grafikler/sekil4_suricata_karsilastirma.png", dpi=300)
    plt.close()

    print("=== 1. İÇERİK / TEHDİT TESPİT METRİKLERİ ===")
    print(df_content_cm.to_string(index=False))
    print("\n=== 2. PROTOKOL ANOMALİSİ METRİKLERİ ===")
    print(df_anom_cm.to_string(index=False))
    print("\n=== 3. BAĞIMSIZ ÖRNEK DÜZEYİNDE (n=100) GECİKME VE %95 BOOTSTRAP GA ===")
    print(df_lat.to_string(index=False))
    print("\n=== 4. FRIEDMAN & HOLM-DÜZELTMELİ WILCOXON HİPOTEZ TESTLERİ ===")
    print(df_hyp.to_string(index=False))
    print("\nTüm tablolar ve 4 yüksek çözünürlüklü grafik kaydedildi!")

if __name__ == "__main__":
    main()
