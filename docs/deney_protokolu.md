# IPv4 Paket Parçalama Güvenliği - Deney Protokolü

- **Sabit Tohum ve Yük Boyutu:** `SEED = 20261201`; 8B UDP başlığı + 120B uygulama yükü = **128B IP yükü** (`8-64B` aralığındaki tüm hücrelerde en az 2 parça).
- **Pilot Hücre Elemesi:** `02_deney_motoru_v2.py` 36 aday hücreyi (6 kategori x 6 boyut) test ederek boyut faktörü etkisiz 5 `Normal_Unfragmented` hücresini (2.000 ölçüm) eler (`results/pilot_sonuclari.json`); **31 geçerli hücre x 100 bağımsız örnek x 4 politika = 12.400 ölçüm**.
- **Bağımsız Etiket Dağılımı (3.100 Grup):** `0/0`: 700, `0/1` (temiz içerik + protokol anomalisi): 412 (294 eksik + 118 temiz çakışma), `1/0`: 1.200, `1/1`: 788.
- **Üç Katmanlı Süre Ayrımı:** Python bellek içi karar süresi (`0.0198 ms`), Scapy paket serileştirme (`1.0565 ms`) ve yerel `127.0.0.1` UDP loopback soket aktarımı (`2.6549 ms`) ayrı kaydedilir.
- **IDS, PCAP ve Sistem Yükü:** 1.910 paket (310 grup) `results/pcap_dogrulama_raporu.json` ve Suricata 8.0.8 (`src_port` eşleştirmesi, `results/ids_manifesti.json`) ile doğrulanmış; 6 boyutlu 5.000 akış kaynak testi ve sistem yükü (`[2.3, 2.186, 2.055] -> [2.275, 2.183, 2.054]`) `results/sistem_yuku_ve_kaynak_raporu.json` dosyasına kaydedilmiştir.
