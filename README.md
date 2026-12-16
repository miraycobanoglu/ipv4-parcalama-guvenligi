# IPv4 Paket Parçalama Güvenliği: Deney ve Analiz Arşivi

Bu depo, IPv4 paket parçalama saldırılarına karşı dört farklı yeniden birleştirme politikasının (`P1_Stateless`, `P2_First_Wins`, `P3_Last_Wins`, `P4_Strict_Overlap_Rejection`) tehdit engelleme başarımı, protokol anomalisi tespiti ve hesaplama maliyeti açısından karşılaştırmalı deney kodlarını, verilerini, laboratuvar topolojisini ve raporlarını içerir.

## Klasör Yapısı
- `docs/`: IEEE iki sütunlu bilimsel bildiri (`IPv4_Parcalama_Bildiri.pdf` ve `.docx`), 10 slaytlık sunum (`IPv4 Paket Parçalama Güvenliği Sunumu.pptx`) ve deney protokolü (`deney_protokolu.md`).
- `src/`: Paket üretimi, doğrulama testleri, deney motoru, Suricata karşılaştırma betiği, istatistiksel analiz ve kaynak tüketimi betikleri.
- `lab_topology/`: 3 düğümlü (`Gönderici -> MTU=68B Yönlendirici -> Alıcı/Suricata`) Docker Compose ve Mininet kurulum dosyaları.
- `suricata_config/`: Suricata 8.0.8 yapılandırması (`suricata_v2.yaml`) ve özel sentetik kurallar (`local.rules`).
- `data/`: 12.400 ölçümlük ham veri (`deney_sonuclari_ham_v2.csv`), 1.910 paketlik `deney_trafigi_v2.pcap` / `.pcapng` kayıtları ve veri manifesti (`veri_manifesti.json`).
- `results/`: Karışıklık matrisleri, Bootstrap/Friedman/Wilcoxon özet tabloları, Suricata `eve.json` logları, JSON doğrulama raporları ve `grafikler/` altında 6 yüksek çözünürlüklü şekil (`sekil0`–`sekil5`).

## Kurulum (Python 3.10+)

### macOS / Linux
```bash
cd ipv4-parcalama-guvenligi
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### Windows (PowerShell)
```powershell
cd ipv4-parcalama-guvenligi
py -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Deney ve Analizleri Çalıştırma
```bash
python src/01_paket_dogrulama_testi.py
python src/02_deney_motoru_v2.py
python src/03_suricata_karsilastir.py
python src/04_istatistik_analiz.py
python src/05_kaynak_olcumu.py
```

> **Suricata Notu:** Sistemde Suricata 8.x kuruluysa 3. adımdan önce aşağıdaki komutla PCAP kaydı yeniden analiz edilebilir; kurulu değilse arşivdeki hazır `results/suricata_logs/eve.json` dosyası otomatik olarak kullanılır.
> ```bash
> suricata -c suricata_config/suricata_v2.yaml -r data/deney_trafigi_v2.pcap -l results/suricata_logs
> ```

## 3 Düğümlü Laboratuvar Topolojisi (İsteğe Bağlı)
Gerçek yönlendirici (`MTU=68B`) üzerinde canlı parçalama testi yapmak için `lab_topology/README_TOPOLOJI.md` dosyasındaki Docker Compose veya Mininet adımları izlenebilir.

## BBMD Revizyon Belgeleri (16 Aralık 2026)
- `docs/BBMD_IPv4_Parcalama_Makale.docx`: BBMD Word şablonuna (`Dosya.docx`) uyarlanmış, 13 Aralık düşük yüklü CSV verileriyle eşitlenmiş araştırma makalesi (e-posta ve ORCID: 0009-0009-2929-5918 eklendi; 'Beyanlar' bölümü çıkarıldı; [1]–[12] DOI'leri çevrimiçi doğrulandı ve 2024–2026 hakemli literatürü [13]–[18] eklendi).
- `docs/BBMD_Makale_Kontrol.pdf`: 7 sayfalık BBMD A4 iki sütunlu kontrol PDF'si (alt/üst bilgisiz, 8 şekil, 9 çizelge, 18 kaynak).
- `docs/BBMD_Beyanlar_Belgesi.docx` ve `.pdf`: Ayrı sunulan 5 zorunlu beyan eki (katkı, çıkar çatışması, finansman, etik durum, veri/kod erişimi).
- `docs/BBMD_Revizyon_Yanit_Tablosu.docx`: Madde madde revizyon yanıt tablosu ve son teslim kontrol listesi.
- `data/deney_sonuclari_ham_v2.csv` ve `results/kaynak_tuketimi_tekrarlar.csv`: 13 Aralık 2026 düşük sistem yüklü ham deney ve 10 tekrarlı kaynak verileri.
- `results/grafikler/bbmd_sekil1..8.png` ve `sekil1..4_*.png`: 13 Aralık CSV'lerinden yeniden üretilmiş 300 DPI grafikler (Wireshark görüntüleri dâhil).
- `src/05_kaynak_olcumu.py` (`v2.2.0`): 10 tekrarlı, düşük sistem yüklü, `tracemalloc` + `ru_maxrss` ayrımlı kaynak ölçüm betiği.
