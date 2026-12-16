# IPv4 Paket Parçalama Güvenliğinde Yeniden Birleştirme Politikalarının Tespit Başarımı ve Hesaplama Maliyeti Açısından Karşılaştırmalı Analizi

Bu depo, IPv4 ağlarında paket parçalama (*fragmentation*) tabanlı kaçınma ve anomali senaryolarına karşı dört soyut yeniden birleştirme politikasının tehdit engelleme (*DROP*), saf imza tespiti, protokol anomalisi tespiti ve hesaplama maliyeti açısından kontrollü ve tekrarlanabilir karşılaştırmalı analizini içerir.

> **Önemli Not:** Değerlendirilen dört politika (`P1`–`P4`) soyut algoritmik modellerdir; belirli bir Linux, BSD veya Windows çekirdeğinin birebir kopyası oldukları iddia edilmemektedir. Bu çalışmada çok düğümlü canlı yönlendirici deneyi fiilen yürütülmemiştir; `12.400` ölçümlük ana veri seti ve `1.910` paketlik `.pcap` / `.pcapng` kaydı tek düğümlü ortamda sabit rastgelelik tohumu (`SEED = 20261201`) ve çevrimdışı pasif Suricata `8.0.8` ile üretilmiştir. `lab_topology/` dosyaları gelecekteki canlı ağ testleri için isteğe bağlı yapılandırma olarak sunulmaktadır.

---

## 1. Proje Ne İşe Yarar ve Nasıl Çalışır?

IPv4 ağlarında paketler farklı MTU sınırlarından geçerken `8 B` bloklar hâlinde parçalara bölünür (`RFC 791`). Parça boyutu ve *fragment offset* alanlarının kullanımı; durumsuz paket filtrelerinin küçük parçalara (*Tiny Fragment*) karşı yetersiz kalmasına, durum bilgili güvenlik cihazlarının ise çakışan bayt aralıklarını hedef işletim sisteminden farklı yorumlayarak atlatılmasına yol açabilir.

Bu projede dört farklı yeniden birleştirme davranışı aynı kontrollü deney düzeneğinde yan yana incelenir:
1. **Kontrollü Deney Motoru ve İstatistiksel Analiz:** 6 trafik kategorisi ve `8–64 B` parça boyutları altında, içerik etiketi ile protokol geçerliliğinin birbirinden bağımsız kurgulandığı `31` geçerli hücreden `12.400` politika ölçümü (`3.100` akış grubu) üretilir. Çıkarımsal testler `n = 100` eşleştirilmiş örnek kimliği (`Ornek_ID`) düzeyinde Bootstrap `%95` güven aralıkları, Friedman ve Holm düzeltmeli Wilcoxon testleriyle değerlendirilir.
2. **Düşük Sistem Yükünde Çoklu Tekrarlı Kaynak Ölçümü:** `src/05_kaynak_olcumu.py` (`v2.2.0`) ile düşük sistem yükünde (`uptime: 1,54 / 1,62 / 2,31`; `loadavg: [2,917; 1,940; 2,375] → [3,483; 2,074; 2,419]`) `10` bağımsız tekrar × `5.000` akış grubu ölçümü yapılır; tek çekirdek ve 8 çekirdek sistem geneli CPU payı ayrımı ile `tracemalloc` (yığın KB) ve `ru_maxrss` (süreç tepe RSS MB) kapsamları raporlanır.
3. **Bağımsız IDS ve Paket Doğrulaması (Suricata 8.0.8 & Wireshark):** `1.910` paketlik (`310` akış grubu) `.pcap` / `.pcapng` kaydı paket düzeyinde doğrulanır, çevrimdışı pasif Suricata `8.0.8 RELEASE` çıktılarıyla karşılaştırılır ve Wireshark ile incelenir.
4. **3 Düğümlü Laboratuvar Topolojisi (İsteğe Bağlı / Yürütülmedi):** Düşük MTU (`MTU = 68 B`) yönlendirici senaryosu için `lab_topology/` altında Docker Compose ve Mininet kurulum dosyaları yer alır.

---

## 2. Projenin Amaçları

* IPv4 (`RFC 791`, `RFC 1858`, `RFC 3128`, `RFC 8900`) ve IPv6 (`RFC 5722`, `RFC 8200`) standart kapsamlarını doğru biçimde ayırmak.
* Normal trafik kontrol gruplarını ve temiz içerikli ancak protokol anomalisi taşıyan (`0/1`) akışları içerecek şekilde bağımsız etiketli trafik üretmek.
* Saf imza tespiti, protokol anomalisi tespiti ve kural tabanlı engelleme (`DROP`) kararlarını ayrı çıktı alanlarında ölçmek ve `412` temiz-anomalili akışta `118` temiz çakışmanın hizmet maliyetini tartışmak.
* Bellek içi karar süresi, paket serileştirme süresi ve yerel `127.0.0.1` loopback UDP soketi aktarım süresini 3 katmanda ayrıştırmak ve loopback süresini gerçek ağ gecikmesi olarak yorumlamamak.
* Bağımsız örnek düzeyinde (`n = 100`) eşleştirilmiş Bootstrap `%95` güven aralıkları, Friedman ve Holm düzeltmeli Wilcoxon testleriyle istatistiksel anlamlılığı göstermek.
* Python modellerinin dış geçerliliğini çevrimdışı pasif Suricata `8.0.8` (aktif `DROP` yapmayan IDS) ve Wireshark paket analiziyle doğrulamak.

---

## 3. Kullanılan Teknolojiler ve Ortam

| Teknoloji / Araç | Sürüm / Yapılandırma | Kullanım Amacı |
| :--- | :--- | :--- |
| Python | `3.15.2` (Apple M2 arm64, 8 çekirdek, 16,0 GB RAM, macOS) | Trafik üretimi, politika modelleri, birim testleri ve analiz |
| Scapy | `2.8.0` | IPv4/UDP paket oluşturma, parçalama ve `.pcap` / `.pcapng` kaydı |
| Pandas & NumPy | Pandas `3.1.2`, NumPy `2.5.5` | Veri işleme, karışıklık matrisleri ve Bootstrap örneklemesi |
| SciPy | `1.18.1` | Friedman ve Holm düzeltmeli Wilcoxon hipotez testleri |
| Matplotlib | `3.11.2` | 300 DPI bilimsel grafiklerin ve diyagramların üretimi |
| Suricata | `8.0.8 RELEASE` | Çevrimdışı PCAP üzerinde pasif IDS imza ve anomali doğrulaması |
| Wireshark | PCAPNG paket inceleme | Parça ofsetleri, MF bayrakları ve çakışma alanlarının görsel doğrulaması |
| Docker Compose / Mininet | 3 düğümlü (`MTU = 68 B`) | İsteğe bağlı yönlendirici parçalama laboratuvar kurulumu (yürütülmedi) |

---

## 4. Deney Tasarımı ve Politikalar

### 4.1. Karşılaştırılan Soyut Savunma Politikaları

| Politika | Davranış Özeti |
| :--- | :--- |
| `P1_Stateless` | Parçaları yeniden birleştirmez; her parçanın yükünü tekil olarak imzaya karşı tarar, protokol anomalisi üretmez. |
| `P2_First_Wins` | Parçaları ofsetlerine göre birleştirir; çakışan bayt konumlarında ilk gelen parçanın verisini korur, çakışma/eksik parça anomalisi raporlar ve imzalı/eksik akışları düşürür (`DROP`). |
| `P3_Last_Wins` | Parçaları birleştirir; çakışan bayt konumlarında son gelen parçanın verisini üzerine yazar, anomali ve `DROP` kuralı `P2` ile aynıdır. |
| `P4_Strict_Overlap_Rejection` | Bayt çakışması veya eksik parça (`MF = 0` yokluğu / boşluk) tespit ettiği anda birleştirmeyi durdurup akışı erken reddeder (`DROP`). |

### 4.2. Trafik Kategorileri ve Bağımsız Etiketleme

* **Sabit Tohum ve Yük Boyutu:** `SEED = 20261201`; `8 B` UDP başlığı + `120 B` bağımsız uygulama yükü = `128 B` IP yükü (`8–64 B` tüm hücrelerde en az 2 parça).
* **Sentetik İşaretleyici:** `SYNTH_MAL_MARKER18` (zararsız sentetik imza).
* **Ampirik Pilot Elemesi:** `36` aday hücreden (`6` kategori × `6` parça boyutu) boyut faktörünün etkisiz olduğu `5` `Normal_Unfragmented` hücresi (`2.000` ölçüm) elenmiştir (`results/pilot_sonuclari.json`).
* **Toplam Geçerli Ölçüm:** `31` geçerli hücre × `100` bağımsız örnek kimliği × `4` politika = `12.400` politika ölçümü (`3.100` akış grubu).
* **Bağımsız Etiket Dağılımı (`3.100` Grup):** `0/0` (temiz & geçerli): `700`, `0/1` (temiz & anomalili): `412` (`294` eksik parça + `118` temiz çakışma), `1/0` (zararlı & geçerli): `1.200`, `1/1` (zararlı & anomalili): `788`.

| Trafik Kategorisi | İçerik Etiketi (`Icerik_GT`) | Protokol Geçerliliği (`Anomali_GT`) | Geçerli Hücre | Grup Sayısı |
| :--- | :--- | :--- | :--- | ---: |
| `Normal_Unfragmented` | `0` (Temiz) | `0` (Geçerli — Tek Parça) | `1` (Boyutsuz) | 100 |
| `Normal_Fragmented` | `0` (Temiz) | `0` (Geçerli — 128 B Parçalı) | `6` (`8–64 B`) | 600 |
| `Tiny_Fragment` | `1` (Zararlı İmza) | `0` (Geçerli — Mikro Parçalı) | `6` (`8–64 B`) | 600 |
| `Overlapping_Fragment` | `0` ve `1` (`%20` Temiz / `%80` Zararlı) | `1` (Anomali — İleri/Geri Çakışma) | `6` (`8–64 B`) | 600 |
| `Out_of_Order` | `1` (Zararlı İmza) | `0` (Geçerli — Ters Sıralı) | `6` (`8–64 B`) | 600 |
| `Incomplete_Fragment` | `0` ve `1` (`%50` Temiz / `%50` Zararlı) | `1` (Anomali — Son `MF = 0` Eksik) | `6` (`8–64 B`) | 600 |

---

## 5. Öne Çıkan Deney Sonuçları ve Görseller

### 5.1. Tehdit Engelleme (`DROP`), Saf İmza ve Protokol Anomalisi (`12.400` Ölçüm)

| Politika | Tehdit Engelleme (`DROP`) F1 | Saf İmza F1 | Protokol Anomalisi F1 | Normal Trafik FPR |
| :--- | ---: | ---: | ---: | ---: |
| `P1_Stateless` | `%58,91` | `%67,02` | `%0,00` | `%0,00` |
| `P2_First_Wins` | `%91,62` | `%90,65` | `%100,00` | `%0,00` |
| `P3_Last_Wins` | `%92,21` | `%91,37` | `%100,00` | `%0,00` |
| `P4_Strict_Overlap_Rejection` | `%100,00` | `%77,89` | `%100,00` | `%0,00` |

### 5.2. Düşük Sistem Yükünde Gecikme (`n = 100`) ve 10 Tekrarlı Kaynak Tüketimi (`5.000` Grup)

| Politika | Medyan Süre (ms) | IQR (ms) | Medyan `%95` GA (ms) | İş Hacmi Ort. ± SS (grup/s) | Yığın Ort./Maks. (KB) | Tepe RSS (MB) |
| :--- | ---: | ---: | :--- | :--- | :--- | ---: |
| `P1_Stateless` | 0,01333 | 0,00170 | `[0,01306; 0,01364]` | 35.484,4 ± 396,0 | 0,82 / 0,88 | 96,56 |
| `P2_First_Wins` | 0,02714 | 0,00305 | `[0,02680; 0,02760]` | 22.616,0 ± 253,9 | 0,83 / 0,90 | 96,56 |
| `P3_Last_Wins` | 0,02335 | 0,00305 | `[0,02301; 0,02386]` | 23.493,0 ± 412,2 | 0,83 / 0,87 | 96,56 |
| `P4_Strict_Overlap_Rejection` | 0,01896 | 0,00240 | `[0,01852; 0,01932]` | 26.987,4 ± 497,6 | 0,84 / 0,87 | 96,56 |

* **İstatistiksel Testler (`n = 100` eşleştirilmiş `Ornek_ID`):** Friedman χ²(3) = 300,00, p = 9,949 × 10⁻⁶⁵, Kendall W = 1,0000; 6 ikili Holm düzeltmeli Wilcoxon testi anlamlıdır (W = 0,0, p_Holm = 2,338 × 10⁻¹⁷, r = 0,8682).

### 5.3. Bağımsız Pasif IDS Doğrulaması: Suricata 8.0.8 (`310` Akış / `1.910` Paket)

| Trafik Kategorisi | Grup | Suricata İmza (`%`) | Suricata Anomali (`%`) | P1 İmza (`%`) | P2 İmza (`%`) | P3 İmza (`%`) | P4 DROP (`%`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `Normal_Unfragmented` | 10 | `%0,00` | `%0,00` | `%0,00` | `%0,00` | `%0,00` | `%0,00` |
| `Normal_Fragmented` | 60 | `%0,00` | `%0,00` | `%0,00` | `%0,00` | `%0,00` | `%0,00` |
| `Tiny_Fragment` | 60 | `%100,00` | `%0,00` | `%36,67` | `%100,00` | `%100,00` | `%100,00` |
| `Out_of_Order` | 60 | `%100,00` | `%0,00` | `%35,00` | `%100,00` | `%100,00` | `%100,00` |
| `Overlapping_Fragment` | 60 | `%43,33` | `%100,00` | `%81,67` | `%43,33` | `%38,33` | `%100,00` |
| `Incomplete_Fragment` | 60 | `%0,00` | `%0,00` | `%1,67` | `%33,33` | `%33,33` | `%100,00` |

### 5.4. Sonuç Grafikleri ve Wireshark Doğrulama Görselleri

* Deney Mimarisi ve 3 Düğümlü Laboratuvar Topolojisi: `results/grafikler/bbmd_sekil1_mimari.png`
* Politikaların DROP, Saf İmza ve Anomali F1 Karşılaştırması: `results/grafikler/bbmd_sekil2_f1_politikalar.png`
* Trafik Kategorilerine Göre Politika Karar Matrisi (`DROP %`): `results/grafikler/bbmd_sekil3_kategori_matrisi.png`
* Düşük Sistem Yükünde Bellek İçi Süre ve `%95` Bootstrap GA: `results/grafikler/bbmd_sekil4_gecikme_bootstrap.png`
* 10 Tekrarlı İş Hacmi ve Toplam Süre: `results/grafikler/bbmd_sekil5_is_hacmi_tekrar.png`
* PCAPNG Paket Düzeyi İnceleme: `results/grafikler/bbmd_sekil6_pcap_analizi.png`
* Wireshark Ekran Görüntüleri: `results/grafikler/bbmd_sekil7_wireshark_ekran.png` (`results/wireshark.png` ve `results/wireshark2.png`)
* Suricata 8.0.8 Pasif Alarm Karşılaştırması: `results/grafikler/bbmd_sekil8_suricata_karsilastirma.png`

---

## 6. Rapor ve Revizyon Belgeleri

* **BBMD Araştırma Makalesi (Word):** `docs/BBMD_IPv4_Parcalama_Makale.docx`
* **Kontrol PDF'si (7 Sayfa):** `docs/BBMD_Makale_Kontrol.pdf`
* **Revizyon Yanıt Tablosu:** `docs/BBMD_Revizyon_Yanit_Tablosu.docx`
* **Gönderim Beyanları Belgesi:** `docs/BBMD_Beyanlar_Belgesi.docx` ve `docs/BBMD_Beyanlar_Belgesi.pdf`
* **Deney Protokolü:** `docs/deney_protokolu.md`
* **3 Düğümlü Topoloji Yönergesi:** `lab_topology/README_TOPOLOJI.md`

---

## 7. Deneysel Sınırlamalar

* `P1`–`P4` politikaları soyut algoritmik modellerdir; belirli bir Linux, BSD veya Windows çekirdeğinin birebir kopyası değildir.
* Ana ölçümler tek makinede çevrimdışı PCAP ve yerel `127.0.0.1` loopback UDP soketi üzerinden alınmıştır; loopback süresi gerçek ağ gecikmesi değildir.
* `lab_topology/` (`MTU = 68 B`) Docker Compose ve Mininet kurulumları ek yapılandırma olarak sunulmaktadır; canlı çok düğümlü deney fiilen yürütülmemiştir.
* Suricata `8.0.8` pasif IDS modunda çalıştırılmıştır; üretilen alarmlar aktif paket düşürme (`DROP`) olarak yorumlanmamıştır.
* Çalışma yalnızca IPv4 ve sentetik `SYNTH_MAL_MARKER18` işaretleyicisi ile sınırlıdır; IPv6 genişletme başlıkları (`RFC 5722`, `RFC 8200`) kapsam dışındadır.

---

## 8. Proje Klasör Yapısı

```text
ipv4-parcalama-guvenligi/
├── README.md
├── index.html
├── requirements.txt
├── docs/
│   ├── BBMD_Beyanlar_Belgesi.docx
│   ├── BBMD_Beyanlar_Belgesi.pdf
│   ├── BBMD_IPv4_Parcalama_Makale.docx
│   ├── BBMD_Makale_Kontrol.pdf
│   ├── BBMD_Revizyon_Yanit_Tablosu.docx
│   ├── IPv4 Paket Parçalama Güvenliği Sunumu.pptx
│   └── deney_protokolu.md
├── src/
│   ├── fragment_core.py
│   ├── 01_paket_dogrulama_testi.py
│   ├── 02_deney_motoru_v2.py
│   ├── 03_suricata_karsilastir.py
│   ├── 04_istatistik_analiz.py
│   └── 05_kaynak_olcumu.py
├── data/
│   ├── deney_sonuclari_ham_v2.csv
│   ├── deney_trafigi_v2.pcap
│   ├── deney_trafigi_v2.pcapng
│   └── veri_manifesti.json
├── suricata_config/
│   ├── suricata_v2.yaml
│   └── local.rules
├── lab_topology/
│   ├── docker-compose.yml
│   ├── mininet_topo.py
│   └── README_TOPOLOJI.md
└── results/
    ├── anomali_tespit_metrikleri.csv
    ├── birim_testi_raporu.json
    ├── eksik_ve_elenen_deneyler.json
    ├── gecikme_bootstrap_ozet.csv
    ├── hipotez_testleri.csv
    ├── icerik_tespit_metrikleri.csv
    ├── ids_karsilastirma.csv
    ├── ids_manifesti.json
    ├── kaynak_tuketimi_ozet.csv
    ├── kaynak_tuketimi_tekrarlar.csv
    ├── pcap_dogrulama_raporu.json
    ├── pilot_sonuclari.json
    ├── sistem_yuku_ve_kaynak_raporu.json
    ├── wireshark.png
    ├── wireshark2.png
    ├── suricata_logs/
    │   └── eve.json
    └── grafikler/
        ├── bbmd_sekil1_mimari.png
        ├── bbmd_sekil2_f1_politikalar.png
        ├── bbmd_sekil3_kategori_matrisi.png
        ├── bbmd_sekil4_gecikme_bootstrap.png
        ├── bbmd_sekil5_is_hacmi_tekrar.png
        ├── bbmd_sekil6_pcap_analizi.png
        ├── bbmd_sekil7_wireshark_ekran.png
        ├── bbmd_sekil8_suricata_karsilastirma.png
        ├── sekil0_ag_topolojisi.png
        ├── sekil1_politikalar_f1_fpr.png
        ├── sekil2_kategori_tespit_matrisi.png
        ├── sekil3_gecikme_bootstrap_ci.png
        ├── sekil4_suricata_karsilastirma.png
        └── sekil5_wireshark_paket_analizi.png
```

---

## 9. Kurulum ve Çalıştırma

### 9.1. Python Ortamı Kurulumu (Python 3.10+)

**macOS / Linux:**
```bash
git clone [https://github.com/miraycobanoglu/ipv4-parcalama-guvenligi.git](https://github.com/miraycobanoglu/ipv4-parcalama-guvenligi.git)
cd ipv4-parcalama-guvenligi
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

**Windows (PowerShell):**
```powershell
git clone [https://github.com/miraycobanoglu/ipv4-parcalama-guvenligi.git](https://github.com/miraycobanoglu/ipv4-parcalama-guvenligi.git)
cd ipv4-parcalama-guvenligi
py -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**Windows (CMD):**
```cmd
git clone [https://github.com/miraycobanoglu/ipv4-parcalama-guvenligi.git](https://github.com/miraycobanoglu/ipv4-parcalama-guvenligi.git)
cd ipv4-parcalama-guvenligi
py -m venv venv
venv\Scripts\activate.bat
pip install -r requirements.txt
```

### 9.2. Deney ve Analiz Adımları

Aşağıdaki betikler sırasıyla proje ana dizininden çalıştırılır:
```bash
python src/01_paket_dogrulama_testi.py
python src/02_deney_motoru_v2.py
python src/03_suricata_karsilastir.py
python src/04_istatistik_analiz.py
python src/05_kaynak_olcumu.py
```

> **Suricata Notu:** Sistemde Suricata 8.x kuruluysa 3. adımdan önce aşağıdaki komutla PCAP kaydı yeniden analiz edilebilir; kurulu değilse arşivdeki hazır `results/suricata_logs/eve.json` dosyası otomatik olarak kullanılır:
> ```bash
> suricata -c suricata_config/suricata_v2.yaml -r data/deney_trafigi_v2.pcap -l results/suricata_logs
> ```

### 9.3. 3 Düğümlü Laboratuvar Topolojisi (İsteğe Bağlı / Yürütülmedi)

`lab_topology/` altındaki dosyalar gelecekteki canlı testler içindir; bu çalışmada çok düğümlü deney fiilen yürütülmemiştir. İsteğe bağlı çalıştırma adımları:

```bash
cd lab_topology
docker compose up -d
docker exec ipv4_frag_sender python3 -c "from scapy.all import IP,UDP,Raw,send; send(IP(dst='10.10.2.2')/UDP(sport=12345,dport=9999)/Raw(b'A'*32+b'SYNTH_MAL_MARKER18'+b'B'*70))"
docker compose down
```

Linux üzerinde Mininet ile çalıştırmak için:
```bash
sudo python3 lab_topology/mininet_topo.py
```

---

## 10. Teslim ve Doğrulama Kontrol Listesi

* BBMD Word şablonuna uygun makale ve kontrol PDF'si mevcut (`docs/BBMD_IPv4_Parcalama_Makale.docx`, `docs/BBMD_Makale_Kontrol.pdf`).
* Revizyon yanıt tablosu ve beyanlar belgesi eklenmiş (`docs/BBMD_Revizyon_Yanit_Tablosu.docx`, `docs/BBMD_Beyanlar_Belgesi.docx` / `.pdf`).
* `7/7` paket geçerliliği ve politika birim testi başarılı (`results/birim_testi_raporu.json`).
* Ampirik pilot elemesi ve sabit tohum (`SEED = 20261201`) belgelenmiş (`results/pilot_sonuclari.json`).
* `12.400` ölçümlük ham CSV, `1.910` paketlik `.pcap` / `.pcapng` ve veri manifesti mevcut (`data/`).
* Bağımsız PCAP doğrulaması ve pasif Suricata `8.0.8` `eve.json` karşılaştırması eklenmiş (`results/`).
* Bağımsız örnek düzeyinde (`n = 100`) Bootstrap `%95` GA, Friedman ve Holm-Wilcoxon testleri ile `10` tekrarlı düşük yüklü kaynak ölçümleri (`results/kaynak_tuketimi_tekrarlar.csv`) eklenmiş.
* `8` adet BBMD 300 DPI grafik (`bbmd_sekil1`–`bbmd_sekil8`), `6` temel şekil (`sekil0`–`sekil5`) ve Wireshark ekran görüntüleri eklenmiş.
* 3 düğümlü Docker Compose ve Mininet laboratuvar topolojisi eklenmiş (`lab_topology/`).

---

## 11. Bilimsel Dürüstlük

Bu depoda yalnızca fiilen çalıştırılan deneylerin ham verileri, manifestleri ve istatistiksel çıktıları raporlanmıştır. Pasif IDS alarmları aktif engelleme olarak sunulmamış; bellek içi karar süresi, paket serileştirme ve yerel loopback soket aktarımı ayrı katmanlarda raporlanmıştır.

**Yazar:** Miray Çobanoğlu (`miraycobanogluu@gmail.com` · ORCID: `0009-0009-2929-5918`) — İstanbul Esenyurt Üniversitesi, Bilgisayar Mühendisliği Bölümü
