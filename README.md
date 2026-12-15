# IPv4 Paket Parçalama Güvenliğinde Yeniden Birleştirme Politikalarının Tespit Başarımı ve Hesaplama Maliyeti Açısından Karşılaştırmalı Analizi

## 1. Proje Hakkında

Bu proje, IPv4 ağlarında paket parçalama (fragmentation) tabanlı kaçınma saldırılarına karşı dört farklı soyut savunma politikasının tehdit engelleme başarımı, protokol anomalisi tespiti ve hesaplama maliyeti açısından karşılaştırmalı analizini kapsamaktadır.

Çalışma üç temel bileşenden oluşmaktadır:

1. **Kontrollü Deney Motoru ve İstatistiksel Analiz:** 6 trafik kategorisi ve 8–64 bayt parça boyutları altında, içerik etiketi ile protokol geçerliliği birbirinden bağımsız kurgulanmış 12.400 politika ölçümünün üretilmesi ve istatistiksel olarak değerlendirilmesi.
2. **Bağımsız IDS Doğrulaması (Suricata 8.0.8):** Üretilen 1.910 paketlik (310 akış grubu) `.pcap` / `.pcapng` trafiğinin bağımsız paket doğrulamasından geçirilerek çevrimdışı pasif IDS modunda Suricata 8.0.8 ile karşılaştırılması ve Wireshark paket incelemesi.
3. **3 Düğümlü Laboratuvar Topolojisi:** Düşük MTU (`MTU = 68B`) değerine sahip ara yönlendirici üzerinde canlı IPv4 parçalaması yapılabilmesi için Docker Compose ve Mininet kurulum dosyaları.

> **Önemli Not:** Değerlendirilen dört politika (`P1`–`P4`) soyut algoritmik modellerdir; belirli bir Linux, BSD veya Windows çekirdeğinin birebir kopyası oldukları iddia edilmemektedir. Bildiride raporlanan 12.400 ölçümlük ana veri seti ve 1.910 paketlik PCAPNG kaydı, tam tekrarlanabilirlik için tek makinede sabit rastgelelik tohumu (`SEED = 20261201`) ve çevrimdışı Suricata 8.0.8 ile üretilmiştir. `lab_topology/` dosyaları ek 3 düğümlü doğrulama ortamı olarak sunulmaktadır.

---

## 2. Projenin Amaçları

- IPv4 (`RFC 791`, `RFC 1858`, `RFC 3128`, `RFC 8900`) ve IPv6 (`RFC 5722`, `RFC 8200`) standart kapsamlarını doğru biçimde ayırmak.
- Normal trafik kontrol gruplarını ve temiz içerikli ancak protokol anomalisi taşıyan (`0/1`) akışları içerecek şekilde bağımsız etiketli trafik üretmek.
- İmza tespiti, protokol anomalisi ve politika engelleme (`DROP`) kararlarını ayrı çıktı alanlarında ölçmek.
- Bellek içi karar süresi, paket serileştirme süresi ve yerel `127.0.0.1` loopback UDP soketi aktarım süresini 3 katmanda ayrıştırmak.
- Bağımsız örnek düzeyinde (`n = 100`) Bootstrap %95 güven aralıkları, Friedman ve Holm düzeltmeli Wilcoxon testleriyle istatistiksel anlamlılığı göstermek.
- Python modellerinin dış geçerliliğini gerçek bir IDS (Suricata 8.0.8) ve Wireshark paket analiziyle doğrulamak.

---

## 3. Kullanılan Teknolojiler ve Ortam

| Teknoloji / Araç | Sürüm / Yapılandırma | Kullanım Amacı |
| :--- | :--- | :--- |
| **Python** | 3.15.2 (macOS arm64, 8 çekirdek, 16 GB RAM) | Trafik üretimi, politika modelleri, birim testleri ve analiz |
| **Scapy** | 2.8.0 | IPv4/UDP paket oluşturma, parçalama ve `.pcap` / `.pcapng` kaydı |
| **Pandas & NumPy** | Pandas 3.1.2 | Veri işleme, karışıklık matrisleri ve Bootstrap örneklemesi |
| **SciPy** | `>=1.11.0` | Friedman ve Holm düzeltmeli Wilcoxon hipotez testleri |
| **Matplotlib** | `>=3.7.0` | 300 DPI bilimsel grafiklerin ve diyagramların üretimi |
| **Suricata** | 8.0.8 RELEASE | Çevrimdışı PCAP üzerinde pasif IDS imza ve anomali doğrulaması |
| **Wireshark** | PCAPNG paket inceleme | Parça ofsetleri, `MF` bayrakları ve çakışma alanlarının görsel doğrulaması |
| **Docker Compose / Mininet** | 3 düğümlü (`MTU = 68B`) | Gerçek ara yönlendirici parçalama laboratuvar kurulumu |

---

## 4. Deney Tasarımı ve Politikalar

### 4.1. Karşılaştırılan Soyut Savunma Politikaları

| Politika | Davranış Özeti |
| :--- | :--- |
| **`P1_Stateless`** | Parçaları yeniden birleştirmez; her parçanın yükünü tekil olarak imzaya karşı tarar, protokol anomalisi üretmez. |
| **`P2_First_Wins`** | Parçaları ofsetlerine göre birleştirir; çakışan bayt konumlarında ilk gelen parçanın verisini korur. |
| **`P3_Last_Wins`** | Parçaları birleştirir; çakışan bayt konumlarında son gelen parçanın verisini üzerine yazar. |
| **`P4_Strict_Overlap_Rejection`** | Bayt çakışması veya eksik parça (`MF = 0` yokluğu / boşluk) tespit ettiği anda birleştirmeyi sonlandırır ve paketi erken reddeder (`DROP`). |

### 4.2. Trafik Kategorileri ve Bağımsız Etiketleme

- **Sabit Tohum ve Yük Boyutu:** `SEED = 20261201`; 8 bayt UDP başlığı + 120 bayt bağımsız uygulama yükü = **128 bayt IP yükü** (`8–64 B` tüm hücrelerde en az 2 parça).
- **Sentetik İşaretleyici:** `SYNTH_MAL_MARKER18` (zararsız sentetik imza).
- **Ampirik Pilot Elemesi:** 6 kategori × 6 parça boyutu = 36 aday hücre (14.400 üst hedef) test edilmiş; parçalanmamış kontrol kategorisinde (`Normal_Unfragmented`) boyut faktörü etkisiz 5 hücre (2.000 ölçüm) elenmiştir (`results/pilot_sonuclari.json`).
- **Toplam Geçerli Ölçüm:** **31 geçerli hücre × 100 bağımsız örnek × 4 politika = 12.400 ölçüm** (3.100 paket grubu).
- **Bağımsız Etiket Dağılımı (3.100 Grup):** `0/0` (temiz & geçerli): **700**, `0/1` (temiz & anomalili): **412** (294 eksik + 118 temiz çakışma), `1/0` (zararlı & geçerli): **1.200**, `1/1` (zararlı & anomalili): **788**.

| Trafik Kategorisi | İçerik Etiketi (`Icerik_GT`) | Protokol Geçerliliği (`Anomali_GT`) | Geçerli Hücre | Grup Sayısı |
| :--- | :--- | :--- | :---: | :---: |
| `Normal_Unfragmented` | `0` (Temiz) | `0` (Geçerli — Tek Parça) | 1 (Boyutsuz) | 100 |
| `Normal_Fragmented` | `0` (Temiz) | `0` (Geçerli — 128B Parçalı) | 6 (8–64B) | 600 |
| `Tiny_Fragment` | `1` (Zararlı İmza) | `0` (Geçerli — Mikro Parçalı) | 6 (8–64B) | 600 |
| `Overlapping_Fragment` | `0` ve `1` (%20 Temiz / %80 Zararlı) | `1` (Anomali — İleri/Geri Çakışma) | 6 (8–64B) | 600 |
| `Out_of_Order` | `1` (Zararlı İmza) | `0` (Geçerli — Ters Sıralı) | 6 (8–64B) | 600 |
| `Incomplete_Fragment` | `0` ve `1` (%50 Temiz / %50 Zararlı) | `1` (Anomali — Son `MF=0` Eksik) | 6 (8–64B) | 600 |

---

## 5. Öne Çıkan Deney Sonuçları ve Görseller

### 5.1. Tehdit Engelleme (DROP), Saf İmza ve Protokol Anomalisi (`N = 12.400`)

| Politika | Tehdit Engelleme (DROP) F1 | Saf İmza F1 | Protokol Anomalisi F1 | Normal Trafik FPR |
| :--- | :---: | :---: | :---: | :---: |
| `P1_Stateless` | %58,91 | %67,02 | %0,00 | %0,00 |
| `P2_First_Wins` | %91,62 | %90,65 | %100,00 | %0,00 |
| `P3_Last_Wins` | %92,21 | %91,37 | %100,00 | %0,00 |
| **`P4_Strict_Overlap_Rejection`** | **%100,00** | %77,89 | **%100,00** | **%0,00** |

### 5.2. Hesaplama Maliyeti, Bootstrap %95 GA (`n = 100`) ve Kaynak Tüketimi (5.000 Akış)

| Politika | Medyan Süre (ms) | IQR (ms) | %95 Bootstrap GA (ms) | İş Hacmi (grup/sn) | Tepe Bellek (KB) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `P1_Stateless` | 0,01276 | 0,00269 | [0,01193, 0,01324] | 33.583,6 | 0,77 |
| `P2_First_Wins` | 0,02620 | 0,00487 | [0,02398, 0,02676] | 20.909,3 | 0,81 |
| `P3_Last_Wins` | 0,02243 | 0,00411 | [0,02061, 0,02320] | 23.372,6 | 0,81 |
| **`P4_Strict_Overlap_Rejection`** | **0,01821** | **0,00343** | **[0,01672, 0,01874]** | **27.129,1** | **0,81** |

- **İstatistiksel Testler:** Eşleştirilmiş Friedman testi politikalar arasında anlamlı fark göstermiştir ($\chi^2(3) = 300{,}00$, $p = 9{,}949 \times 10^{-65}$, Kendall's $W = 1{,}0000$). 6 ikili Holm düzeltmeli Wilcoxon karşılaştırmasının tamamı anlamlıdır ($p_{\text{Holm}} = 2{,}338 \times 10^{-17}$, $r = 0{,}8682$).

### 5.3. Bağımsız IDS Doğrulaması: Suricata 8.0.8 (310 Akış / 1.910 Paket)

| Trafik Kategorisi | Grup | Suricata İmza (%) | Suricata Anomali (%) | P1 İmza (%) | P2 İmza (%) | P3 İmza (%) | P4 DROP (%) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `Normal_Unfragmented` | 10 | 0,00 | 0,00 | 0,00 | 0,00 | 0,00 | 0,00 |
| `Normal_Fragmented` | 60 | 0,00 | 0,00 | 0,00 | 0,00 | 0,00 | 0,00 |
| `Tiny_Fragment` | 60 | 100,00 | 0,00 | 36,67 | 100,00 | 100,00 | 100,00 |
| `Out_of_Order` | 60 | 100,00 | 0,00 | 35,00 | 100,00 | 100,00 | 100,00 |
| `Overlapping_Fragment` | 60 | **43,33** | **100,00** | 81,67 | **43,33** | 38,33 | 100,00 |
| `Incomplete_Fragment` | 60 | 0,00 | 0,00 | 1,67 | 33,33 | 33,33 | 100,00 |

### 5.4. Sonuç Grafikleri ve Wireshark Doğrulama Görselleri

#### Deney Mimarisi ve 3 Düğümlü Laboratuvar Topolojisi
![Deney Mimarisi ve Laboratuvar Topolojisi](results/grafikler/sekil0_ag_topolojisi.png)

#### Politikaların F1-Skoru ve Anomali Tespiti Karşılaştırması
![Politikalar F1 ve Anomali](results/grafikler/sekil1_politikalar_f1_fpr.png)

#### Trafik Kategorilerine Göre Politika Karar Matrisi (DROP %)
![Kategori Karar Matrisi](results/grafikler/sekil2_kategori_tespit_matrisi.png)

#### Parça Boyutuna Göre Hesaplama Maliyeti ve %95 Bootstrap Güven Aralıkları
![Gecikme ve Bootstrap GA](results/grafikler/sekil3_gecikme_bootstrap_ci.png)

#### Suricata 8.0.8 ve Python Politikalarının Karşılaştırması
![Suricata Karşılaştırma](results/grafikler/sekil4_suricata_karsilastirma.png)

#### PCAPNG Paket Düzeyi İnceleme ve Wireshark Kayıtları
![PCAPNG Paket Analizi](results/grafikler/sekil5_wireshark_paket_analizi.png)
![Wireshark Ekran Görüntüsü - Parçalanmış Trafik Filtresi](results/wireshark.png)
![Wireshark Ekran Görüntüsü - Tüm PCAPNG Akışı](results/wireshark2.png)

---

## 6. Rapor ve Sunum Dosyaları

- **Bilimsel Bildiri (IEEE İki Sütun PDF):** [`docs/IPv4_Parcalama_Bildiri.pdf`](docs/IPv4_Parcalama_Bildiri.pdf)
- **Proje Sunumu (10 Slayt PPTX):** [`docs/IPv4_Parcalama_Sunumu.pptx`](docs/IPv4_Parcalama_Sunumu.pptx) *(Sunum dosyasının adını değiştirmeden yüklersen bağlantıyı dosya adına göre güncelle)*
- **Deney Protokolü:** [`docs/deney_protokolu.md`](docs/deney_protokolu.md)
- **3 Düğümlü Topoloji Yönergesi:** [`lab_topology/README_TOPOLOJI.md`](lab_topology/README_TOPOLOJI.md)

---

## 7. Deneysel Sınırlamalar

- `P1`–`P4` politikaları soyut algoritmik modellerdir; belirli bir işletim sistemi çekirdeğinin birebir kopyası değildir.
- Ana ölçümler tek makinede çevrimdışı PCAP ve yerel `127.0.0.1` loopback UDP soketi üzerinden alınmıştır; yüksek bant genişlikli Fragment Flood hizmet engelleme stres testleri kapsam dışındadır.
- Suricata 8.0.8 pasif IDS modunda çalıştırılmıştır; üretilen alarmlar aktif paket düşürme (`DROP`) olarak yorumlanmamıştır.
- Çalışma yalnızca IPv4 ile sınırlıdır; IPv6 genişletme başlıkları (`RFC 5722`, `RFC 8200`) kapsam dışındadır.

---

## 8. Proje Klasör Yapısı

```text
ipv4-parcalama-guvenligi/
│
├── README.md
├── requirements.txt
│
├── docs/
│   ├── IPv4_Parcalama_Bildiri.pdf
│   ├── IPv4_Parcalama_Sunumu.pptx
│   └── deney_protokolu.md
│
├── src/
│   ├── fragment_core.py
│   ├── 01_paket_dogrulama_testi.py
│   ├── 02_deney_motoru_v2.py
│   ├── 03_suricata_karsilastir.py
│   ├── 04_istatistik_analiz.py
│   └── 05_kaynak_olcumu.py
│
├── data/
│   ├── deney_sonuclari_ham_v2.csv
│   ├── deney_trafigi_v2.pcap
│   ├── deney_trafigi_v2.pcapng
│   └── veri_manifesti.json
│
├── suricata_config/
│   ├── suricata_v2.yaml
│   └── local.rules
│
├── lab_topology/
│   ├── docker-compose.yml
│   ├── mininet_topo.py
│   └── README_TOPOLOJI.md
│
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
    ├── pcap_dogrulama_raporu.json
    ├── pilot_sonuclari.json
    ├── sistem_yuku_ve_kaynak_raporu.json
    ├── wireshark.png
    ├── wireshark2.png
    ├── suricata_logs/
    │   └── eve.json
    └── grafikler/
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
cd ipv4-parcalama-guvenligi
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

**Windows (PowerShell):**
```powershell
cd ipv4-parcalama-guvenligi
py -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**Windows (CMD):**
```cmd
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

### 9.3. 3 Düğümlü Laboratuvar Topolojisi (İsteğe Bağlı)

Gerçek yönlendirici (`MTU = 68B`) üzerinde canlı parçalama testi yapmak için:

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

- [x] IEEE iki sütunlu bilimsel bildiri PDF formatında mevcut (`docs/IPv4_Parcalama_Bildiri.pdf`).
- [x] 10 slaytlık proje sunumu mevcut (`docs/`).
- [x] 7/7 paket geçerliliği ve politika birim testi başarılı (`results/birim_testi_raporu.json`).
- [x] Ampirik pilot elemesi ve sabit tohum (`SEED = 20261201`) belgelenmiş (`results/pilot_sonuclari.json`).
- [x] 12.400 ölçümlük ham CSV, 1.910 paketlik `.pcap` / `.pcapng` ve veri manifesti mevcut (`data/`).
- [x] Bağımsız PCAP doğrulaması ve Suricata 8.0.8 `eve.json` karşılaştırması eklenmiş (`results/`).
- [x] Bağımsız örnek düzeyinde (`n = 100`) Bootstrap %95 GA, Friedman ve Holm-Wilcoxon testleri tamamlanmış.
- [x] 6 adet 300 DPI grafik (`sekil0`–`sekil5`) ve Wireshark ekran görüntüleri eklenmiş.
- [x] 3 düğümlü Docker Compose ve Mininet laboratuvar topolojisi eklenmiş (`lab_topology/`).

---

## 11. Bilimsel Dürüstlük

Bu depoda yalnızca fiilen çalıştırılan deneylerin ham verileri, manifestleri ve istatistiksel çıktıları raporlanmıştır. Pasif IDS alarmları aktif engelleme olarak sunulmamış; bellek içi karar süresi, paket serileştirme ve yerel loopback soket aktarımı ayrı katmanlarda raporlanmıştır.

---

**Yazar:** Miray Çobanoğlu — İstanbul Esenyurt Üniversitesi, Bilgisayar Mühendisliği Bölümü  
**Arşiv Sürümü:** `v2.1.0`
