# 3 Düğümlü IPv4 Parçalama Laboratuvar Topolojisi

Bu klasör, düşük MTU değerine sahip bir ara yönlendirici üzerinden gerçek IPv4 paket parçalaması ve canlı Suricata incelemesi yapmak için yapılandırılmış 3 düğümlü laboratuvar ortamını içerir:

`sender (10.10.1.2/24)` → `router (10.10.1.1 / 10.10.2.1, MTU=68B)` → `receiver_ids (10.10.2.2/24, Suricata 8.0.8)`

## 1. Docker Compose Kurulumu (macOS / Linux / Windows)

```bash
cd lab_topology
docker compose up -d
```

Gönderici konteynerinden alıcıya sentetik işaretleyicili test paketi yollamak için:

```bash
docker exec ipv4_frag_sender python3 -c "from scapy.all import IP,UDP,Raw,send; send(IP(dst='10.10.2.2')/UDP(sport=12345,dport=9999)/Raw(b'A'*32+b'SYNTH_MAL_MARKER18'+b'B'*70))"
```

Test sonrasında konteynerleri durdurup temizlemek için:

```bash
docker compose down
```

## 2. Mininet Kurulumu (Linux)

```bash
sudo python3 lab_topology/mininet_topo.py
```

> **Not:** Bildiride raporlanan 12.400 ölçümlük ana veri seti ve 1.910 paketlik PCAPNG kaydı, tam tekrarlanabilirlik için tek makinede sabit rastgelelik tohumu (`SEED = 20261201`) ve çevrimdışı Suricata 8.0.8 ile üretilmiştir. Bu topoloji dosyaları, 3 düğümlü yönlendirici (`MTU=68B`) doğrulama kurulumunu sağlar.
