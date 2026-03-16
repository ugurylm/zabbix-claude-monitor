# Zabbix Claude Monitor 🤖

> Zabbix + Claude API ile AIOps: Geleneksel monitoring'i akıllı sisteme dönüştür.

Zabbix alarmlarını sadece iletmek yerine **analiz eden**, **kök neden bulan**, **runbook öneren** ve **Telegram'dan sorulara cevap veren** bir AI monitoring sistemi.

---

## Geleneksel Monitoring vs AIOps

| Geleneksel (Zabbix tek başına) | Bu Proje (Zabbix + Claude) |
|---|---|
| Statik eşik alarmları | Baseline ile karşılaştırmalı analiz |
| "CPU yüksek" mesajı | Kök neden + runbook + risk seviyesi |
| Alarm fırtınası | Korelasyon ile tek özet |
| Manuel analiz | Otomatik AI analizi |
| Reaktif operasyon | Proaktif kapasite planlama |

---

## Özellikler

- **Akıllı Alarm Analizi** — Her alarm için kök neden, risk seviyesi ve adım adım runbook
- **Saat Bazlı Anomali** — "Gece 03:00'da CPU %80 — bu saatte normalde %10 olmalı"
- **Baseline Karşılaştırma** — Geçmiş ölçümlerle otomatik karşılaştırma
- **Korelasyon Tespiti** — Birden fazla cihaz aynı anda etkileniyorsa ortak kök neden bulma
- **Disk Dolma Tahmini** — Lineer trend analizi ile "X gün sonra dolar" tahmini
- **Host UP/DOWN Tespiti** — Anlık bildirim + geçmişle bağlantı analizi
- **Haftalık Kapasite Raporu** — Her Pazartesi 08:00'da otomatik rapor
- **Günlük Özet** — Her gün 09:00'da dünün özeti
- **Telegram Bot Komutları** — Doğal dil ile sistem sorgulama

---

## Telegram Komutları

| Komut | Açıklama |
|---|---|
| `/sor sunucular nasıl?` | Gerçek Zabbix verisiyle Claude cevaplar |
| `/durum` | Tüm sistemin anlık özeti |
| `/diskler` | Disk dolma tahmin tablosu |
| `/problemler` | Aktif problem listesi |
| `/rapor` | Anlık kapasite planlama raporu |
| `/yardim` | Komut listesi |

---

## Gereksinimler

- Docker & Docker Compose
- Zabbix (aktif kurulum, API erişimi açık)
- Anthropic API Key (console.anthropic.com)
- Telegram Bot Token (BotFather ile oluştur)

---

## Kurulum

### 1. Repo'yu klonla

```bash
git clone https://github.com/KULLANICI_ADI/zabbix-claude-monitor
cd zabbix-claude-monitor
```

### 2. .env dosyasını oluştur

```bash
cp .env.example .env
```

`.env` dosyasını düzenle:

```env
ZABBIX_URL=http://ZABBIX_IP/zabbix
ZABBIX_TOKEN=zabbix_api_token
TELEGRAM_TOKEN=telegram_bot_token
TELEGRAM_CHAT_ID=telegram_chat_id
ANTHROPIC_API_KEY=sk-ant-xxxxx
```

### 3. Zabbix API Token Al

Zabbix arayüzünde:
```
Administration → API tokens → Create API token
```

### 4. Telegram Bot Kur

1. Telegram'da @BotFather → /newbot
2. Token'ı kopyala → .env dosyasına yapıştır
3. Chat ID için @userinfobot a yaz

### 5. Docker ağını kontrol et

docker-compose.yml içindeki zabbix-net ağ adını kendi Zabbix kurulumunla eşleştir.

Mevcut ağları görmek için:
```bash
docker network ls
```

### 6. Başlat

```bash
docker-compose up -d
docker logs zabbix-claude-monitor -f
```

Telegram'a "Zabbix Claude Monitor aktif!" mesajı gelirse kurulum tamamdır.

---

## Nasıl Çalışır?

```
Zabbix API
    ↓ (her 5 dakika)
monitor.py
    ├── Host UP/DOWN kontrolü
    ├── Metrik toplama (CPU/RAM/Disk/Network/Servis/Process)
    ├── Baseline güncelleme
    ├── Disk dolma tahmini
    ├── Korelasyon analizi
    ↓
Claude API (claude-haiku)
    ├── Baseline karşılaştırma
    ├── Saat bazlı anomali analizi
    ├── Kök neden tespiti
    ├── Runbook üretimi
    ↓
Telegram Bot
    └── Alarm / Rapor / Komut cevabı
```

---

## Proje Yapısı

```
zabbix-claude-monitor/
├── monitor.py          # Ana uygulama
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── .env.example
└── data/               # memory.json (otomatik oluşur)
```

---

## Lisans

MIT
