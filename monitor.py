# -*- coding: utf-8 -*-
import os
import json
import time
import requests
import schedule
import anthropic
from datetime import datetime, timedelta
from dotenv import load_dotenv

load_dotenv()

ZABBIX_URL = os.getenv("ZABBIX_URL")
ZABBIX_TOKEN = os.getenv("ZABBIX_TOKEN")
TELEGRAM_TOKEN = os.getenv("TELEGRAM_TOKEN")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY")
MEMORY_FILE = "/app/data/memory.json"

client = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY)

def load_memory():
    if os.path.exists(MEMORY_FILE):
        with open(MEMORY_FILE, "r") as f:
            return json.load(f)
    return {"events": [], "host_history": {}, "baselines": {}, "last_alerts": {}, "known_hosts": {}}

def save_memory(memory):
    with open(MEMORY_FILE, "w") as f:
        json.dump(memory, f, indent=2, ensure_ascii=False)

def update_known_hosts(memory, current_hosts):
    """
    Her kontrolde aktif hostları kaydet.
    Daha önce görülen ama artık görünmeyen hostları tespit et.
    """
    now = datetime.now().isoformat()
    if "known_hosts" not in memory:
        memory["known_hosts"] = {}

    current_host_names = {h.get("name", h.get("hostid")): {
        "hostid": h.get("hostid"),
        "ip": h.get("interfaces", [{}])[0].get("ip", "") if h.get("interfaces") else "",
        "last_seen": now
    } for h in current_hosts}

    # Yeni hostları ekle veya güncelle
    for name, info in current_host_names.items():
        if name not in memory["known_hosts"]:
            memory["known_hosts"][name] = info
            memory["known_hosts"][name]["first_seen"] = now
            print(f"[{datetime.now()}] Yeni host kayıt edildi: {name}")
        else:
            memory["known_hosts"][name]["last_seen"] = now
            memory["known_hosts"][name]["ip"] = info["ip"]

    return current_host_names

def detect_missing_hosts(memory, current_host_names, missing_threshold_hours=2):
    """
    Son X saattir görünmeyen hostları tespit et.
    Returns: [{"host": ..., "last_seen": ..., "hours_missing": ...}]
    """
    missing = []
    now = datetime.now()

    for host_name, info in memory.get("known_hosts", {}).items():
        if host_name in current_host_names:
            continue  # Hâlâ aktif

        last_seen_str = info.get("last_seen", "")
        if not last_seen_str:
            continue

        try:
            last_seen = datetime.fromisoformat(last_seen_str)
            hours_missing = (now - last_seen).total_seconds() / 3600

            if hours_missing >= missing_threshold_hours:
                missing.append({
                    "host": host_name,
                    "ip": info.get("ip", "bilinmiyor"),
                    "last_seen": last_seen.strftime("%d.%m.%Y %H:%M"),
                    "hours_missing": round(hours_missing, 1)
                })
        except (ValueError, TypeError):
            continue

    missing.sort(key=lambda x: x["hours_missing"], reverse=True)
    return missing


def update_baseline(memory, host, metric, value):
    if host not in memory["baselines"]:
        memory["baselines"][host] = {}
    if metric not in memory["baselines"][host]:
        memory["baselines"][host][metric] = []
    memory["baselines"][host][metric].append({
        "time": datetime.now().isoformat(),
        "value": value
    })
    memory["baselines"][host][metric] = memory["baselines"][host][metric][-50:]

def predict_disk_full(memory):
    """
    Baseline verisindeki disk trendine bakarak dolma tahminini hesaplar.
    Returns: [{"host": ..., "disk": ..., "current_pct": ..., "days_left": ..., "fill_date": ...}]
    """
    warnings = []
    baselines = memory.get("baselines", {})

    for host, metrics in baselines.items():
        for metric_name, readings in metrics.items():
            if not metric_name.startswith("disk_"):
                continue
            if len(readings) < 3:
                continue  # Yeterli veri yok henüz

            recent = readings[-10:]
            try:
                values = [float(r["value"]) for r in recent]
                times  = [datetime.fromisoformat(r["time"]) for r in recent]
            except (ValueError, KeyError):
                continue

            current = values[-1]
            if current < 50:
                continue  # %50 altındaki diskler için uyarı verme

            # Değişim hızı: % / saat
            hours_elapsed = (times[-1] - times[0]).total_seconds() / 3600
            if hours_elapsed < 0.1:
                continue

            value_change = values[-1] - values[0]
            rate_per_hour = value_change / hours_elapsed

            if rate_per_hour <= 0:
                continue  # Disk dolmuyor

            remaining = 100 - current
            hours_left = remaining / rate_per_hour
            days_left = hours_left / 24
            fill_date = datetime.now() + timedelta(hours=hours_left)

            warnings.append({
                "host": host,
                "disk": metric_name.replace("disk_", ""),
                "current_pct": round(current, 1),
                "rate_per_day": round(rate_per_hour * 24, 2),
                "days_left": round(days_left, 1),
                "fill_date": fill_date.strftime("%d.%m.%Y %H:%M")
            })

    warnings.sort(key=lambda x: x["days_left"])
    return warnings

def add_to_memory(memory, host, event_type, detail):
    timestamp = datetime.now().isoformat()
    memory["events"].append({
        "timestamp": timestamp,
        "host": host,
        "type": event_type,
        "detail": detail
    })
    if host not in memory["host_history"]:
        memory["host_history"][host] = []
    memory["host_history"][host].append({
        "timestamp": timestamp,
        "type": event_type,
        "detail": detail
    })
    memory["events"] = memory["events"][-500:]
    save_memory(memory)

def should_send_alert(memory, alert_key, cooldown_seconds=1800):
    last_alerts = memory.get("last_alerts", {})
    last_sent = last_alerts.get(alert_key, "")
    if not last_sent:
        return True
    last_dt = datetime.fromisoformat(last_sent)
    return (datetime.now() - last_dt).total_seconds() >= cooldown_seconds

def mark_alert_sent(memory, alert_key):
    if "last_alerts" not in memory:
        memory["last_alerts"] = {}
    memory["last_alerts"][alert_key] = datetime.now().isoformat()
    save_memory(memory)

def zabbix_request(method, params):
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {ZABBIX_TOKEN}"
    }
    payload = {
        "jsonrpc": "2.0",
        "method": method,
        "params": params,
        "id": 1
    }
    r = requests.post(f"{ZABBIX_URL}/api_jsonrpc.php",
                      json=payload, headers=headers, timeout=30)
    return r.json().get("result", [])

def get_all_hosts():
    return zabbix_request("host.get", {
        "output": ["hostid", "host", "name", "status", "active_available"],
        "selectGroups": ["name"],
        "selectInterfaces": ["ip", "type"],
        "selectInventory": ["os", "os_full", "type"],
        "filter": {"status": 0}
    })

def get_active_problems():
    return zabbix_request("problem.get", {
        "output": "extend",
        "selectHosts": ["hostid", "host", "name"],
        "recent": True,
        "sortfield": ["eventid"],
        "sortorder": "DESC",
        "limit": 100
    })

def get_all_metrics(hostids):
    cpu = zabbix_request("item.get", {
        "output": ["name", "lastvalue", "units", "hostid", "key_"],
        "hostids": hostids,
        "search": {"key_": "system.cpu.util"},
        "monitored": True
    })
    memory = zabbix_request("item.get", {
        "output": ["name", "lastvalue", "units", "hostid", "key_"],
        "hostids": hostids,
        "search": {"key_": "memory"},
        "searchWildcardsEnabled": True,
        "monitored": True
    })
    disk = zabbix_request("item.get", {
        "output": ["name", "lastvalue", "units", "hostid", "key_"],
        "hostids": hostids,
        "search": {"key_": "vfs.fs.size"},
        "searchWildcardsEnabled": True,
        "filter": {"units": "%"},
        "monitored": True
    })
    network = zabbix_request("item.get", {
        "output": ["name", "lastvalue", "units", "hostid", "key_"],
        "hostids": hostids,
        "search": {"key_": "net.if"},
        "searchWildcardsEnabled": True,
        "monitored": True,
        "limit": 30
    })
    os_info = zabbix_request("item.get", {
        "output": ["name", "lastvalue", "hostid"],
        "hostids": hostids,
        "search": {"key_": "system.uname"},
        "monitored": True
    })
    services = zabbix_request("item.get", {
        "output": ["name", "lastvalue", "units", "hostid", "key_"],
        "hostids": hostids,
        "search": {"key_": "service"},
        "searchWildcardsEnabled": True,
        "monitored": True,
        "limit": 50
    })
    processes = zabbix_request("item.get", {
        "output": ["name", "lastvalue", "units", "hostid", "key_"],
        "hostids": hostids,
        "search": {"key_": "proc"},
        "searchWildcardsEnabled": True,
        "monitored": True,
        "limit": 50
    })
    return {
        "cpu": cpu,
        "memory": memory,
        "disk": disk,
        "network": network,
        "os_info": os_info,
        "services": services,
        "processes": processes
    }

def analyze_host_down(host_name, host_ip, host_history, memory):
    baselines = memory.get("baselines", {}).get(host_name, {})
    prompt = f"""
Sen bir IT altyapı uzmanısın. Bir cihaz down oldu.

Cihaz: {host_name} ({host_ip})
Cihaz Gecmisi: {json.dumps(host_history[-10:], indent=2, ensure_ascii=False)}
Son Metrikler (Baseline): {json.dumps(baselines, indent=2, ensure_ascii=False)}

Asagidaki formati kullan, maksimum 6 satir:

HOST DOWN - [cihaz adi]
IP: [ip adresi]
Kok Neden: [gecmise bakarak en muhtemel sebep - onceden CPU/disk sorunu var miydi?]
Etki: [bu cihaz down olunca ne etkilenir?]
Cozum: [ilk yapilacaklar]
Gecmis: [onceki olaylarla baglanti varsa belirt]
"""
    message = client.messages.create(
        model="claude-haiku-4-5-20251001",
        max_tokens=400,
        messages=[{"role": "user", "content": prompt}]
    )
    return message.content[0].text.strip()

def check_host_availability(hosts, memory):
    for host in hosts:
        host_name = host.get("name", "unknown")
        host_id = host.get("hostid", "")
        active_available = host.get("active_available", "0")

        # HOST UP kontrolu
        down_key = "down_" + host_id
        was_down = down_key in memory.get("last_alerts", {})
        if active_available == "1" and was_down:
            up_key = "up_" + host_id
            if should_send_alert(memory, up_key, cooldown_seconds=300):
                interfaces = host.get("interfaces", [])
                host_ip = interfaces[0].get("ip", "") if interfaces else ""
                msg = "HOST UP!\n"
                msg += "Cihaz: " + host_name + " (" + host_ip + ")\n"
                msg += "Durum: Tekrar erisilebilir"
                send_telegram(msg)
                mark_alert_sent(memory, up_key)
                del memory["last_alerts"][down_key]
                save_memory(memory)
                print("[" + datetime.now().isoformat() + "] HOST UP: " + host_name)

        if active_available == "2":
            interfaces = host.get("interfaces", [])
            host_ip = interfaces[0].get("ip", "") if interfaces else ""
            alert_key = "down_" + host_id
            if should_send_alert(memory, alert_key, cooldown_seconds=300):
                host_history = memory.get("host_history", {}).get(host_name, [])
                down_analysis = analyze_host_down(host_name, host_ip, host_history, memory)
                send_telegram(down_analysis)
                mark_alert_sent(memory, alert_key)
                add_to_memory(memory, host_name, "down", "Host erisilemez")
                print("[" + datetime.now().isoformat() + "] HOST DOWN: " + host_name)

def detect_correlations(metrics, hosts, baselines):
    """
    Birden fazla cihazda aynı anda benzer sorunları tespit eder.
    Returns: korelasyon bulguları listesi
    """
    correlations = []

    # Host ID → isim eşlemesi
    host_map = {h["hostid"]: h.get("name", h["hostid"]) for h in hosts}

    # CPU korelasyonu: Aynı anda yüksek CPU olan cihazlar
    high_cpu_hosts = []
    for item in metrics.get("cpu", []):
        try:
            val = float(item.get("lastvalue", 0))
            if val > 80:
                host_name = host_map.get(item["hostid"], item["hostid"])
                high_cpu_hosts.append({"host": host_name, "cpu": round(val, 1)})
        except (ValueError, TypeError):
            pass

    if len(high_cpu_hosts) >= 2:
        correlations.append({
            "type": "CPU_SPIKE",
            "affected_hosts": high_cpu_hosts,
            "count": len(high_cpu_hosts),
            "possible_causes": ["Shared workload spike", "Scheduled job", "DDoS/network attack", "Common service failure"]
        })

    # Memory korelasyonu: Aynı anda yüksek RAM olan cihazlar
    high_mem_hosts = []
    for item in metrics.get("memory", []):
        try:
            val = float(item.get("lastvalue", 0))
            name = item.get("name", "")
            if val > 85 and "%" in item.get("units", ""):
                host_name = host_map.get(item["hostid"], item["hostid"])
                high_mem_hosts.append({"host": host_name, "memory": round(val, 1), "metric": name})
        except (ValueError, TypeError):
            pass

    if len(high_mem_hosts) >= 2:
        correlations.append({
            "type": "MEMORY_PRESSURE",
            "affected_hosts": high_mem_hosts,
            "count": len(high_mem_hosts),
            "possible_causes": ["Memory leak in shared service", "Large dataset processing", "Insufficient RAM across fleet"]
        })

    # Problem korelasyonu: Son 15 dakikada birden fazla cihazda problem
    recent_problems_by_host = {}
    for item in metrics.get("services", []):
        try:
            val = item.get("lastvalue", "")
            if str(val) in ["0", "stopped", "down"]:
                host_name = host_map.get(item["hostid"], item["hostid"])
                if host_name not in recent_problems_by_host:
                    recent_problems_by_host[host_name] = []
                recent_problems_by_host[host_name].append(item.get("name", "unknown service"))
        except Exception:
            pass

    if len(recent_problems_by_host) >= 2:
        correlations.append({
            "type": "SERVICE_OUTAGE",
            "affected_hosts": [{"host": h, "stopped_services": s} for h, s in recent_problems_by_host.items()],
            "count": len(recent_problems_by_host),
            "possible_causes": ["Common dependency failure", "Network issue", "Shared database down", "DNS failure"]
        })

    if not correlations:
        return {"status": "no_correlation", "message": "Cihazlar arasinda belirgin korelasyon yok"}

    return {"status": "correlation_found", "correlations": correlations}


def analyze_with_claude(hosts, problems, metrics, memory):
    baselines = memory.get("baselines", {})
    host_history = memory.get("host_history", {})

    # Korelasyon: Birden fazla cihazda benzer sorun var mı?
    correlation_data = detect_correlations(metrics, hosts, baselines)

    # Saat bazlı anomali bağlamı
    current_hour = datetime.now().hour
    if 0 <= current_hour < 6:
        time_context = "gece (00-06 arasi) - normalde trafik cok dusuk olmali"
    elif 6 <= current_hour < 9:
        time_context = "sabah (06-09 arasi) - is baslangic saatleri"
    elif 9 <= current_hour < 18:
        time_context = "is saatleri (09-18 arasi) - normal yuklenme beklenir"
    elif 18 <= current_hour < 22:
        time_context = "aksam (18-22 arasi) - trafik dusuyor olmali"
    else:
        time_context = "gece gec (22-00 arasi) - normalde dusuk trafik"

    prompt = f"""
Sen Dynatrace Davis gibi akilli bir IT izleme yapay zekasisin.
Sana Zabbix'ten gelen TUM veriyi veriyorum.
Gecmis olcumleri de biliyorsun (baseline).
Simdi saat: {datetime.now().strftime('%H:%M')} - {time_context}

Gorevlerin:
1. Mevcut metrikleri gecmis baseline ile karsilastir
2. Anormal olan varsa tespit et - BU SAATTE normal mi?
3. Birden fazla cihaz etkileniyorsa ortak kok nedeni bul
4. Disk doluluk trendini hesapla, ne zaman dolar tahmin et
5. Gecmisteki olaylarla baglanti kur
6. Servis veya process durdu mu kontrol et

ONEMLI KURALLAR:
- Eger hic anormallik yoksa SADECE su yazilsin: "OK" (baska hicbir sey yazma)
- OS bilgisine gore komut ver (Windows: PowerShell, Linux: Bash)
- Zabbix'te active_available=1 olan host KESINLIKLE AKTIF kabul et, gecmis veriye bakma
- Zabbix'te active_available=2 olan host DOWN kabul et
- Anormallik varsa ASAGIDAKI FORMATI KULLAN (hicbir satiri atlama):

[EMOJI] [SORUN BASLIGI]
Cihaz: [ad] | OS: [Windows/Linux]
Deger: [mevcut] | Normal: [baseline ortalamasi]
Anomali: [bu saatte neden anormal? ornek: 'gece 03:00 - normalde %10 olmali']
Kok Neden: [en muhtemel sebep - scheduled job, memory leak, DDoS vs]
Risk: [dusuk/orta/yuksek - yapilacak aksiyonun riski]
Runbook:
  1. [ilk komut - OS gore]
  2. [ikinci komut]
  3. [eger devam ederse ne yapilacak]
Gecmis: [ilgili gecmis olay varsa belirt, yoksa bu satiri yazma]

Eger birden fazla cihaz ayni anda etkileniyorsa:
KORELASYON TESPIT EDILDI
Etkilenen: [cihaz listesi]
Ortak Sorun: [ne]
Muhtemel Kok Neden: [network, shared DB, DNS vs]
Oncelikli Aksiyon: [ilk yapilacak]

## TUM CIHAZLAR:
{json.dumps(hosts, indent=2, ensure_ascii=False)}

## AKTIF PROBLEMLER:
{json.dumps(problems, indent=2, ensure_ascii=False)}

## ANLIK METRIKLER (CPU/Memory/Disk/Network/Servisler/Prosesler):
{json.dumps(metrics, indent=2, ensure_ascii=False)}

## BASELINE (Gecmis olcumler):
{json.dumps(baselines, indent=2, ensure_ascii=False)}

## CIHAZ GECMISI:
{json.dumps(host_history, indent=2, ensure_ascii=False)}

## KORELASYON ANALİZİ (Otomatik tespit):
{json.dumps(correlation_data, indent=2, ensure_ascii=False)}
"""

    message = client.messages.create(
        model="claude-haiku-4-5-20251001",
        max_tokens=1500,
        messages=[{"role": "user", "content": prompt}]
    )
    return message.content[0].text.strip()

def split_message(message, limit=4000):
    """Uzun mesajları Telegram limitine göre parçalara böler."""
    if len(message) <= limit:
        return [message]
    parts = []
    while message:
        if len(message) <= limit:
            parts.append(message)
            break
        # Satır sonunda böl
        split_at = message.rfind('\n', 0, limit)
        if split_at == -1:
            split_at = limit
        parts.append(message[:split_at])
        message = message[split_at:].lstrip('\n')
    return parts

def send_telegram(message):
    url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
    for part in split_message(message):
        try:
            requests.post(url, json={
                "chat_id": TELEGRAM_CHAT_ID,
                "text": part,
            }, timeout=10)
        except Exception as e:
            print(f"[WARN] Telegram gonderilemedi: {e}")

def cleanup_memory(memory):
    """
    14 günden eski verileri temizle.
    Baselines temizlenmez — ne kadar çok veri o kadar iyi tahmin.
    """
    cutoff = datetime.now() - timedelta(days=14)
    cutoff_str = cutoff.isoformat()
    cleaned = 0

    # Events temizle
    before = len(memory.get("events", []))
    memory["events"] = [
        e for e in memory.get("events", [])
        if e.get("timestamp", "") >= cutoff_str
    ]
    cleaned += before - len(memory["events"])

    # Host history temizle
    for host in memory.get("host_history", {}):
        before = len(memory["host_history"][host])
        memory["host_history"][host] = [
            e for e in memory["host_history"][host]
            if e.get("timestamp", "") >= cutoff_str
        ]
        cleaned += before - len(memory["host_history"][host])

    # Last alerts temizle (3 günden eski)
    alert_cutoff = (datetime.now() - timedelta(days=3)).isoformat()
    before = len(memory.get("last_alerts", {}))
    memory["last_alerts"] = {
        k: v for k, v in memory.get("last_alerts", {}).items()
        if v >= alert_cutoff
    }
    cleaned += before - len(memory["last_alerts"])

    if cleaned > 0:
        print(f"[{datetime.now()}] Memory temizlendi: {cleaned} eski kayit silindi")

    return memory

def run_check():
    print(f"[{datetime.now()}] Kontrol basliyor...")
    memory = load_memory()
    memory = cleanup_memory(memory)  # 14 günden eski verileri temizle
    save_memory(memory)

    try:
        hosts = get_all_hosts()
        hostids = [h["hostid"] for h in hosts]

        check_host_availability(hosts, memory)

        problems = get_active_problems()
        metrics = get_all_metrics(hostids)

        for item in metrics.get("cpu", []):
            try:
                hostid = item.get("hostid", "")
                host = next((h["name"] for h in hosts if h["hostid"] == hostid), hostid)
                update_baseline(memory, host, "cpu", float(item.get("lastvalue", 0)))
            except (ValueError, TypeError) as e:
                print(f"[WARN] CPU baseline guncelleme hatasi: {e}")

        for item in metrics.get("memory", []):
            try:
                hostid = item.get("hostid", "")
                host = next((h["name"] for h in hosts if h["hostid"] == hostid), hostid)
                update_baseline(memory, host, "memory_" + item.get("name", ""), float(item.get("lastvalue", 0)))
            except (ValueError, TypeError) as e:
                print(f"[WARN] Memory baseline guncelleme hatasi: {e}")

        for item in metrics.get("disk", []):
            try:
                hostid = item.get("hostid", "")
                host = next((h["name"] for h in hosts if h["hostid"] == hostid), hostid)
                update_baseline(memory, host, "disk_" + item.get("name", ""), float(item.get("lastvalue", 0)))
            except (ValueError, TypeError) as e:
                print(f"[WARN] Disk baseline guncelleme hatasi: {e}")

        for item in metrics.get("network", []):
            try:
                hostid = item.get("hostid", "")
                host = next((h["name"] for h in hosts if h["hostid"] == hostid), hostid)
                update_baseline(memory, host, "network_" + item.get("name", ""), float(item.get("lastvalue", 0)))
            except (ValueError, TypeError) as e:
                print(f"[WARN] Network baseline guncelleme hatasi: {e}")

        for item in metrics.get("services", []):
            try:
                hostid = item.get("hostid", "")
                host = next((h["name"] for h in hosts if h["hostid"] == hostid), hostid)
                update_baseline(memory, host, "service_" + item.get("name", ""), item.get("lastvalue", ""))
            except (ValueError, TypeError) as e:
                print(f"[WARN] Service baseline guncelleme hatasi: {e}")

        save_memory(memory)

        # Disk dolma tahmini kontrolü
        disk_warnings = predict_disk_full(memory)
        for dw in disk_warnings:
            disk_key = f"disk_warn_{dw['host']}_{dw['disk']}"
            # 30 günden az kaldıysa uyar, cooldown: 6 saat
            if dw["days_left"] <= 30 and should_send_alert(memory, disk_key, cooldown_seconds=21600):
                if dw["days_left"] <= 7:
                    emoji = "🔴"
                elif dw["days_left"] <= 14:
                    emoji = "🟠"
                else:
                    emoji = "🟡"
                msg = (
                    f"{emoji} DISK DOLMA UYARISI\n"
                    f"Cihaz: {dw['host']}\n"
                    f"Disk: {dw['disk']}\n"
                    f"Doluluk: %{dw['current_pct']} | Artis: %{dw['rate_per_day']}/gun\n"
                    f"Tahmini dolma: {dw['fill_date']} ({dw['days_left']} gun)\n"
                    f"Cozum: Disk temizle veya kapasite artir"
                )
                send_telegram(msg)
                mark_alert_sent(memory, disk_key)
                add_to_memory(memory, dw["host"], "disk_warning", msg)
                print(f"[{datetime.now()}] Disk uyarisi: {dw['host']} - {dw['days_left']} gun kaldi")

        result = analyze_with_claude(hosts, problems, metrics, memory)

        if result.strip().upper() == "OK":
            print(f"[{datetime.now()}] Her sey normal, mesaj gonderilmedi.")
            memory["last_alerts"] = {}
            save_memory(memory)
        else:
            alert_key = result[:50]
            if should_send_alert(memory, alert_key, cooldown_seconds=1800):
                send_telegram(result)
                mark_alert_sent(memory, alert_key)
                add_to_memory(memory, "system", "alert", result)
                print(f"[{datetime.now()}] Anormallik tespit edildi, mesaj gonderildi!")
            else:
                print(f"[{datetime.now()}] Ayni sorun devam ediyor, bekleniyor.")

    except Exception as e:
        error_msg = f"Monitor hatasi: {str(e)}"
        print(error_msg)
        send_telegram(error_msg)

def daily_report():
    print(f"[{datetime.now()}] Gunluk rapor hazirlaniyor...")
    memory = load_memory()
    baselines = memory.get("baselines", {})
    host_history = memory.get("host_history", {})
    events = memory.get("events", [])

    # Son 24 saatin olaylarını filtrele
    yesterday = datetime.now() - timedelta(hours=24)
    recent_events = [
        e for e in events
        if datetime.fromisoformat(e["timestamp"]) >= yesterday
    ]

    # Disk tahminleri
    disk_predictions = predict_disk_full(memory)
    disk_summary = disk_predictions[:5] if disk_predictions else []

    prompt = f"""
Sen bir IT altyapı uzmanısın. Dun yasanan olaylara bakarak gunluk ozet rapor hazirla.

## DUN YASANAN OLAYLAR ({len(recent_events)} olay):
{json.dumps(recent_events, indent=2, ensure_ascii=False)}

## CIHAZ GECMISI:
{json.dumps(host_history, indent=2, ensure_ascii=False)}

## DISK DOLMA TAHMINLERI:
{json.dumps(disk_summary, indent=2, ensure_ascii=False)}

## BASELINE (Metrik trendleri):
{json.dumps(baselines, indent=2, ensure_ascii=False)}

Asagidaki formati kullan:

GUNLUK OZET RAPOR - [tarih]
Toplam Olay: [sayi]
En Kritik: [en onemli olay]
Disk Trend: [dolmaya yakin diskler ve tahmini sure]
Tekrar Eden: [ayni sorun birden fazla olduysa belirt]
Oneri: [bugun yapilmasi gereken 1-2 sey]
"""

    message = client.messages.create(
        model="claude-haiku-4-5-20251001",
        max_tokens=500,
        messages=[{"role": "user", "content": prompt}]
    )
    result = message.content[0].text.strip()
    send_telegram(result)
    print(f"[{datetime.now()}] Gunluk rapor gonderildi.")

schedule.every(5).minutes.do(run_check)
schedule.every().day.at("09:00").do(daily_report)

def weekly_capacity_report():
    """Her Pazartesi sabahı haftalık kapasite planlama raporu."""
    print(f"[{datetime.now()}] Haftalik kapasite raporu hazirlaniyor...")
    memory = load_memory()
    baselines = memory.get("baselines", {})
    events = memory.get("events", [])

    # Son 7 günün olayları
    week_ago = datetime.now() - timedelta(days=7)
    weekly_events = [
        e for e in events
        if datetime.fromisoformat(e["timestamp"]) >= week_ago
    ]

    # Disk tahminleri
    disk_predictions = predict_disk_full(memory)

    # CPU/RAM trend analizi — her host için ortalama hesapla
    host_trends = {}
    for host, metrics in baselines.items():
        cpu_values = [r["value"] for r in metrics.get("cpu", [])[-50:]]
        mem_values = []
        for k, v in metrics.items():
            if k.startswith("memory_"):
                mem_values.extend([r["value"] for r in v[-50:]])

        if cpu_values:
            host_trends[host] = {
                "cpu_avg": round(sum(cpu_values) / len(cpu_values), 1),
                "cpu_max": round(max(cpu_values), 1),
                "mem_avg": round(sum(mem_values) / len(mem_values), 1) if mem_values else None,
            }

    prompt = f"""
Sen bir IT altyapı uzmanısın. Haftalık kapasite planlama raporu hazırla.
Bu rapor her Pazartesi yöneticiye gider.

## BU HAFTA YASANAN OLAYLAR ({len(weekly_events)} olay):
{json.dumps(weekly_events[-50:], indent=2, ensure_ascii=False)}

## CIHAZ METRIK TRENDLERI (son hafta ortalama/max):
{json.dumps(host_trends, indent=2, ensure_ascii=False)}

## DISK DOLMA TAHMINLERI:
{json.dumps(disk_predictions, indent=2, ensure_ascii=False)}

Asagidaki formati kullan:

HAFTALIK KAPASITE RAPORU - {datetime.now().strftime('%d.%m.%Y')}

OZET: [1 cumle genel durum]

CPU DURUMU:
- [Surekli yuksek seyreden sunucular ve yuzdeleri]
- [Oneri: upgrade/load balancing gerekli mi?]

BELLEK DURUMU:
- [RAM sorunu olan sunucular]
- [Oneri: ne zaman upgrade gerekir?]

DISK DURUMU:
- [Dolmaya yakin diskler ve tahmini tarihler]
- [Oncelik sirasi: hangi disk once dolar?]

BU HAFTA TEKRAR EDEN SORUNLAR:
- [Ayni sorun birden fazla yasandiysa belirt]

ONUMÜZDEKI HAFTA DIKKAT:
- [2-3 madde, somut eylem onerileri]

RISK OZETI: [Dusuk/Orta/Yuksek - tek satir gerekce ile]
"""

    message = client.messages.create(
        model="claude-haiku-4-5-20251001",
        max_tokens=1000,
        messages=[{"role": "user", "content": prompt}]
    )
    result = message.content[0].text.strip()
    send_telegram(result)
    print(f"[{datetime.now()}] Haftalik kapasite raporu gonderildi.")

schedule.every().monday.at("08:00").do(weekly_capacity_report)

# ─── Telegram Bot Komutları ───────────────────────────────────────────────────

LAST_UPDATE_ID_FILE = "/app/data/last_update_id.txt"

def get_last_update_id():
    if os.path.exists(LAST_UPDATE_ID_FILE):
        with open(LAST_UPDATE_ID_FILE, "r") as f:
            try:
                return int(f.read().strip())
            except ValueError:
                return 0
    return 0

def save_last_update_id(update_id):
    with open(LAST_UPDATE_ID_FILE, "w") as f:
        f.write(str(update_id))

def get_telegram_updates(offset=None):
    url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/getUpdates"
    params = {"timeout": 5, "allowed_updates": ["message"]}
    if offset:
        params["offset"] = offset
    try:
        r = requests.get(url, params=params, timeout=10)
        return r.json().get("result", [])
    except Exception as e:
        print(f"[WARN] Telegram getUpdates hatasi: {e}")
        return []

def answer_question(user_question, chat_id):
    """Kullanıcının sorusunu Zabbix verisiyle birlikte Claude'a ilet."""
    print(f"[{datetime.now()}] Soru alindi: {user_question}")
    memory = load_memory()

    try:
        hosts    = get_all_hosts()
        hostids  = [h["hostid"] for h in hosts]
        problems = get_active_problems()
        metrics  = get_all_metrics(hostids)
        disk_preds = predict_disk_full(memory)
    except Exception as e:
        send_telegram_to(chat_id, f"Zabbix verisi alinamadi: {e}")
        return

    prompt = f"""
Sen bir IT altyapı uzmanısın. Kullanıcı sana bir soru sordu.
Elindeki tüm Zabbix verilerini kullanarak Türkçe, net ve kısa cevap ver.
Gereksiz teknik detay verme, doğrudan soruyu cevapla.

SORU: {user_question}

## HOSTLAR:
{json.dumps(hosts, indent=2, ensure_ascii=False)}

## AKTİF PROBLEMLER:
{json.dumps(problems, indent=2, ensure_ascii=False)}

## ANLİK METRİKLER:
{json.dumps(metrics, indent=2, ensure_ascii=False)}

## DİSK TAHMİNLERİ:
{json.dumps(disk_preds, indent=2, ensure_ascii=False)}

## SON OLAYLAR:
{json.dumps(memory.get("events", [])[-20:], indent=2, ensure_ascii=False)}
"""

    message = client.messages.create(
        model="claude-haiku-4-5-20251001",
        max_tokens=800,
        messages=[{"role": "user", "content": prompt}]
    )
    answer = message.content[0].text.strip()
    send_telegram_to(chat_id, answer)
    print(f"[{datetime.now()}] Soru cevaplandi.")

def send_telegram_to(chat_id, message):
    """Belirli bir chat_id'ye mesaj gönder, uzunsa parçalara böler."""
    url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
    for part in split_message(message):
        try:
            requests.post(url, json={
                "chat_id": chat_id,
                "text": part,
            }, timeout=10)
        except Exception as e:
            print(f"[WARN] Telegram mesaj gonderilemedi: {e}")

KOMUTLAR_MESAJI = """
Kullanabilecegin komutlar:

/sor [soru] - Herhangi bir soru sor
  Ornek: /sor sunucular nasil?
  Ornek: /sor hangi diskler dolmak uzere?
  Ornek: /sor en fazla CPU kullanan ne?

/durum - Tum sistemin anlık ozeti
/diskler - Disk dolma tahminleri
/problemler - Aktif problemler listesi
/rapor - Anlik kapasite planlama raporu
/yardim - Bu mesaji goster
"""

def handle_telegram_commands():
    """Telegram'dan gelen komutları işle."""
    last_id = get_last_update_id()
    updates = get_telegram_updates(offset=last_id + 1 if last_id else None)

    for update in updates:
        update_id = update.get("update_id", 0)
        save_last_update_id(update_id)

        message = update.get("message", {})
        chat_id = message.get("chat", {}).get("id")
        text    = message.get("text", "").strip()

        if not chat_id or not text:
            continue

        # Sadece yetkili chat_id'den gelen komutları işle
        if str(chat_id) != str(TELEGRAM_CHAT_ID):
            send_telegram_to(chat_id, "Yetkisiz erisim.")
            continue

        print(f"[{datetime.now()}] Komut: {text}")

        if text.startswith("/sor "):
            soru = text[5:].strip()
            send_telegram_to(chat_id, "Analiz ediyorum, lutfen bekle...")
            answer_question(soru, chat_id)

        elif text == "/durum":
            send_telegram_to(chat_id, "Sistem durumu hazirlaniyor...")
            answer_question("Tüm sistemin genel durumu nedir? Sorun var mı?", chat_id)

        elif text == "/diskler":
            memory = load_memory()
            preds = predict_disk_full(memory)
            if not preds:
                send_telegram_to(chat_id, "Tum diskler normal. Dolmaya yakin disk yok.")
            else:
                lines = ["DISK DOLMA TAHMINLERI\n"]
                for d in preds:
                    emoji = "🔴" if d["days_left"] <= 7 else "🟠" if d["days_left"] <= 14 else "🟡"
                    lines.append(
                        f"{emoji} {d['host']} - {d['disk']}\n"
                        f"   Doluluk: %{d['current_pct']} | "
                        f"Kalan: {d['days_left']} gun ({d['fill_date']})"
                    )
                send_telegram_to(chat_id, "\n".join(lines))

        elif text == "/problemler":
            try:
                problems = get_active_problems()
                if not problems:
                    send_telegram_to(chat_id, "Aktif problem yok.")
                else:
                    lines = [f"AKTIF PROBLEMLER ({len(problems)} adet)\n"]
                    for p in problems[:10]:
                        hosts_str = ", ".join([h.get("name","?") for h in p.get("hosts",[])])
                        lines.append(f"- {p.get('name','?')} [{hosts_str}]")
                    send_telegram_to(chat_id, "\n".join(lines))
            except Exception as e:
                send_telegram_to(chat_id, f"Problem listesi alinamadi: {e}")

        elif text == "/rapor":
            send_telegram_to(chat_id, "Kapasite raporu hazirlaniyor, bekle...")
            weekly_capacity_report()

        elif text in ["/yardim", "/start", "/help"]:
            send_telegram_to(chat_id, KOMUTLAR_MESAJI)

        else:
            # Komut olmayan her mesajı direkt soru olarak işle
            if not text.startswith("/"):
                send_telegram_to(chat_id, "Analiz ediyorum, lutfen bekle...")
                answer_question(text, chat_id)
            else:
                send_telegram_to(chat_id, "Bilinmeyen komut. /yardim yazarak komutlari gorebilirsin.")

# ─── Ana döngü ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("Zabbix Claude Monitor basladi!")
    send_telegram("Zabbix Claude Monitor aktif!\n\n" + KOMUTLAR_MESAJI)
    run_check()
    while True:
        schedule.run_pending()
        handle_telegram_commands()  # Her döngüde Telegram komutlarını kontrol et
        time.sleep(1)
