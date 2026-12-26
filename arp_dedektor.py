import sys
import json
from datetime import datetime
from scapy.all import sniff, ARP

ARAYUZ = "eth1"
SURE = 60
ESIK = 5
KRITIK_IPLER = []

if len(sys.argv) > 1:
    ARAYUZ = sys.argv[1]
if len(sys.argv) > 2:
    SURE = int(sys.argv[2])
if len(sys.argv) > 3:
    KRITIK_IPLER = sys.argv[3].split(",")
if len(sys.argv) > 4:
    ESIK = int(sys.argv[4])

ip_mac_tablosu = {}
bulgular = {}
sayac = {"toplam": 0, "request": 0, "reply": 0}


def zaman():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def severity_belirle(ip, celiski_sayisi):
    if ip in KRITIK_IPLER:
        return "Critical"
    if celiski_sayisi >= ESIK:
        return "High"
    if celiski_sayisi > 1:
        return "Medium"
    return "Low"


def oneri_belirle(severity):
    if severity == "Critical":
        return "Kritik IP (ag gecidi) taklit ediliyor: supheli MAC'in bagli oldugu portu kapatin, bu IP icin statik ARP girdisi tanimlayin, switch'te Dynamic ARP Inspection acin."
    if severity == "High":
        return "Celiski surekli tekrar ediyor, aktif ARP zehirlemesi olasi: supheli MAC'in hangi porta bagli oldugunu bulun, port security ve Dynamic ARP Inspection uygulayin."
    if severity == "Medium":
        return "Ayni IP birden fazla kez farkli MAC ile goruldu: DHCP kayitlari ve cihaz envanteriyle dogrulayin, izlemeye devam edin."
    return "Tek paketlik degisim, DHCP veya cihaz degisimi olabilir: DHCP kaydini kontrol edin, tekrar ederse seviyeyi yukseltin."


def paket_isle(paket):
    if not paket.haslayer(ARP):
        return
    arp = paket[ARP]
    sayac["toplam"] += 1
    if arp.op == 1:
        sayac["request"] += 1
    elif arp.op == 2:
        sayac["reply"] += 1
    else:
        return

    ip = arp.psrc
    mac = arp.hwsrc.lower()
    if ip == "0.0.0.0":
        return

    if ip not in ip_mac_tablosu:
        ip_mac_tablosu[ip] = []
    macler = ip_mac_tablosu[ip]
    if mac not in macler:
        macler.append(mac)

    if mac == macler[0]:
        return

    anahtar = ip + "|" + mac
    if anahtar not in bulgular:
        bulgular[anahtar] = {
            "ip": ip,
            "beklenen_mac": macler[0],
            "supheli_mac": mac,
            "ilk_gorulme": zaman(),
            "celiski_sayisi": 0,
        }
        print("[!] UYARI:", ip, "icin yeni MAC:", mac, "(onceki:", macler[0] + ")")

    bulgu = bulgular[anahtar]
    bulgu["celiski_sayisi"] += 1
    bulgu["son_gorulme"] = zaman()
    bulgu["son_arp_turu"] = "reply" if arp.op == 2 else "request"
    bulgu["severity"] = severity_belirle(ip, bulgu["celiski_sayisi"])
    bulgu["oneri"] = oneri_belirle(bulgu["severity"])


def rapor_yaz(baslangic):
    liste = list(bulgular.values())
    dagilim = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for bulgu in liste:
        dagilim[bulgu["severity"]] += 1

    rapor = {
        "arac": "ARP Anomali Tespit Araci",
        "arayuz": ARAYUZ,
        "baslangic": baslangic,
        "bitis": zaman(),
        "esik": ESIK,
        "kritik_ipler": KRITIK_IPLER,
        "paket_sayilari": sayac,
        "ip_mac_tablosu": ip_mac_tablosu,
        "bulgu_sayisi": len(liste),
        "severity_dagilimi": dagilim,
        "bulgular": liste,
    }

    dosya_adi = "arp_rapor_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".json"
    with open(dosya_adi, "w", encoding="utf-8") as dosya:
        json.dump(rapor, dosya, ensure_ascii=False, indent=4)
    return dosya_adi


if __name__ == "__main__":
    baslangic = zaman()
    print("[*]", ARAYUZ, "arayuzunde", SURE, "saniye ARP dinleniyor (durdurmak icin Ctrl+C)...")
    sniff(iface=ARAYUZ, filter="arp", prn=paket_isle, store=0, timeout=SURE)
    print("[*] Toplam ARP:", sayac["toplam"], "| request:", sayac["request"], "| reply:", sayac["reply"])
    print("[*] IP-MAC tablosu:")
    for ip in ip_mac_tablosu:
        print("   ", ip, "->", ", ".join(ip_mac_tablosu[ip]))
    print("[*] Bulgu sayisi:", len(bulgular))
    for bulgu in bulgular.values():
        print("   ", bulgu["severity"], "-", bulgu["ip"], ":", bulgu["beklenen_mac"], "yerine", bulgu["supheli_mac"], "-", bulgu["celiski_sayisi"], "kez")
    dosya = rapor_yaz(baslangic)
    print("[*] Rapor kaydedildi:", dosya)
