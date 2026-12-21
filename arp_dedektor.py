import sys
from scapy.all import sniff, ARP

ARAYUZ = "eth1"
SURE = 60

if len(sys.argv) > 1:
    ARAYUZ = sys.argv[1]
if len(sys.argv) > 2:
    SURE = int(sys.argv[2])

ip_mac_tablosu = {}
bulgular = {}
sayac = {"toplam": 0, "request": 0, "reply": 0}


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
            "celiski_sayisi": 0,
        }
        print("[!] UYARI:", ip, "icin yeni MAC:", mac, "(onceki:", macler[0] + ")")
    bulgular[anahtar]["celiski_sayisi"] += 1


if __name__ == "__main__":
    print("[*]", ARAYUZ, "arayuzunde", SURE, "saniye ARP dinleniyor (durdurmak icin Ctrl+C)...")
    sniff(iface=ARAYUZ, filter="arp", prn=paket_isle, store=0, timeout=SURE)
    print("[*] Toplam ARP:", sayac["toplam"], "| request:", sayac["request"], "| reply:", sayac["reply"])
    print("[*] IP-MAC tablosu:")
    for ip in ip_mac_tablosu:
        print("   ", ip, "->", ", ".join(ip_mac_tablosu[ip]))
    print("[*] Bulgu sayisi:", len(bulgular))
    for bulgu in bulgular.values():
        print("   ", bulgu["ip"], ":", bulgu["beklenen_mac"], "yerine", bulgu["supheli_mac"], "-", bulgu["celiski_sayisi"], "kez")
