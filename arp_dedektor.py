import sys
from scapy.all import sniff, ARP

ARAYUZ = "eth1"
SURE = 60

if len(sys.argv) > 1:
    ARAYUZ = sys.argv[1]
if len(sys.argv) > 2:
    SURE = int(sys.argv[2])

sayac = {"toplam": 0, "request": 0, "reply": 0}


def paket_isle(paket):
    if not paket.haslayer(ARP):
        return
    arp = paket[ARP]
    sayac["toplam"] += 1
    if arp.op == 1:
        sayac["request"] += 1
        tur = "request"
    elif arp.op == 2:
        sayac["reply"] += 1
        tur = "reply"
    else:
        return
    print(tur, arp.psrc, arp.hwsrc, "->", arp.pdst)


if __name__ == "__main__":
    print("[*]", ARAYUZ, "arayuzunde", SURE, "saniye ARP dinleniyor (durdurmak icin Ctrl+C)...")
    sniff(iface=ARAYUZ, filter="arp", prn=paket_isle, store=0, timeout=SURE)
    print("[*] Toplam ARP:", sayac["toplam"], "| request:", sayac["request"], "| reply:", sayac["reply"])
