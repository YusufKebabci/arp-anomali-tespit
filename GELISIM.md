# Gelişim Günlüğü — ARP Anomali Tespit Aracı

## Aşama 1 — ARP paketlerini dinleme (17.12.2026)

**Ne ekledim:**

- Ağdaki ARP paketlerini dinleyen bir betik yazdım.
- Arayüz ve dinleme süresi komut satırından verilebiliyor.
- Her paketin request mi reply mi olduğunu ekrana yazıyor, sonunda toplamları gösteriyor.

**Ne öğrendim:**

- `filter="arp"`: Sadece ARP paketlerini alır. Silinse de çıktı aynı kalır ama program yavaşlar.
- `store=0`: Paketler hafızada tutulmaz, uzun çalışmada hafıza dolmaz.
- `psrc` gönderenin IP'si, `pdst` hedefin IP'si. Saldırgan `psrc`'de yalan söyler, başka bir cihazın IP'sini kendininmiş gibi gösterir.

**Sorunlar ve çözümler:**

- Kod request olmayan her paketi reply sayıyordu. `elif arp.op == 2` ile sadece gerçek reply'ları sayacak şekilde düzelttim.
- Windows host'a (192.168.61.1) ping cevap vermedi, çünkü Windows Güvenlik Duvarı ping'i engelliyor. ARP cevapları yine de geldi.

**Test sonucu:**

- Windows host'a 6 ARP sorusu gönderdim.
- Toplam: 12 | request: 6 | reply: 6
- Host her seferinde aynı MAC ile cevap verdi, saldırı belirtisi yok.
