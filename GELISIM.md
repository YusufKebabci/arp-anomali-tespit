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

## Aşama 2 — IP-MAC tablosu ve anomali tespiti (22.12.2026)

**Ne ekledim:**

- Her IP için görülen MAC adreslerini tutan bir tablo.
- Bir IP ilk görülen MAC'ten farklı bir MAC ile gelirse uyarı veriliyor.
- Aynı sahte MAC tekrar gelince yeni uyarı verilmiyor, sadece sayacı artıyor.
- Bitişte IP-MAC tablosu ve bulgular özetleniyor.
- Her paketi ekrana yazan satırı kaldırdım, ekranda sadece önemli olaylar kalıyor.

**Ne öğrendim:**

- Program hangi MAC'in gerçek olduğunu bilemez, ilk gördüğü MAC'e güvenir.
- `0.0.0.0`, henüz IP almamış cihazların kullandığı adres. Bunları tabloya almamak sahte alarmı önlüyor.
- arpspoof 2 saniyede bir sahte paket gönderiyor. Her pakette uyarı verilse ekran dolardı, tek uyarı ve sayaç yeterli.
- arpspoof kapanırken doğru MAC'li paketler göndererek tabloları düzeltiyor. Dedektör bunları normal kabul etti.

**Sorunlar ve çözümler:**

- Dedektör saldırıdan sonra açılırsa saldırganın MAC'ini gerçek sanar. Bu yüzden testte önce `arping` ile gerçek MAC'i öğrettim, sonra saldırıyı başlattım.
- Bilinen sınırlama: Bir cihazın MAC'i saldırı olmadan da değişebilir. `192.168.61.1`'in MAC'i önceki testlerde farklıydı. Bu durumda dedektör yanlış alarm verir.

**Test sonucu:**

Kali'den Metasploitable'a (`192.168.61.4`) 12 saniye boyunca arpspoof ile sahte paket gönderdim. Kali, `192.168.61.1`'in (Windows host, testte ağ geçidi rolünde) kendisi olduğunu iddia etti.

- Toplam ARP: 23 | request: 6 | reply: 17
- 1 uyarı: `192.168.61.1` için gerçek MAC (`0a:00:27:00:00:18`) yerine Kali'nin MAC'i (`08:00:27:21:e9:d8`), 6 kez.
- arpspoof'un kapanırken gönderdiği 5 doğru paket uyarı üretmedi.
- Dedektör saldırıyı beklediğim gibi yakaladı.

**İleride eklenebilir:**

- Kali'nin MAC'i tabloda iki IP'de göründü (kendi IP'si ve `.1`). "Bir MAC birden fazla IP iddia ediyor" kuralı da saldırı işareti olabilir. Ama bazı yönlendiriciler tek MAC ile birden fazla IP kullandığı için yanlış alarm riski var.

## Aşama 3 — Severity, öneri ve JSON rapor (26.12.2026)

**Ne ekledim:**

- Her bulguya bir severity seviyesi:
  - Kritik IP taklit ediliyorsa **Critical**
  - Çelişki sayısı eşiğe (5) ulaştıysa **High**
  - 2–4 çelişki ise **Medium**
  - Tek çelişki ise **Low**
- Her seviye için ne yapılması gerektiğini söyleyen bir öneri.
- Sonuçların zaman damgalı bir JSON dosyasına (`arp_rapor_*.json`) kaydedilmesi.
- Komut satırından kritik IP listesi ve eşik değeri verebilme:
  `sudo python3 arp_dedektor.py eth1 70 192.168.61.1 5`

**Ne öğrendim:**

- Aynı sayıda sahte paket, hangi IP'nin taklit edildiğine göre farklı seviye alıyor. Testte iki bulgu da 6 çelişkiydi: `.1` (kritik IP) Critical, `.4` High oldu.
- JSON rapor, ekrandaki çıktının aksine saklanabiliyor. Bir SOC ekibi bunu SIEM'e aktarıp delil olarak kullanabilir.

**Sorunlar ve çözümler:**

- Eşik değeri kodun içine sabit yazılıydı. Kodu değiştirmeden ayarlanabilsin diye komut satırından verilebilir yaptım.
- Argümanlar sırayla okunduğu için eşik vermek isteyince kritik IP'yi de yazmak gerekiyor.
- Öneri metinlerinde Türkçe karakter kullanmadım, Kali'ye aktarırken klavye düzeni sorun çıkarmasın diye.

**Test sonucu:**

70 saniyelik testte önce gerçek MAC'leri öğrettim, sonra arpspoof ve sahte MAC'li paketlerle saldırı yaptım (kritik IP: `192.168.61.1`, eşik: 5).

- Toplam ARP: 32 | request: 3 | reply: 29
- 4 bulgu, dört seviyenin hepsi çıktı:

| Severity | IP | Şüpheli MAC | Çelişki |
|---|---|---|---|
| Critical | 192.168.61.1 | 08:00:27:21:e9:d8 (Kali) | 6 |
| High | 192.168.61.4 | 08:00:27:21:e9:d8 (Kali) | 6 |
| Medium | 192.168.61.4 | de:ad:be:ef:00:02 (sahte) | 3 |
| Low | 192.168.61.4 | de:ad:be:ef:00:01 (sahte) | 1 |

- Rapor: `arp_rapor_20261226_232653.json`
