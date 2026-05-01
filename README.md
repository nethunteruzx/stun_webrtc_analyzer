# STUN/WebRTC Trafik Tahlilchisi

STUN va WebRTC trafikini aniqlash, tahlil qilish va intellektni chiqarish uchun engil Python vositasi. Haqiqiy IP ochilishini aniqlash, peer-to-peer ulanishlar va NAT traversal xatti-harakatlariga e'tibor qaratadi.

## Xususiyatlar

- **Trafikni qabul qilish**: Jonli tarmoq interfeysi qabul qilish yoki PCAP fayl tahlili
- **STUN protokol tahlili**: STUN paketlarini aniqlash va tahlil qilish, xaritaga olingan manzillarni chiqarish
- **WebRTC intellekti**: ICE nomzodlarini tasniflash (host, server reflexive, relay)
- **Haqiqiy IP ochilishini aniqlash**: Ommaviy IP lar ochilganda aniqlash
- **Korelyatsiya dvigateli**: So'rovlar/javoblarni bog'lash, sessiyalarni kuzatish
- **Filtrlash**: Ma'lum infratuzilma IP larini istisno qilish, takrorlanishni olib tashlash
- **Chiqish**: CLI ko'rsatish yoki JSON eksport

## Talablar

- Python 3.6+
- Scapy (install via `pip install scapy`)

## O'rnatish

```bash
git clone https://github.com/nethunteruzx/stun_webrtc_analyzer.git
cd stun_webrtc_analyzer
pip install -r requirements.txt
```

## Foydalanish

### Jonli qabul qilish
```bash
sudo python main.py --interface eth0
```

### PCAP tahlili
```bash
python main.py --pcap capture.pcap
```

### JSON chiqishi
```bash
python main.py --pcap capture.pcap --json --output results.json
```

## STUN/WebRTC aniqlash qanday ishlaydi

### STUN protokoli
STUN (Session Traversal Utilities for NAT) qurilmalarga o'zlarining ommaviy IP manzilini va NAT turini kashf etishga yordam beradi. Protokol binding so'rovlar/javoblar bilan atributlardan foydalanadi:
- **MAPPED-ADDRESS**: STUN server tomonidan ko'rilgan ommaviy IP/port
- **XOR-MAPPED-ADDRESS**: Yuqoridagi bilan bir xil, lekin xavfsizlik uchun XOR-kodlangan

### WebRTC ICE nomzodlari
WebRTC P2P ulanishlarni o'rnatish uchun ICE (Interactive Connectivity Establishment) dan foydalanadi:
- **Host nomzodlari**: Mahalliy tarmoq manzillari
- **Server reflexive (srflx)**: STUN orqali ommaviy manzillar
- **Relay nomzodlari**: TURN server manzillari

Bu vosita STUN trafikidan srflx va relay nomzodlarini aniqlaydi.

### Haqiqiy IP ochilishi
Qurilmaning ommaviy IP si mahalliy IP dan farq qilganda, bu NAT traversal va P2P stsenariylarida haqiqiy endpoint IP ning potentsial ochilishini ko'rsatadi.

### Korelyatsiya
STUN so'rovlarini javoblarga transaction ID lar yordamida bog'laydi, ulanish sessiyalarini kuzatadi va P2P kommunikatsiyasini ko'rsatishi mumkin bo'lgan takroriy o'zaro ta'sirlarni aniqlaydi.

## Misol chiqish

```
Aniqlangan nomzod: 203.0.113.1:45678
  Turi: srflx | Ishonch: yuqori | NAT: cone
  IP ochilishi: Haqiqiy ommaviy IP 203.0.113.1 ochildi
  Potentsial P2P: Server bo'lmagan endpoint ga ulanish
  Sessiya: 192.168.1.100:54321 -> 203.0.113.2:3478
```

## Cheklovlar

- Faqat STUN/WebRTC UDP trafikiga e'tibor qaratadi
- Jonli qabul qilish uchun root privilegiyalari talab qilinadi
- Samaradorlik uchun minimal bog'liqliklar
- Linux muhitlari uchun mo'ljallangan

## Xavfsizlik eslatmasi

Bu vosita faqat tarmoq tahlili va tadqiqot maqsadlarida. Ruxsatsiz tarmoq monitoringi yoki hujum harakatlari uchun ishlatmang.

## Aloqa

Telegram: https://t.me/cyberpunk_is  
Instagram: instagram.com/cyberPunk_is  
Aloqa admini: @cyberPunk_mix  
Dzen: https://dzen.ru/cyberpunk_is  
GitHub: github.com/nethunteruzx
