# ARP Spoofing Detector

## English

ARP Spoofing Detector is a network security tool that detects ARP spoofing (ARP poisoning) attacks on local networks. It works by monitoring ARP responses and comparing the advertised MAC address with the actual MAC address resolved from the ARP table.

### Features

- Real-time ARP packet monitoring
- Detection of MAC address discrepancies
- Configurable network interface
- Adjustable monitoring interval
- Detailed logging of detected attacks

### How It Works

1. The sniffer captures ARP packets on the specified network interface
2. For each ARP response (op=2), it resolves the expected MAC address for the source IP
3. It compares the resolved MAC with the MAC address in the response
4. If they differ, it indicates potential ARP spoofing

### Prerequisites

- Python 3.x
- Scapy library (`pip install scapy`)
- Administrative/root privileges for network interface access

### Usage

```bash
# Basic usage - detect on default interface
python3 arp_spoof_detector.py -i eth0

# With specific target IP
python3 arp_spoof_detector.py -i Wi-Fi -t 192.168.1.1

# With custom monitoring interval
python3 arp_spoof_detector.py --interface eth0 --target 192.168.1.100 --interval 5
```

### Security Warning

⚠️ **This tool is for educational and authorized security testing purposes only.**

Do not use this tool on networks you do not have permission to test. ARP spoofing detection and prevention should only be performed in environments where you have explicit authorization.

Unauthorized use of network scanning tools may violate local laws and regulations. The developers assume no liability for misuse or damage caused by this software.

---

# ARP Spoofing Detector

## العربية

أداة كشف تقطيع ARP هي أداة أمان للشبكة تكتشف هجمات تزوير ARP (ARP poisoning) على الشبكات المحلية. تعمل من خلال مراقبةResponses ARP ومقارنة عنوان MAC المعلن مع عنوان MAC الفعلي المستعاد من جدول ARP.

### المميزات

- مراقبة حزم ARP في الوقت الفعلي
- اكتشاف الاختلافات في عناوين MAC
- واجهة شبكة قابلة للتكوين
- فترة مراقبة قابلة للتعديل
- تسجيل مفصل لاكتشافات الهجمات

### كيف تعمل

1. يلتقط الآيRecorder حزم ARP على الواجهة الشبكية المحددة
2. لكل رد ARP (op=2)، يقيم العنوان المتوقع لـ MAC للمصدر IP
3. يقارن العنوان الفعلي لـ MAC مع عنوان MAC في الرد
4. إذا اختلفا، يشير ذلك إلى possível ARP spoofing

### المتطلبات المسبقة

- Python 3.x
- مكتبة Scapy (`pip install scapy`)
- صلاحيات إدارية/روت للوصول إلى واجهة الشبكة

### الاستخدام

```bash
# الاستخدام الأساسي - الكشف على الواجهة الافتراضية
python3 arp_spoof_detector.py -i eth0

# مع عنوان IP المستهدف
python3 arp_spoof_detector.py -i Wi-Fi -t 192.168.1.1

# مع فترة مراقبة مخصصة
python3 arp_spoof_detector.py --interface eth0 --target 192.168.1.100 --interval 5
```

### تنبيه أمني

⚠️ **هذا الأداة للأغراض التعليمية واختبارات الأمان المصرح بها فقط.**

لا تستخدم هذه الأداة على شبكات لا تملك إذناً لها. يجب إجراء كشف ومنع تقطيع ARP فقط في بيئات حيث لديك تفويض صريح.

قد يؤدي الاستخدام غير المصرح به لأدوات مراقبة الشبكات إلى انتهاك القوانين واللوائح المحلية. المطورون لا يتحملون أي مسؤولية عن الإساءة أو الأضرار الناجمة عن هذا البرنامج.