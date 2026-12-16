<p align="center">
  <img src="docs/assets/rdx-banner.svg" width="100%" alt="RDX VPN™">
</p>

<p align="center" dir="rtl">
  <strong>فارسی</strong> · <a href="README.en.md">English</a> ·
  <a href="https://github.com/Hosin-rd-x/RdxVpn/releases/latest">دانلود نسخهٔ پایدار</a> ·
  <a href="https://github.com/Hosin-rd-x/RdxVpn/releases">همهٔ نسخه‌ها و بتا</a>
</p>

<div dir="rtl">

# راهنمای RDX VPN™ برای اندروید

با این برنامه می‌توانید اشتراک‌ها و کانفیگ‌هایتان را یک‌جا نگه دارید، سرعت سرورها را مقایسه کنید و مشخص کنید کدام برنامه‌ها از تونل استفاده کنند. رابط کاربری فارسی و انگلیسی است و تم روشن و تیره دارد.

## نصب و اولین اتصال

۱. برای استفادهٔ روزمره، **نسخهٔ پایدار** را از لینک بالا باز کنید. برای آزمایش بتا، نسخه‌ای را انتخاب کنید که برچسب `Pre-release` دارد و نامش شامل `beta` است.

۲. در بخش `Assets` روی فایل `APK` بزنید، نه فایل سورس. بتا فقط برای گوشی‌های اندرویدی با معماری `arm64-v8a` است. حداقل نسخهٔ اندروید ۷ است.

۳. برنامه را نصب کنید. در بخش سرورها، لینک اشتراک را اضافه کنید، کد QR را بخوانید یا یکی از گروه‌های آماده را انتخاب کنید. روی سرور دلخواه بزنید، اتصال را شروع کنید و اولین بار درخواست VPN اندروید را تأیید کنید.

## راه‌های اتصال

- **گروه‌های آماده:** کانفیگ‌های کلادفلر در `RDX - CF`، سرورهای `RDX - SERVER` و فهرست `SSTP` در دسترس‌اند.
- **فاکسی (Foxy):** رله‌های فایرفاکس بخش جداگانه‌ای دارند. برای انتخاب موقعیت، پرچم کنار نام سرور را ببینید.
- **اتِر (Aether):** با حالت خودکار شروع کنید یا تنظیمات مسیر را دستی تغییر دهید.
- **سایفون (Psiphon):** به‌صورت مستقل در دسترس است.
- **کانفیگ شخصی:** لینک اشتراک‌گذاری، فایل‌های JSON برای Xray و sing-box، فایل OpenVPN با پسوند `.ovpn` و لینک‌های `vpn://` را وارد کنید. از گزینه‌های دیگر می‌توان به WireGuard،‏ AmneziaWG،‏ SSH،‏ OpenConnect،‏ IKEv2 و تونل‌های DNS اشاره کرد.

برای جابه‌جایی بین سرورهای یک گروه، **انتخاب خودکار** را روشن کنید. برای بررسی اتصال هم می‌توانید از تست سرعت، ابزار پیدا کردن MTU و گزارش زنده استفاده کنید.

## اگر از بتای قبلی می‌آیید

پیش از به‌روزرسانی از کانفیگ‌هایتان نسخهٔ پشتیبان بگیرید. اگر قبلاً سایفون را به انتهای مسیر Aether اضافه کرده بودید، حالا **Aether را بدون آن مرحله** اجرا کنید یا **سایفون مستقل** را انتخاب کنید. گزینهٔ جعل SNI با دسترسی روت حذف شده است. نسخهٔ اندروید Tor ندارد.

## ساخت بتا و مسیر انتشار

برای ساخت بتا فقط از [GitHub Actions](https://github.com/Hosin-rd-x/RdxVpn/actions) و معماری `arm64-v8a` استفاده کنید. اگر دسترسی اجرای گردش کار را دارید، [android-release](.github/workflows/android-release.yml) را باز کنید، `Run workflow` را بزنید و شاخهٔ `beta` را انتخاب کنید. برای تست بدون انتشار، `publish_release` را روی `false` بگذارید. پس از اجرای موفق، خروجی `arm64-v8a` را از بخش `Artifacts` همان اجرا بگیرید.

- `feature/*` برای هر تغییر جداگانه است. تغییرها ابتدا در `develop` کنار هم آزمایش می‌شوند.
- `beta` برای آزمایش پیش از انتشار است. بتا جای نسخهٔ پایدار را در `Latest` نمی‌گیرد.
- `main` برای انتشار پایدار است. تغییرهای تأییدشده با ادغام وارد آن می‌شوند؛ تاریخچهٔ پایدار بازنویسی نمی‌شود و تگ‌های منتشرشده جابه‌جا نمی‌شوند.

## سپاسگزاری

⁦RDX VPN™⁩ فورکی از [ZedSecure (ZedSource)](https://github.com/CluvexStudio/ZedSecure) ساختهٔ
CluvexStudio است که با لایسنس AGPL-3.0 اینجا استفاده شده؛ طراحی، بیشترِ کد و هسته‌های پایین از همان
پروژه می‌آیند — سپاس از نویسندگانش.

حالت‌های DNSTT و VayDNS تونل DNS با کتابخانهٔ [VayDNS](https://github.com/net2share/vaydns)
ساخته شده‌اند که فورکی از [dnstt](https://www.bamsoftware.com/software/dnstt/) است. حالت MasterDNS
موتور جداگانه‌ای است که پایین‌تر از آن نام برده شده.

ایده‌های اصلی این تونل از [SlipNet](https://github.com/anonvector/SlipNet) ساختهٔ anonvector
آمده است: DNS روی TCP ساده (که VayDNS به‌تنهایی ندارد)، حالت‌های رزالور fan-out و round-robin
همراه با تعداد پخش، استخر DNS که در هر اتصال سریع‌ترین رزالورها را انتخاب می‌کند، تنظیمات
override سراسری رزالور و جلوگیری از بازگشت به DNS پیش‌فرض، و طراحی و متن تنظیمات DNS و SSH.

نسخه‌های پیش از 3.0.9 موتور خود SlipNet، از جمله لایهٔ انتقال TCP آن، را داخل هسته داشتند. از
نسخهٔ 3.0.9 موتور `zeddns` است که برای همین اپ نوشته شده؛ همان قابلیت‌ها را دارد، اما با کد
خودش.

⁦RDX VPN™⁩ همچنین روی
[Xray-core](https://github.com/XTLS/Xray-core)، [sing-box](https://github.com/SagerNet/sing-box)،
[MasterDnsVPN](https://github.com/masterking32/MasterDnsVPN)،
[AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go)،
[OpenConnect](https://www.infradead.org/openconnect/)،
[hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) و
[zeptun](https://github.com/Noisemux/zeptun) بنا شده است. لایسنس هر کدام در
[NOTICE](NOTICE) آمده است.

## مجوز

[AGPL-3.0](LICENSE). هستهٔ برنامه sing-box و سایفون و sing-openvpn را هم لینک می‌کند که GPL-3.0
هستند؛ بند ۱۳ لایسنس GPL-3.0 ترکیب آن‌ها با کد AGPL-3.0 را اجازه می‌دهد و هر بخش لایسنس خودش را نگه می‌دارد.

[حقوق مؤلف](COPYRIGHT) · [اطلاعیهٔ Aether](AETHER-NOTICE.md) · [مجوز Open-SSTP-Client](third_party_Open-SSTP-Client-LICENSE.txt)

</div>
