"""Turkish and Arabic for the public report page (templates/shared_report.html) and the share dialog."""

SHARE = {
    # sentence: (Turkish, Arabic)
    'Shared report': ('Paylaşılan rapor', 'تقرير مُشارَك'),
    'A MyScanner report someone shared with you.': ('Biri sizinle bir MyScanner raporu paylaştı.', 'تقرير من MyScanner شاركه أحدهم معك.'),
    'Someone shared this MyScanner report with you.': ('Biri bu MyScanner raporunu sizinle paylaştı.', 'شارك أحدهم تقرير MyScanner هذا معك.'),
    'What we checked': ('Neleri kontrol ettik', 'ما الذي فحصناه'),
    'This shows the result at the time of the check. Sites change, so check again before you trust it.':
        ('Bu, kontrol anındaki sonucu gösterir. Siteler değişir; güvenmeden önce yeniden kontrol edin.',
         'يعرض هذا النتيجة وقت الفحص. المواقع تتغير، لذا افحص مرة أخرى قبل أن تثق به.'),
    'Checked on:': ('Kontrol tarihi:', 'تاريخ الفحص:'),
    'This link stops working on:': ('Bu bağlantının çalışmayı bırakacağı tarih:', 'يتوقف هذا الرابط عن العمل في:'),
    'MyScanner never asks for your password or card details.': ('MyScanner şifrenizi veya kart bilgilerinizi asla istemez.', 'لا يطلب MyScanner أبدًا كلمة المرور أو بيانات بطاقتك.'),
    'Check a link yourself': ('Bir bağlantıyı kendiniz kontrol edin', 'افحص رابطًا بنفسك'),
    'This link has expired.': ('Bu bağlantının süresi doldu.', 'انتهت صلاحية هذا الرابط.'),
    'The person who shared it stopped sharing, or 30 days have passed.':
        ('Paylaşan kişi paylaşımı durdurdu veya 30 gün geçti.', 'أوقف الشخص الذي شاركه المشاركة، أو مرّ 30 يومًا.'),
    # The share dialog on the report pages (static/share_link.js).
    'Share a public link': ('Herkese açık bağlantı paylaş', 'مشاركة رابط عام'),
    'Anyone with the link can see this result: the verdict, its reasons and checks, and the site name. Not the full address, not your account. It stops working after 30 days, and you can stop it sooner.':
        ('Bağlantıya sahip herkes bu sonucu görebilir: karar, nedenleri, kontroller ve site adı. Tam adres ve hesabınız görünmez. 30 gün sonra çalışmayı bırakır; daha önce de durdurabilirsiniz.',
         'كل من لديه الرابط يرى هذه النتيجة: الحكم وأسبابه والفحوصات واسم الموقع. لا يظهر العنوان الكامل ولا حسابك. يتوقف بعد 30 يومًا، ويمكنك إيقافه قبل ذلك.'),
    'Make the link': ('Bağlantıyı oluştur', 'أنشئ الرابط'),
    'Cancel': ('İptal', 'إلغاء'),
    'Copy the link': ('Bağlantıyı kopyala', 'انسخ الرابط'),
    'Link copied': ('Bağlantı kopyalandı', 'تم نسخ الرابط'),
    'Stop sharing': ('Paylaşımı durdur', 'أوقف المشاركة'),
    'Sharing stopped. The link no longer works.': ('Paylaşım durduruldu. Bağlantı artık çalışmıyor.', 'توقفت المشاركة. الرابط لم يعد يعمل.'),
    'This report can’t be shared.': ('Bu rapor paylaşılamaz.', 'لا يمكن مشاركة هذا التقرير.'),
    'Too many links in a row. Please try again later.': ('Arka arkaya çok fazla bağlantı oluşturuldu. Lütfen daha sonra tekrar deneyin.', 'روابط كثيرة متتالية. حاول مرة أخرى لاحقًا.'),
    # The site report's outside-links card (static/site_workspace.js).
    'On a threat list': ('Bir tehdit listesinde', 'في قائمة تهديدات'),
    'Copies a brand name': ('Bir marka adını taklit ediyor', 'يقلّد اسم علامة تجارية'),
    'Betting site': ('Bahis sitesi', 'موقع مراهنات'),
    'Check it': ('Kontrol et', 'افحص'),
    'Links to other sites': ('Başka sitelere bağlantılar', 'روابط إلى مواقع أخرى'),
    'Show all sites': ('Tüm siteleri göster', 'اعرض كل المواقع'),
    'Check it opens the link checker with the address filled in. Nothing is opened on your device.':
        ('Kontrol et, bağlantı kontrolünü adres yazılmış olarak açar. Cihazınızda hiçbir şey açılmaz.',
         'زر «افحص» يفتح فاحص الروابط والعنوان مكتوب فيه. لا يُفتح شيء على جهازك.'),
}

# The site report's "another country's version" finding, one sentence per language name (services/site_crawl.LANGUAGES).
_LANGUAGE_NAMES = {'German': ('Almanca', 'الألمانية'), 'English': ('İngilizce', 'الإنجليزية'), 'Arabic': ('Arapça', 'العربية'),
                   'Russian': ('Rusça', 'الروسية'), 'French': ('Fransızca', 'الفرنسية'), 'Dutch': ('Felemenkçe', 'الهولندية'),
                   'Spanish': ('İspanyolca', 'الإسبانية'), 'Italian': ('İtalyanca', 'الإيطالية')}
SHARE['We were shown another country’s version'] = ('Bize başka bir ülkenin sürümü gösterildi', 'عُرضت علينا نسخة بلد آخر')
SHARE['Adult content'] = ('Yetişkin içeriği', 'محتوى للبالغين')
SHARE['Adult content behind a Continue button'] = ('Devam düğmesinin arkasında yetişkin içeriği', 'محتوى للبالغين خلف زر «متابعة»')
for _name, (_tr, _ar) in _LANGUAGE_NAMES.items():
    SHARE[f'Our server is outside Turkey, so the site showed its {_name} pages. What you see in Turkey may differ.'] = (
        f'Sunucumuz Türkiye dışında olduğu için site {_tr} sayfalarını gösterdi. Türkiye’de gördüğünüz farklı olabilir.',
        f'خادمنا خارج تركيا، لذلك عرض لنا الموقع صفحاته باللغة {_ar}. ما تراه في تركيا قد يختلف.')

SHARE_TR = {english: pair[0] for english, pair in SHARE.items()}
SHARE_AR = {english: pair[1] for english, pair in SHARE.items()}
