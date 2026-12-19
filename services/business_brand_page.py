"""Texts of the brand fingerprint page (/isletme/panel/marka), in Turkish, English and Arabic."""

PLATFORMS = {
    'tr': {'instagram': 'Instagram', 'facebook': 'Facebook', 'tiktok': 'TikTok', 'x': 'X (Twitter)',
           'youtube': 'YouTube', 'linkedin': 'LinkedIn', 'telegram': 'Telegram'},
    'en': {'instagram': 'Instagram', 'facebook': 'Facebook', 'tiktok': 'TikTok', 'x': 'X (Twitter)',
           'youtube': 'YouTube', 'linkedin': 'LinkedIn', 'telegram': 'Telegram'},
    'ar': {'instagram': 'إنستغرام', 'facebook': 'فيسبوك', 'tiktok': 'تيك توك', 'x': 'إكس (تويتر)',
           'youtube': 'يوتيوب', 'linkedin': 'لينكدإن', 'telegram': 'تيليغرام'},
}

CONTENT = {
    'tr': {
        'title': 'Marka bilgileri',
        'eyebrow': 'Marka parmak izi',
        'heading': 'Markanızı tanıyalım',
        'lead': 'Marka adlarınızı, resmi sitelerinizi, müşteri hizmetleri numaralarınızı ve resmi hesaplarınızı ekleyin. '
                'Taklitleri bunlarla karşılaştırıyoruz.',
        'back': '← Panele dön',
        'open': 'Marka bilgileri',
        'member_note': 'Bu bilgileri yalnızca çalışma alanının sahibi değiştirebilir.',
        'per_kind': 'Her bölüme en fazla 10 kayıt.',
        'add': 'Ekle',
        'remove': 'Kaldır',
        'remove_confirm': 'Bu kayıt kaldırılsın mı?',
        'empty': 'Henüz kayıt yok.',
        'name_title': 'Marka adları',
        'name_help': 'Markanızın adı ve farklı yazılışları (ör. "Mağazam", "Magazam Home"). Bu adları taklit eden alan '
                     'adlarını da her gün izliyoruz. Yeni bir ad, kötüye kullanılmasın diye bizim onayımızdan sonra '
                     'izlemeye girer (genellikle 1 iş günü).',
        'name_placeholder': 'Marka adı',
        'domain_title': 'Diğer resmi alan adları',
        'domain_help': 'İzlenen alan adlarınız dışındaki resmi siteleriniz (ikinci mağaza, kampanya sitesi). Bunlar '
                       'taklit olarak gösterilmez, "sizin" olarak işaretlenir.',
        'domain_placeholder': 'ornek-kampanya.com',
        'phone_title': 'Müşteri hizmetleri numaraları',
        'phone_help': 'Müşterilerinizin aradığı veya WhatsApp\'tan yazdığı resmi numaralar. Müşteri doğrulama sayfasında '
                      'bir numaranın size ait olup olmadığını göstermek için kullanılır.',
        'phone_placeholder': '0850 123 45 67',
        'phone_platforms': {'phone': 'Telefon', 'whatsapp': 'WhatsApp'},
        'social_title': 'Resmi sosyal medya hesapları',
        'social_help': 'Resmi hesaplarınızın bağlantısı veya kullanıcı adı. Sahte hesapları ayırt etmek için kullanılır.',
        'social_placeholder': 'instagram.com/magazam veya @magazam',
        'platform_label': 'Platform',
        'platforms': PLATFORMS['tr'],
        'status': {'pending': 'Onay bekliyor', 'approved': 'İzleniyor', 'rejected': 'Onaylanmadı'},
        'rejected_help': 'Bu ad markanızla ilişkilendirilemedi. Bir yanlışlık olduğunu düşünüyorsanız bize yazın.',
        'notices': {'added': 'Kaydedildi.', 'added_name': 'Kaydedildi. Onaydan sonra izlemeye girecek.',
                    'removed': 'Kaldırıldı.'},
        'errors': {
            'name_short': 'Marka adı en az 4 harf veya rakam olmalı.',
            'name_bad': 'Bu ad kullanılamıyor. Yalnızca harf, rakam ve boşluk kullanın (en fazla 30 harf).',
            'domain_bad': 'Geçerli bir alan adı yazın (ör. ornek.com). Ortak platform adresleri eklenemez.',
            'phone_bad': 'Geçerli bir numara yazın (ör. 0850 123 45 67 veya +90 532 123 45 67).',
            'social_bad': 'Geçerli bir hesap adı veya bağlantı yazın.',
            'social_host': 'Bu bağlantı seçilen platforma ait değil.',
            'duplicate': 'Bu kayıt zaten var.',
            'limit': 'Bu bölüm dolu (en fazla 10 kayıt).',
            'bad_kind': 'Bir şeyler ters gitti. Lütfen tekrar deneyin.',
            'rate_limited': 'Çok fazla değişiklik yapıldı. Biraz sonra tekrar deneyin.',
        },
    },
    'en': {
        'title': 'Brand details',
        'eyebrow': 'Brand fingerprint',
        'heading': 'Tell us about your brand',
        'lead': 'Add your brand names, official sites, customer-service numbers and official accounts. We compare '
                'imitations against them.',
        'back': '← Back to the panel',
        'open': 'Brand details',
        'member_note': 'Only the workspace owner can change these details.',
        'per_kind': 'Up to 10 entries in each section.',
        'add': 'Add',
        'remove': 'Remove',
        'remove_confirm': 'Remove this entry?',
        'empty': 'Nothing added yet.',
        'name_title': 'Brand names',
        'name_help': 'Your brand name and its other spellings (e.g. "Magazam", "Magazam Home"). We also watch every day '
                     'for domains that imitate these names. A new name is watched after we approve it, so nobody can '
                     'use this for someone else\'s brand (usually within 1 working day).',
        'name_placeholder': 'Brand name',
        'domain_title': 'Other official domains',
        'domain_help': 'Official sites besides your monitored domains (a second shop, a campaign site). They are marked '
                       'as yours instead of being shown as imitations.',
        'domain_placeholder': 'example-campaign.com',
        'phone_title': 'Customer-service numbers',
        'phone_help': 'Official numbers your customers call or message on WhatsApp. The customer check page uses them '
                      'to show whether a number is yours.',
        'phone_placeholder': '+90 850 123 45 67',
        'phone_platforms': {'phone': 'Phone', 'whatsapp': 'WhatsApp'},
        'social_title': 'Official social media accounts',
        'social_help': 'The link or username of your official accounts. Used to tell fake accounts apart.',
        'social_placeholder': 'instagram.com/magazam or @magazam',
        'platform_label': 'Platform',
        'platforms': PLATFORMS['en'],
        'status': {'pending': 'Waiting for approval', 'approved': 'Watched', 'rejected': 'Not approved'},
        'rejected_help': 'We could not link this name to your brand. If you think this is a mistake, write to us.',
        'notices': {'added': 'Saved.', 'added_name': 'Saved. It will be watched once approved.', 'removed': 'Removed.'},
        'errors': {
            'name_short': 'A brand name needs at least 4 letters or digits.',
            'name_bad': 'This name cannot be used. Use letters, digits and spaces only (up to 30 letters).',
            'domain_bad': 'Enter a valid domain (e.g. example.com). Addresses on shared platforms cannot be added.',
            'phone_bad': 'Enter a valid number (e.g. +90 850 123 45 67).',
            'social_bad': 'Enter a valid account name or link.',
            'social_host': 'This link is not on the selected platform.',
            'duplicate': 'This entry already exists.',
            'limit': 'This section is full (up to 10 entries).',
            'bad_kind': 'Something went wrong. Please try again.',
            'rate_limited': 'Too many changes. Please try again a little later.',
        },
    },
    'ar': {
        'title': 'بيانات العلامة التجارية',
        'eyebrow': 'بصمة العلامة التجارية',
        'heading': 'عرّفنا على علامتك التجارية',
        'lead': 'أضف أسماء علامتك التجارية ومواقعك الرسمية وأرقام خدمة العملاء وحساباتك الرسمية. نقارن المواقع '
                'والحسابات المقلِّدة بها.',
        'back': '→ العودة إلى اللوحة',
        'open': 'بيانات العلامة التجارية',
        'member_note': 'صاحب مساحة العمل وحده يستطيع تغيير هذه البيانات.',
        'per_kind': 'حتى 10 إدخالات في كل قسم.',
        'add': 'إضافة',
        'remove': 'حذف',
        'remove_confirm': 'هل تريد حذف هذا الإدخال؟',
        'empty': 'لا شيء بعد.',
        'name_title': 'أسماء العلامة التجارية',
        'name_help': 'اسم علامتك التجارية وطرق كتابته الأخرى. نراقب كل يوم أيضًا النطاقات التي تقلّد هذه الأسماء. '
                     'يبدأ رصد الاسم الجديد بعد موافقتنا عليه، حتى لا يستخدمه أحد لعلامة غيره (عادةً خلال يوم عمل).',
        'name_placeholder': 'اسم العلامة التجارية',
        'domain_title': 'نطاقات رسمية أخرى',
        'domain_help': 'مواقعك الرسمية غير النطاقات المراقبة (متجر ثانٍ، موقع حملة). تُعلَّم على أنها لك بدل أن تظهر '
                       'كمواقع مقلِّدة.',
        'domain_placeholder': 'example-campaign.com',
        'phone_title': 'أرقام خدمة العملاء',
        'phone_help': 'الأرقام الرسمية التي يتصل بها عملاؤك أو يراسلونها على واتساب. تستخدمها صفحة تحقق العملاء '
                      'لتبيّن إن كان الرقم لك.',
        'phone_placeholder': '+90 850 123 45 67',
        'phone_platforms': {'phone': 'هاتف', 'whatsapp': 'واتساب'},
        'social_title': 'حسابات التواصل الاجتماعي الرسمية',
        'social_help': 'رابط حساباتك الرسمية أو اسم المستخدم فيها. يُستخدم لتمييز الحسابات المزيفة.',
        'social_placeholder': 'instagram.com/magazam',
        'platform_label': 'المنصة',
        'platforms': PLATFORMS['ar'],
        'status': {'pending': 'بانتظار الموافقة', 'approved': 'قيد المراقبة', 'rejected': 'لم تتم الموافقة'},
        'rejected_help': 'لم نستطع ربط هذا الاسم بعلامتك التجارية. إن كنت ترى أن هذا خطأ فراسلنا.',
        'notices': {'added': 'تم الحفظ.', 'added_name': 'تم الحفظ. تبدأ مراقبته بعد الموافقة.', 'removed': 'تم الحذف.'},
        'errors': {
            'name_short': 'يجب أن يحتوي اسم العلامة التجارية على 4 أحرف أو أرقام على الأقل.',
            'name_bad': 'لا يمكن استخدام هذا الاسم. استخدم الأحرف والأرقام والمسافات فقط (حتى 30 حرفًا).',
            'domain_bad': 'اكتب نطاقًا صحيحًا. لا يمكن إضافة عناوين على منصات مشتركة.',
            'phone_bad': 'اكتب رقمًا صحيحًا مع رمز الدولة.',
            'social_bad': 'اكتب اسم حساب أو رابطًا صحيحًا.',
            'social_host': 'هذا الرابط ليس على المنصة المختارة.',
            'duplicate': 'هذا الإدخال موجود من قبل.',
            'limit': 'هذا القسم ممتلئ (حتى 10 إدخالات).',
            'bad_kind': 'حدث خطأ. حاول مرة أخرى.',
            'rate_limited': 'تغييرات كثيرة. حاول بعد قليل.',
        },
    },
}


def _shared_texts():
    """The confirmation dialog and the panel link reuse the business panel's own words."""
    from services import business_page
    for lang, text in CONTENT.items():
        panel = business_page.CONTENT.get(lang, business_page.CONTENT['en'])
        for key in ('confirm_title', 'confirm_yes', 'confirm_no', 'close'):
            if key in panel:
                text.setdefault(key, panel[key])


_shared_texts()
