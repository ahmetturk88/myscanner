"""Turkish and Arabic for the short messages the server sends back: flash notices after a form,
contact-form replies and sign-in errors. Pages show them as text, so the page translator picks them up."""

MESSAGES_TR = {
    'All fields are required.': 'Tüm alanlar zorunludur.',
    'Passwords do not match.': 'Şifreler eşleşmiyor.',
    'Password must have at least 8 characters, an uppercase letter, a lowercase letter, a number and a symbol.':
        'Şifre en az 8 karakter olmalı; bir büyük harf, bir küçük harf, bir rakam ve bir sembol içermelidir.',
    'Email already registered.': 'Bu e-posta adresi zaten kayıtlı.',
    'Username already taken.': 'Bu kullanıcı adı zaten alınmış.',
    'Your username can’t be an email address. Choose a name without “@”.': 'Kullanıcı adınız bir e-posta adresi olamaz. “@” içermeyen bir ad seçin.',
    'Account created! Please check your email to verify your account before logging in.':
        'Hesap oluşturuldu! Giriş yapmadan önce hesabınızı doğrulamak için e-postanızı kontrol edin.',
    'Verification link is invalid or has expired.': 'Doğrulama bağlantısı geçersiz veya süresi dolmuş.',
    'User not found.': 'Kullanıcı bulunamadı.',
    'Account already verified. Please log in.': 'Hesap zaten doğrulanmış. Lütfen giriş yapın.',
    'Email verified! You can now log in.': 'E-posta doğrulandı! Artık giriş yapabilirsiniz.',
    'Invalid email or password.': 'E-posta veya şifre hatalı.',
    'Please verify your email address before logging in. A new verification link has been sent to your email.':
        'Giriş yapmadan önce e-posta adresinizi doğrulayın. E-postanıza yeni bir doğrulama bağlantısı gönderildi.',
    'You have been logged out.': 'Çıkış yaptınız.',
    'Reset link is invalid or has expired.': 'Sıfırlama bağlantısı geçersiz veya süresi dolmuş.',
    'Password updated! You can now log in.': 'Şifre güncellendi! Artık giriş yapabilirsiniz.',
    'Type your account email address exactly to confirm.': 'Onaylamak için hesabınızın e-posta adresini aynen yazın.',
    'Your account and its data have been deleted.': 'Hesabınız ve verileri silindi.',
    'Please provide a valid HTTP or HTTPS URL.': 'Lütfen geçerli bir HTTP veya HTTPS adresi girin.',
    'URL analysis is temporarily unavailable. Please try again later.': 'Bağlantı analizi geçici olarak kullanılamıyor. Lütfen daha sonra tekrar deneyin.',
    'You have reached your daily URL scan limit.': 'Günlük bağlantı tarama hakkınızı doldurdunuz.',
    'Scan not found.': 'Tarama bulunamadı.',
    'Access denied.': 'Erişim reddedildi.',
    'You cannot change your own admin status.': 'Kendi yönetici yetkinizi değiştiremezsiniz.',
    # Contact form
    'Your message has been sent successfully! We will respond within 3 business days.':
        'Mesajınız başarıyla gönderildi! 3 iş günü içinde yanıt vereceğiz.',
    'This page was open for a long time. Please reload it and send again.': 'Bu sayfa uzun süre açık kaldı. Lütfen sayfayı yenileyip tekrar gönderin.',
    'Please choose a topic and keep each field within its length limit.': 'Lütfen bir konu seçin ve her alanı uzunluk sınırı içinde tutun.',
    'Failed to send message. Please try again later.': 'Mesaj gönderilemedi. Lütfen daha sonra tekrar deneyin.',
    'Please fill in all required fields.': 'Lütfen tüm zorunlu alanları doldurun.',
    # Google / Apple sign-in
    'This sign-in option is not available.': 'Bu giriş seçeneği kullanılamıyor.',
    'Your sign-in session expired. Please try again.': 'Giriş oturumunuzun süresi doldu. Lütfen tekrar deneyin.',
    'Sign-in was cancelled.': 'Giriş iptal edildi.',
    'The provider did not complete sign-in. Please try again.': 'Sağlayıcı girişi tamamlamadı. Lütfen tekrar deneyin.',
    'The provider could not be reached. Please try again.': 'Sağlayıcıya ulaşılamadı. Lütfen tekrar deneyin.',
    'Your account has no verified email address with this provider.': 'Bu sağlayıcıdaki hesabınızda doğrulanmış bir e-posta adresi yok.',
    # The animated scan examples on the sign-in pages and About
    'public ✓': 'herkese açık ✓',
    'valid ✓': 'geçerli ✓',
    'target': 'hedef',
    'url.vet engine': 'url.vet motoru',
}

MESSAGES_AR = {
    'All fields are required.': 'جميع الحقول مطلوبة.',
    'Passwords do not match.': 'كلمتا المرور غير متطابقتين.',
    'Password must have at least 8 characters, an uppercase letter, a lowercase letter, a number and a symbol.':
        'يجب أن تتكون كلمة المرور من 8 أحرف على الأقل، وأن تحتوي حرفًا كبيرًا وحرفًا صغيرًا ورقمًا ورمزًا.',
    'Email already registered.': 'هذا البريد الإلكتروني مسجّل مسبقًا.',
    'Username already taken.': 'اسم المستخدم هذا مأخوذ.',
    'Your username can’t be an email address. Choose a name without “@”.': 'لا يمكن أن يكون اسم المستخدم عنوان بريد إلكتروني. اختر اسمًا بدون «@».',
    'Account created! Please check your email to verify your account before logging in.':
        'تم إنشاء الحساب! تحقّق من بريدك الإلكتروني لتأكيد حسابك قبل تسجيل الدخول.',
    'Verification link is invalid or has expired.': 'رابط التأكيد غير صالح أو انتهت صلاحيته.',
    'User not found.': 'المستخدم غير موجود.',
    'Account already verified. Please log in.': 'الحساب مؤكَّد مسبقًا. سجّل الدخول من فضلك.',
    'Email verified! You can now log in.': 'تم تأكيد البريد الإلكتروني! يمكنك الآن تسجيل الدخول.',
    'Invalid email or password.': 'البريد الإلكتروني أو كلمة المرور غير صحيحة.',
    'Please verify your email address before logging in. A new verification link has been sent to your email.':
        'أكّد بريدك الإلكتروني قبل تسجيل الدخول. أرسلنا رابط تأكيد جديدًا إلى بريدك.',
    'You have been logged out.': 'تم تسجيل خروجك.',
    'Reset link is invalid or has expired.': 'رابط إعادة التعيين غير صالح أو انتهت صلاحيته.',
    'Password updated! You can now log in.': 'تم تحديث كلمة المرور! يمكنك الآن تسجيل الدخول.',
    'Type your account email address exactly to confirm.': 'اكتب البريد الإلكتروني لحسابك كما هو تمامًا للتأكيد.',
    'Your account and its data have been deleted.': 'تم حذف حسابك وبياناته.',
    'Please provide a valid HTTP or HTTPS URL.': 'أدخل رابط HTTP أو HTTPS صالحًا من فضلك.',
    'URL analysis is temporarily unavailable. Please try again later.': 'تحليل الروابط غير متاح مؤقتًا. حاول مرة أخرى لاحقًا.',
    'You have reached your daily URL scan limit.': 'وصلت إلى الحد اليومي لفحص الروابط.',
    'Scan not found.': 'الفحص غير موجود.',
    'Access denied.': 'الوصول مرفوض.',
    'You cannot change your own admin status.': 'لا يمكنك تغيير صلاحية المدير الخاصة بك.',
    'Your message has been sent successfully! We will respond within 3 business days.':
        'تم إرسال رسالتك بنجاح! سنرد خلال 3 أيام عمل.',
    'This page was open for a long time. Please reload it and send again.': 'بقيت هذه الصفحة مفتوحة وقتًا طويلًا. أعد تحميلها ثم أرسل مرة أخرى.',
    'Please choose a topic and keep each field within its length limit.': 'اختر موضوعًا، والتزم بالحد الأقصى لطول كل حقل.',
    'Failed to send message. Please try again later.': 'تعذّر إرسال الرسالة. حاول مرة أخرى لاحقًا.',
    'Please fill in all required fields.': 'املأ جميع الحقول المطلوبة من فضلك.',
    'This sign-in option is not available.': 'خيار تسجيل الدخول هذا غير متاح.',
    'Your sign-in session expired. Please try again.': 'انتهت جلسة تسجيل الدخول. حاول مرة أخرى.',
    'Sign-in was cancelled.': 'تم إلغاء تسجيل الدخول.',
    'The provider did not complete sign-in. Please try again.': 'لم يُكمل مزوّد الخدمة تسجيل الدخول. حاول مرة أخرى.',
    'The provider could not be reached. Please try again.': 'تعذّر الوصول إلى مزوّد الخدمة. حاول مرة أخرى.',
    'Your account has no verified email address with this provider.': 'لا يوجد بريد إلكتروني مؤكَّد لحسابك لدى هذا المزوّد.',
    'public ✓': 'عام ✓',
    'valid ✓': 'صالح ✓',
    'target': 'الهدف',
    'url.vet engine': 'محرك url.vet',
}

MESSAGES_TR_PATTERNS = [
    (r'^Too many messages\. Please try again in about (\d+) minutes\.$', r'Çok fazla mesaj gönderildi. Lütfen yaklaşık \1 dakika sonra tekrar deneyin.'),
]
MESSAGES_AR_PATTERNS = [
    (r'^Too many messages\. Please try again in about (\d+) minutes\.$', r'رسائل كثيرة جدًا. حاول مرة أخرى بعد نحو \1 دقيقة.'),
]
