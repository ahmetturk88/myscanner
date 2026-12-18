"""Account emails (verify, reset, password changed, sign-up with an existing address) in the language the visitor was using on the site."""

TEXTS = {
    'verify': {
        'en': {'subject': 'Verify your MyScanner account', 'title': 'Verify your email address', 'greeting': 'Welcome, {name}!',
               'paragraph': 'Confirm this address to activate your MyScanner account and start inspecting links, files and domains.',
               'button': 'Verify my email',
               'note': 'This link expires in 1 hour. If you did not create an account, you can ignore this email.'},
        'tr': {'subject': 'MyScanner hesabınızı doğrulayın', 'title': 'E-posta adresinizi doğrulayın', 'greeting': 'Hoş geldiniz, {name}!',
               'paragraph': 'MyScanner hesabınızı etkinleştirmek ve bağlantıları, dosyaları ve alan adlarını incelemeye başlamak için bu adresi onaylayın.',
               'button': 'E-postamı doğrula',
               'note': 'Bu bağlantının süresi 1 saat sonra dolar. Hesap oluşturmadıysanız bu e-postayı yok sayabilirsiniz.'},
        'ar': {'subject': 'أكّد حسابك في MyScanner', 'title': 'أكّد بريدك الإلكتروني', 'greeting': 'أهلًا بك، {name}!',
               'paragraph': 'أكّد هذا العنوان لتفعيل حسابك في MyScanner والبدء بفحص الروابط والملفات والنطاقات.',
               'button': 'تأكيد بريدي',
               'note': 'تنتهي صلاحية هذا الرابط بعد ساعة واحدة. إذا لم تُنشئ حسابًا، يمكنك تجاهل هذا البريد.'},
    },
    'reset': {
        'en': {'subject': 'Reset your MyScanner password', 'title': 'Reset your password', 'greeting': 'Hello {name},',
               'paragraph': 'We received a request to reset the password for your MyScanner account. Choose a new one with the button below.',
               'button': 'Choose a new password',
               'note': 'This link works once and expires in 30 minutes. If you did not ask for it, ignore this email: your password stays the same.'},
        'tr': {'subject': 'MyScanner şifrenizi sıfırlayın', 'title': 'Şifrenizi sıfırlayın', 'greeting': 'Merhaba {name},',
               'paragraph': 'MyScanner hesabınızın şifresini sıfırlama isteği aldık. Aşağıdaki düğmeyle yeni bir şifre belirleyin.',
               'button': 'Yeni şifre belirle',
               'note': 'Bu bağlantı yalnızca bir kez çalışır ve 30 dakika sonra geçersiz olur. Siz istemediyseniz bu e-postayı yok sayın: şifreniz değişmez.'},
        'ar': {'subject': 'إعادة تعيين كلمة مرور MyScanner', 'title': 'أعد تعيين كلمة المرور', 'greeting': 'مرحبًا {name}،',
               'paragraph': 'وصلنا طلب لإعادة تعيين كلمة المرور لحسابك في MyScanner. اختر كلمة مرور جديدة من الزر أدناه.',
               'button': 'اختيار كلمة مرور جديدة',
               'note': 'يعمل هذا الرابط مرة واحدة وتنتهي صلاحيته بعد 30 دقيقة. إذا لم تطلبه، تجاهل هذا البريد: تبقى كلمة مرورك كما هي.'},
    },
    'changed': {
        'en': {'subject': 'Your MyScanner password was changed', 'title': 'Your password was changed', 'greeting': 'Hello {name},',
               'paragraph': 'The password for your MyScanner account was changed on {when} UTC.', 'when': '%d %b %Y at %H:%M',
               'button': 'Sign in',
               'note': 'If this was not you, reset your password immediately from the sign-in page and contact info@myscanners.com.'},
        'tr': {'subject': 'MyScanner şifreniz değiştirildi', 'title': 'Şifreniz değiştirildi', 'greeting': 'Merhaba {name},',
               'paragraph': 'MyScanner hesabınızın şifresi {when} UTC tarihinde değiştirildi.', 'when': '%d.%m.%Y %H:%M',
               'button': 'Giriş yap',
               'note': 'Bu işlemi siz yapmadıysanız şifrenizi hemen giriş sayfasından sıfırlayın ve info@myscanners.com adresine yazın.'},
        'ar': {'subject': 'تم تغيير كلمة مرور MyScanner', 'title': 'تم تغيير كلمة المرور', 'greeting': 'مرحبًا {name}،',
               'paragraph': 'تم تغيير كلمة المرور لحسابك في MyScanner بتاريخ {when} بتوقيت UTC.', 'when': '%d.%m.%Y %H:%M',
               'button': 'تسجيل الدخول',
               'note': 'إذا لم تكن أنت، أعد تعيين كلمة المرور فورًا من صفحة تسجيل الدخول وراسلنا على info@myscanners.com.'},
    },
    # Sign-up with an address that already has an account: the page answers the same as for a new one (no way to
    # learn who has an account), and only the owner of the address learns about it, here.
    'exists': {
        'en': {'subject': 'Someone tried to sign up to MyScanner with your email', 'title': 'You already have an account', 'greeting': 'Hello {name},',
               'paragraph': 'Someone just tried to create a new MyScanner account with this email address. You already have one, so nothing was changed.',
               'button': 'Sign in',
               'note': 'Forgot your password? Choose "Forgot password" on the sign-in page. If this was not you, you can ignore this email.'},
        'tr': {'subject': 'Biri e-postanızla MyScanner hesabı açmaya çalıştı', 'title': 'Zaten bir hesabınız var', 'greeting': 'Merhaba {name},',
               'paragraph': 'Biri az önce bu e-posta adresiyle yeni bir MyScanner hesabı açmaya çalıştı. Zaten bir hesabınız olduğu için hiçbir şey değişmedi.',
               'button': 'Giriş yap',
               'note': 'Şifrenizi mi unuttunuz? Giriş sayfasında "Şifremi unuttum"u seçin. Bu siz değilseniz bu e-postayı yok sayabilirsiniz.'},
        'ar': {'subject': 'حاول أحدهم إنشاء حساب في MyScanner ببريدك', 'title': 'لديك حساب بالفعل', 'greeting': 'مرحبًا {name}،',
               'paragraph': 'حاول أحدهم للتو إنشاء حساب جديد في MyScanner بهذا البريد الإلكتروني. لديك حساب بالفعل، لذلك لم يتغيّر شيء.',
               'button': 'تسجيل الدخول',
               'note': 'نسيت كلمة المرور؟ اختر «نسيت كلمة المرور» في صفحة تسجيل الدخول. إذا لم تكن أنت، يمكنك تجاهل هذا البريد.'},
    },
}


def account_email(kind, lang, name, link, when=None, tone='#77dcff'):
    """(subject, html, text) for one account email; unknown languages get English."""
    from services.email_templates import action_email
    lang = lang if lang in TEXTS[kind] else 'en'
    words = TEXTS[kind][lang]
    paragraph = words['paragraph'].format(when=when.strftime(words['when'])) if when else words['paragraph']
    html, text = action_email(words['title'], words['greeting'].format(name=name), [paragraph], words['button'], link,
                              words['note'], tone=tone, lang=lang)
    return words['subject'], html, text
