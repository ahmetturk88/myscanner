"""'What happened?' guides (#141): fixed, reviewed steps for the moments after something went wrong.

These are written and reviewed by people, not generated, so they work the same when the AI is
unavailable or the daily allowance is used up. Rules for every text here (tests/test_help_guides.py
checks them):
- no phone numbers and no links: a number or link in a guide could be wrong or go stale, so each step
  says where to find the official one (the back of the card, the official app);
- no company, bank or government names, and no promises (money back, account back);
- every text in English, Arabic and Turkish.
"""


def L(en, ar, tr):
    return {'en': en, 'ar': ar, 'tr': tr}


INDEX = {
    'title': L('What happened?', 'ماذا حدث معك؟', 'Ne oldu?'),
    'intro': L('Pick what happened. Each guide gives you the first steps, in order. Nothing you choose here is sent anywhere.',
               'اختر ما حدث معك. كل دليل يعطيك الخطوات الأولى بالترتيب. لا يُرسَل أي شيء تختاره هنا إلى أي مكان.',
               'Ne olduğunu seç. Her rehber ilk adımları sırasıyla verir. Burada seçtiğin hiçbir şey bir yere gönderilmez.'),
    'calm': L('Act quickly, but calmly. Use only official apps and the numbers printed on your card or in the official app.',
              'تصرّف بسرعة لكن بهدوء. استخدم التطبيقات الرسمية فقط، والأرقام المطبوعة على بطاقتك أو الموجودة في التطبيق الرسمي.',
              'Hızlı ama sakin davran. Yalnızca resmî uygulamaları ve kartının üzerinde ya da resmî uygulamada yazan numaraları kullan.'),
    'checklist_note': L('Tick the steps you have done. Your ticks stay on this device only.',
                        'ضع علامة على الخطوات التي أنجزتها. تبقى علاماتك على هذا الجهاز فقط.',
                        'Yaptığın adımları işaretle. İşaretlerin yalnızca bu cihazda kalır.'),
    'clear': L('Clear my ticks', 'امسح علاماتي', 'İşaretlerimi sil'),
    'eyebrow': L('Help guides', 'أدلة المساعدة', 'Yardım rehberleri'),
    'description': L('Step-by-step help after a scam: a payment, a clicked link, a stolen account, a shared code or a threat.',
                     'خطوات واضحة بعد التعرّض لاحتيال: دفعة، أو رابط ضغطت عليه، أو حساب مسروق، أو رمز شاركته، أو تهديد.',
                     'Dolandırıcılıktan sonra adım adım yardım: bir ödeme, tıklanan bir bağlantı, çalınan bir hesap, paylaşılan bir kod ya da bir tehdit.'),
    'read': L('Open the guide', 'افتح الدليل', 'Rehberi aç'),
    'avoid': L('Watch out', 'انتبه', 'Dikkat et'),
    'tools': L('Check it with MyScanner', 'افحصه مع MyScanner', 'MyScanner ile kontrol et'),
    'others': L('Other guides', 'أدلة أخرى', 'Diğer rehberler'),
    'back': L('All guides', 'كل الأدلة', 'Tüm rehberler'),
    'report_link': L('Did you click, pay or type your details? See what to do now.',
                     'هل ضغطت أو دفعت أو أدخلت بياناتك؟ اعرف ماذا تفعل الآن.',
                     'Tıkladın, ödeme yaptın ya da bilgilerini mi girdin? Şimdi ne yapacağını gör.'),
}

# The MyScanner tools a guide points to (no box is filled; the user starts the check).
TOOL_TITLES = {
    'url': L('URL Scanner', 'فاحص الروابط', 'URL Tarayıcı'),
    'file': L('File Scanner', 'فاحص الملفات', 'Dosya Tarayıcı'),
    'message': L('Message Check', 'فحص الرسائل', 'Mesaj Kontrolü'),
    'password': L('Password Security', 'أمان كلمة المرور', 'Şifre Güvenliği'),
    'email': L('Email Checker', 'فاحص البريد الإلكتروني', 'E-posta Denetleyici'),
}

GUIDES = [
    {
        'slug': 'paid',
        'icon': 'send',
        'title': L('I paid a scammer or gave my card details', 'دفعت لمحتال أو أعطيت بيانات بطاقتي',
                   'Dolandırıcıya ödeme yaptım ya da kart bilgilerimi verdim'),
        'summary': L('Stop more payments first, then report it and keep the evidence.',
                     'أوقف أي دفعات أخرى أولًا، ثم بلّغ واحتفظ بالأدلة.',
                     'Önce yeni ödemeleri durdur, sonra bildir ve kanıtları sakla.'),
        'sections': [
            {'heading': L('How did you pay?', 'كيف دفعت؟', 'Nasıl ödedin?'),
             'branches': [
                 {'label': L('With a card, or I typed my card details', 'ببطاقة، أو كتبت بيانات بطاقتي', 'Kartla ya da kart bilgilerimi yazdım'),
                  'steps': [
                      L('Freeze or block the card in your bank’s official app now, if it lets you.',
                        'جمّد البطاقة أو أوقفها الآن من تطبيق البنك الرسمي، إن كان يسمح بذلك.',
                        'Bankanın resmî uygulamasından kartı şimdi dondur ya da kapat, eğer izin veriyorsa.'),
                      L('Call your bank on the number printed on the back of the card. Say the payment was a fraud and ask to dispute it.',
                        'اتصل بالبنك على الرقم المطبوع على ظهر البطاقة. قل إن الدفعة كانت احتيالًا واطلب الاعتراض عليها.',
                        'Kartın arkasında yazan numaradan bankanı ara. Ödemenin dolandırıcılık olduğunu söyle ve itiraz etmek istediğini belirt.'),
                      L('Ask for a new card. Don’t use the old one again.',
                        'اطلب بطاقة جديدة، ولا تستخدم القديمة مرة أخرى.',
                        'Yeni kart iste. Eskisini bir daha kullanma.'),
                  ]},
                 {'label': L('With a bank transfer', 'بحوالة بنكية', 'Banka havalesiyle'),
                  'steps': [
                      L('Call your bank right away, using the number in its official app or on your card. Ask them to try to stop or recall the transfer. The sooner, the better the chance.',
                        'اتصل بالبنك فورًا من الرقم الموجود في تطبيقه الرسمي أو على بطاقتك. اطلب منهم محاولة إيقاف الحوالة أو استرجاعها. كلما كان أسرع كانت الفرصة أفضل.',
                        'Bankanı hemen ara; numarayı resmî uygulamasından ya da kartından al. Havaleyi durdurmayı ya da geri çağırmayı denemelerini iste. Ne kadar erken, o kadar iyi.'),
                      L('Give them the date, time, amount and the receiving account exactly as on your receipt.',
                        'أعطهم التاريخ والوقت والمبلغ والحساب المستلم كما هي في الإيصال تمامًا.',
                        'Tarihi, saati, tutarı ve alıcı hesabı dekontta yazdığı gibi aynen ver.'),
                  ]},
                 {'label': L('With a payment or wallet app', 'بتطبيق دفع أو محفظة إلكترونية', 'Bir ödeme ya da cüzdan uygulamasıyla'),
                  'steps': [
                      L('Report the payment inside that app’s official help or support section.',
                        'بلّغ عن الدفعة من قسم المساعدة أو الدعم الرسمي داخل ذلك التطبيق.',
                        'Ödemeyi o uygulamanın içindeki resmî yardım ya da destek bölümünden bildir.'),
                      L('Change that app’s password and turn on every extra protection it offers.',
                        'غيّر كلمة مرور ذلك التطبيق وفعّل كل حماية إضافية يوفرها.',
                        'O uygulamanın şifresini değiştir ve sunduğu tüm ek korumaları aç.'),
                      L('If the wallet is linked to a card, call the bank that issued the card as well.',
                        'إذا كانت المحفظة مرتبطة ببطاقة، فاتصل أيضًا بالبنك الذي أصدر البطاقة.',
                        'Cüzdan bir karta bağlıysa, kartı veren bankayı da ara.'),
                  ]},
                 {'label': L('With cryptocurrency', 'بعملات رقمية', 'Kripto parayla'),
                  'steps': [
                      L('Crypto payments usually can’t be reversed. Don’t send anything more, whatever reason you’re given.',
                        'دفعات العملات الرقمية لا يمكن عكسها عادةً. لا ترسل أي شيء آخر، مهما كان السبب الذي يُقال لك.',
                        'Kripto ödemeleri genellikle geri alınamaz. Sana hangi gerekçe söylenirse söylensin, başka bir şey gönderme.'),
                      L('If you sent it from an exchange, report it through the exchange’s official app or site.',
                        'إذا أرسلتها من منصة تداول، فبلّغ عبر التطبيق أو الموقع الرسمي للمنصة.',
                        'Bir borsadan gönderdiysen, borsanın resmî uygulaması ya da sitesi üzerinden bildir.'),
                      L('Save the transaction ID and the receiving address.',
                        'احتفظ بمعرّف المعاملة وعنوان المحفظة المستلمة.',
                        'İşlem kimliğini ve alıcı adresi kaydet.'),
                  ]},
             ]},
            {'heading': L('Then, whatever way you paid', 'ثم، مهما كانت طريقة الدفع', 'Sonra, nasıl ödemiş olursan ol'),
             'steps': [
                 L('If you typed a banking password or code anywhere, change your online banking password in the official app.',
                   'إذا كتبت كلمة مرور أو رمزًا بنكيًا في أي مكان، فغيّر كلمة مرور البنك من التطبيق الرسمي.',
                   'Bir yere banka şifresi ya da kodu yazdıysan, internet bankacılığı şifreni resmî uygulamadan değiştir.'),
                 L('Keep the evidence: screenshots of the messages, the sender, the link, the receipt, and the date and time.',
                   'احتفظ بالأدلة: صور الرسائل، والمرسِل، والرابط، والإيصال، والتاريخ والوقت.',
                   'Kanıtları sakla: mesajların ekran görüntüleri, gönderen, bağlantı, dekont, tarih ve saat.'),
                 L('Stop replying to the scammer and block them after you’ve saved the evidence.',
                   'توقّف عن الرد على المحتال، واحظره بعد أن تحفظ الأدلة.',
                   'Dolandırıcıya cevap vermeyi bırak; kanıtları kaydettikten sonra engelle.'),
                 L('Report it to the police or the public prosecutor, and bring your evidence.',
                   'قدّم بلاغًا للشرطة أو النيابة العامة، وخذ معك الأدلة.',
                   'Polise ya da savcılığa şikâyette bulun ve kanıtlarını götür.'),
                 L('Watch your bank statements for the next few weeks.',
                   'راقب كشوف حسابك البنكي خلال الأسابيع القادمة.',
                   'Önümüzdeki birkaç hafta banka hesap hareketlerini takip et.'),
             ]},
        ],
        'avoid': [
            L('Anyone who contacts you offering to get your money back for a fee is very likely a second scam.',
              'أي شخص يتواصل معك ويعرض استرجاع أموالك مقابل رسوم هو على الأرجح احتيال ثانٍ.',
              'Ücret karşılığında paranı geri almayı teklif eden biri büyük ihtimalle ikinci bir dolandırıcıdır.'),
            L('Never share a code that arrives by SMS, even with someone who says they work at your bank.',
              'لا تشارك أبدًا رمزًا يصلك برسالة SMS، حتى مع شخص يقول إنه موظف في بنكك.',
              'SMS ile gelen bir kodu, bankada çalıştığını söyleyen birine bile asla verme.'),
        ],
        'tools': ['message', 'url'],
    },
    {
        'slug': 'clicked',
        'icon': 'link',
        'title': L('I clicked a suspicious link', 'ضغطت على رابط مشبوه', 'Şüpheli bir bağlantıya tıkladım'),
        'summary': L('Opening a page alone is rarely the problem. What matters is what you did next.',
                     'مجرد فتح الصفحة نادرًا ما يكون المشكلة. المهم هو ما فعلته بعد ذلك.',
                     'Sadece sayfayı açmak nadiren sorundur. Önemli olan sonra ne yaptığın.'),
        'sections': [
            {'heading': L('What did you do on the page?', 'ماذا فعلت في الصفحة؟', 'Sayfada ne yaptın?'),
             'branches': [
                 {'label': L('I only opened it', 'فتحتها فقط', 'Sadece açtım'),
                  'steps': [
                      L('Close the page. If you typed nothing and downloaded nothing, the risk is low.',
                        'أغلق الصفحة. إذا لم تكتب شيئًا ولم تنزّل شيئًا، فالخطر منخفض.',
                        'Sayfayı kapat. Hiçbir şey yazmadıysan ve indirmediysen risk düşüktür.'),
                      L('Keep your phone and browser updated.',
                        'حافظ على تحديث هاتفك ومتصفحك.',
                        'Telefonunu ve tarayıcını güncel tut.'),
                      L('Check the link with the URL Scanner if you want to know what it was.',
                        'افحص الرابط بفاحص الروابط إذا أردت أن تعرف ما هو.',
                        'Ne olduğunu öğrenmek istersen bağlantıyı URL Tarayıcı ile kontrol et.'),
                  ]},
                 {'label': L('I typed a password or a code', 'كتبت كلمة مرور أو رمزًا', 'Bir şifre ya da kod yazdım'),
                  'steps': [
                      L('Change that password now, from the official app or by typing the site’s address yourself.',
                        'غيّر كلمة المرور الآن، من التطبيق الرسمي أو بكتابة عنوان الموقع بنفسك.',
                        'O şifreyi şimdi değiştir; resmî uygulamadan ya da sitenin adresini kendin yazarak.'),
                      L('Change it everywhere you used the same password.',
                        'غيّرها في كل مكان استخدمت فيه كلمة المرور نفسها.',
                        'Aynı şifreyi kullandığın her yerde değiştir.'),
                      L('Turn on two-step verification and sign out of devices you don’t know.',
                        'فعّل التحقق بخطوتين، وسجّل الخروج من الأجهزة التي لا تعرفها.',
                        'İki adımlı doğrulamayı aç ve tanımadığın cihazlardan çıkış yap.'),
                  ]},
                 {'label': L('I typed card or bank details', 'كتبت بيانات بطاقة أو بنك', 'Kart ya da banka bilgilerimi yazdım'),
                  'steps': [
                      L('Treat it like a payment to a scammer: follow the guide “I paid a scammer or gave my card details”.',
                        'تعامل معها كدفعة لمحتال: اتبع دليل «دفعت لمحتال أو أعطيت بيانات بطاقتي».',
                        'Bunu dolandırıcıya yapılmış bir ödeme gibi düşün: “Dolandırıcıya ödeme yaptım ya da kart bilgilerimi verdim” rehberini izle.'),
                  ]},
                 {'label': L('I downloaded a file', 'نزّلت ملفًا', 'Bir dosya indirdim'),
                  'steps': [
                      L('Don’t open it. If you haven’t opened it, delete it.',
                        'لا تفتحه. إذا لم تكن قد فتحته، فاحذفه.',
                        'Açma. Açmadıysan sil.'),
                      L('If you want to know what it is, check it with the File Scanner first.',
                        'إذا أردت أن تعرف ما هو، فافحصه بفاحص الملفات أولًا.',
                        'Ne olduğunu öğrenmek istersen önce Dosya Tarayıcı ile kontrol et.'),
                      L('If you already opened it, follow the guide “I installed a suspicious app”.',
                        'إذا كنت قد فتحته، فاتبع دليل «ثبّتُّ تطبيقًا مشبوهًا».',
                        'Zaten açtıysan “Şüpheli bir uygulama yükledim” rehberini izle.'),
                  ]},
                 {'label': L('I’m not sure', 'لست متأكدًا', 'Emin değilim'),
                  'steps': [
                      L('Close the page and check your downloads for new files.',
                        'أغلق الصفحة، وتحقق من التنزيلات بحثًا عن ملفات جديدة.',
                        'Sayfayı kapat ve indirilenler klasöründe yeni dosya olup olmadığına bak.'),
                      L('Watch for sign-in alerts or messages about payments you didn’t make.',
                        'انتبه لتنبيهات تسجيل الدخول أو رسائل عن دفعات لم تقم بها.',
                        'Giriş uyarılarına ya da yapmadığın ödemelerle ilgili mesajlara dikkat et.'),
                      L('If you might have typed a password, change it to be safe.',
                        'إذا كان من الممكن أنك كتبت كلمة مرور، فغيّرها احتياطًا.',
                        'Bir şifre yazmış olabileceğini düşünüyorsan, önlem olarak değiştir.'),
                  ]},
             ]},
        ],
        'avoid': [
            L('Opening a link doesn’t mean you were hacked. Don’t panic or pay anyone who says otherwise.',
              'فتح رابط لا يعني أنك اختُرقت. لا تذعر، ولا تدفع لأي شخص يقول عكس ذلك.',
              'Bir bağlantıyı açmak hacklendiğin anlamına gelmez. Panik yapma ve aksini söyleyen kimseye ödeme yapma.'),
        ],
        'tools': ['url', 'file'],
    },
    {
        'slug': 'app',
        'icon': 'phone',
        'title': L('I installed a suspicious app', 'ثبّتُّ تطبيقًا مشبوهًا', 'Şüpheli bir uygulama yükledim'),
        'summary': L('Some fake apps read your messages and bank codes. Cut them off first.',
                     'بعض التطبيقات المزيفة تقرأ رسائلك ورموز البنك. اقطع وصولها أولًا.',
                     'Bazı sahte uygulamalar mesajlarını ve banka kodlarını okur. Önce erişimini kes.'),
        'sections': [
            {'heading': L('Right now', 'الآن', 'Hemen şimdi'),
             'steps': [
                 L('Turn on airplane mode or switch off mobile data and Wi-Fi.',
                   'شغّل وضع الطيران، أو أوقف بيانات الهاتف والواي فاي.',
                   'Uçak modunu aç ya da mobil veriyi ve Wi-Fi’ı kapat.'),
                 L('If you have banking apps on this phone, call your bank from another phone, using the number on your card. Tell them your phone may be infected.',
                   'إذا كانت تطبيقات البنك على هذا الهاتف، فاتصل بالبنك من هاتف آخر على الرقم المطبوع على بطاقتك. أخبرهم أن هاتفك قد يكون مصابًا.',
                   'Bu telefonda bankacılık uygulamaların varsa, kartındaki numaradan bankanı başka bir telefondan ara. Telefonuna virüs bulaşmış olabileceğini söyle.'),
                 L('Uninstall the app. If it won’t uninstall, look in your phone’s settings for apps with “device admin” or “accessibility” access, switch it off there, then uninstall.',
                   'احذف التطبيق. إذا لم يُحذف، فابحث في إعدادات الهاتف عن التطبيقات التي لديها صلاحية «مشرف الجهاز» أو «إمكانية الوصول»، وأوقفها له، ثم احذفه.',
                   'Uygulamayı kaldır. Kaldırılmıyorsa, telefon ayarlarında “cihaz yöneticisi” ya da “erişilebilirlik” izni olan uygulamalara bak, oradan kapat, sonra kaldır.'),
                 L('From another device, change the passwords of your email and banking first, then your other accounts.',
                   'من جهاز آخر، غيّر كلمات مرور بريدك وبنكك أولًا، ثم بقية حساباتك.',
                   'Başka bir cihazdan önce e-posta ve banka şifrelerini, sonra diğer hesaplarının şifrelerini değiştir.'),
                 L('If you’re still unsure, back up your photos and contacts and reset the phone to factory settings. Don’t restore apps from the backup.',
                   'إذا بقيت غير متأكد، فخذ نسخة احتياطية من صورك وجهات اتصالك، وأعد ضبط الهاتف على إعدادات المصنع. لا تسترجع التطبيقات من النسخة الاحتياطية.',
                   'Hâlâ emin değilsen fotoğraflarını ve kişilerini yedekle, telefonu fabrika ayarlarına döndür. Uygulamaları yedekten geri yükleme.'),
             ]},
        ],
        'avoid': [
            L('Install apps only from your phone’s official app store, never from a link in a message.',
              'ثبّت التطبيقات من متجر التطبيقات الرسمي في هاتفك فقط، وليس أبدًا من رابط في رسالة.',
              'Uygulamaları yalnızca telefonunun resmî uygulama mağazasından yükle, asla bir mesajdaki bağlantıdan yükleme.'),
            L('No real bank or courier asks you to install an app from a link to “verify” or “track” something.',
              'لا يطلب منك أي بنك أو شركة شحن حقيقية تثبيت تطبيق من رابط «للتحقق» أو «للتتبّع».',
              'Hiçbir gerçek banka ya da kargo şirketi bir şeyi “doğrulamak” ya da “takip etmek” için bağlantıdan uygulama yüklemeni istemez.'),
        ],
        'tools': ['file'],
    },
    {
        'slug': 'account',
        'icon': 'user',
        'title': L('Someone took over my account', 'سُرق حسابي', 'Hesabım ele geçirildi'),
        'summary': L('Recover it only through the service’s own app or sign-in page, then lock it down.',
                     'استرجعه فقط عبر التطبيق الرسمي للخدمة أو صفحة تسجيل الدخول فيها، ثم أمّنه.',
                     'Hesabını yalnızca hizmetin kendi uygulamasından ya da giriş sayfasından kurtar, sonra güvenceye al.'),
        'sections': [
            {'heading': L('Can you still sign in?', 'هل ما زلت تستطيع تسجيل الدخول؟', 'Hâlâ giriş yapabiliyor musun?'),
             'branches': [
                 {'label': L('Yes, I can still sign in', 'نعم، ما زلت أستطيع', 'Evet, giriş yapabiliyorum'),
                  'steps': [
                      L('Change the password now.', 'غيّر كلمة المرور الآن.', 'Şifreyi şimdi değiştir.'),
                      L('Sign out of all other devices and sessions from the security settings.',
                        'سجّل الخروج من كل الأجهزة والجلسات الأخرى من إعدادات الأمان.',
                        'Güvenlik ayarlarından diğer tüm cihaz ve oturumlardan çıkış yap.'),
                      L('Check that the recovery email and phone number are still yours.',
                        'تأكد أن بريد الاسترجاع ورقم الهاتف ما زالا لك.',
                        'Kurtarma e-postasının ve telefon numarasının hâlâ sana ait olduğunu kontrol et.'),
                  ]},
                 {'label': L('No, I’m locked out', 'لا، لم أعد أستطيع الدخول', 'Hayır, giremiyorum'),
                  'steps': [
                      L('Open the service’s official app or type its address yourself, and use “Forgot password” or the account recovery option there.',
                        'افتح التطبيق الرسمي للخدمة أو اكتب عنوانها بنفسك، واستخدم «نسيت كلمة المرور» أو خيار استرجاع الحساب هناك.',
                        'Hizmetin resmî uygulamasını aç ya da adresini kendin yaz ve oradaki “Şifremi unuttum” ya da hesap kurtarma seçeneğini kullan.'),
                      L('If your email account was taken too, recover the email first: the other accounts are reset through it.',
                        'إذا سُرق بريدك الإلكتروني أيضًا، فاسترجعه أولًا، لأن الحسابات الأخرى تُسترجع عن طريقه.',
                        'E-posta hesabın da ele geçirildiyse önce onu kurtar; diğer hesaplar onun üzerinden sıfırlanır.'),
                      L('If you lost access to your phone number too, contact your mobile operator through its official store or app.',
                        'إذا فقدت الوصول إلى رقم هاتفك أيضًا، فتواصل مع شركة الاتصالات عبر متجرها أو تطبيقها الرسمي.',
                        'Telefon numarana da erişemiyorsan, operatörünle resmî mağazası ya da uygulaması üzerinden iletişime geç.'),
                  ]},
             ]},
            {'heading': L('Once you’re back in', 'بعد أن تستعيد حسابك', 'Hesabına geri döndüğünde'),
             'steps': [
                 L('Use a new password you don’t use anywhere else.',
                   'استخدم كلمة مرور جديدة لا تستخدمها في أي مكان آخر.',
                   'Başka hiçbir yerde kullanmadığın yeni bir şifre kullan.'),
                 L('Turn on two-step verification.', 'فعّل التحقق بخطوتين.', 'İki adımlı doğrulamayı aç.'),
                 L('Sign out of every device you don’t recognise.',
                   'سجّل الخروج من كل جهاز لا تعرفه.',
                   'Tanımadığın her cihazdan çıkış yap.'),
                 L('Tell your friends that messages sent from your account recently may be fake, especially requests for money or codes.',
                   'أخبر أصدقاءك أن الرسائل التي أُرسلت من حسابك مؤخرًا قد تكون مزيفة، خصوصًا طلبات المال أو الرموز.',
                   'Arkadaşlarına, son zamanlarda hesabından gönderilen mesajların sahte olabileceğini söyle; özellikle para ya da kod isteyenler.'),
             ]},
        ],
        'avoid': [
            L('“Support” accounts that message you first, or offer to recover your account for a fee, are scams.',
              'حسابات «الدعم» التي تراسلك أولًا، أو تعرض استرجاع حسابك مقابل رسوم، هي احتيال.',
              'Sana ilk mesajı atan ya da ücret karşılığında hesabını kurtarmayı teklif eden “destek” hesapları dolandırıcıdır.'),
            L('Never send anyone the code that the service sends you to recover your account.',
              'لا ترسل لأحد أبدًا الرمز الذي تُرسله الخدمة لك لاسترجاع حسابك.',
              'Hizmetin hesabını kurtarman için gönderdiği kodu asla kimseye gönderme.'),
        ],
        'tools': ['password', 'email'],
    },
    {
        'slug': 'code',
        'icon': 'key',
        'title': L('I gave someone a verification code', 'أعطيت أحدًا رمز تحقق', 'Birine doğrulama kodu verdim'),
        'summary': L('A code is a key to one action. Act on what that code was for.',
                     'الرمز مفتاح لعملية واحدة. تصرّف حسب الغرض الذي كان الرمز له.',
                     'Bir kod tek bir işlemin anahtarıdır. Kodun ne için olduğuna göre hareket et.'),
        'sections': [
            {'heading': L('What was the code for?', 'لأي شيء كان الرمز؟', 'Kod ne içindi?'),
             'branches': [
                 {'label': L('A messaging app such as WhatsApp', 'تطبيق مراسلة مثل واتساب', 'WhatsApp gibi bir mesajlaşma uygulaması'),
                  'steps': [
                      L('Open the app and sign in again with your phone number now. A new code to you signs the other person out.',
                        'افتح التطبيق وسجّل الدخول مجددًا برقم هاتفك الآن. الرمز الجديد الذي يصلك يُخرج الشخص الآخر.',
                        'Uygulamayı aç ve telefon numaranla şimdi yeniden giriş yap. Sana gelen yeni kod diğer kişiyi çıkarır.'),
                      L('Turn on two-step verification (a PIN) in the app’s settings.',
                        'فعّل التحقق بخطوتين (رمز PIN) من إعدادات التطبيق.',
                        'Uygulamanın ayarlarından iki adımlı doğrulamayı (PIN) aç.'),
                      L('Warn your contacts not to answer requests for money or codes from your account.',
                        'حذّر جهات اتصالك ألّا يردّوا على طلبات المال أو الرموز من حسابك.',
                        'Kişilerini, hesabından gelen para ya da kod isteklerine cevap vermemeleri için uyar.'),
                  ]},
                 {'label': L('My bank or a payment', 'البنك أو عملية دفع', 'Bankam ya da bir ödeme'),
                  'steps': [
                      L('Call your bank now on the number printed on your card. Say you shared a code with someone.',
                        'اتصل بالبنك الآن على الرقم المطبوع على بطاقتك. قل إنك شاركت رمزًا مع شخص ما.',
                        'Kartında yazan numaradan bankanı şimdi ara. Bir kodu biriyle paylaştığını söyle.'),
                      L('Then follow the guide “I paid a scammer or gave my card details”.',
                        'ثم اتبع دليل «دفعت لمحتال أو أعطيت بيانات بطاقتي».',
                        'Sonra “Dolandırıcıya ödeme yaptım ya da kart bilgilerimi verdim” rehberini izle.'),
                  ]},
                 {'label': L('Email or another account', 'بريد إلكتروني أو حساب آخر', 'E-posta ya da başka bir hesap'),
                  'steps': [
                      L('Change that account’s password and sign out of all other devices.',
                        'غيّر كلمة مرور ذلك الحساب، وسجّل الخروج من كل الأجهزة الأخرى.',
                        'O hesabın şifresini değiştir ve diğer tüm cihazlardan çıkış yap.'),
                      L('Turn on two-step verification.', 'فعّل التحقق بخطوتين.', 'İki adımlı doğrulamayı aç.'),
                      L('If you can’t sign in, follow the guide “Someone took over my account”.',
                        'إذا لم تستطع الدخول، فاتبع دليل «سُرق حسابي».',
                        'Giriş yapamıyorsan “Hesabım ele geçirildi” rehberini izle.'),
                  ]},
                 {'label': L('I don’t know', 'لا أعرف', 'Bilmiyorum'),
                  'steps': [
                      L('Look at the message the code came in: it usually names the service.',
                        'انظر إلى الرسالة التي وصل فيها الرمز، فهي غالبًا تذكر اسم الخدمة.',
                        'Kodun geldiği mesaja bak; genellikle hizmetin adını yazar.'),
                      L('Change the passwords of your email and banking to be safe.',
                        'غيّر كلمات مرور بريدك وبنكك احتياطًا.',
                        'Önlem olarak e-posta ve banka şifrelerini değiştir.'),
                  ]},
             ]},
        ],
        'avoid': [
            L('No real company, bank or official asks you for a code they sent you. Whoever asks is the scammer.',
              'لا تطلب منك أي شركة أو بنك أو جهة رسمية حقيقية رمزًا أرسلته لك. من يطلبه هو المحتال.',
              'Hiçbir gerçek şirket, banka ya da resmî görevli sana gönderdiği kodu senden istemez. İsteyen kişi dolandırıcıdır.'),
        ],
        'tools': ['message'],
    },
    {
        'slug': 'extortion',
        'icon': 'shield',
        'title': L('Someone is threatening or blackmailing me', 'شخص يهددني أو يبتزّني', 'Biri beni tehdit ediyor ya da şantaj yapıyor'),
        'summary': L('This is not your fault. Don’t pay, keep the evidence, and get help.',
                     'هذا ليس ذنبك. لا تدفع، احتفظ بالأدلة، واطلب المساعدة.',
                     'Bu senin suçun değil. Ödeme yapma, kanıtları sakla ve yardım iste.'),
        'sections': [
            {'heading': L('What to do', 'ماذا تفعل', 'Ne yapmalısın'),
             'steps': [
                 L('Don’t pay and don’t send anything more. Paying usually brings more demands, not an end.',
                   'لا تدفع ولا ترسل أي شيء إضافي. الدفع يجلب عادةً طلبات أكثر، لا نهاية للأمر.',
                   'Ödeme yapma ve başka bir şey gönderme. Ödemek genellikle işi bitirmez, daha fazla talep getirir.'),
                 L('Stop replying. Don’t argue or negotiate.',
                   'توقّف عن الرد. لا تجادل ولا تفاوض.',
                   'Cevap vermeyi bırak. Tartışma ya da pazarlık yapma.'),
                 L('Don’t delete anything yet. Take screenshots of the messages, the account name and the dates.',
                   'لا تحذف أي شيء الآن. التقط صورًا للرسائل واسم الحساب والتواريخ.',
                   'Şimdilik hiçbir şeyi silme. Mesajların, hesap adının ve tarihlerin ekran görüntülerini al.'),
                 L('Report the account inside the app or platform where it contacted you, then block it.',
                   'بلّغ عن الحساب من داخل التطبيق أو المنصة التي تواصل معك عبرها، ثم احظره.',
                   'Seninle iletişime geçtiği uygulama ya da platformun içinden hesabı bildir, sonra engelle.'),
                 L('Tell someone you trust. You don’t have to handle this alone.',
                   'أخبر شخصًا تثق به. لست مضطرًا لمواجهة هذا وحدك.',
                   'Güvendiğin birine anlat. Bununla tek başına başa çıkmak zorunda değilsin.'),
                 L('Report it to the police or the public prosecutor, and bring your screenshots.',
                   'قدّم بلاغًا للشرطة أو النيابة العامة، وخذ معك الصور.',
                   'Polise ya da savcılığa şikâyette bulun ve ekran görüntülerini götür.'),
                 L('Make your social media accounts private for now and check who can see your friends list.',
                   'اجعل حساباتك على مواقع التواصل خاصة مؤقتًا، وتحقق ممن يستطيع رؤية قائمة أصدقائك.',
                   'Sosyal medya hesaplarını şimdilik gizli yap ve arkadaş listeni kimlerin görebildiğini kontrol et.'),
             ]},
        ],
        'avoid': [
            L('If you are under 18, tell a parent or another adult you trust today.',
              'إذا كان عمرك أقل من 18 عامًا، فأخبر أحد والديك أو شخصًا بالغًا تثق به اليوم.',
              '18 yaşından küçüksen, bugün bir ebeveynine ya da güvendiğin başka bir yetişkine anlat.'),
            L('Never send more photos, codes or money to make it stop.',
              'لا ترسل أبدًا صورًا أو رموزًا أو أموالًا إضافية لكي يتوقف.',
              'Durması için asla daha fazla fotoğraf, kod ya da para gönderme.'),
        ],
        'tools': [],
    },
]

SLUGS = [guide['slug'] for guide in GUIDES]
# Website pages of those tools (the same paths as the assistant's buttons, static/ai_assistant.js).
TOOL_PATHS = {'url': '/', 'file': '/file-scanner', 'message': '/message-check', 'password': '/password-check',
              'email': '/email-check'}


def guide(slug):
    return next((item for item in GUIDES if item['slug'] == slug), None)


def localise(value, lang):
    """The same structure with every {'en','ar','tr'} text picked in `lang` (English when missing)."""
    if isinstance(value, dict) and set(value) == {'en', 'ar', 'tr'}:
        return value.get(lang) or value['en']
    if isinstance(value, dict):
        return {key: localise(item, lang) for key, item in value.items()}
    if isinstance(value, list):
        return [localise(item, lang) for item in value]
    return value
