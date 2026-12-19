/* The browser writes its own form warnings ("Please fill out this field") in the
   phone's language, not the page's. On Turkish and Arabic pages this script puts
   them in the page language. A message a page script set itself is left alone. */
(function () {
  'use strict';
  const TEXT = {
    ar: {
      missing: 'يرجى تعبئة هذا الحقل.',
      choose: 'اختر خيارًا من القائمة.',
      tick: 'ضع علامة على هذا المربع للمتابعة.',
      file: 'اختر ملفًا.',
      email: 'أدخل عنوان بريد صحيحًا، مثل name@example.com.',
      url: 'أدخل رابطًا صحيحًا يبدأ بـ https://.',
      short: 'النص قصير جدًا: {n} أحرف على الأقل.',
      long: 'النص طويل جدًا: {n} حرفًا كحد أقصى.',
      small: 'القيمة أصغر من المسموح ({n}).',
      big: 'القيمة أكبر من المسموح ({n}).',
      format: 'الصيغة غير صحيحة.',
      wrong: 'القيمة غير صحيحة.',
    },
    tr: {
      missing: 'Lütfen bu alanı doldurun.',
      choose: 'Listeden bir seçenek seçin.',
      tick: 'Devam etmek için bu kutuyu işaretleyin.',
      file: 'Bir dosya seçin.',
      email: 'Geçerli bir e-posta adresi girin, örneğin name@example.com.',
      url: 'https:// ile başlayan geçerli bir bağlantı girin.',
      short: 'Çok kısa: en az {n} karakter olmalı.',
      long: 'Çok uzun: en fazla {n} karakter olabilir.',
      small: 'Değer izin verilenden küçük ({n}).',
      big: 'Değer izin verilenden büyük ({n}).',
      format: 'Biçim doğru değil.',
      wrong: 'Değer doğru değil.',
    },
  };
  const words = TEXT[document.documentElement.lang];
  if (!words) return;
  const ours = new WeakSet();

  function message(field) {
    const v = field.validity;
    const type = (field.type || '').toLowerCase();
    const fill = (key, n) => words[key].replace('{n}', n);
    if (v.valueMissing) {
      if (field.tagName === 'SELECT') return words.choose;
      if (type === 'checkbox' || type === 'radio') return words.tick;
      if (type === 'file') return words.file;
      return words.missing;
    }
    if (v.typeMismatch) return type === 'email' ? words.email : type === 'url' ? words.url : words.wrong;
    if (v.tooShort) return fill('short', field.minLength);
    if (v.tooLong) return fill('long', field.maxLength);
    if (v.rangeUnderflow) return fill('small', field.min);
    if (v.rangeOverflow) return fill('big', field.max);
    if (v.patternMismatch) return words.format;
    if (v.badInput || v.stepMismatch) return words.wrong;
    return '';
  }

  document.addEventListener('invalid', (event) => {
    const field = event.target;
    if (!field || typeof field.setCustomValidity !== 'function') return;
    if (ours.has(field)) field.setCustomValidity('');
    else if (field.validity.customError) return;
    const text = message(field);
    if (!text) return;
    field.setCustomValidity(text);
    ours.add(field);
  }, true);

  function clear(event) {
    const field = event.target;
    if (field && ours.has(field)) {
      field.setCustomValidity('');
      ours.delete(field);
    }
  }
  document.addEventListener('input', clear, true);
  document.addEventListener('change', clear, true);
}());
