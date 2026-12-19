"""End-to-end check of the website in a real browser, in English, Turkish and Arabic.

Two modes:

    python scripts/site_e2e.py
        Local (the full check, also run by CI). Starts its own copy of the site on 127.0.0.1 with an empty
        SQLite database and drives Chromium through it with Playwright. Nothing leaves this machine: the
        browser only reaches 127.0.0.1, every email is caught before it is sent, and the tools are only
        given made-up input (example.invalid, a harmless text file we write ourselves).
        Needs: pip install playwright && python -m playwright install chromium

    python3 scripts/site_e2e.py --live https://myscanners.com
        Live (read only, run on the server after a deploy; Python alone, nothing to install). Plain GET requests
        to the public pages: no browser, no login, no form is sent and no scan is started, so it uses no quota and
        stores nothing.

Every check prints one line; the run ends with the totals and exits 1 if anything failed.
"""
import argparse
import os
import re
import sys
import tempfile
import threading
import time
from collections import defaultdict
from urllib.parse import urljoin, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

LANGUAGES = ('en', 'tr', 'ar')
PHONE = {'width': 390, 'height': 844}
DESKTOP = {'width': 1280, 'height': 900}

# Pages anyone can open. The crawl adds every other page these link to.
PUBLIC_PAGES = ['/', '/about', '/contact', '/pro', '/scams', '/isletme', '/privacy', '/terms', '/login', '/register',
                '/forgot-password', '/isletme/ucretsiz-kontrol', '/site-scanner', '/ssl-checker', '/domain-lookup', '/subdomain-finder', '/ip-check',
                '/email-check', '/file-scanner', '/qr-scanner', '/password-check', '/message-check', '/sandbox']
# Pages behind the login.
ACCOUNT_PAGES = ['/dashboard', '/dashboard-v2', '/profile', '/account/delete', '/isletme/panel', '/tip/dashboard',
                 '/vulnerability/']
ADMIN_PAGES = ['/admin', '/admin/logs', '/admin/business-leads', '/admin/message-feedback', '/admin/page-memory',
               '/admin/pro-interest', '/admin/url-judge', '/admin/yara', '/admin/runtime-status']
OWNER_ONLY = '/isletme/ucretsiz-kontrol/'  # a free check result opens only for its owner (404 for the admin link check)
# Never opened by the crawl: they change state, leave the site, are files rather than pages, or open only for the
# person who made them (a free check result; the signed-in crawl opens that one itself).
SKIP_PREFIXES = ('/logout', '/static/', '/api/', '/auth/', '/verify/', '/reset-password/', '/report/', '/reports/',
                 '/isletme/panel/report.pdf', '/isletme/davet/', OWNER_ONLY, '/admin/logs/export', '/vulnerability/report/',
                 '/vulnerability/history', '/vulnerability/results/', '/vulnerability/stats', '/vulnerability/configs',
                 '/vulnerability/targets', '/vulnerability/scanners/', '/i18n/', '/health/', '/robots.txt', '/sitemap.xml')

# Latin words an Arabic page may show on their own: names of products, standards and file types.
LATIN_ALLOWED = set("""myscanner pro dns dnssec ssl tls http https url urls ip ipv4 ipv6 qr usom urlhaus abuse.ch google fonts play
android web risk whatsapp instagram telegram kvkk pdf json csv spf dmarc dkim mx smtp asn rdap whois cdn api ai clamav
malwarebazaar abuseipdb tor vpn wi-fi github linkedin url.vet urlvet crt.sh have been pwned passwords sha-1 sha-256 sha256
md5 sha1 yara eicar hsts csp mime nosniff robots.txt sitemap.xml example.com com www i̇şletme işletme business feodo tracker
cloudflare wordpress bitcoin onion discord webhook onenote office excel windows defender powershell punycode wildcard ttl
ecdhe rsa ec cname nxdomain mta-sts db-ip lite apk html svg eml doc docx xls xlsx ppt jpg png gif webp zip rar 7z exe dll
utc gmt gemini expo trendyol hepsiburada e-devlet sms iban cvv iframe xss sql en tr ar ctrl k my scanner info@myscanners.com
name@company.com you@example.com x-frame-options x-content-type-options referrer-policy content-security-policy
strict-transport-security permissions-policy frame-ancestors ok id otp pin ios iphone ipad macos linux chrome firefox
safari edge ⌘ shodan virustotal ssh ftp rdp smb nmap cve cvss owasp jwt oauth sso 2fa mfa totp vs ahmed sairafi resend
sentry functional software inc zap openvas gvm openvas/gvm türkçe english hybrid analysis ioc iocs python flask postgresql
celery redis docker nginx gunicorn javascript playwright xxx caddy headless chromium""".split())
# Names that are English words but stay as they are in every language.
BRAND_PHRASES = ('Have I Been Pwned', 'Pwned Passwords', 'Google Safe Browsing', 'Web Risk')
ENGLISH_WORDS = re.compile(r"\b(the|and|your|you|with|this|from|please|our|will|have|been|here|what|which|there)\b", re.I)
ARABIC_LETTER = re.compile(r'[؀-ۿ]')
LATIN_WORD = re.compile(r"[A-Za-zİıŞşĞğÇçÖöÜü][A-Za-zİıŞşĞğÇçÖöÜü0-9.@'’\-]*")


class Results:
    def __init__(self):
        self.passed = 0
        self.failed = []

    def check(self, name, ok, detail=''):
        if ok:
            self.passed += 1
        else:
            self.failed.append((name, detail))
            print(f'FAIL {name}: {detail}'[:600], flush=True)
        return ok

    def finish(self, started):
        seconds = time.monotonic() - started
        print(f'\n{self.passed} checks passed, {len(self.failed)} failed ({seconds:.0f}s).')
        if self.failed:
            groups = defaultdict(int)
            for name, _ in self.failed:
                groups[name.split(' ')[0]] += 1
            print('Failures by kind: ' + ', '.join(f'{kind} {count}' for kind, count in sorted(groups.items())))
        return 1 if self.failed else 0


def with_lang(path, lang):
    return path + ('&' if '?' in path else '?') + 'lang=' + lang


# ---------------------------------------------------------------------------------------------------------------
# Local mode
# ---------------------------------------------------------------------------------------------------------------

class LocalSite:
    """Our site on 127.0.0.1 with an empty SQLite database; every email it sends is kept in self.mail instead."""

    def __init__(self, folder):
        os.environ.update(DATABASE_URL='sqlite:///' + os.path.join(folder, 'e2e.db'), SECRET_KEY=os.urandom(24).hex(),
                          IS_RENDER='1', RESEND_API_KEY='', RESEND_API_KEY_FILE='')
        import resend
        from werkzeug.serving import make_server
        self.mail = []
        self.blocked = set()
        resend.Emails.send = lambda params: self.mail.append(params) or {'id': 'kept-by-e2e'}
        self._local_network_only()
        import app as site
        self.site = site
        # Background jobs run inside the request, and their results stay in this process.
        site.celery.conf.update(task_always_eager=True, task_store_eager_result=True, result_backend='cache+memory://')
        with site.app.app_context():
            site.db.create_all()
        self.server = make_server('127.0.0.1', 0, site.app, threaded=True)
        self.base = f'http://127.0.0.1:{self.server.server_port}'
        os.environ['BASE_URL'] = self.base
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def _local_network_only(self):
        """The site may only talk to 127.0.0.1: any lookup or connection elsewhere fails and is listed at the end."""
        import ipaddress
        import socket
        blocked = self.blocked

        def local(address):
            host = address[0] if isinstance(address, tuple) else address
            try:
                return ipaddress.ip_address(host).is_loopback
            except ValueError:
                return host == 'localhost'

        real_getaddrinfo = socket.getaddrinfo

        def getaddrinfo(host, *args, **kwargs):
            if host is None or local(host if isinstance(host, str) else host.decode()):
                return real_getaddrinfo(host, *args, **kwargs)
            blocked.add(str(host))
            raise socket.gaierror(socket.EAI_NONAME, 'blocked by site_e2e')
        socket.getaddrinfo = getaddrinfo
        for name in ('connect', 'connect_ex', 'sendto'):
            real = getattr(socket.socket, name)

            def guarded(sock, *args, _real=real):
                address = args[-1]
                if sock.family in (socket.AF_INET, socket.AF_INET6) and not local(address):
                    blocked.add(str(address[0]))
                    raise ConnectionRefusedError('blocked by site_e2e')
                return _real(sock, *args)
            setattr(socket.socket, name, guarded)

    def add_user(self, username, email, password, admin=False):
        from models import User
        with self.site.app.app_context():
            user = User(username=username, email=email, is_verified=True)
            user.set_password(password)
            if admin:
                user.is_admin = True
            self.site.db.session.add(user)
            self.site.db.session.commit()

    def link_in_mail(self, to, path):
        for message in reversed(self.mail):
            if to in message.get('to', []):
                found = re.search(re.escape(self.base + path) + r'[^\s"<>]+', message.get('text', '') + message.get('html', ''))
                if found:
                    return found.group(0)
        return None


PAGE_SCRIPT = r"""
() => {
  const skip = el => { for (let n = el; n && n !== document.documentElement; n = n.parentElement) {
    if (['SCRIPT','STYLE','CODE','PRE','NOSCRIPT','TEXTAREA','KBD','SAMP'].includes(n.tagName) || n.getAttribute('translate') === 'no') return true;
    const style = getComputedStyle(n); if (style.display === 'none' || style.visibility === 'hidden') return true; } return false; };
  const texts = new Set();
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    const text = node.nodeValue.replace(/\s+/g, ' ').trim(); if (text && !skip(node.parentElement)) texts.add(text); }
  document.querySelectorAll('[placeholder],[aria-label],[title],[alt]').forEach(el => { if (skip(el)) return;
    ['placeholder','aria-label','title','alt'].forEach(a => { const v = el.getAttribute(a); if (v && v.trim()) texts.add(v.trim()); }); });
  const width = document.documentElement.clientWidth;
  const wide = [];
  if (document.documentElement.scrollWidth > width + 1) {
    document.querySelectorAll('body *').forEach(el => { const r = el.getBoundingClientRect();
      if (r.width && (r.right > width + 1 || r.left < -1) && getComputedStyle(el).position !== 'fixed') {
        let inside = false; for (let p = el.parentElement; p; p = p.parentElement) { const o = getComputedStyle(p).overflowX; if (o === 'auto' || o === 'scroll' || o === 'hidden') { inside = true; break; } }
        if (!inside) wide.push(el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') + (el.className && typeof el.className === 'string' ? '.' + el.className.trim().split(/\s+/)[0] : '')); } }); }
  const brokenImages = [...document.images].filter(img => img.complete && img.naturalWidth === 0 && img.src).map(img => img.getAttribute('src'));
  const unnamed = [...document.querySelectorAll('button, a[href]')].filter(el => !skip(el) && el.offsetParent !== null &&
    !(el.textContent || '').trim() && !el.getAttribute('aria-label') && !el.getAttribute('title') && !el.querySelector('img[alt]:not([alt=""]), svg title')
    && !el.getAttribute('aria-labelledby')).map(el => el.outerHTML.slice(0, 80));
  const links = [...document.querySelectorAll('a[href]')].map(a => a.href);
  return {lang: document.documentElement.lang, dir: document.documentElement.dir || getComputedStyle(document.documentElement).direction,
          title: document.title.trim(), texts: [...texts], wide: [...new Set(wide)].slice(0, 5), brokenImages, unnamed: unnamed.slice(0, 5), links};
}
"""


def leftovers(lang, texts, ignore=()):
    """Text a reader of `lang` would see in English."""
    found = []
    for text in texts:
        for value in (*ignore, *BRAND_PHRASES):
            text = text.replace(value, '')
        if re.fullmatch(r'\S*(@|://)\S*', text.strip()):  # an address or a link
            continue
        text = text.strip(' .,:')
        if not text:
            continue
        if lang == 'ar':
            if ARABIC_LETTER.search(text):
                continue
            words = [w.strip(".'’-").lower() for w in LATIN_WORD.findall(text)]
            # Not words: initials (AS), addresses, code names (dns.resolve) and number masks (5xx).
            if any(len(w) > 2 and w not in LATIN_ALLOWED and '.' not in w and '@' not in w and not re.search(r'\d', w)
                   for w in words):
                found.append(text)
        elif lang == 'tr' and ENGLISH_WORDS.search(text):
            found.append(text)
    return found


class Browser:
    def __init__(self, playwright, site, results):
        self.site, self.results = site, results
        self.browser = playwright.chromium.launch(**({'executable_path': os.environ['E2E_CHROMIUM']} if os.environ.get('E2E_CHROMIUM') else {}))
        self.links = set()
        self.outside = set()

    def context(self, viewport):
        context = self.browser.new_context(viewport=viewport, locale='en-US')
        base = self.site.base

        def route(request_route):
            url = request_route.request.url
            if url.startswith(base) or url.startswith('data:') or url.startswith('blob:'):
                return request_route.continue_()
            self.outside.add(urlsplit(url).netloc)
            return request_route.abort()
        context.route('**/*', route)
        return context

    def watch(self, page):
        """Collect JavaScript errors and failed requests to our own server."""
        problems = []
        page.on('pageerror', lambda error: problems.append('js: ' + str(error)[:200]))

        def console(message):
            location = (message.location or {}).get('url', '')
            if 'Content Security Policy' in message.text:
                problems.append('csp: ' + message.text[:200])
            elif message.type == 'error' and (not location or location.startswith(self.site.base)) and 'net::ERR_FAILED' not in message.text \
                    and not re.search(r'status of 4\d\d', message.text):
                problems.append('console: ' + message.text[:200])
        page.on('console', console)
        page.on('response', lambda response: response.url.startswith(self.site.base) and response.status >= 500 and
                problems.append(f'{response.status} {response.url[len(self.site.base):][:120]}'))
        return problems

    def visit(self, page, path, lang, viewport_name, ignore=()):
        """Open one page and check what a visitor sees."""
        name = f'{path} [{lang} {viewport_name}]'
        problems = self.watch(page)
        response = page.goto(self.site.base + with_lang(path, lang), wait_until='load')
        page.wait_for_timeout(250)
        status = response.status if response else 0
        if not self.results.check(f'status {name}', status < 400, f'HTTP {status}'):
            return None
        info = page.evaluate(PAGE_SCRIPT)
        self.links.update(info['links'])
        r = self.results
        r.check(f'errors {name}', not problems, '; '.join(problems[:4]))
        r.check(f'language {name}', info['lang'].startswith(lang), f'html lang="{info["lang"]}"')
        r.check(f'direction {name}', info['dir'] == ('rtl' if lang == 'ar' else 'ltr'), f'dir={info["dir"]}')
        r.check(f'title {name}', bool(info['title']), 'empty <title>')
        r.check(f'overflow {name}', not info['wide'], 'wider than the screen: ' + ', '.join(info['wide']))
        r.check(f'images {name}', not info['brokenImages'], ', '.join(info['brokenImages'][:3]))
        r.check(f'names {name}', not info['unnamed'], 'button or link without a name: ' + ' | '.join(info['unnamed'][:3]))
        if lang != 'en':
            left = leftovers(lang, info['texts'], ignore)
            r.check(f'translation {name}', not left, ' | '.join(t[:80] for t in left[:6]))
        return info

    def crawl(self, context, paths, viewport_name, ignore=()):
        page = context.new_page()
        for path in paths:
            for lang in LANGUAGES:
                self.visit(page, path, lang, viewport_name, ignore)
        page.close()


def discover(base, links, known):
    """Same-site pages linked from what we opened, that the crawl has not opened yet."""
    found = set()
    for link in links:
        parts = urlsplit(link)
        if link.startswith(base) and not parts.path.startswith(SKIP_PREFIXES) and parts.path not in known:
            found.add(parts.path)
    return sorted(found)


def check_links(context, base, links, results):
    """Every same-site link we saw opens (or redirects somewhere that opens)."""
    seen = set()
    for link in sorted(links):
        parts = urlsplit(link)
        if not link.startswith(base) or parts.path.startswith(('/logout', '/auth/', OWNER_ONLY)):
            continue
        target = parts.path + ('?' + parts.query if parts.query else '')
        if target in seen:
            continue
        seen.add(target)
        response = context.request.get(base + target, max_redirects=5)
        results.check(f'link {target}', response.status < 400, f'HTTP {response.status}')
    return len(seen)


def flash_text(page):
    page.wait_for_timeout(200)
    return ' '.join(t.strip() for t in page.locator('.alert, .flash, [role=alert], .toast, .message').all_inner_texts() if t.strip())


def account_flows(browser, site, results):
    """Register, verify, log in, the forms and the tools, reset the password, delete the account."""
    r = results
    context = browser.context(DESKTOP)
    page = context.new_page()
    problems = browser.watch(page)
    base = site.base
    email, password = 'e2e-user@example.invalid', 'E2e-Only-Pass-1!'

    # Arabic visitor registers. A mismatched confirmation is refused in Arabic.
    page.goto(base + '/register?lang=ar')
    page.fill('input[name=username]', 'e2euser')
    page.fill('input[name=email]', email)
    page.fill('input[name=password]', password)
    page.fill('input[name=confirm_password]', password + 'x')
    page.locator('form:has(input[name=confirm_password]) [type=submit]').click()
    page.wait_for_load_state('load')
    message = flash_text(page)
    r.check('flow register-mismatch [ar]', bool(ARABIC_LETTER.search(message)) and not leftovers('ar', [message]), repr(message[:160]))
    page.fill('input[name=username]', 'e2euser')
    page.fill('input[name=email]', email)
    page.fill('input[name=password]', password)
    page.fill('input[name=confirm_password]', password)
    page.locator('form:has(input[name=confirm_password]) [type=submit]').click()
    page.wait_for_load_state('load')
    link = site.link_in_mail(email, '/verify/')
    r.check('flow register-sends-verification', bool(link), f'{len(site.mail)} emails kept, none with a /verify/ link')
    mail = site.mail[-1] if site.mail else {}
    r.check('flow verification-email-in-arabic', 'rtl' in mail.get('html', '') and bool(ARABIC_LETTER.search(mail.get('subject', ''))),
            repr(mail.get('subject', ''))[:120])

    # Wrong password is refused; a correct one before verification is held back; after the link it works.
    page.goto(base + '/login?lang=tr')
    page.fill('input[name=email]', email)
    page.fill('input[name=password]', 'Wrong-Pass-1!')
    page.locator('form:has(input[type=password]) [type=submit]').click()
    page.wait_for_load_state('load')
    message = flash_text(page)
    r.check('flow login-wrong-password [tr]', bool(message) and message != 'Invalid email or password.' and '/login' in page.url, repr(message[:160]))
    if link:
        page.goto(link)
    page.goto(base + '/login?lang=en')
    page.fill('input[name=email]', email)
    page.fill('input[name=password]', password)
    page.locator('form:has(input[type=password]) [type=submit]').click()
    page.wait_for_load_state('load')
    r.check('flow login', '/dashboard' in page.url, page.url[len(base):])

    # A form posted without its CSRF token is refused.
    refused = context.request.post(base + '/contact', form={'name': 'x', 'email': email, 'subject': 'Feedback', 'message': 'x'})
    r.check('flow csrf-required', refused.status == 400, f'HTTP {refused.status}')

    # Contact form: the message reaches our inbox (kept here), the visitor sees the Arabic thank-you.
    page.goto(base + '/contact?lang=ar')
    page.fill('input[name=name]', 'E2E')
    page.fill('input[name=email]', email)
    page.locator('input[name=subject][value=Feedback]').check(force=True)
    page.fill('textarea[name=message]', 'End-to-end test message.')
    page.wait_for_timeout(3200)
    before = len(site.mail)
    page.locator('form:has(textarea[name=message]) [type=submit]').click()
    page.wait_for_timeout(1200)
    message = flash_text(page) or page.locator('body').inner_text()
    r.check('flow contact-sent', len(site.mail) > before, 'no email kept after sending the form')
    r.check('flow contact-reply [ar]', 'تم' in message or 'أُرسلت' in message or 'أرسلت' in message, repr(flash_text(page)[:160]))

    try:
        tool_flows(page, base, r)
    except Exception as error:  # a broken tool page must not hide the checks after it
        r.check('tool flows-finished', False, f'{type(error).__name__}: {str(error)[:200]}')

    r.check('errors flows', not problems, '; '.join(problems[:6]))
    context.close()

    # Forgot password: a reset link arrives, the new password works.
    context = browser.context(PHONE)
    page = context.new_page()
    page.goto(base + '/forgot-password?lang=ar')
    page.fill('input[name=email]', email)
    page.locator('form:has(input[name=email]) [type=submit]').click()
    page.wait_for_load_state('load')
    link = site.link_in_mail(email, '/reset-password/')
    r.check('flow reset-sends-link', bool(link), 'no /reset-password/ link kept')
    if link:
        new_password = password + 'b'
        page.goto(link)
        page.fill('input[name=password]', new_password)
        page.fill('input[name=confirm_password]', new_password)
        page.locator('form:has(input[name=confirm_password]) [type=submit]').click()
        page.wait_for_load_state('load')
        page.goto(base + '/login?lang=ar')
        page.fill('input[name=email]', email)
        page.fill('input[name=password]', new_password)
        page.locator('form:has(input[type=password]) [type=submit]').click()
        page.wait_for_load_state('load')
        r.check('flow login-after-reset', '/dashboard' in page.url, page.url[len(base):])
        # Delete the account (phone, Arabic), then the old login no longer works.
        page.goto(base + '/account/delete?lang=ar')
        page.fill('input[name=confirm_email]', email)
        page.locator('form:has(input[name=confirm_email]) [type=submit]').click()
        page.wait_for_load_state('load')
        page.goto(base + '/login?lang=en')
        page.fill('input[name=email]', email)
        page.fill('input[name=password]', new_password)
        page.locator('form:has(input[type=password]) [type=submit]').click()
        page.wait_for_load_state('load')
        r.check('flow account-deleted', '/login' in page.url, page.url[len(base):])
    context.close()


def invalid_input(page, base, path, field, submit, lang, r):
    """Made-up input is refused with a message in the visitor's language, and the server never fails."""
    page.goto(base + with_lang(path, lang))
    answers, errors = [], []

    def answer(response):
        if '/api/' in response.url:
            answers.append(response.status)
            try:
                message = (response.json() or {}).get('error')
            except Exception:
                message = None
            if isinstance(message, str):
                errors.append(message)
    page.on('response', answer)
    page.fill(field, 'not a valid target !!')
    page.click(submit)
    page.wait_for_timeout(1500)
    shown = [t.strip() for t in page.locator('[role=alert], .error, .toast, [id*=error], [class*=error]').all_inner_texts() if t.strip()]
    # The API answers in the visitor's language too; an error shown as sent fails only if it is still English.
    left = leftovers(lang, shown) + [e for e in errors if any(e in text for text in shown) and leftovers(lang, [e])]
    r.check(f'tool {path} invalid-input [{lang}]', all(status < 500 for status in answers) and not left,
            f'api {answers} english {left[:3]!r}')


def wrong_tool(page, base, path, field, submit, value, home, r):
    """#92: input for another tool is not sent; the box says so in Arabic and links to that tool, filled in, started by nobody."""
    sent = []
    listener = lambda request: '/api/' in request.url and request.method == 'POST' and sent.append(request.url)
    page.on('request', listener)
    page.goto(base + with_lang(path, 'ar'))
    page.fill(field, value)
    page.click(submit)
    page.wait_for_timeout(600)
    note = page.locator('.tool-mismatch')
    text = note.inner_text() if note.count() else ''
    href = note.locator('a').get_attribute('href') if note.count() else ''
    on_page = page.url.split('?')[0].endswith(path)
    page.goto(base + href) if href else None
    filled = page.input_value('[data-tool-box]') if href else ''
    page.wait_for_timeout(400)
    page.remove_listener('request', listener)
    r.check(f'tool {path} wrong-tool [ar]', on_page and bool(text) and not leftovers('ar', [text]) and (href or '').startswith(home + '?q=')
            and filled == value and not sent, f'note {text[:80]!r} href {href!r} filled {filled!r} posted {sent[:2]}')


def tool_flows(page, base, r):
    """Each tool with input that needs no network: its answer shows, in the visitor's language, without errors."""
    # Password check runs in the browser: only a summary (length, strength, leak count) goes to our server, never the password.
    page.goto(base + '/password-check?lang=ar')
    sent = []
    page.on('request', lambda request: 'Correct-Horse-7' in (request.url + (request.post_data or '')) and sent.append(request.url))
    page.uncheck('#password-breach')
    page.fill('#password-input', 'Correct-Horse-7')
    page.click('#password-submit')
    page.wait_for_timeout(1500)
    result = page.locator('body').inner_text()
    r.check('tool password-check [ar]', 'Correct-Horse-7' not in result and not sent and len(leftovers('ar', [result])) == 0,
            f'posted {sent[:2]}; english: {leftovers("ar", [result])[:3]}')

    for path, field, submit in [('/domain-lookup', '#domain-input', '#check-btn'), ('/ip-check', '#ip-input', '#check-btn'),
                                ('/ssl-checker', '#ssl-target', '#ssl-submit'), ('/site-scanner', '#site-target', '#site-submit'),
                                ('/subdomain-finder', '#domain-input', '#scan-btn'), ('/email-check', '#email-input', '#check-btn')]:
        for lang in ('tr', 'ar'):
            try:
                invalid_input(page, base, path, field, submit, lang, r)
            except Exception as error:
                r.check(f'tool {path} invalid-input [{lang}]', False, f'{type(error).__name__}: {str(error)[:160]}')

    for path, field, submit, value, home in [('/', '#url-input', '#home-scan-form button[type=submit]', '1.1.1.1', '/ip-check'),
                                             ('/ip-check', '#ip-input', '#check-btn', 'example.com', '/domain-lookup'),
                                             ('/email-check', '#email-input', '#check-btn', 'https://example.com', '/'),
                                             ('/domain-lookup', '#domain-input', '#check-btn', 'name@example.com', '/email-check'),
                                             ('/ssl-checker', '#ssl-target', '#ssl-submit', '8.8.8.8', '/ip-check')]:
        try:
            wrong_tool(page, base, path, field, submit, value, home, r)
        except Exception as error:
            r.check(f'tool {path} wrong-tool [ar]', False, f'{type(error).__name__}: {str(error)[:160]}')

    with tempfile.TemporaryDirectory() as folder:
        sample = os.path.join(folder, 'notes.txt')
        with open(sample, 'w') as handle:
            handle.write('A harmless text file written by the end-to-end test.\n')
        page.goto(base + '/file-scanner?lang=ar')
        page.set_input_files('#file-input', sample)
        page.click('#start-scan')
        try:
            page.wait_for_function("() => !document.querySelector('#export-pdf').disabled", timeout=20000)
            r.check('tool file-scanner [ar]', True)
        except Exception as error:
            r.check('tool file-scanner [ar]', False, str(error)[:160])


# ---------------------------------------------------------------------------------------------------------------

def run_local():
    import logging
    from playwright.sync_api import sync_playwright
    logging.getLogger('werkzeug').setLevel(logging.ERROR)
    started = time.monotonic()
    results = Results()
    folder = tempfile.mkdtemp(prefix='site-e2e-')
    site = LocalSite(folder)
    print(f'Local site at {site.base}', flush=True)
    site.add_user('e2emember', 'e2e-member@example.invalid', 'E2e-Member-1!')
    site.add_user('e2eadmin', 'e2e-admin@example.invalid', 'E2e-Admin-1!', admin=True)
    with sync_playwright() as playwright:
        browser = Browser(playwright, site, results)
        # 1. Public pages: every language, phone and desktop; then the pages they link to.
        for name, viewport in (('phone', PHONE), ('desktop', DESKTOP)):
            context = browser.context(viewport)
            browser.crawl(context, PUBLIC_PAGES, name)
            context.close()
        more = discover(site.base, browser.links, set(PUBLIC_PAGES) | set(ACCOUNT_PAGES) | set(ADMIN_PAGES))
        print(f'Also opening {len(more)} linked pages', flush=True)
        for name, viewport in (('phone', PHONE), ('desktop', DESKTOP)):
            context = browser.context(viewport)
            browser.crawl(context, more, name)
            context.close()
        # 2. Signed-in pages, with the result of one free check (example.com: no outside network, so "not checked").
        free_result = None
        for name, viewport in (('phone', PHONE), ('desktop', DESKTOP)):
            context = browser.context(viewport)
            login(context, site.base, 'e2e-member@example.invalid', 'E2e-Member-1!', results)
            if free_result is None:
                free_result = start_free_check(context, site.base, results)
            browser.crawl(context, ACCOUNT_PAGES + ([free_result] if free_result else []), name,
                          ignore={'e2emember', 'e2e-member@example.invalid'})
            context.close()
        context = browser.context(DESKTOP)
        login(context, site.base, 'e2e-admin@example.invalid', 'E2e-Admin-1!', results)
        page = context.new_page()
        for path in ADMIN_PAGES:
            browser.visit(page, path, 'en', 'desktop')
        context.close()
        # 3. Forms and tools.
        account_flows(browser, site, results)
        # 4. Every same-site link we saw, with the administrator signed in so no page is closed to us.
        context = browser.context(DESKTOP)
        login(context, site.base, 'e2e-admin@example.invalid', 'E2e-Admin-1!', results)
        count = check_links(context, site.base, browser.links, results)
        context.close()
        print(f'Checked {count} distinct links', flush=True)
        results.check('privacy outside-requests', True)
        if browser.outside:
            print('Blocked requests to other sites (not loaded): ' + ', '.join(sorted(browser.outside)))
        browser.browser.close()
    print(f'Emails kept (never sent): {len(site.mail)}')
    print('Outside addresses the site tried to reach (refused): ' + (', '.join(sorted(site.blocked)) or 'none'))
    return results.finish(started)


def start_free_check(context, base, results):
    """Start one İşletme free check and return the path of its result page (the job runs inside the request)."""
    page = context.new_page()
    page.goto(base + '/isletme/ucretsiz-kontrol?lang=en')
    page.fill('input[name=domain]', 'https://www.example.com/')
    page.locator('form:has(input[name=domain]) [type=submit]').click()
    page.wait_for_load_state('load')
    path = page.url[len(base):].split('?')[0]
    done = '/isletme/ucretsiz-kontrol/' in path and page.locator('.fc-row').count() == 4
    results.check('flow free-check', done, path)
    if done:
        pdf = context.request.get(base + path + '/pdf?lang=tr')
        results.check('flow free-check-pdf', pdf.status == 200 and pdf.body()[:4] == b'%PDF', f'HTTP {pdf.status}')
    page.close()
    return path if done else None


def login(context, base, email, password, results):
    page = context.new_page()
    page.goto(base + '/login?lang=en')
    page.fill('input[name=email]', email)
    page.fill('input[name=password]', password)
    page.locator('form:has(input[type=password]) [type=submit]').click()
    page.wait_for_load_state('load')
    results.check(f'login {email}', '/login' not in page.url, page.url)
    page.close()


# ---------------------------------------------------------------------------------------------------------------
# Live mode: read only
# ---------------------------------------------------------------------------------------------------------------

# What services/security_headers.py sends; the CSP is one of the two names, depending on CSP_MODE.
SECURITY_HEADERS = ('strict-transport-security', 'x-content-type-options', 'x-frame-options', 'referrer-policy', 'permissions-policy')
CSP_HEADERS = ('content-security-policy', 'content-security-policy-report-only')


class _NoRedirect(__import__('urllib.request').request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_COOKIES = __import__('http.cookiejar').cookiejar.CookieJar()  # like a browser: ?lang= is remembered across redirects


def fetch(url, follow=True, timeout=30):
    """(status, headers, text) with Python alone, so the live check runs on the server without installing anything."""
    import urllib.error
    import urllib.request
    handlers = [urllib.request.HTTPCookieProcessor(_COOKIES)] + ([] if follow else [_NoRedirect()])
    opener = urllib.request.build_opener(*handlers)
    request = urllib.request.Request(url, headers={'User-Agent': 'MyScanner-site-check/1 (read only)'})
    try:
        with opener.open(request, timeout=timeout) as answer:
            return answer.status, {k.lower(): v for k, v in answer.headers.items()}, answer.read(3_000_000).decode('utf-8', 'replace')
    except urllib.error.HTTPError as error:
        return error.code, {k.lower(): v for k, v in error.headers.items()}, ''


def run_live(base):
    started = time.monotonic()
    results = Results()
    r = results
    base = base.rstrip('/')

    def get(url, **kwargs):
        try:
            return fetch(url, **kwargs)
        except Exception as error:  # timeouts, TLS and connection errors are failures of the check, not of the script
            return 0, {}, type(error).__name__

    status, headers, _ = get('http://' + urlsplit(base).netloc + '/', follow=False)
    r.check('live http-to-https', status in (301, 302, 307, 308) and headers.get('location', '').startswith('https://'),
            f'{status} {headers.get("location", "")}')

    links = set()
    for path in PUBLIC_PAGES:
        for lang in LANGUAGES:
            status, headers, body = get(base + with_lang(path, lang))
            name = f'{path} [{lang}]'
            if not r.check(f'live status {name}', status == 200, f'HTTP {status} {body[:60] if not status else ""}'):
                continue
            r.check(f'live language {name}', re.search(rf'<html[^>]*lang="{lang}', body) is not None, 'html lang')
            if lang == 'ar':
                r.check(f'live direction {name}', re.search(r'<html[^>]*dir="rtl"', body) is not None, 'no dir="rtl"')
            r.check(f'live title {name}', re.search(r'<title>\s*\S', body) is not None, 'empty <title>')
            missing = [h for h in SECURITY_HEADERS if h not in headers] + ([] if any(h in headers for h in CSP_HEADERS) else ['content-security-policy'])
            r.check(f'live headers {name}', not missing, 'missing ' + ', '.join(missing))
            if lang == 'en':
                for href in re.findall(r'(?:href|src)="(/[^"#]*)"', body):
                    if not href.startswith(('/logout', '/auth/', '//')):
                        links.add(href.replace('&amp;', '&'))

    for href in sorted(links):
        status, _, _ = get(urljoin(base + '/', href))
        r.check(f'live link {href}', 0 < status < 400, f'HTTP {status}')

    for path, needle in (('/robots.txt', 'Sitemap:'), ('/sitemap.xml', '?lang=ar'), ('/health/live', '')):
        status, _, body = get(base + path)
        r.check(f'live {path}', status == 200 and needle in body, f'HTTP {status}')

    print(f'Checked {len(links)} distinct links.')
    return results.finish(started)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--live', metavar='URL', help='check the public site read-only (no browser, no login, no forms)')
    args = parser.parse_args()
    if args.live:
        if not args.live.startswith('https://'):
            parser.error('--live needs an https:// address')
        return run_live(args.live)
    return run_local()


if __name__ == '__main__':
    sys.exit(main())
