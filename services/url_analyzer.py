# services/url_deep_analyzer.py
# =================================================================
# URL DEEP ANALYZER - تحليل عميق وشامل للروابط
# يدمج: URLDeepAnalyzer + URLAnalyzer + url.vet
# =================================================================

import copy
import ipaddress
import re
import time
from services.url_scan_coverage import apply_url_coverage, apply_phishing_evidence, reputation_settled, urlvet_available, ANALYSIS_VERSION
import socket
import ssl
import dns.resolver
import requests
from services.url_tricks import PROGRAM_EXTENSIONS, looks_like_short_link, other_site
from services.safe_http import PublicHTTPSession, ResponseTooLarge, UnsafeTargetError, TargetResolutionError, normalize_url, validate_public_url, public_connection
import hashlib
import json
import os
import Levenshtein
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional
import logging

logger = logging.getLogger(__name__)

# A current Android Chrome on a common Samsung phone; the url.vet browser uses the same one.
MOBILE_USER_AGENT = ('Mozilla/5.0 (Linux; Android 14; SM-A546B) AppleWebKit/537.36 (KHTML, like Gecko) '
                     'Chrome/130.0.0.0 Mobile Safari/537.36')
# A second visit as a Windows computer shows links that send phones and computers to different places.
DESKTOP_USER_AGENT = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) '
                      'Chrome/130.0.0.0 Safari/537.36')
PAGE_REDIRECT_HOPS = 3
MAX_REDIRECTS = 10
META_REFRESH = re.compile(r'<meta[^>]+http-equiv=["\']?refresh["\']?[^>]*content=["\']\s*(\d+)\s*[;,]\s*url\s*=\s*["\']?([^"\'>\s]+)', re.I)
SCRIPT_REDIRECT = re.compile(r'(?:window\.|document\.|top\.|self\.)?location(?:\.href)?\s*=\s*["\'](https?://[^"\']+)["\']'
                             r'|location\.(?:replace|assign)\(\s*["\'](https?://[^"\']+)["\']', re.I)


PROGRAM_TYPES = {'application/vnd.android.package-archive', 'application/x-msdownload', 'application/x-msdos-program',
                 'application/x-ms-installer', 'application/x-msi', 'application/java-archive', 'application/x-apple-diskimage',
                 'application/hta', 'application/x-sh', 'application/x-executable'}
PAGE_TYPES = ('text/', 'application/xhtml', 'application/json', 'application/xml', 'application/javascript',
              'application/ld+json', 'image/', 'video/', 'audio/', 'font/')


def download_info(response, scan=True):
    """What a link downloads instead of showing a page, or None for an ordinary page."""
    kind = (response.headers.get('Content-Type') or '').split(';')[0].strip().lower()
    disposition = response.headers.get('Content-Disposition') or ''
    match = re.search(r'filename\*?=(?:UTF-8\'\')?["\']?([^"\';]+)', disposition, re.I)
    name = (match.group(1) if match else urlparse(response.url).path.rsplit('/', 1)[-1]).strip()[:100]
    extension = name.rsplit('.', 1)[-1].lower() if '.' in name else ''
    program = extension in PROGRAM_EXTENSIONS or kind in PROGRAM_TYPES
    if not program and 'attachment' not in disposition.lower() and (not kind or kind.startswith(PAGE_TYPES)):
        return None
    info = {'content_type': kind[:80], 'filename': name, 'extension': extension[:10], 'program': program}
    if scan:
        from services.clamav_client import scan_bytes
        content = response.content or b''
        info['size'] = len(content)
        info['sha256'] = hashlib.sha256(content).hexdigest()
        info['antivirus'] = scan_bytes(content)
    else:
        info['too_large'] = True
    return info


# Short-link services replace a link they took down with a page saying so.
SHORT_LINK_BLOCKED = re.compile(r'\b(?:url|link|tinyurl|bitly|short link)\b[^.]{0,40}\b(?:is |has been |was )?(?:blocked|blacklisted|disabled|suspended|banned|removed)\b'
                                r'|\b(?:blocked|blacklisted|disabled|banned)\b[^.]{0,30}\b(?:url|link)\b'
                                r'|\b(?:flagged|reported) (?:as|for) (?:spam|phishing|malware|abuse|harmful|unsafe)', re.I)


# A dynamic QR code or short link its owner switched off (QR Code Generator's "Uh-oh! Someone pulled the plug.").
SHORT_LINK_OFF = re.compile(r'someone pulled the plug'
                            r'|\b(?:qr code|dynamic qr|short link|link)\b[^.]{0,30}\b(?:is|has been|was) (?:deactivated|inactive|paused|expired|switched off)\b'
                            r'|\bqr code (?:is )?no longer (?:active|available)', re.I)


def short_link_off(url, visible):
    """True when a short-link or QR service says its owner switched this link off: it leads nowhere now."""
    host = (urlparse(url).hostname or '').lower() if isinstance(url, str) else ''
    short = host in URLDeepAnalyzer.SHORTENED_DOMAINS or host.removeprefix('www.') in URLDeepAnalyzer.SHORTENED_DOMAINS
    return bool(host) and (short or looks_like_short_link(url)) and SHORT_LINK_OFF.search(visible or '') is not None


def short_link_blocked(url, visible):
    """True when a short-link service shows its own "this link was blocked" page."""
    host = (urlparse(url).hostname or '').lower() if isinstance(url, str) else ''
    short = host in URLDeepAnalyzer.SHORTENED_DOMAINS or host.removeprefix('www.') in URLDeepAnalyzer.SHORTENED_DOMAINS
    return bool(host) and (short or looks_like_short_link(url)) and SHORT_LINK_BLOCKED.search(visible or '') is not None


def apply_rendered_text(page, url, text, start_url=None):
    """Add what a phone browser showed to a page that was empty without scripts (url-evidence-v12).

    A short-link service's "this URL has been blocked" page (qrco.de) and many scam kits are
    drawn by JavaScript, so the static read sees nothing."""
    if not isinstance(page, dict) or not isinstance(text, str):
        return page
    visible = ' '.join(text.split())[:8000]
    page['rendered_text_length'] = len(visible)
    if not visible:
        return page
    if len(visible) > (page.get('visible_text_length') or 0):
        page['visible_text_length'] = len(visible)  # what the visitor sees; the page isn't empty
    if not page.get('title'):
        page['title'] = text.strip().split('\n', 1)[0][:200]
    if not page.get('host_warning') and short_link_blocked(url, visible):
        page['host_warning'] = {'host': 'shortener', 'kind': 'blocked'}
    elif not page.get('host_warning') and short_link_off(url, visible):
        page['host_warning'] = {'host': 'shortener', 'kind': 'inactive'}
    from services.scam_content import gambling_site, scam_signals
    found = set(page.get('scam_signals') or []) | set(scam_signals(visible, []))
    if gambling_site(visible, url, *(u for u in (start_url,) if u and u != url)):
        found.add('gambling')  # hbhdyw.com/egame/185 redirects to its home page
    page['scam_signals'] = sorted(found)
    return page


def page_redirect(response):
    """(target, 'meta'|'script') when a short page sends the browser on, else None."""
    try:
        kind = (response.headers.get('Content-Type') or '').lower()
        if 'html' not in kind or len(response.content) > 200_000:
            return None
        html = decode_page(response)
    except Exception:
        return None
    match = META_REFRESH.search(html)
    if match and int(match.group(1)) <= 10:
        return urljoin(response.url, match.group(2)), 'meta'
    visible = re.sub(r'<script.*?</script>|<style.*?</style>|<[^>]+>', ' ', html, flags=re.S | re.I)
    if len(' '.join(visible.split())) < 500:
        match = SCRIPT_REDIRECT.search(html)
        if match:
            return match.group(1) or match.group(2), 'script'
    return None

def decode_page(response):
    """Page text. Without a charset header requests assumes ISO-8859-1, which turns
    UTF-8 pages (nearly all of them) into mojibake such as "ðŸŽ‰" for 🎉."""
    if 'charset=' in (response.headers.get('Content-Type') or '').lower():
        return response.text
    try:
        return response.content.decode('utf-8')
    except UnicodeDecodeError:
        return response.text


# Total network budget per analysis phase (seconds). A slow target can make
# checks unavailable, but cannot hold a scan worker indefinitely.
QUICK_BUDGET = 60
DEEP_BUDGET = 90
WHOIS_TIMEOUT = 10



def is_ip_host(host):
    """True for an IPv4 or IPv6 address used in place of a site name."""
    try:
        ipaddress.ip_address(host or '')
        return True
    except ValueError:
        return False


def host_dns_status(host, lifetime=4):
    """'not_found' only when DNS itself answers that the name doesn't exist (NXDOMAIN).

    A timeout or a failing DNS server stays 'unknown': we never call a real site
    missing because a lookup was slow.
    """
    if not host or is_ip_host(host):
        return 'unknown'
    resolver = dns.resolver.Resolver()
    resolver.lifetime = lifetime
    name = host.rstrip('.')
    for kind in ('A', 'AAAA'):
        try:
            resolver.resolve(name, kind)
            return 'found'
        except dns.resolver.NXDOMAIN:
            return 'not_found'
        except dns.resolver.NoAnswer:
            continue
        except Exception:
            return 'unknown'
    return 'found'  # the name exists but has no web address


def dns_partial(function):
    """Retain other evidence on DNS failure; policy rejections still abort."""
    from functools import wraps
    @wraps(function)
    def check(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except TargetResolutionError:
            return {'status': 'unavailable', 'error': 'Target DNS resolution failed; this check could not be completed.',
                    'reason': 'target_dns_unavailable'}
    return check


def embedded_urls(url):
    """Web addresses carried in a link's query (decoded once or twice), in order, without repeats."""
    from urllib.parse import parse_qsl, unquote
    try:
        query = urlparse(url).query
    except ValueError:
        return []
    found = []
    for _, value in parse_qsl(query, keep_blank_values=False)[:30]:
        for candidate in (value, unquote(value)):
            candidate = candidate.strip()
            if candidate.lower().startswith(('http://', 'https://')) and len(candidate) <= 2048 and candidate not in found:
                found.append(candidate)
                break
    return found[:5]

class URLDeepAnalyzer:
    """
    تحليل عميق وشامل للروابط
    يحتوي على:
    1. تحليل بنية الرابط
    2. كشف مؤشرات التصيد (Phishing)
    3. فحص SSL/TLS
    4. فحص DNS records
    5. فحص رؤوس الأمان
    6. تحليل محتوى الصفحة
    7. تحليل سلوك الرابط (redirects, shorteners)
    8. فحص WHOIS
    9. فحص OSINT (URLhaus)
    10. تخزين مؤقت للنتائج
    11. url.vet (مصدر خارجي متقدم)
    12. TIP (Threat Intelligence Platform)
    """

    # قائمة النطاقات المختصرة المعروفة
    SHORTENED_DOMAINS = {
        'bit.ly', 'tinyurl.com', 'short.link', 'goo.gl', 'ow.ly', 'is.gd',
        'buff.ly', 'adf.ly', 'shorte.st', 'bc.vc', 't.co', 'lnkd.in',
        'db.tt', 'qr.ae', 'cur.lv', 'bitly.com', 'tiny.cc', 'tr.im',
        'v.gd', 'da.gd', 'clck.ru', 'cutt.ly', 'rebrand.ly', 'shorturl.at',
        's.id', 'rb.gy', 't.ly', 'bit.do', 'tiny.one', 'cutt.us', 'surl.li', 'kutt.it', 'u.to', 'gg.gg',
        'x.gd', 'urlz.fr', 'shorturl.asia', 'bl.ink', 'short.gy', 'lnk.ink', 'qrco.de', 'tinu.be', 'is.gd',
        'bitly.cx', 'inlnk.co', 'tiny.pl', 'cli.re', 'shorturl.gg', 'u.nu', 'ow.ly', 'rebrand.ly'
    }

    # أنماط التصيد (Phishing Patterns)
    PHISHING_PATTERNS = [
        (r'login|signin|account|secure|verify|update|confirm', 'Suspicious keywords'),
        (r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', 'IP address instead of domain'),
        (r'@', 'Contains @ symbol (phishing characteristic)'),
        (r'-[a-z0-9]{5,}\.', 'Long random subdomain'),
        (r'\.(tk|ml|ga|cf|gq)$', 'Suspicious free TLD'),
        (r'bit\.ly|tinyurl|is\.gd|da\.gd', 'URL shortener'),
    ]

    # الكلمات المفتاحية المشبوهة لمحتوى الصفحة
    SUSPICIOUS_KEYWORDS = [
        'verify', 'confirm', 'update', 'account', 'login', 'signin',
        'password', 'credit', 'card', 'paypal', 'bank', 'secure',
        'authenticate', 'validate', 'unlock', 'suspended', 'limited',
        'verify your account', 'confirm your identity', 'security alert'
    ]

    def __init__(self, cache_dir='cache/url_cache', cache_ttl=86400):
        """
        تهيئة المحلل

        Args:
            cache_dir: مجلد التخزين المؤقت
            cache_ttl: مدة صلاحية الـ cache بالثواني (افتراضي 24 ساعة)
        """
        self.session = PublicHTTPSession()
        # Read pages as the Android phone links are usually sent to: scam kits show
        # desktop and bot-looking visitors a fake 404 instead of the scam (cloaking).
        self.session.headers.update({
            'User-Agent': MOBILE_USER_AGENT,
            'Accept-Language': 'tr-TR,tr;q=0.9,en;q=0.8',
        })
        self.session.max_redirects = MAX_REDIRECTS
        self.timeout = 15
        self.cache_dir = cache_dir
        self.cache_ttl = cache_ttl
        os.makedirs(cache_dir, exist_ok=True)

        # تحميل قاعدة بيانات التصيد المحلية
        self.PHISHING_DOMAINS = self._load_phishing_cache()

        # تهيئة url.vet client (lazy loading)
        self._urlvet_client = None
        # One url.vet analysis per URL per analyzer: quick and deep share it.
        self._urlvet_results = {}

        logger.info("✅ URLDeepAnalyzer initialized successfully")

    # ================================================================
    # 0. url.vet client (Lazy Loading)
    # ================================================================

    @property
    def urlvet_client(self):
        """الحصول على url.vet client (يتم تهيئته مرة واحدة)"""
        if self._urlvet_client is None:
            try:
                from services.urlvet_client import get_urlvet_client
                self._urlvet_client = get_urlvet_client()
                logger.info("✅ url.vet client loaded successfully")
            except Exception as e:
                logger.warning(f"⚠️ url.vet client not available: {e}")
                self._urlvet_client = False
        return self._urlvet_client if self._urlvet_client is not False else None

    # ================================================================
    # 1. دوال التخزين المؤقت (Cache)
    # ================================================================

    def _get_cache_key(self, url: str) -> str:
        """إنشاء مفتاح cache فريد للرابط"""
        # The analysis version is part of the key, so a day-old result read by older page
        # checks (before gambling or rendered-text signals) is never reused after an update.
        return hashlib.md5(f'{ANALYSIS_VERSION}|{url}'.encode()).hexdigest()

    def _get_cached_result(self, url: str) -> Optional[dict]:
        """استرجاع نتيجة من cache إذا كانت موجودة وصالحة"""
        cache_key = self._get_cache_key(url)
        cache_file = os.path.join(self.cache_dir, f"{cache_key}.json")

        if os.path.exists(cache_file):
            try:
                with open(cache_file, 'r', encoding='utf-8') as f:
                    cached = json.load(f)
                cached_time = datetime.fromisoformat(cached['cached_at'])
                if datetime.now() - cached_time < timedelta(seconds=self.cache_ttl):
                    logger.info(f"📦 Returning cached result for URL: {url}")
                    return cached['result']
            except Exception:
                pass
        return None

    def _save_cached_result(self, url: str, result: dict):
        """حفظ نتيجة في cache"""
        cache_key = self._get_cache_key(url)
        cache_file = os.path.join(self.cache_dir, f"{cache_key}.json")
        try:
            with open(cache_file, 'w', encoding='utf-8') as f:
                json.dump({
                    'url': url,
                    'cached_at': datetime.now().isoformat(),
                    'result': result
                }, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    def _load_phishing_cache(self) -> set:
        """تحميل قاعدة بيانات النطاقات الخبيثة المحلية"""
        cache_file = os.path.join(self.cache_dir, 'phishing_domains.json')
        if os.path.exists(cache_file):
            try:
                with open(cache_file, 'r', encoding='utf-8') as f:
                    return set(json.load(f))
            except Exception:
                pass
        return set()

    def _save_phishing_cache(self, domain: str):
        """حفظ نطاق خبيث في قاعدة البيانات المحلية"""
        cache_file = os.path.join(self.cache_dir, 'phishing_domains.json')
        self.PHISHING_DOMAINS.add(domain)
        with open(cache_file, 'w', encoding='utf-8') as f:
            json.dump(list(self.PHISHING_DOMAINS), f, ensure_ascii=False, indent=2)

    # ================================================================
    # 2. تحليل بنية الرابط (URL Structure)
    # ================================================================

    def analyze_url_structure(self, url: str) -> Dict[str, Any]:
        """تحليل بنية الرابط"""
        logger.debug(f"Analyzing URL structure for: {url}")
        parsed = urlparse(url)

        result = {
            "scheme": parsed.scheme,
            "domain": parsed.netloc,
            "path": parsed.path,
            "has_query": bool(parsed.query),
            "query_params": len(parsed.query.split('&')) if parsed.query else 0,
            "has_fragment": bool(parsed.fragment),
            "length": len(url),
            "is_https": parsed.scheme == 'https',
            "contains_ip": is_ip_host(parsed.hostname),
            "subdomain_count": parsed.netloc.count('.') - 1 if parsed.netloc else 0,
            "suspicious_chars": []
        }

        # كشف الأحرف المشبوهة
        if '%' in url:
            result["suspicious_chars"].append("URL encoded characters (%)")
        if '\\' in url:
            result["suspicious_chars"].append("Backslash character")
        if '//' in url.replace('://', ''):
            result["suspicious_chars"].append("Double slash")

        # حساب درجة الثقة
        trust_score = 100

        if not result["is_https"]:
            trust_score -= 30
        if result["contains_ip"]:
            trust_score -= 40
        if result["subdomain_count"] > 3:
            trust_score -= 15
        if result["length"] > 100:
            trust_score -= 10
        if result["query_params"] > 5:
            trust_score -= 10
        if result["suspicious_chars"]:
            trust_score -= len(result["suspicious_chars"]) * 10

        trust_score = max(0, min(100, trust_score))
        result["trust_score"] = trust_score

        if trust_score >= 80:
            result["trust_level"] = "High"
        elif trust_score >= 50:
            result["trust_level"] = "Medium"
        else:
            result["trust_level"] = "Low"

        return result

    # ================================================================
    # 3. كشف مؤشرات التصيد (Phishing Indicators)
    # ================================================================

    def check_phishing_indicators(self, url: str) -> Dict[str, Any]:
        """كشف مؤشرات التصيد"""
        logger.debug(f"Checking phishing indicators for: {url}")
        url_lower = url.lower()
        issues = []

        for pattern, description in self.PHISHING_PATTERNS:
            if re.search(pattern, url_lower, re.IGNORECASE):
                issues.append(description)

        # كشف نطاقات مشابهة لنطاقات مشهورة (Typosquatting)
        popular_domains = ['google', 'facebook', 'amazon', 'microsoft', 'apple',
                           'paypal', 'netflix', 'instagram', 'twitter', 'linkedin']
        domain = urlparse(url).netloc.lower()

        for popular in popular_domains:
            if popular in domain and not domain.startswith(popular):
                ratio = Levenshtein.ratio(popular, domain.split('.')[0])
                if ratio > 0.7 and ratio < 1.0:
                    issues.append(f"Possible typosquatting of {popular}.com")

        # كشف النطاقات المختصرة
        parsed = urlparse(url)
        if parsed.netloc in self.SHORTENED_DOMAINS:
            issues.append("URL shortener detected - destination unknown")

        return {
            "is_phishing_suspected": len(issues) > 0,
            "issues": issues[:5],
            "risk_score": min(100, len(issues) * 20)
        }

    # ================================================================
    # 4. فحص SSL/TLS
    # ================================================================

    @dns_partial
    def check_ssl_certificate(self, domain: str) -> Dict[str, Any]:
        """فحص شهادة SSL للموقع"""
        logger.debug(f"Checking SSL certificate for: {domain}")
        try:
            context = ssl.create_default_context()
            with public_connection(domain, timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    tls_version = ssock.version()

            if not cert:
                return {"valid": False, "error": "No certificate found"}

            not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
            not_before = datetime.strptime(cert['notBefore'], '%b %d %H:%M:%S %Y %Z')
            now = datetime.utcnow()
            days_remaining = (not_after - now).days

            issuer = dict(x[0] for x in cert['issuer'])

            if days_remaining > 180:
                grade = "A+"
            elif days_remaining > 90:
                grade = "A"
            elif days_remaining > 30:
                grade = "B"
            elif days_remaining > 0:
                grade = "C"
            else:
                grade = "F"

            return {
                "valid": days_remaining > 0,
                "days_remaining": days_remaining,
                "issuer": issuer.get('organizationName', issuer.get('commonName', 'N/A')),
                "tls_version": tls_version,
                "grade": grade,
                "valid_from": not_before.strftime('%Y-%m-%d'),
                "valid_until": not_after.strftime('%Y-%m-%d')
            }
        except UnsafeTargetError:
            raise
        except ssl.SSLCertVerificationError as e:
            # A certificate that fails verification is evidence, not a failed check.
            logger.info('Certificate verification failed for %s', domain)
            return {"valid": False, "verification_error": (e.verify_message or 'verification failed')[:200]}
        except Exception as e:
            logger.error(f"SSL check error: {str(e)}")
            return {"valid": False, "error": str(e)}

    # ================================================================
    # 5. فحص DNS Records
    # ================================================================

    def check_dns_records(self, domain: str) -> Dict[str, Any]:
        """فحص سجلات DNS للموقع"""
        result = {
            "a_records": [],
            "aaaa_records": [],
            "mx_records": [],
            "ns_records": [],
            "txt_records": [],
            "has_spf": False,
            "has_dmarc": False
        }

        try:
            answers = dns.resolver.resolve(domain, 'A')
            result["a_records"] = [str(r) for r in answers]
        except:
            pass

        try:
            answers = dns.resolver.resolve(domain, 'AAAA')
            result["aaaa_records"] = [str(r) for r in answers]
        except:
            pass

        try:
            answers = dns.resolver.resolve(domain, 'MX')
            result["mx_records"] = [{"preference": r.preference, "exchange": str(r.exchange).rstrip('.')} for r in answers]
        except:
            pass

        try:
            answers = dns.resolver.resolve(domain, 'NS')
            result["ns_records"] = [str(r).rstrip('.') for r in answers]
        except:
            pass

        try:
            answers = dns.resolver.resolve(domain, 'TXT')
            for r in answers:
                txt_str = str(r).strip('"')
                result["txt_records"].append(txt_str[:200])
                if 'v=spf1' in txt_str.lower():
                    result["has_spf"] = True
        except:
            pass

        try:
            dmarc_answers = dns.resolver.resolve(f"_dmarc.{domain}", 'TXT')
            for r in dmarc_answers:
                if 'v=DMARC1' in str(r):
                    result["has_dmarc"] = True
                    break
        except:
            pass

        return result

    # ================================================================
    # 6. فحص رؤوس الأمان (Security Headers)
    # ================================================================

    @dns_partial
    def check_security_headers(self, url: str) -> Dict[str, Any]:
        """فحص رؤوس الأمان"""
        try:
            try:
                response = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            except ResponseTooLarge as e:  # a big download still has headers
                if e.response is None:
                    raise
                response = e.response
            headers = response.headers

            security_headers = {
                "strict_transport_security": headers.get("Strict-Transport-Security", "Missing"),
                "content_security_policy": headers.get("Content-Security-Policy", "Missing"),
                "x_frame_options": headers.get("X-Frame-Options", "Missing"),
                "x_content_type_options": headers.get("X-Content-Type-Options", "Missing"),
                "x_xss_protection": headers.get("X-XSS-Protection", "Missing"),
                "referrer_policy": headers.get("Referrer-Policy", "Missing")
            }

            score = 0
            recommendations = []

            if security_headers["strict_transport_security"] != "Missing":
                score += 20
                if "max-age" in security_headers["strict_transport_security"]:
                    score += 5
            else:
                recommendations.append("Enable HSTS")

            if security_headers["content_security_policy"] != "Missing":
                score += 25
            else:
                recommendations.append("Implement CSP")

            if security_headers["x_frame_options"] != "Missing":
                score += 15
            else:
                recommendations.append("Set X-Frame-Options")

            if security_headers["x_content_type_options"] == "nosniff":
                score += 15
            else:
                recommendations.append("Set X-Content-Type-Options: nosniff")

            return {
                "headers": security_headers,
                "score": score,
                "grade": "A" if score >= 70 else "B" if score >= 50 else "C" if score >= 30 else "D",
                "recommendations": recommendations
            }
        except UnsafeTargetError:
            raise
        except Exception as e:
            logger.error(f"Security headers check error: {str(e)}")
            return {"error": str(e), "score": 0, "grade": "F"}

    # ================================================================
    # 7. فحص WHOIS
    # ================================================================

    def analyze_whois(self, domain: str) -> Dict[str, Any]:
        """تحليل معلومات WHOIS للنطاق"""
        result = {
            "domain": domain,
            "age_days": None,
            "creation_date": None,
            "expiration_date": None,
            "registrar": "N/A",
            "is_new": False,
            "is_expiring_soon": False,
            "whois_risk_score": 0,
            "red_flags": []
        }

        try:
            import whois
            from datetime import timezone
            w = whois.whois(domain, timeout=WHOIS_TIMEOUT)

            if w.creation_date:
                if isinstance(w.creation_date, list):
                    creation = w.creation_date[0]
                else:
                    creation = w.creation_date

                if creation.tzinfo is None:
                    creation = creation.replace(tzinfo=timezone.utc)

                result["creation_date"] = creation.strftime("%Y-%m-%d")
                now = datetime.now(timezone.utc)
                result["age_days"] = (now - creation).days

                if result["age_days"] < 30:
                    result["is_new"] = True
                    result["whois_risk_score"] += 30
                    result["red_flags"].append("Domain is very new (less than 30 days)")
                elif result["age_days"] < 90:
                    result["whois_risk_score"] += 15
                    result["red_flags"].append("Domain is relatively new (less than 90 days)")

            if w.expiration_date:
                if isinstance(w.expiration_date, list):
                    exp = w.expiration_date[0]
                else:
                    exp = w.expiration_date

                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=timezone.utc)

                result["expiration_date"] = exp.strftime("%Y-%m-%d")
                days_to_expire = (exp - datetime.now(timezone.utc)).days
                if days_to_expire < 30 and days_to_expire > 0:
                    result["is_expiring_soon"] = True
                    result["red_flags"].append("Domain expiring soon (less than 30 days)")

            result["registrar"] = str(w.registrar) if w.registrar else "N/A"

            if w.name and 'Private' in str(w.name):
                result["red_flags"].append("Private registration - may hide identity")
        except Exception as e:
            logger.error('WHOIS error: %s', (str(e).strip().splitlines() or [type(e).__name__])[0][:200])
            result["error"] = str(e)

        return result

    # ================================================================
    # 8. فحص OSINT (URLhaus)
    # ================================================================

    URLHAUS_ATTEMPTS = 2
    URLHAUS_RETRY_PAUSE = 1.0

    def _urlhaus_post(self, url, key):
        """The API's answer, asked again once after a dropped connection, a timeout or a busy server
        (429 or 5xx); None when no answer came. A rejected key is never retried."""
        for attempt in range(self.URLHAUS_ATTEMPTS):
            if attempt:
                time.sleep(self.URLHAUS_RETRY_PAUSE)
            try:
                resp = self.session.post('https://urlhaus-api.abuse.ch/v1/url/', data={'url': url},
                                         headers={'Auth-Key': key}, allow_redirects=False, timeout=10)
            except UnsafeTargetError:
                raise
            except Exception:
                continue
            if resp.status_code == 429 or resp.status_code >= 500:
                if attempt + 1 < self.URLHAUS_ATTEMPTS:
                    continue
            if resp.status_code == 200:
                try:
                    resp.json()
                except ValueError:
                    continue  # a cut-off answer
            return resp
        return None

    def check_urlhaus(self, url: str) -> Dict[str, Any]:
        """فحص الرابط ضد URLhaus API"""
        result = {
            "is_malicious": False,
            "coverage_status": "unavailable",
            "coverage_reason": "not_configured",
            "urlhaus_id": None,
            "first_seen": None,
            "last_seen": None,
            "threat": None,
            "tags": [],
            "reporter": None,
            "details": ""
        }

        from services.source_switches import source_enabled
        if not source_enabled('urlhaus'):
            result['coverage_reason'] = 'disabled_by_operator'
            return result
        # Our own copy of URLhaus's list first (services/urlhaus_feed.py): a listed link needs no lookup at all.
        from services import urlhaus_feed
        try:
            local = urlhaus_feed.check(url)
        except Exception:
            local = {'status': 'unavailable'}
        if local['status'] == 'matched':
            result.update(is_malicious=True, coverage_status='matched', coverage_reason=None, threat='malware_download',
                          details='Malicious URL detected - Type: malware_download')
            logger.warning('Malicious URL found in the local URLhaus list')
            self._save_phishing_cache(urlparse(url).netloc)
            return result
        checked = self._urlhaus_lookup(url, result)
        if checked['coverage_status'] == 'unavailable' and local['status'] == 'not_found':
            # The live lookup did not answer, but a fresh copy of the list did: the source still covered this link.
            checked.update(coverage_status='not_found', coverage_reason=None,
                           details='URL not found in URLhaus database (our copy of the list; the live lookup did not answer)')
        return checked

    def _urlhaus_lookup(self, url, result):
        """URLhaus's own lookup, which also knows links older than our copy of the list."""
        key = os.environ.get('URLHAUS_AUTH_KEY', '').strip()
        key_file = os.environ.get('URLHAUS_AUTH_KEY_FILE', '')
        if key_file:
            try:
                with open(key_file, encoding='utf-8') as secret:
                    key = secret.read(4096).strip()
            except (OSError, UnicodeError):
                result['coverage_reason'] = 'configuration_error'
                return result
        if not key or len(key)>4095 or any(char.isspace() for char in key):
            return result
        result['coverage_reason'] = 'provider_unavailable'
        try:
            resp = self._urlhaus_post(url, key)
            if resp is None:
                logger.warning('URLhaus lookup unavailable')
                result['coverage_reason'] = 'connection_or_response_error'
                result['details'] = 'URLhaus lookup unavailable'
            elif resp.status_code == 200:
                data = resp.json()
                if data.get('query_status') == 'ok':
                    result['coverage_status'] = 'matched'
                    result['coverage_reason'] = None
                    result["is_malicious"] = True
                    result["urlhaus_id"] = data.get('id')
                    result["first_seen"] = data.get('firstseen')
                    result["last_seen"] = data.get('lastseen')
                    result["threat"] = data.get('threat')
                    result["tags"] = data.get('tags') if isinstance(data.get('tags'), list) else []  # the API sends null
                    result["reporter"] = data.get('reporter')
                    result["details"] = f"Malicious URL detected - Type: {result['threat']}"

                    logger.warning(f"🚨 Malicious URL detected in URLhaus: {url} - {result['threat']}")

                    # حفظ في القائمة المحلية
                    domain = urlparse(url).netloc
                    self._save_phishing_cache(domain)
                elif data.get('query_status') == 'no_results':
                    result['coverage_status'] = 'not_found'
                    result['coverage_reason'] = None
                    result["details"] = "URL not found in URLhaus database"
                else:
                    result["details"] = f"Query status: {data.get('query_status')}"
            else:
                result['coverage_reason'] = 'authentication_rejected' if resp.status_code in (401,403) else 'rate_limited' if resp.status_code==429 else 'http_error'
                result['details'] = 'URLhaus lookup unavailable'
        except UnsafeTargetError:
            raise
        except Exception:
            logger.warning('URLhaus lookup unavailable')
            result['coverage_reason'] = 'connection_or_response_error'
            result['details'] = 'URLhaus lookup unavailable'

        return result

    @dns_partial
    def check_osint_sources(self, url: str) -> Dict[str, Any]:
        """فحص الرابط ضد مصادر OSINT"""
        result = {
            "urlhaus": False,
            "urlhaus_details": {},
            "osint_risk_score": 0,
            "details": []
        }

        domain = urlparse(url).netloc

        # فحص URLhaus
        urlhaus_result = self.check_urlhaus(url)
        result["urlhaus_status"] = urlhaus_result.get("coverage_status", "unavailable")
        result["urlhaus_reason"] = urlhaus_result.get("coverage_reason")
        if urlhaus_result["is_malicious"]:
            result["urlhaus"] = True
            result["urlhaus_details"] = {
                "id": urlhaus_result.get("urlhaus_id"),
                "threat": urlhaus_result.get("threat"),
                "tags": (urlhaus_result.get("tags") or [])[:3],
                "first_seen": urlhaus_result.get("first_seen")
            }
            result["osint_risk_score"] += 60
            result["details"].append(f"Found in URLhaus - {urlhaus_result.get('threat', 'Malicious')}")

        # Google Web Risk (optional): sends only the URL string to Google.
        from services.web_risk import check_web_risk
        result["web_risk"] = check_web_risk(url, self.session)

        # USOM (TR-CERT): Türkiye's official list of harmful addresses, read from our daily copy (services/usom.py).
        try:
            from services.usom import check as usom_check
            result["usom"] = usom_check(url)
        except Exception:
            result["usom"] = {"status": "unavailable"}

        # فحص القائمة المحلية
        if domain in self.PHISHING_DOMAINS:
            result["osint_risk_score"] += 30
            result["details"].append("Domain found in local phishing database")

        return result

    # ================================================================
    # 9. تحليل محتوى الصفحة
    # ================================================================

    @dns_partial
    def analyze_page_content(self, url: str, html: str = None) -> Dict[str, Any]:
        """تحليل محتوى الصفحة"""
        status = None
        page_antivirus = None
        page_url = url
        if html is None:
            try:
                response = self.session.get(url, timeout=self.timeout)
                if isinstance(getattr(response, 'url', None), str) and response.url.startswith(('http://', 'https://')):
                    page_url = response.url  # where redirects ended: its icon is the one a visitor sees
                download = download_info(response)
                if download:
                    return {"title": "", "content_risk_score": 0, "status_code": response.status_code,
                            "visible_text_length": None, "scam_signals": [], "forms": [], "download": download}
                html = decode_page(response)
                status = response.status_code
                from services.clamav_client import scan_bytes
                page_antivirus = scan_bytes(response.content or b'')
            except UnsafeTargetError:
                raise
            except ResponseTooLarge as e:
                download = download_info(e.response, scan=False) if e.response is not None else None
                if download:
                    return {"title": "", "content_risk_score": 0, "status_code": e.response.status_code,
                            "visible_text_length": None, "scam_signals": [], "forms": [], "download": download}
                return {"error": "Could not fetch page content: the page is too large"}
            except Exception as e:
                logger.error(f"Page content fetch error: {str(e)}")
                return {"error": f"Could not fetch page content: {str(e)}"}

        soup = BeautifulSoup(html, 'html.parser')

        result = {
            "title": "",
            "meta_description": "",
            "meta_keywords": "",
            "text_content": "",
            "forms": [],
            "external_links": [],
            "internal_links": [],
            "scripts": [],
            "suspicious_keywords_found": [],
            "has_login_form": False,
            "has_password_field": False,
            "content_risk_score": 0,
            "status_code": status,
            "visible_text_length": 0,
            "scam_signals": [],
        }
        if page_antivirus is not None:
            result["antivirus"] = page_antivirus

        if soup.title:
            result["title"] = soup.title.get_text()[:200]

        meta_desc = soup.find('meta', attrs={'name': 'description'})
        if meta_desc and meta_desc.get('content'):
            result["meta_description"] = meta_desc['content'][:300]

        meta_keywords = soup.find('meta', attrs={'name': 'keywords'})
        if meta_keywords and meta_keywords.get('content'):
            result["meta_keywords"] = meta_keywords['content'][:200]

        text_content = soup.get_text()
        # Visible words only: a cloaked "404" page can still carry large scripts.
        bare = BeautifulSoup(html, 'html.parser')
        for hidden in bare(['script', 'style', 'noscript', 'template']):
            hidden.decompose()
        visible = ' '.join(bare.get_text(' ').split())
        result["visible_text_length"] = len(visible)
        result["text_content"] = text_content[:2000]

        text_lower = text_content.lower()
        for keyword in self.SUSPICIOUS_KEYWORDS:
            if keyword in text_lower:
                result["suspicious_keywords_found"].append(keyword)

        for form in soup.find_all('form'):
            form_data = {
                "action": form.get('action', ''),
                "method": form.get('method', 'get'),
                "inputs": []
            }

            for input_tag in form.find_all('input'):
                input_type = input_tag.get('type', 'text')
                input_name = input_tag.get('name', '')
                form_data["inputs"].append({"type": input_type, "name": input_name})

                if input_type == 'password':
                    result["has_password_field"] = True
                if input_type == 'password' or 'login' in input_name.lower():
                    result["has_login_form"] = True

            if form_data["inputs"]:
                result["forms"].append(form_data)

        domain = urlparse(url).netloc
        for link in soup.find_all('a', href=True):
            href = urljoin(url, link['href'])
            parsed = urlparse(href)
            if parsed.netloc == domain or not parsed.netloc:
                if len(result["internal_links"]) < 50:
                    result["internal_links"].append(href[:100])
            elif parsed.netloc:
                if len(result["external_links"]) < 30:
                    result["external_links"].append(href[:100])

        for script in soup.find_all('script', src=True):
            if len(result["scripts"]) < 20:
                result["scripts"].append(script['src'])

        # Fingerprints of the page, for the malicious page memory (services/page_memory.py, shadow mode).
        try:
            from services.page_memory import page_print
            prints = page_print(soup, visible)
            if prints:
                result["page_print"] = prints
        except Exception as e:
            logger.warning(f"Page fingerprint failed: {type(e).__name__}")

        # The page's icon, to recognise a copied bank or cargo page by its look (url-evidence-v20).
        try:
            from services import brand_icons
            icon = brand_icons.page_icon(self.session, html, page_url)
            if icon:
                result["icon"] = {'sha256': icon['sha256'], 'dhash': icon['dhash'], 'host': icon.get('host', ''),
                                  'page_host': (urlparse(page_url).hostname or '').lower()}
                brand = brand_icons.match(icon)
                if brand:
                    result["icon"]["brand"] = brand
        except UnsafeTargetError:
            pass  # an icon on a private address is simply not read
        except Exception as e:
            logger.warning(f"Page icon check failed: {type(e).__name__}")

        # A host's own block page (Cloudflare "Suspected Phishing / Malware", url-evidence-v12).
        lowered = html.lower() if isinstance(html, str) else ''
        if 'cloudflare' in lowered:
            match = re.search(r'suspected (phishing|malware)', result["title"] + ' ' + lowered[:20000], re.I)
            if match and ('reported for' in lowered or 'ignore & proceed' in lowered or 'ignore &amp; proceed' in lowered):
                result["host_warning"] = {'host': 'cloudflare', 'kind': match.group(1).lower()}

        # A short-link service's own block page ("URL is Blocked or Blacklisted" on TinyURL).
        if short_link_blocked(url, visible):
            result["host_warning"] = {'host': 'shortener', 'kind': 'blocked'}
        elif short_link_off(url, visible):
            result["host_warning"] = {'host': 'shortener', 'kind': 'inactive'}

        from services.scam_content import scam_signals
        fields = [(i.get('type', 'text'), i.get('name', ''), i.get('placeholder', '')) for i in soup.find_all('input')]
        result["scam_signals"] = scam_signals(' '.join(filter(None, [result["title"], result["meta_description"], visible])), fields)
        from services.scam_content import gambling_site
        if gambling_site(' '.join(filter(None, [result["title"], visible])), url):
            result["scam_signals"].append('gambling')

        # حساب درجة الخطورة للمحتوى
        risk_score = 0
        if result["has_login_form"]:
            risk_score += 20
        if result["has_password_field"]:
            risk_score += 25
        if len(result["suspicious_keywords_found"]) > 0:
            risk_score += min(30, len(result["suspicious_keywords_found"]) * 5)
        if len(result["external_links"]) > 10:
            risk_score += 10

        result["content_risk_score"] = min(100, risk_score)

        return result

    # ================================================================
    # 10. تحليل سلوك الرابط (Behavior)
    # ================================================================

    @dns_partial
    def analyze_behavior(self, url: str) -> Dict[str, Any]:
        """Where the link really leads: HTTP redirects, page redirects (meta refresh or a
        script that sets location), and whether a computer is sent somewhere else (url-evidence-v12)."""
        result = {
            "original_url": url,
            "final_url": url,
            "redirect_count": 0,
            "redirect_chain": [],
            "is_shortened": False,
            "status_code": None,
            "behavior_risk_score": 0,
            "error": None
        }

        parsed = urlparse(url)
        if parsed.netloc in self.SHORTENED_DOMAINS or looks_like_short_link(url):
            result["is_shortened"] = True
            result["behavior_risk_score"] += 15

        try:
            response = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            for r in response.history:
                result["redirect_chain"].append({"url": r.url[:2048], "status_code": r.status_code})
            # Page redirects that a browser follows but an HTTP client does not.
            for _ in range(PAGE_REDIRECT_HOPS):
                target = None if getattr(response, 'unfollowed_redirect', None) else page_redirect(response)
                if not target:
                    break
                result["redirect_chain"].append({"url": response.url[:2048], "status_code": response.status_code, "kind": target[1]})
                response = self.session.get(target[0], timeout=self.timeout, allow_redirects=True)
                for r in response.history:
                    result["redirect_chain"].append({"url": r.url[:2048], "status_code": r.status_code})
            result["status_code"] = response.status_code
            result["final_url"] = response.url
            unfollowed = getattr(response, 'unfollowed_redirect', None)
            if unfollowed:
                # Another port or an app link: never visited, but its reputation is still checked.
                result["redirect_chain"].append({"url": response.url[:2048], "status_code": response.status_code})
                result["final_url"], result["unvisited_destination"] = unfollowed, True
            result["redirect_count"] = len(result["redirect_chain"])
            if result["redirect_count"] > 3:
                result["behavior_risk_score"] += 20
            elif result["redirect_count"] > 1:
                result["behavior_risk_score"] += 10

            final_domain = urlparse(result["final_url"]).netloc
            if final_domain in self.PHISHING_DOMAINS:
                result["behavior_risk_score"] += 40
        except UnsafeTargetError:
            raise
        except ResponseTooLarge as e:  # a big download: it still tells us where the link ends
            if e.response is not None:
                result["final_url"], result["status_code"] = e.response.url, e.response.status_code
                result["redirect_count"] = len(result["redirect_chain"])
        except requests.exceptions.TooManyRedirects:
            result["too_many_redirects"] = True
            result["error"] = "Too many redirects"
        except Exception as e:
            logger.error(f"Behavior analysis error: {str(e)}")
            result["error"] = str(e)
        if result["error"] is None:
            result["desktop_final_url"] = self.desktop_destination(url)
        return result

    def desktop_destination(self, url):
        """Where the same link sends a desktop browser, or None when that visit failed."""
        try:
            response = self.session.get(url, timeout=self.timeout, allow_redirects=True, stream=True,
                                        headers={'User-Agent': DESKTOP_USER_AGENT, 'Accept-Language': 'en-US,en;q=0.9'})
            try:
                return getattr(response, 'unfollowed_redirect', None) or response.url
            finally:
                response.close()
        except ResponseTooLarge as e:
            return e.response.url if e.response is not None else None
        except Exception:
            return None

    def destination_evidence(self, url, visited=True):
        """Reputation, age and certificate of the site a redirect really ends on.

        A destination we don't visit (another port) gets reputation and age only."""
        host = urlparse(url).hostname
        evidence = {"url": url, "structure": self.analyze_url_structure(url), "phishing": self.check_phishing_indicators(url)}
        checks = [("whois", lambda: self.analyze_whois(host)), ("osint", lambda: self.check_osint_sources(url))]
        if visited:
            checks += [("ssl", lambda: self.check_ssl_certificate(host) if url.startswith('https://') else {"valid": False, "error": "Not using HTTPS"}),
                       ("urlvet", lambda: self.analyze_with_urlvet(url))]
        for key, check in checks:
            try:
                evidence[key] = check()
            except UnsafeTargetError:
                raise
            except Exception:
                evidence[key] = {"error": "unavailable"}
        return evidence

    # ================================================================
    # 11. url.vet - مصدر خارجي متقدم
    # ================================================================

    def analyze_with_urlvet(self, url: str) -> Dict[str, Any]:
        """
        تحليل الرابط عبر url.vet

        يوفر:
        - Trust Score (0-100)
        - Red Flags / Green Flags
        - 33 إشارة تقنية
        - كشف Phishing (PhishTank)
        - كشف Typosquatting
        - كشف URL Shorteners
        - فحص SSL/TLS
        - فحص WHOIS
        - لقطة شاشة للموقع
        """
        if self.urlvet_client is None:
            return {
                'source': 'url.vet',
                'verdict': 'error',
                'error': 'url.vet client not available',
                'trust_score': 0,
                'red_flags': [],
                'green_flags': [],
                'neutral_reasons': []
            }

        if url in self._urlvet_results:
            return copy.deepcopy(self._urlvet_results[url])
        try:
            result = self.urlvet_client.analyze_url(url)
            if isinstance(result, dict) and not result.get('error'):
                self._urlvet_results[url] = copy.deepcopy(result)
            return result
        except Exception as e:
            logger.error(f"url.vet integration error: {e}")
            return {
                'source': 'url.vet',
                'verdict': 'error',
                'error': str(e),
                'trust_score': 0,
                'red_flags': [],
                'green_flags': [],
                'neutral_reasons': []
            }

    # ================================================================
    # 12. التحليل الشامل (سريع)
    # ================================================================

    def reputation_only_analysis(self, url: str, budget=QUICK_BUDGET):
        """Evidence for an address the scanner never visits (another port, or a domain lookup): URL heuristics and
        the threat lists.

        Returns (local, deep) in the shape of the two full analyses.
        """
        self.session.set_deadline(time.monotonic() + budget)
        parsed = urlparse(url)
        note = {'reputation_only': True, 'not_visited_reason': 'non_standard_port'}
        local = {'url': url, 'domain': parsed.hostname, 'structure': self.analyze_url_structure(url),
                 'phishing': self.check_phishing_indicators(url), 'is_shortened': False, **note}
        deep = {'url': url, 'osint': self.check_osint_sources(url), **note}
        return local, deep

    def comprehensive_analysis(self, url: str) -> Dict[str, Any]:
        """
        التحليل الشامل للرابط (بدون تخزين مؤقت - سريع)
        يشمل: التحليل المحلي + url.vet
        """
        logger.info(f"🔍 Starting quick URL analysis for: {url}")
        self.session.set_deadline(time.monotonic() + QUICK_BUDGET)

        unresolved = False
        try:
            url = validate_public_url(url).url
        except TargetResolutionError:
            # Syntax only here; every target connection still validates and pins public IPs.
            url = normalize_url(url)
            unresolved = True

        parsed = urlparse(url)
        domain = parsed.hostname

        results = {
            "url": url,
            "domain": domain,
            "structure": self.analyze_url_structure(url),
            "phishing": self.check_phishing_indicators(url),
            "ssl": self.check_ssl_certificate(domain) if parsed.scheme == 'https' else {"valid": False, "error": "Not using HTTPS"},
            "dns": self.check_dns_records(domain),
            "security_headers": self.check_security_headers(url),
            "is_shortened": parsed.netloc in self.SHORTENED_DOMAINS or looks_like_short_link(url)
        }
        if unresolved:
            results["host_dns"] = {"status": host_dns_status(domain)}

        # حساب درجة الأمان الكلية
        security_score = 100

        if not results["structure"]["is_https"]:
            security_score -= 30
        if results["structure"]["contains_ip"]:
            security_score -= 25
        if results["phishing"]["is_phishing_suspected"]:
            security_score -= min(40, results["phishing"]["risk_score"])
        # Plain HTTP is already deducted above; only a failed HTTPS check counts here.
        if parsed.scheme == 'https' and results["ssl"].get("valid") is False:
            security_score -= 30
        if results["security_headers"].get("score", 0) < 50:
            security_score -= 15
        if results["is_shortened"]:
            security_score -= 10

        security_score = max(0, min(100, security_score))

        # Local heuristics never confirm a threat (policy url-evidence-v5).
        if security_score >= 80:
            verdict = "safe"
            verdict_icon = "✅"
        elif security_score >= 50:
            verdict = "suspicious"
            verdict_icon = "⚠️"
        else:
            verdict = "high_risk"
            verdict_icon = "🔴"

        results["security_score"] = security_score
        results["verdict"] = verdict
        results["verdict_icon"] = verdict_icon

        # جمع التوصيات
        recommendations = []

        if not results["structure"]["is_https"]:
            recommendations.append("🔒 Website does not use HTTPS - data transmitted insecurely")

        if results["phishing"]["is_phishing_suspected"]:
            for issue in results["phishing"]["issues"][:3]:
                recommendations.append(f"⚠️ {issue}")

        if results["security_headers"].get("recommendations"):
            for rec in results["security_headers"]["recommendations"][:3]:
                recommendations.append(f"🛡️ {rec}")

        if results["is_shortened"]:
            recommendations.append("🔗 URL shortener used - destination unknown until clicked")

        results["recommendations"] = recommendations

        # ⚡ إضافة url.vet
        urlvet_result = self.analyze_with_urlvet(url)
        apply_phishing_evidence(urlvet_result)
        results["urlvet"] = urlvet_result

        # دمج url.vet: only a verified phishing entry confirms a threat.
        if urlvet_result.get('phishing_status') == 'verified':
            results["security_score"] = max(0, security_score - 50)
            results["verdict"] = "malicious"
            results["verdict_icon"] = "🔴"
        elif urlvet_result.get('verdict') in ('malicious', 'suspicious'):
            results["security_score"] = max(0, security_score - 25)
            if results["verdict"] != "malicious":
                results["verdict"] = "suspicious"
                results["verdict_icon"] = "⚠️"

        # إضافة Red Flags من url.vet
        if urlvet_result.get('red_flags'):
            for flag in urlvet_result['red_flags'][:5]:
                results["recommendations"].append(f"🚩 {flag}")

        logger.info(f"✅ Quick analysis completed for {url} | Score: {results['security_score']} | Verdict: {results['verdict']}")
        return apply_url_coverage(results)

    # ================================================================
    # 13. التحليل العميق الكامل
    # ================================================================

    def comprehensive_deep_analysis(self, url: str, fetch_content: bool = True) -> Dict[str, Any]:
        """
        التحليل العميق الشامل للرابط (مع تخزين مؤقت وتحليل محتوى)
        يشمل: التحليل المحلي + url.vet
        """
        logger.info(f"🚀 Starting deep URL analysis for: {url}")
        self.session.set_deadline(time.monotonic() + DEEP_BUDGET)

        unresolved = False
        try:
            url = validate_public_url(url).url
        except TargetResolutionError:
            # Syntax only here; every target connection still validates and pins public IPs.
            url = normalize_url(url)
            unresolved = True

        # التحقق من cache
        cached_result = self._get_cached_result(url)
        if cached_result and urlvet_available(cached_result.get("urlvet")) and reputation_settled(cached_result):
            cached_result['from_cache'] = True
            return apply_url_coverage(cached_result)

        result = {
            "url": url,
            "domain": urlparse(url).hostname,
            "timestamp": datetime.now().isoformat(),
            "from_cache": False,
            "page_content": {},
            "behavior": {},
            "whois": {},
            "osint": {},
            "structure": {},
            "phishing": {},
            "ssl": {},
            "dns": {},
            "security_headers": {},
            "urlvet": {},
            "overall_risk_score": 0,
            "verdict": "unknown",
            "verdict_icon": "❓",
            "summary": {},
            "recommendations": []
        }

        if unresolved:
            result["host_dns"] = {"status": host_dns_status(result["domain"])}

        # 1. تحليل السلوك
        result["behavior"] = self.analyze_behavior(url)

        # 2. تحليل المحتوى (إذا طلب)
        if fetch_content and result["behavior"].get("final_url") and not result["behavior"].get("unvisited_destination"):
            result["page_content"] = self.analyze_page_content(result["behavior"]["final_url"])
        else:
            result["page_content"] = {"content_risk_score": 0}

        # 2a. Every address the link passes through on the way, against URLhaus (v12):
        # a listed address in the middle of a chain is as bad as at either end.
        hops = [h.get("url") for h in result["behavior"].get("redirect_chain") or [] if isinstance(h, dict)]
        hops = [h for h in dict.fromkeys(hops) if isinstance(h, str) and h not in (url, result["behavior"].get("final_url"))][:5]
        # An address carried inside the link (?url=…, ?redirect=…) is where an open redirect sends people,
        # even when the redirect isn't followed during the scan (the site is down, slow or refuses bots).
        carried = [c for c in embedded_urls(url) if c not in hops and c != result["behavior"].get("final_url")][:3]
        result["chain_reputation"] = []
        for hop in hops + carried:
            listed = self.check_urlhaus(hop)
            row = {"url": hop, "status": listed.get("coverage_status"), "matched": listed.get("is_malicious") is True}
            if hop in carried:
                row["carried"] = True
            result["chain_reputation"].append(row)

        # 2b. A redirect to another site: check that site too (url-evidence-v12).
        final = result["behavior"].get("final_url")
        if isinstance(final, str) and final.startswith(('http://', 'https://')) and (
                other_site(url, final) or result["behavior"].get("unvisited_destination")):
            result["destination"] = self.destination_evidence(final, visited=not result["behavior"].get("unvisited_destination"))

        # 3. تحليل WHOIS
        result["whois"] = self.analyze_whois(result["domain"])

        # 4. فحص OSINT
        result["osint"] = self.check_osint_sources(url)

        # 5. تحليل بنية الرابط
        result["structure"] = self.analyze_url_structure(url)

        # 6. كشف مؤشرات التصيد
        result["phishing"] = self.check_phishing_indicators(url)

        # 7. فحص SSL
        parsed = urlparse(url)
        if parsed.scheme == 'https':
            result["ssl"] = self.check_ssl_certificate(result["domain"])
        else:
            result["ssl"] = {"valid": False, "error": "Not using HTTPS"}

        # 8. فحص DNS
        result["dns"] = self.check_dns_records(result["domain"])

        # 9. فحص رؤوس الأمان
        try:
            result["security_headers"] = self.check_security_headers(url)
        except UnsafeTargetError:
            raise
        except:
            result["security_headers"] = {"error": "Could not fetch headers"}

        # 10. فحص url.vet
        result["urlvet"] = self.analyze_with_urlvet(url)

        # حساب درجة الخطورة الإجمالية
        risk_score = 0
        risk_score += result["behavior"].get("behavior_risk_score", 0)
        risk_score += result["page_content"].get("content_risk_score", 0) * 0.3
        risk_score += result["whois"].get("whois_risk_score", 0)
        risk_score += result["osint"].get("osint_risk_score", 0)
        risk_score += result["phishing"].get("risk_score", 0) * 0.5

        # إضافة نقاط إضافية لضعف الأمان
        if not result["structure"].get("is_https", False):
            risk_score += 15
        if result["structure"].get("contains_ip", False):
            risk_score += 10
        if result["security_headers"].get("score", 0) < 30:
            risk_score += 10

        # دمج url.vet في درجة الخطورة
        urlvet_trust = float(result["urlvet"]["trust_score"]) if urlvet_available(result["urlvet"]) else 100
        if urlvet_trust < 50:
            risk_score += (100 - urlvet_trust) * 0.5
        elif urlvet_trust < 80:
            risk_score += (100 - urlvet_trust) * 0.25

        result["overall_risk_score"] = min(100, int(risk_score))

        # تحديد الحكم النهائي
        # Heuristic risk never confirms a threat; a URLhaus match does (url-evidence-v5).
        if result["osint"].get("urlhaus") is True:
            result["verdict"] = "malicious"
            result["verdict_icon"] = "💀"
            result["summary"] = {
                "level": "Confirmed Threat",
                "color": "red",
                "message": "URLhaus lists this URL as malware. Do not visit it."
            }
        elif result["overall_risk_score"] >= 70:
            result["verdict"] = "high_risk"
            result["verdict_icon"] = "🔴"
            result["summary"] = {
                "level": "High Risk",
                "color": "orange",
                "message": "Multiple risk indicators found, but no reputation source confirms a threat. Do not enter data until you verify the site."
            }
        elif result["overall_risk_score"] >= 45:
            result["verdict"] = "high_risk"
            result["verdict_icon"] = "🔴"
            result["summary"] = {
                "level": "High Risk",
                "color": "orange",
                "message": "Significant suspicious indicators found. Avoid this URL."
            }
        elif result["overall_risk_score"] >= 25:
            result["verdict"] = "suspicious"
            result["verdict_icon"] = "⚠️"
            result["summary"] = {
                "level": "Medium Risk",
                "color": "yellow",
                "message": "Some suspicious indicators found. Proceed with caution."
            }
        else:
            result["verdict"] = "safe"
            result["verdict_icon"] = "✅"
            result["summary"] = {
                "level": "Low Risk",
                "color": "green",
                "message": "No significant threats detected. URL appears safe."
            }

        # جمع التوصيات
        recommendations = []

        if result["behavior"].get("is_shortened"):
            recommendations.append("⚠️ URL shortener detected - destination unknown")
        if result["behavior"].get("redirect_count", 0) > 2:
            recommendations.append("🔄 Multiple redirects detected - possible malicious behavior")
        if result["whois"].get("is_new"):
            recommendations.append("🆕 Domain is very new - typical of phishing sites")
        if result["whois"].get("red_flags"):
            for flag in result["whois"]["red_flags"][:2]:
                recommendations.append(f"📋 {flag}")
        if result["page_content"].get("has_login_form"):
            recommendations.append("🔐 Login form detected - verify site legitimacy before entering credentials")
        if result["osint"].get("urlhaus"):
            recommendations.append("💀 URL found in malware database - DO NOT visit!")
        if result["phishing"].get("is_phishing_suspected"):
            for issue in result["phishing"]["issues"][:2]:
                recommendations.append(f"🎣 {issue}")
        if not result["structure"].get("is_https"):
            recommendations.append("🔓 No HTTPS - connection is not secure")

        # إضافة Red Flags من url.vet
        if result["urlvet"].get("red_flags"):
            for flag in result["urlvet"]["red_flags"][:5]:
                recommendations.append(f"🚩 {flag}")

        # إضافة Green Flags من url.vet
        if result["urlvet"].get("green_flags"):
            for flag in result["urlvet"]["green_flags"][:3]:
                recommendations.append(f"✅ {flag}")

        if not recommendations:
            recommendations.append("✅ No threats detected - URL appears safe to visit")

        result["recommendations"] = recommendations[:10]

        # حفظ في cache
        apply_url_coverage(result)
        if result["assessment_status"] == "completed" and reputation_settled(result):
            self._save_cached_result(url, result)
        logger.info(f"✅ Deep analysis completed for {url} | Risk Score: {result['overall_risk_score']} | Verdict: {result['verdict']}")
        return result

    # ================================================================
    # 14. التحليل مع TIP
    # ================================================================

    def analyze_with_tip(self, url: str, user_id: int = None) -> dict:
        """
        تحليل URL مع دمج TIP (معلومات التهديدات) + url.vet
        """
        from services.ioc_lookup import IoCLookup

        # التحليل الأساسي (يشمل url.vet)
        result = self.comprehensive_analysis(url)

        # البحث في TIP
        try:
            lookup = IoCLookup()
            tip_result = lookup.lookup_url(url=url, context='url_analyzer', user_id=user_id)

            if tip_result.get('found'):
                result['tip'] = tip_result
                result['security_score'] = max(0, result.get('security_score', 50) - tip_result.get('tip_score', 0))

                # تحديث الحكم بناءً على TIP
                if tip_result.get('highest_severity') in ('critical', 'high'):
                    result['verdict'] = 'malicious'
                elif tip_result.get('highest_severity') == 'medium':
                    if result.get('verdict') != 'malicious':
                        result['verdict'] = 'suspicious'

                result['recommendations'].append(
                    f"⚠️ URL matches {tip_result.get('count', 0)} threat intelligence indicator(s) - {tip_result.get('summary', '')}"
                )
        except Exception as e:
            result['tip_error'] = str(e)

        return result


# ================================================================
# دوال مساعدة للاستخدام المباشر
# ================================================================

def analyze_url(url: str, deep: bool = False) -> Dict[str, Any]:
    """
    دالة سريعة لتحليل رابط

    Args:
        url: الرابط المراد تحليله
        deep: هل تريد تحليل عميق (يشمل جلب المحتوى)

    Returns:
        تحليل كامل للرابط
    """
    analyzer = URLDeepAnalyzer()

    if deep:
        return analyzer.comprehensive_deep_analysis(url)
    else:
        return analyzer.comprehensive_analysis(url)


def analyze_url_batch(urls: List[str], deep: bool = False) -> List[Dict[str, Any]]:
    """
    تحليل مجموعة من الروابط دفعة واحدة

    Args:
        urls: قائمة الروابط
        deep: هل تريد تحليل عميق

    Returns:
        قائمة بنتائج التحليل
    """
    analyzer = URLDeepAnalyzer()
    results = []

    for url in urls:
        if deep:
            results.append(analyzer.comprehensive_deep_analysis(url))
        else:
            results.append(analyzer.comprehensive_analysis(url))

    return results


# ================================================================
# مثال الاستخدام
# ================================================================

if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python url_deep_analyzer.py <url>")
        print("\nExample: python url_deep_analyzer.py https://google.com")
        sys.exit(1)

    url = sys.argv[1]
    analyzer = URLDeepAnalyzer()

    print("\n" + "=" * 70)
    print(" URL DEEP ANALYSIS REPORT ".center(70, "="))
    print("=" * 70)

    # تحليل سريع
    print("\n📡 Quick Analysis:")
    quick_result = analyzer.comprehensive_analysis(url)
    print(f"   URL: {quick_result['url']}")
    print(f"   Verdict: {quick_result['verdict_icon']} {quick_result['verdict'].upper()}")
    print(f"   Security Score: {quick_result['security_score']}/100")

    # تحليل عميق
    print("\n🔍 Deep Analysis:")
    deep_result = analyzer.comprehensive_deep_analysis(url)
    print(f"   Overall Risk Score: {deep_result['overall_risk_score']}/100")
    print(f"   Verdict: {deep_result['verdict_icon']} {deep_result['verdict'].upper()}")
    print(f"   Summary: {deep_result['summary']['message']}")

    print(f"\n📋 Recommendations:")
    for rec in deep_result['recommendations'][:5]:
        print(f"   {rec}")

    print("\n" + "=" * 70)
