"""Plain-language summary shown at the top of a URL report.

Built only from the saved assessment and the evidence behind it: every sentence
maps to a reason code or a recorded check, so the summary never says more than
the technical evidence below it does. The verdict itself is never changed here.
"""
from urllib.parse import urlsplit

import re

from services.url_assessment import NOT_VISITED, SHORT_UNRESOLVED, mapping
from services.url_tricks import display

VERDICTS = {
    'malicious': ('danger', 'DANGEROUS', 'Don’t open this link'),
    'high_risk': ('danger', 'HIGH RISK', 'Don’t trust this link'),
    'suspicious': ('caution', 'BE CAREFUL', 'Be careful with this link'),
    'unknown': ('unknown', 'NOT SURE', 'We couldn’t fully check this link'),
    'harmless': ('safe', 'LOOKS SAFE', 'No warning signs found'),
}
MALWARE = {'urlhaus_match', 'web_risk_malware', 'web_risk_unwanted_software', 'download_malware', 'page_malware', 'chain_listed', 'carried_listed', 'host_blocked_malware'}
SCAM = {'verified_phishing', 'web_risk_social_engineering', 'host_blocked_phishing', 'shortener_blocked', 'usom_listed'}
LISTED = MALWARE | SCAM
LOOK_ALIKE = {'typosquatting', 'homoglyph', 'punycode', 'brand_mismatch', 'brand_look', 'page_claims_brand', 'homograph_name', 'lookalike_name', 'brand_in_subdomain', 'brand_in_name'}
ADDRESS = {'ip_url', 'shortener', 'url_phishing_patterns', 'domain_randomness', 'risky_tld', 'userinfo_trick', 'encoded_ip', 'encoded_host', 'free_hosting', 'credential_bait', 'server_hostname', 'random_name', 'victim_email', 'scheme_in_name', 'login_path'}
TRICKS = {'userinfo_trick', 'encoded_ip', 'encoded_host', 'homograph_name', 'brand_in_subdomain', 'scheme_in_name'}
PAGE_WARNINGS = {'adult_trap', 'content_indicators', 'hidden_iframe', 'scam_content', 'content_hidden', 'download_flagged', 'risky_download', 'kit_path', 'brand_in_page', 'gambling_site'}
# code: (tone, title, detail). Tones: bad, warn, info.
REASONS = {
    'domain_missing': ('info', 'This address doesn’t exist', 'No website uses this name: the internet’s address book (DNS) has no entry for it, so nothing opens.'),
    'urlhaus_match': ('bad', 'Reported for spreading malware', 'URLhaus, a public list run by abuse.ch, lists this link as a malware source.'),
    'web_risk_malware': ('bad', 'Google lists it as malware', 'Google Web Risk lists this link as spreading malware.'),
    'web_risk_unwanted_software': ('bad', 'Google lists it as unwanted software', 'Google Web Risk lists this link as spreading unwanted software.'),
    'verified_phishing': ('bad', 'A confirmed scam page', 'A phishing database has a confirmed, reviewed report for this link.'),
    'usom_listed': ('bad', 'On Türkiye’s official list of harmful sites', 'USOM, Türkiye’s national cyber security centre, has confirmed this address as phishing or malware.'),
    'web_risk_social_engineering': ('bad', 'Google lists it as a scam', 'Google Web Risk lists this link as phishing or a scam page.'),
    'tls_invalid': ('bad', 'Its security certificate is invalid', 'Your browser would show a warning. Others could read or change what you send.'),
    'no_https': ('warn', 'No secure connection', 'The link uses plain HTTP, so what you type could be read by others on the network.'),
    'typosquatting': ('warn', 'The name may imitate another site', 'A look-alike check flagged this name but couldn’t say which site it copies. Check the spelling yourself.'),
    'homoglyph': ('warn', 'Look-alike letters in the address', 'Some letters only look like normal ones, a trick used to imitate real sites.'),
    'punycode': ('warn', 'Unusual characters in the address', 'The address uses international characters, sometimes used to imitate real sites.'),
    'brand_mismatch': ('warn', 'It uses another company’s name', 'The page shows a brand that doesn’t match its address.'),
    'ip_url': ('warn', 'A number instead of a name', 'The link uses an IP address instead of a website name. Real companies rarely do this.'),
    'shortener': ('info', 'A short link hides where it goes', 'Short links hide the real destination; we followed it and checked where it leads.'),
    'url_phishing_patterns': ('warn', 'Words often used in scam links', 'The address uses words like “login” or “verify” that scam links often contain.'),
    'domain_randomness': ('warn', 'A random-looking name', 'The site name looks randomly generated, which is common for throwaway scam sites.'),
    'domain_history': ('warn', 'The site’s history raises concerns', 'Its registration record shows signs common on scam sites.'),
    'hidden_iframe': ('warn', 'Hidden content on the page', 'The page loads hidden content, a technique used to track or attack visitors.'),
    'redirect_behavior': ('warn', 'It sends you through several addresses', 'The link redirects several times before reaching the final page.'),
    'content_indicators': ('warn', 'The page shows warning signs', 'The page has a form or wording that scam pages often use.'),
    'gambling_site': ('warn', 'An online gambling site', 'Casino or betting content. We didn’t verify a licence; unlicensed betting is illegal in Turkey and deposits are often never paid out.'),
    'scam_content': ('bad', 'It promises free money or prizes', 'The page offers cash or gifts “for everyone”, or shows fake comments from happy winners. This is how prize scams work.'),
    'adult_trap': ('bad', 'An adult-content trap', 'The page shows adult content behind a “continue” button on a new or little-known site. These pages lead to paid subscriptions, fake apps or blackmail.'),
    'content_hidden': ('warn', 'The page hid itself from our check', 'It showed our scanner an error or an empty page, but may show something else on your phone. Scam pages do this to avoid security checks.'),
    'risky_tld': ('warn', 'A domain ending often used by scams', 'The address ends in a cheap domain type that scam sites use a lot.'),
    'new_domain': ('warn', 'A very new site', 'The site was registered less than a year ago. Scam sites are usually new.'),
    'userinfo_trick': ('bad', 'The link hides where it really goes', 'Browsers ignore everything before “@” in a link, so the name you see is not the site that opens.'),
    'encoded_ip': ('bad', 'It hides a numeric address', 'The site name is a disguised IP address. Real companies never write links like this.'),
    'encoded_host': ('bad', 'The site name is written in code', 'Letters in the site name are %-encoded to hide what it really is.'),
    'homograph_name': ('bad', 'Fake letters in the site name', 'The name uses letters from another alphabet that look like normal ones, to imitate another site.'),
    'lookalike_name': ('warn', 'The name is close to a well-known brand', 'The site name is one letter away from a well-known name. Check the spelling carefully.'),
    'brand_in_subdomain': ('bad', 'A fake address in front of the real one', 'The link starts with a well-known site’s address to look official, but opens a different site.'),
    'brand_in_name': ('warn', 'It uses a brand name it doesn’t own', 'The address contains a well-known brand’s name, but the site doesn’t belong to that brand.'),
    'free_hosting': ('info', 'On a free hosting service', 'Anyone can publish a page there, so the platform’s name says nothing about who made it.'),
    'download_malware': ('bad', 'It downloads a virus', 'The link downloads a file, and our antivirus scan found malware in it.'),
    'shortener_inactive': ('info', 'Its owner switched it off', 'The service that made this short link or QR code shows that it was turned off, so it opens nothing.'),
    'shortener_blocked': ('bad', 'The short-link service blocked it', 'The service that made this short link has blocked it after abuse reports, usually for scams, spam or malware.'),
    'host_blocked_phishing': ('bad', 'Its own host blocked it as a scam', 'Cloudflare, the company that serves this site, shows a warning that it was reported for phishing.'),
    'host_blocked_malware': ('bad', 'Its own host blocked it as malware', 'Cloudflare, the company that serves this site, shows a warning that it was reported for spreading malware.'),
    'carried_listed': ('bad', 'It hides a malware address inside', 'The link carries another address that URLhaus, a public list run by abuse.ch, lists as a malware source. Sites that forward visitors pass people on to it.'),
    'chain_listed': ('bad', 'It passes through a malware address', 'On its way, the link goes through an address that URLhaus, a public list run by abuse.ch, lists as a malware source.'),
    'page_malware': ('bad', 'The page contains malware', 'Our antivirus scan found malware in this page.'),
    'download_flagged': ('warn', 'The download looks risky', 'Our antivirus flagged risky features in the file this link downloads.'),
    'risky_download': ('warn', 'It downloads an app or program', 'Fake apps sent by message can take over your phone. Install apps only from Google Play or the official site.'),
    'server_hostname': ('warn', 'No website name of its own', 'The link uses a rented server’s default name instead of a website name. Real companies use their own name.'),
    'victim_email': ('warn', 'Your email address is in the link', 'The link carries an email address, so a fake sign-in page can show it pre-filled. Targeted password-theft links are built this way.'),
    'scheme_in_name': ('bad', 'A fake “https” in the site name', 'The site name itself starts with “http” or “https” to look secure and official. Real sites never do this.'),
    'random_name': ('warn', 'A machine-made name on a free host', 'The page’s name looks randomly generated. Phishing kits create pages like this by the hundred.'),
    'brand_look': ('bad', 'It copies a well-known brand’s look', 'The page uses a well-known brand’s own icon, but the site doesn’t belong to that brand. Scam pages copy a bank’s or a company’s page this way.'),
    'page_claims_brand': ('bad', 'It pretends to be a well-known company', 'The page shows a well-known company’s name, but the address doesn’t belong to that company.'),
    'brand_in_page': ('warn', 'A brand’s name on a free hosting page', 'The page calls itself by a well-known brand’s name, but it is on a free hosting service where anyone can publish, not on that brand’s own site.'),
    'login_path': ('warn', 'A sign-in link on a cheap site', 'The link opens a sign-in or verification page on a site with a cheap ending that scam sites use most. Phishing links are built this way.'),
    'kit_path': ('warn', 'A page hidden inside a hacked website', 'It is served from inside the site’s WordPress system folders, where attackers hide phishing pages on hacked sites.'),
    'credential_bait': ('warn', 'A sign-in page on a free host', 'Its name on a free hosting service is about signing in, verifying or paying. Real companies don’t put these pages on free hosts.'),
    'odd_port_destination': ('warn', 'It sends you to an unusual server', 'The link redirects to a server on an unusual port, the way malware downloads are often delivered. We didn’t open it.'),
    'destination': ('warn', 'It sends you to a different site', 'The link opens a different site from the one in the link, and that site shows warning signs.'),
    'device_cloaking': ('bad', 'It hides from security checks', 'The link sends phones and computers to different sites. Scam links do this so checks see a harmless page.'),
    'redirect_loop': ('warn', 'It redirects too many times', 'The link keeps sending you on without reaching a page, a trick used to wear out security checks.'),
    'headers_weak': ('info', 'Some recommended protections are missing', 'Common on ordinary sites too; not a sign of a scam by itself.'),
    'unverified_report': ('info', 'An unconfirmed scam report', 'Someone reported this link as phishing; reviewers haven’t confirmed it yet.'),
}


def whole(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def age_text(days):
    if days < 60:
        return f'{days} day' + ('' if days == 1 else 's')
    if days < 730:
        return f'{days // 30} months'
    return f'{days // 365} years'


def tally(checks):
    """'2 bad · 1 warning · 3 fine': the count line above the checks list."""
    counts = {state: sum(c['state'] == state for c in checks) for state in ('bad', 'warn', 'ok', 'na')}
    return ' · '.join(text for text in (f"{counts['bad']} bad" if counts['bad'] else '',
                                        f"{counts['warn']} warning" + ('s' if counts['warn'] != 1 else '') if counts['warn'] else '',
                                        f"{counts['ok']} fine" if counts['ok'] else '',
                                        f"{counts['na']} not checked" if counts['na'] else '') if text)


def url_parts(url):
    """The address split so the host can be shown in bold."""
    try:
        parts = urlsplit(url if isinstance(url, str) else '')
        host = parts.hostname or ''
    except ValueError:
        host = ''
    if not host or not isinstance(url, str):
        return {'prefix': '', 'host': url if isinstance(url, str) else '', 'rest': ''}
    start = url.lower().find(host)
    if start < 0:
        return {'prefix': '', 'host': url, 'rest': ''}
    return {'prefix': url[:start], 'host': url[start:start + len(host)], 'rest': url[start + len(host):]}


def defang(url):
    """A copy of the address that chat apps will not turn into a clickable link."""
    text = url if isinstance(url, str) else ''
    for scheme, safe in (('https://', 'hxxps://'), ('http://', 'hxxp://')):
        if text.lower().startswith(scheme):
            text = safe + text[len(scheme):]
    return text.replace('.', '[.]')


def imitated(local, deep):
    """The well-known site a look-alike name copies, when our analyzer named one."""
    for data in (local, deep):
        for issue in mapping(data.get('phishing')).get('issues') or []:
            match = re.fullmatch(r'Possible typosquatting of ([a-z0-9-]{2,30}\.com)', issue) if isinstance(issue, str) else None
            if match:
                return match.group(1)
    return ''


NO_PREVIEW = {
    'not_opened': 'We didn’t open this page, so there is no preview.',
    'download': 'This link downloads a file instead of showing a page, so there is nothing to preview.',
    'other_port': 'The link leads to an address our browser doesn’t open, so there is no preview.',
    'certificate': 'Our browser didn’t open the page because its security certificate is invalid. Your browser would show a warning too.',
    'not_loaded': 'The page didn’t load for our browser. The site may be down, or it may hide itself from security checks.',
    'other': 'We couldn’t take a preview of this page this time. The checks above don’t depend on it.',
    'adult': 'This page shows adult content, so its preview is not shown.',
}


def adult_page(deep):
    """True when our browser found adult content on the page: its screenshot is never shown or shared."""
    page = mapping(mapping(deep).get('page_content'))
    signals = page.get('scam_signals') if isinstance(page.get('scam_signals'), list) else []
    return 'adult_content' in signals or 'adult_continue' in signals


def no_preview(codes, local, deep):
    """Why a report may have no page preview, in one sentence; shown only when the screenshot is missing."""
    behavior, page = mapping(deep.get('behavior')), mapping(deep.get('page_content'))
    if adult_page(deep):
        return NO_PREVIEW['adult']
    if local.get('reputation_only') is True:
        return NO_PREVIEW['not_opened']
    if mapping(page.get('download')):
        return NO_PREVIEW['download']
    if behavior.get('unvisited_destination') is True:
        return NO_PREVIEW['other_port']
    if 'tls_invalid' in codes:
        return NO_PREVIEW['certificate']
    if behavior.get('error') or 'content_hidden' in codes or not page or page.get('error'):
        return NO_PREVIEW['not_loaded']
    return NO_PREVIEW['other']


def plain_report(assessment, local, deep, url):
    assessment, local, deep = mapping(assessment), mapping(local), mapping(deep)
    verdict = assessment.get('verdict') if assessment.get('verdict') in VERDICTS else 'unknown'
    tone, label, headline = VERDICTS[verdict]
    found = {r.get('code'): r for r in assessment.get('reasons') or [] if isinstance(r, dict) and r.get('code') in REASONS}
    components = mapping(assessment.get('components'))
    assessed = lambda key: mapping(components.get(key)).get('status') == 'assessed'
    reputation_only = local.get('reputation_only') is True
    provider = mapping(local.get('urlvet'))
    page = mapping(provider.get('content'))
    brand = page.get('brand_found') if isinstance(page.get('brand_found'), str) and 0 < len(page.get('brand_found')) <= 40 else ''
    whois = mapping(deep.get('whois'))
    age = whole(whois.get('age_days')) if not whois.get('error') else None
    login = page.get('has_login_form') is True or mapping(deep.get('page_content')).get('has_login_form') is True
    payment = page.get('has_payment_form') is True
    missing = [m for m in assessment.get('missing_checks') or [] if isinstance(m, str)]
    unresolved = SHORT_UNRESOLVED in missing
    copied = imitated(local, deep)
    tricks = {d.get('code'): d for d in assessment.get('address_details') or [] if isinstance(d, dict)}
    look = mapping(tricks.get('brand_look')).get('brand')
    if not brand and 'brand_look' in found and isinstance(look, str) and 0 < len(look) <= 40:
        brand = display(look)  # "To reach Garanti BBVA, type its address yourself"
    claimed = mapping(tricks.get('page_claims_brand')).get('brand')
    claimed = display(claimed) if 'page_claims_brand' in found and isinstance(claimed, str) and 0 < len(claimed) <= 40 else ''
    brand = brand or claimed
    real_host = url_parts(url)['host']
    gone = 'domain_missing' in found
    switched_off = 'shortener_inactive' in found
    # "Valid HTTPS" only when a certificate was really checked, not because the address starts with https.
    cert_ok = any(mapping(mapping(source).get('ssl')).get('valid') is True
                  or mapping(mapping(mapping(source).get('urlvet')).get('ssl_info')).get('chain_valid') is True for source in (local, deep))

    reasons = []
    rank = {'bad': 0, 'warn': 1, 'info': 2}
    for code, item in sorted(found.items(), key=lambda pair: (rank[REASONS[pair[0]][0]], -(pair[1].get('deduction') or 0))):
        kind, title, detail = REASONS[code]
        trick = tricks.get(code) or {}
        text = lambda key: trick.get(key) if isinstance(trick.get(key), str) and 0 < len(trick.get(key)) <= 80 else ''
        file = mapping(mapping(mapping(deep.get('page_content')).get('download')))
        name = file.get('filename') if isinstance(file.get('filename'), str) and 0 < len(file.get('filename')) <= 100 else ''
        signature = mapping(file.get('antivirus')).get('signature')
        if code == 'download_malware' and name and isinstance(signature, str) and 0 < len(signature) <= 120:
            detail = f'The link downloads “{name}”, and our antivirus found {signature} in it.'
        elif code == 'risky_download' and name:
            detail = f'The link downloads “{name}”. Fake apps sent by message can take over your phone. Install apps only from Google Play or the official site.'
        page_signature = mapping(mapping(deep.get('page_content')).get('antivirus')).get('signature')
        if code == 'page_malware' and isinstance(page_signature, str) and 0 < len(page_signature) <= 120:
            detail = f'Our antivirus found {page_signature} in this page.'
        destination = mapping(assessment.get('destination'))
        if code == 'destination' and isinstance(destination.get('url'), str) and url_parts(destination['url'])['host']:
            detail = f'The link opens {url_parts(destination["url"])["host"]}, a different site from the one in the link, and that site shows warning signs.'
        if code == 'userinfo_trick' and text('shown') and real_host:
            detail = f'The link shows “{text("shown")}”, but it really opens {real_host}. Browsers ignore everything before “@”.'
        elif code == 'encoded_ip' and text('shown') and text('real'):
            detail = f'“{text("shown")}” is a disguised way of writing the IP address {text("real")}. Real companies never write links like this.'
        elif code == 'homograph_name' and text('looks_like'):
            detail = f'It is made to look like {text("looks_like")}, but some letters come from another alphabet. It is a different site.'
        elif code == 'lookalike_name' and text('brand') and trick.get('tld_swap') is True and found[code].get('deduction', 0) >= 20:
            kind, title = 'bad', f'It imitates {display(text("brand"))}'
            detail = f'It uses the {display(text("brand"))} name with a different ending. It is not an official {display(text("brand"))} site.'
        elif code == 'lookalike_name' and text('brand'):
            kind = 'bad' if trick.get('strong') is True else 'warn'
            title = f'It imitates {display(text("brand"))}' if kind == 'bad' else f'The name is close to {display(text("brand"))}'
            detail = (f'The site name copies {display(text("brand"))} with swapped letters or numbers. It is not the real site.' if kind == 'bad'
                      else f'The site name is one letter away from {display(text("brand"))}. Check the spelling carefully.')
        elif code == 'brand_in_subdomain' and text('brand') and text('real'):
            detail = f'The link starts with {text("brand")} to look official, but the site it opens is {text("real")}.'
        elif code == 'brand_look' and text('brand'):
            title = f'It copies {display(text("brand"))}’s look'
            detail = f'The page uses {display(text("brand"))}’s own icon, but it isn’t a {display(text("brand"))} site. Scam pages copy a real page this way.'
        elif code == 'brand_in_name' and text('brand'):
            title = f'It uses the {display(text("brand"))} name'
            detail = f'The address contains “{display(text("brand"))}”, but it isn’t an official {display(text("brand"))} site.'
        if code == 'page_claims_brand' and claimed:
            title, detail = f'It pretends to be {claimed}', f'The page shows the {claimed} brand, but the address doesn’t belong to {claimed}.'
        if code == 'brand_mismatch' and brand:
            title, detail = f'It pretends to be {brand}', f'The page shows the {brand} brand, but the address doesn’t belong to {brand}.'
        elif code == 'content_indicators' and (login or payment):
            title = 'It asks for your password' if login else 'It asks for payment details'
            detail = 'The page has a form that sends what you type to this site. Only enter it on sites you opened yourself.'
        elif code == 'typosquatting' and copied:
            title, detail = f'The name looks like {copied}', f'The address is very close to {copied} but isn’t it. Check the spelling carefully.'
        elif code == 'shortener' and unresolved:
            continue  # explained by the "couldn’t see where it leads" reason below
        elif code == 'new_domain' and age is not None:
            detail = f'The site was registered {age_text(age)} ago. Scam sites are usually new.'
        elif code == 'domain_history' and 'new_domain' in found:
            continue
        elif code == 'domain_history' and age is not None and age < 365:
            title, detail = 'A very new site', f'The site was registered {age_text(age)} ago. Scam sites are usually new.'
        reasons.append({'tone': kind, 'title': title, 'detail': detail})
    if verdict == 'harmless':
        good = []
        if assessed('reputation') and not LISTED & set(found) and 'unverified_report' in found:
            good.append({'tone': 'ok', 'title': 'Not on any confirmed threat list', 'detail': 'One report hasn’t been confirmed by reviewers; no confirmed list includes this link.'})
        elif assessed('reputation') and not LISTED & set(found):
            good.append({'tone': 'ok', 'title': 'Not on any threat list', 'detail': 'None of the malware and phishing lists we checked include this link.'})
        if cert_ok and not {'tls_invalid', 'no_https'} & set(found):
            good.append({'tone': 'ok', 'title': 'Secure connection', 'detail': 'The site uses HTTPS with a valid certificate, so what you send is encrypted.'})
        if age is not None and age >= 730:
            good.append({'tone': 'ok', 'title': 'A long-established site', 'detail': f'The address was registered {age_text(age)} ago.'})
        elif assessed('identity') and not (LOOK_ALIKE | ADDRESS) & set(found):
            good.append({'tone': 'ok', 'title': 'No look-alike tricks', 'detail': 'The address doesn’t imitate another site’s name.'})
        # A minor warning that didn't change the verdict is still shown, so every
        # warning in the checks list has a reason next to it.
        reasons = [r for r in reasons if r['tone'] == 'warn'] + good + [r for r in reasons if r['tone'] == 'info']
    warnings = [r for r in reasons if r['tone'] in ('bad', 'warn')]
    if tone in ('danger', 'caution') and not warnings:
        # Never a warning verdict without a visible reason (v10 invariant).
        warnings = [{'tone': 'warn', 'title': 'Several small warning signs', 'detail': 'None is serious alone, but together they lowered the score. The technical evidence lists each one.'}]
        reasons = warnings + reasons
    if len(warnings) >= 3:
        reasons = warnings  # minor notes stay in the technical evidence
    if verdict == 'unknown':
        if gone:
            pass  # "This address doesn’t exist" already says why
        elif switched_off:
            pass  # "Its owner switched it off" already says why
        elif reputation_only:
            reasons.insert(0, {'tone': 'na', 'title': 'We didn’t open the page', 'detail': 'It uses an unusual port, so only its reputation was checked.'})
        elif unresolved:
            reasons.insert(0, {'tone': 'warn', 'title': 'We couldn’t see where it leads', 'detail': 'The short-link service showed its own page instead of sending us on, so the real destination wasn’t checked.'})
        elif missing:
            count = len(missing)
            reasons.insert(0, {'tone': 'na', 'title': 'Some checks couldn’t run', 'detail': f'{count} check' + (' was' if count == 1 else 's were') + ' unavailable, so we can’t call it safe.'})
    reasons = reasons[:4]

    codes = set(found)
    if tone == 'danger':
        if 'shortener_blocked' in codes:
            summary = 'The short-link service has blocked this link after abuse reports. Don’t open it.'
            actions = ['Don’t open the link or enter any information on it.',
                       'Already entered a password? Change it on the real site and turn on two-step login.']
        elif codes & {'host_blocked_malware', 'host_blocked_phishing'}:
            summary = 'The company that hosts this site has blocked it after reports of ' + (
                'malware.' if 'host_blocked_malware' in codes else 'phishing.') + ' Don’t open it.'
            actions = ['Don’t open the link or enter any information on it.',
                       'Already entered a password? Change it on the real site and turn on two-step login.']
        elif codes & {'download_malware', 'page_malware'} and not codes & (MALWARE - {'download_malware', 'page_malware'}):
            summary = 'Our antivirus found malware in it. Opening it could harm your device.'
            actions = ['Don’t open the link, and don’t run anything it downloaded.',
                       'Already opened a file from it? Disconnect from the internet and run a virus scan.']
        elif codes & MALWARE:
            summary = 'It is on a list of links that spread malware. Opening it could harm your device.'
            actions = ['Don’t open the link, and don’t run anything it downloaded.',
                       'Already opened a file from it? Disconnect from the internet and run a virus scan.']
        elif codes & SCAM:
            summary = 'It is a known scam page made to steal passwords or payment details.'
            actions = ['Don’t open the link or enter any information on it.',
                       'Already entered a password? Change it on the real site and turn on two-step login.']
        else:
            summary = 'We found several strong warning signs. Treat it as unsafe.'
            actions = ['Don’t open the link or enter any information on it.',
                       'Already entered a password? Change it on the real site and turn on two-step login.']
        actions.append('Tell the person who sent it. Their account may have been hacked.')
    elif tone == 'caution':
        summary = 'It isn’t on a threat list, but it shows signs that are common on scam pages.'
        actions = ['Don’t enter passwords or card details on this page.',
                   f'To reach {brand}, type its address yourself or use its official app.' if brand else 'Open important sites by typing the address yourself, not from links in messages.',
                   'Not sure? Ask the sender through another app or a phone call.']
    elif tone == 'unknown' and gone:
        label, headline = 'NOT FOUND', 'This address doesn’t exist'
        summary = 'No website uses this name, so the link opens nothing. It may be mistyped, or a scam site that was already taken down.'
        actions = ['Check the spelling of the address.',
                   'Got it in a message? Don’t trust the sender’s other links either.',
                   'To reach a company, type its address yourself or use its official app.']
    elif tone == 'unknown' and switched_off:
        label, headline = 'SWITCHED OFF', 'This code is switched off'
        summary = 'Its owner turned this QR code or short link off, so it opens nothing now. If a business put it up, it’s simply out of date.'
        actions = ['There is nothing to open: the code leads nowhere now.',
                   'Need the business’s menu or page? Ask them, or look up its official site yourself.',
                   'Check that no other sticker was placed over the original code.']
    elif tone == 'unknown':
        summary = ('It uses an unusual port, so we only checked its reputation and didn’t open the page.' if reputation_only
                   else 'It’s a short link, and we couldn’t see the page it really leads to. Don’t trust it yet.' if unresolved
                   else 'Some checks couldn’t run, so we can’t say it’s safe. Nothing we did check looked dangerous.' if not warnings
                   else 'Some checks couldn’t run, and we found a few warning signs.')
        actions = ['Treat it with care until it can be checked fully.',
                   'Don’t enter passwords or payment details unless you opened the site yourself.',
                   'Try scanning it again in a few minutes.']
    else:
        if warnings:
            headline = 'No serious warning signs'
            summary = 'It isn’t on any threat list we checked. We noticed a minor sign, explained below.'
        else:
            summary = 'It isn’t on any threat list we checked, and we found no warning signs.'
        actions = ['Nothing we checked suggests it’s dangerous right now.',
                   'Only sign in or pay on pages you opened yourself, not from a link in a message.']

    def check(name, state, result):
        return {'name': name, 'state': state, 'result': result}
    not_opened = 'Not opened' if reputation_only else 'No site' if gone else 'Not checked'
    reputation = mapping(components.get('reputation'))
    checks = [
        check('Threat lists', 'bad', 'Listed') if codes & LISTED else
        check('Threat lists', 'warn', 'Unconfirmed report') if 'unverified_report' in codes else
        check('Threat lists', 'ok', 'Not listed') if reputation.get('status') == 'assessed' else check('Threat lists', 'na', 'Not checked'),
        check('Secure connection', 'bad', 'Invalid certificate') if 'tls_invalid' in codes else
        check('Secure connection', 'warn', 'No HTTPS') if 'no_https' in codes else
        check('Secure connection', 'na', 'No site') if gone else
        check('Secure connection', 'ok', 'Valid HTTPS') if cert_ok else check('Secure connection', 'na', 'Not checked'),
        check('Look-alike or fake brand', 'bad', 'Fake address') if codes & TRICKS - {'userinfo_trick', 'encoded_ip', 'encoded_host'} or mapping(tricks.get('lookalike_name')).get('strong') is True else
        check('Look-alike or fake brand', 'bad', claimed) if claimed else
        check('Look-alike or fake brand', 'warn', brand if 'brand_mismatch' in codes and brand else copied if 'typosquatting' in codes and copied else 'Possible') if codes & LOOK_ALIKE else
        check('Look-alike or fake brand', 'ok', 'None') if assessed('identity') else check('Look-alike or fake brand', 'na', 'Not checked'),
        check('Suspicious address', 'bad', 'Hidden destination') if codes & {'userinfo_trick', 'encoded_ip', 'encoded_host'} else
        check('Suspicious address', 'warn', 'Short link' if codes & ADDRESS == {'shortener'} else 'Found') if codes & ADDRESS - {'shortener'} or unresolved else
        check('Suspicious address', 'info', 'Short link') if 'shortener' in codes else
        check('Suspicious address', 'ok', 'None') if assessed('identity') else check('Suspicious address', 'na', 'Not checked'),
        check('Site age', 'warn' if age < 90 else 'ok', age_text(age)) if age is not None else
        check('Site age', 'warn', 'Risk signs') if 'domain_history' in codes else check('Site age', 'na', 'No site' if gone else 'Not available'),
        check('Page content', 'bad', 'Virus found') if codes & {'download_malware', 'page_malware'} else
        check('Page content', 'warn', 'Downloads a program') if 'risky_download' in codes else
        check('Page content', 'bad', 'Scam signs') if 'scam_content' in codes else
        check('Page content', 'bad', 'Adult-content trap') if 'adult_trap' in codes else
        check('Page content', 'warn', 'Gambling site') if 'gambling_site' in codes else
        check('Page content', 'warn', 'Hidden from us') if 'content_hidden' in codes else
        check('Page content', 'warn', 'Asks for password' if login else 'Warning signs') if codes & PAGE_WARNINGS else
        check('Page content', 'ok', 'Nothing unusual') if assessed('content') else check('Page content', 'na', not_opened),
        check('Redirects', 'bad', 'Hides from checks') if 'device_cloaking' in codes else
        check('Redirects', 'warn', 'To another site') if 'destination' in codes else
        check('Redirects', 'warn', 'Too many') if 'redirect_loop' in codes else
        check('Redirects', 'warn', 'Several') if 'redirect_behavior' in codes else
        check('Redirects', 'ok', 'Normal') if assessed('behavior') else check('Redirects', 'na', not_opened),
    ]

    share = (f'MyScanner checked this link and found no warning signs: {defang(url)}' if tone == 'safe'
             else f'Warning: MyScanner rates this link as {label.lower()}: {defang(url)}. Don’t open it.' if tone == 'danger'
             else f'Careful: MyScanner found warning signs on this link: {defang(url)}' if tone == 'caution'
             else f'MyScanner found that this link leads nowhere: the site doesn’t exist: {defang(url)}' if gone
             else f'MyScanner couldn’t fully check this link: {defang(url)}')
    return {'tone': tone, 'label': label, 'headline': headline, 'summary': summary,
            'url': url_parts(url), 'reasons': reasons, 'actions': actions, 'checks': checks, 'tally': tally(checks),
            'reputation_only': reputation_only, 'not_visited': NOT_VISITED if reputation_only else None,
            'no_preview': no_preview(set(found), local, deep),
            'share_text': share.rstrip('.') + '. Check links free at https://myscanners.com'}
