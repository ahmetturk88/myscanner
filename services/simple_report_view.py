"""Plain-language summaries for the password, certificate (SSL) and website/QR checks.

Same rules as the other report summaries: every sentence maps to a recorded
observation and verdicts are never changed. The password summary never echoes
the password, and is never shareable.
"""
from urllib.parse import urlsplit

from services.url_assessment import mapping
from services.url_report_view import age_text, defang, tally, url_parts

PATTERNS = {
    'dictionary': ('It uses common words or names', 'Attackers try dictionary words and well-known passwords first.'),
    'spatial': ('It follows a keyboard path', 'Patterns like “qwerty” or “asdf” are among the first guesses.'),
    'repeat': ('It repeats characters', 'Repeated letters or blocks add length without making it harder to guess.'),
    'sequence': ('It contains a sequence', 'Runs like “abc” or “123” are easy to predict.'),
    'regex': ('It contains a familiar pattern', 'Things like a year are among the first guesses.'),
    'date': ('It contains a date', 'Birthdays and other dates are easy to guess.'),
    'turkish': ('It uses common Turkish words', 'Team names, cities, first names and words like “şifre” are among the first guesses in Türkiye.'),
    'personal': ('It contains your name or email', 'Anyone who knows you, or has your email address, tries these first.'),
}


def guess_time(log10_guesses):
    """How long a guess model's estimate takes at 10,000 guesses a second (a stolen, properly hashed password database)."""
    if not isinstance(log10_guesses, (int, float)) or isinstance(log10_guesses, bool):
        return None
    seconds = 10 ** min(float(log10_guesses), 30) / 1e4
    for size, unit in ((60 * 60 * 24 * 365 * 100, None), (60 * 60 * 24 * 365, 'year'), (60 * 60 * 24 * 30, 'month'),
                       (60 * 60 * 24, 'day'), (60 * 60, 'hour'), (60, 'minute'), (1, 'second')):
        if seconds >= size:
            if unit is None:
                return 'Centuries'
            n = int(seconds // size)
            return f'{n} {unit}' + ('' if n == 1 else 's')
    return 'Less than a second'


def check(name, state, value, note=None):
    row = {'name': name, 'state': state, 'result': value}
    if note:
        row['note'] = note  # a short line under the row: how the value was worked out
    return row


def reason(kind, title, detail):
    return {'tone': kind, 'title': title, 'detail': detail}


def ordered(reasons, limit=4):
    rank = {'na': 0, 'bad': 1, 'warn': 2, 'ok': 3, 'info': 4}
    return sorted(reasons, key=lambda r: rank[r['tone']])[:limit]


def plain_password_report(result):
    result = mapping(result)
    local, pwned = mapping(result.get('local_strength')), mapping(result.get('pwned'))
    length = result.get('password_length') if isinstance(result.get('password_length'), int) else None
    rank = local.get('estimator_rank') if isinstance(local.get('estimator_rank'), int) else None
    estimated = local.get('status') == 'completed' and rank is not None
    exposed, count = pwned.get('status') == 'found', pwned.get('count') if isinstance(pwned.get('count'), int) else None
    leak_checked = pwned.get('status') in ('found', 'not_found')
    patterns = [f.get('code') for f in local.get('findings') or [] if isinstance(f, dict) and f.get('code') in PATTERNS]

    reasons = []
    if exposed:
        reasons.append(reason('bad', 'Found in data leaks', (f'It appears {count:,} times' if count else 'It appears') + ' in passwords stolen from hacked websites. Attackers try these first.'))
    if estimated and rank < 3:
        # "Fair" is not "easy": the title follows the rating, so it never contradicts the line under it.
        reasons.append(reason('warn', 'Easy to guess' if rank < 2 else 'Could be guessed with effort',
                              f'A password-cracking model rates it {local.get("strength", "weak").lower()}.'))
    for code in patterns:
        reasons.append(reason('warn' if rank is not None and rank < 3 else 'info', *PATTERNS[code]))
    if estimated and rank >= 3:
        reasons.append(reason('ok', 'Hard to guess', f'A password-cracking model rates it {local.get("strength", "strong").lower()}.'))
    if pwned.get('status') == 'not_found':
        reasons.append(reason('ok', 'Not found in known leaks', 'It isn’t in the Have I Been Pwned list of leaked passwords.'))
    elif not leak_checked:
        reasons.append(reason('na', 'Leaks weren’t checked', 'Turn on the leak check to see whether it was stolen in a data breach.'))
    if not estimated:
        reasons.insert(0, reason('na', 'Strength couldn’t be measured', 'The strength estimator wasn’t available.'))

    if exposed:
        tone, label, headline = 'danger', 'LEAKED', 'Stop using this password'
        summary = 'It has been stolen in data breaches, so attackers already know it.'
        actions = ['Change it on every account where you use it, starting with email and banking.',
                   'Don’t just add a character: pick a completely new password.',
                   'Turn on two-step login wherever you can.']
    elif estimated and rank < 3:
        tone, label, headline = 'caution', 'WEAK', 'This password is easy to guess'
        summary = 'Attackers’ tools would likely guess it quickly.'
        actions = ['Use a password manager to create a long random password.',
                   'Or use four or more random words, not a phrase you know.',
                   'Use a different password for every account.']
    elif estimated:
        tone, label, headline = 'safe', 'STRONG', 'This password is hard to guess'
        summary = ('It isn’t in known leaks and would be hard to guess.' if pwned.get('status') == 'not_found'
                   else 'It would be hard to guess. We didn’t check whether it has leaked.')
        actions = ['Use it for one account only.', 'Turn on two-step login for extra protection.']
    else:
        tone, label, headline = 'unknown', 'NOT SURE', 'We couldn’t measure this password'
        summary = 'The strength check wasn’t available.'
        actions = ['Try again in a few minutes.']

    checks = [
        check('Strength', 'na', 'Not measured') if not estimated else check('Strength', 'warn' if rank < 3 else 'ok', str(local.get('strength'))),
        check('Data leaks', 'bad', f'Found {count:,} times' if count else 'Found') if exposed else
        check('Data leaks', 'ok', 'Not found') if pwned.get('status') == 'not_found' else check('Data leaks', 'na', 'Not checked'),
        check('Predictable patterns', 'warn' if rank is not None and rank < 3 else 'info', str(len(patterns))) if patterns else check('Predictable patterns', 'ok', 'None'),
    ]
    if length is not None:
        checks.append(check('Length', 'warn' if length < 12 else 'ok', f'{length} characters'))
    took = guess_time(local.get('guesses_log10')) if estimated else None
    if took:
        checks.append(check('Approximate time to crack', 'warn' if rank < 3 else 'ok', took,
                            note='If it were stolen from a hacked site, at 10,000 guesses a second.'))
    return {'tone': tone, 'label': label, 'headline': headline, 'summary': summary,
            'url': {'prefix': '', 'host': 'Your password', 'rest': f' · {length} characters' if length else ''},
            'reasons': ordered(reasons), 'actions': actions, 'checks': checks, 'tally': tally(checks),
            'share_text': ''}


# Each verification failure gets its own plain explanation (keys are the analyzer's reason codes).
SSL_FAILURES = {
    'expired': ('Certificate has expired', 'Browsers block the page with a warning until the owner renews it.'),
    'not_yet_valid': ('Certificate isn’t valid yet', 'Its start date is in the future, often a wrong server clock. Browsers will warn.'),
    'self_signed': ('Self-signed certificate', 'The site vouched for itself instead of a trusted authority, so anyone could have made it.'),
    'self_signed_chain': ('Signed by an authority browsers don’t trust', 'The chain ends at a private authority that isn’t in browsers’ trusted list.'),
    'untrusted_issuer': ('Signed by an unknown authority', 'The certificate’s issuer couldn’t be found or isn’t trusted by browsers.'),
    'incomplete_chain': ('The certificate chain is incomplete', 'The server didn’t send the in-between certificates, so many browsers and apps can’t verify it.'),
    'revoked': ('Certificate was cancelled', 'Its issuer revoked it, usually because it was compromised or issued by mistake.'),
    'hostname_mismatch': ('Certificate is for another site', 'It was issued for a different name, which is what a redirect or interception looks like.'),
}


def plain_ssl_report(result):
    result = mapping(result)
    host = result.get('domain') if isinstance(result.get('domain'), str) else ''
    valid = result.get('valid')
    states = {c.get('name'): c.get('status') for c in result.get('checks') or [] if isinstance(c, dict)}
    days = result.get('days_remaining') if isinstance(result.get('days_remaining'), int) else None
    version = result.get('tls_version') if isinstance(result.get('tls_version'), str) else ''
    issuer = result.get('issuer') if isinstance(result.get('issuer'), str) else ''
    code = result.get('reason_code')
    failures = [f for f in result.get('findings') or [] if isinstance(f, dict) and f.get('severity') == 'danger']
    # ssl-evidence-v3: observations made only after a verified handshake.
    profile, legacy, policy = (mapping(result.get(k)) for k in ('certificate_profile', 'protocols', 'https_policy'))
    profile = profile if valid is True else {}
    names = {'TLSv1': 'TLS 1.0', 'TLSv1.1': 'TLS 1.1'}
    old = [names[v] for v in legacy.get('legacy_accepted') or [] if v in names] if valid is True else []
    weak = bool(profile.get('weak_key') or profile.get('weak_signature'))
    bits = profile.get('key_bits') if isinstance(profile.get('key_bits'), int) else None
    key_type = profile.get('key_type') if isinstance(profile.get('key_type'), str) else ''
    organization = profile.get('organization') if isinstance(profile.get('organization'), str) else ''
    validation = profile.get('validation')
    hsts = mapping(policy.get('hsts'))
    enforced = valid is True and policy.get('status') == 'completed'
    no_redirect = enforced and policy.get('redirects_to_https') is False and policy.get('served_over_http') is True
    issued = profile.get('issued_days_ago') if isinstance(profile.get('issued_days_ago'), int) else None

    reasons = []
    if valid is False:
        title, detail = SSL_FAILURES.get(code, (failures[0].get('title') if failures and isinstance(failures[0].get('title'), str) else 'Certificate verification failed',
                                                'Browsers will show a security warning. Someone could read or change what you send.'))
        if code == 'expired' and days is not None and days < 0:
            detail = f'It ran out {age_text(-days)} ago. ' + detail
        reasons.append(reason('bad', title, detail))
    elif valid is True:
        reasons.append(reason('ok', 'Valid certificate', f'Issued by {issuer[:60]} for this exact name.' if issuer and issuer != 'Not provided' else 'Issued by a trusted authority for this exact name.'))
        if days is not None and days < 14:
            reasons.append(reason('info', 'It expires soon', f'In {days} day' + ('' if days == 1 else 's') + '. It may renew automatically.'))
        if version and version not in ('TLSv1.2', 'TLSv1.3'):
            reasons.append(reason('warn', 'An old encryption version', f'The connection used {version}. Modern sites use TLS 1.2 or 1.3.'))
        elif version:
            reasons.append(reason('ok', 'Modern encryption', f'The connection used {version.replace("TLSv", "TLS ")}.'))
        if weak:
            reasons.append(reason('warn', 'A weak certificate key', f'Its key is {key_type} {bits}-bit, signed with {str(profile.get("signature_hash") or "?").upper()}. Today’s standard is RSA 2048 or EC 256 with SHA-256.'
                                  if bits else 'Its key or signature uses an outdated algorithm.'))
        if result.get('legacy_only') is True:
            reasons.append(reason('warn', 'Only outdated encryption', 'We could connect only after allowing old encryption that current browsers are removing.'))
        if result.get('chain_completed') is True:
            reasons.append(reason('warn', 'An incomplete certificate chain', 'The server doesn’t send its intermediate certificate. Browsers fill the gap, '
                                  'but some apps and older phones will show an error. The site owner should install it.'))
        if old:
            reasons.append(reason('warn', 'It still accepts old encryption', f'The server also accepts {" and ".join(old)}. These old versions have known weaknesses. Your browser won’t use them; the site owner should turn them off.'))
        if no_redirect:
            reasons.append(reason('warn', 'The http version isn’t redirected', 'Opening the address without https:// shows the site unencrypted instead of moving you to the secure version.'))
        if validation in ('organization', 'extended') and organization:
            reasons.append(reason('ok', 'A checked organization', f'The certificate authority checked the organization behind it: {organization.rstrip(".")}.'))
    else:
        reasons.append(reason('na', 'Couldn’t connect securely', 'The site didn’t answer on HTTPS, so we couldn’t see its certificate.'
                              if code != 'dns_unavailable' else 'The name doesn’t resolve, so there was nothing to connect to.'))
    if valid is True:
        reasons.append(reason('info', 'This checks the connection only', 'A valid certificate means the connection is private. It doesn’t mean the site is honest: scam sites have them too.'))
        if issued is not None and issued < 3:
            reasons.append(reason('info', 'A brand-new certificate', 'Issued in the last few days. Sites renew certificates often, so this alone means little.'))

    if valid is False:
        # Browsers block the page behind a full-screen warning, so this is red (v10).
        tone, label, headline = 'danger', 'NOT SECURE', 'This site’s connection isn’t secure'
        summary = 'Its certificate failed verification, so browsers will warn visitors or block the page.'
        actions = ['Don’t enter passwords or payment details while the browser shows a warning.',
                   'If it is your site, renew or reinstall the certificate.']
    elif valid is True and version and version not in ('TLSv1.2', 'TLSv1.3'):
        tone, label, headline = 'caution', 'OUTDATED', 'The connection uses old encryption'
        summary = 'The certificate is valid, but the connection used an outdated protocol.'
        actions = ['If it is your site, turn on TLS 1.2 and 1.3 and turn off older versions.']
    elif valid is True and result.get('legacy_only') is True:
        tone, label, headline = 'caution', 'OUTDATED', 'The site only offers outdated encryption'
        summary = 'The certificate is valid, but the server refused every modern option, so newer browsers may refuse to open it.'
        actions = ['If it is your site, turn on TLS 1.2 or 1.3 with modern (ECDHE) cipher suites.']
    elif valid is True and weak:
        tone, label, headline = 'caution', 'OUTDATED', 'The certificate uses a weak key'
        summary = 'The certificate is valid, but its key or signature is weaker than today’s standard.'
        actions = ['If it is your site, reissue the certificate with an RSA 2048 or EC 256 key and SHA-256.']
    elif valid is True:
        # #127: private, but the owner has things to fix (old versions, no redirect): the badge says so.
        noted = any(item['tone'] == 'warn' for item in reasons)
        tone, label, headline = 'safe', 'SECURE, WITH NOTES' if noted else 'SECURE CONNECTION', 'The connection is private'
        summary = 'The certificate is valid. This says nothing about whether the site itself is honest.'
        actions = ['To check whether the site is a scam, scan its link with the link scanner.']
    else:
        tone, label, headline = 'unknown', 'NOT SURE', 'We couldn’t check the certificate'
        summary = 'We couldn’t make a secure connection to see the certificate.'
        actions = ['Check the address and try again in a few minutes.']

    def state(name, ok, bad='Failed'):
        status = states.get(name)
        # After a failed verification, an unanswered check was cut short, not skipped.
        missing = check(ok[0], 'na', 'Couldn’t confirm' if valid is False else 'Not checked')
        return check(ok[0], 'ok', ok[1]) if status == 'completed' else check(ok[0], 'bad', bad) if status == 'invalid' else missing
    checks = [state('Chain trust', ('Trusted issuer', 'Yes'), 'No'),
              state('Hostname identity', ('Matches the name', 'Yes'), 'No')]
    # One row for the validity period: the date says more than a separate "in date" yes/no.
    if days is not None and valid is not None:
        checks.append(check('Valid until', 'bad' if days < 0 else 'info' if days < 14 else 'ok',
                            f'Expired {age_text(-days)} ago' if days < 0 else f'{days} day' + ('' if days == 1 else 's') + ' left' if days < 60 else f'{age_text(days)} left'))
    else:
        checks.append(state('Validity period', ('Valid until', 'In date'), 'Expired or not yet valid'))
    if version:
        checks.append(check('Encryption', 'ok' if version in ('TLSv1.2', 'TLSv1.3') else 'warn', version.replace('TLSv', 'TLS ')))
    if valid is True:
        if result.get('legacy_only') is True:
            checks.append(check('Modern encryption offered', 'warn', 'No'))
        if result.get('chain_completed') is True:
            checks.append(check('Complete chain', 'warn', 'Intermediate missing'))
        tested = legacy.get('status') == 'completed'
        checks.append(check('Old versions off', 'warn', f'{" and ".join(old)} still on') if old
                      else check('Old versions off', 'ok', 'Yes') if tested else check('Old versions off', 'na', 'Not checked'))
        if not enforced:
            checks.append(check('Forces HTTPS', 'na', 'Not checked'))
        elif no_redirect:
            checks.append(check('Forces HTTPS', 'warn', 'No'))
        elif isinstance(hsts.get('max_age'), int) and hsts['max_age'] > 0:
            checks.append(check('Forces HTTPS', 'ok', 'Yes, with HSTS'))
        else:
            checks.append(check('Forces HTTPS', 'info', 'Yes, without HSTS'))
        if validation in ('organization', 'extended'):
            checks.append(check('Verified owner', 'ok', f'Organization: {organization[:60]}' if organization else 'An organization'))
        elif validation == 'individual':
            checks.append(check('Verified owner', 'ok', 'A person'))
        elif validation == 'domain':
            checks.append(check('Verified owner', 'info', 'Only the domain'))
        if bits and key_type:
            checks.append(check('Key', 'warn' if weak else 'ok', f'{key_type}, {bits} bits'))
    if valid is False:
        # #129: after a failed verification the other rows come from an untrusted certificate (anyone can write a
        # self-signed one for any name and date), so they are shown neutral, not as passed.
        checks = [dict(row, state='info') if row['state'] == 'ok' else row for row in checks]
    share = (f'Careful: MyScanner says the connection to {defang(host)} isn’t secure.' if tone in ('caution', 'danger')
             else f'MyScanner verified the certificate of {defang(host)}.' if tone == 'safe'
             else f'MyScanner couldn’t check the certificate of {defang(host)}.')
    return {'tone': tone, 'label': label, 'headline': headline, 'summary': summary,
            'url': {'prefix': 'https://', 'host': host, 'rest': ''},
            'reasons': ordered(reasons, limit=5), 'actions': actions, 'checks': checks, 'tally': tally(checks),
            'share_text': share + ' Check sites free at https://myscanners.com'}


WEB_FINDINGS = {
    'external_password_form': ('warn', 'It sends your password to another site', 'The login form posts to a different address than the page you are on.'),
    'password_http': ('warn', 'It asks for a password without encryption', 'The login form isn’t protected by HTTPS, so others could read it.'),
    'https_downgrade': ('warn', 'It drops the secure connection', 'It redirects from HTTPS to plain HTTP.'),
    'invalid_certificate': ('warn', 'Its certificate is invalid', 'Browsers will show a security warning on this site.'),
    'tls_http_failure': ('warn', 'The secure connection failed', 'We couldn’t verify its HTTPS connection.'),
    'unencrypted_entry': ('warn', 'The link isn’t encrypted', 'It starts with http://, so the first request isn’t private.'),
    'shortener': ('info', 'A short link', 'Short links hide where they lead; we followed it.'),
    'host_change': ('info', 'It lands on a different site', 'The link redirects to another address.'),
    'redirect_parameter': ('info', 'It carries another address inside', 'The link contains a destination address, a trick some scams use.'),
    'idn': ('info', 'Unusual characters in the name', 'International characters can imitate real site names.'),
    'unverified_phishing_report': ('info', 'An unconfirmed scam report', 'Someone reported it as phishing; reviewers haven’t confirmed it.'),
    # site-trust-v1: the URL scanner's evidence, for websites and QR links
    'web_risk_listed': ('bad', 'Google lists it as dangerous', 'Google Web Risk reports this address for phishing or malware.'),
    'gambling_site': ('warn', 'An online gambling site', 'Casino or betting content. We didn’t verify a licence; unlicensed betting is illegal in Turkey and deposits are often never paid out.'),
    'prize_offer': ('warn', 'It promises a prize or a gift', 'Prize and free-gift pages are a common way to collect card details.'),
    'fake_comments': ('warn', 'It shows fake comments', 'The page imitates social media comments to look trustworthy.'),
    'collects_card': ('warn', 'It asks for a card or phone number', 'A new or copied site asking for these details is a common scam.'),
}
# site-posture-v1 findings carry their own sentences (software versions, cookie and host names); see i18n_tr.
# USOM and URLhaus matches for the site itself (site-trust-v2): confirmed listings, with their own sentences.
LOCAL_LIST_FINDINGS = {'usom_listed', 'urlhaus_listed'}
POSTURE_FINDINGS = {'script_lookalike', 'old_software', 'mixed_content', 'cookie_flags', 'mail_spoofable'}
# Findings whose sentence names the brand or the age, so it comes from the evidence, not from this table.
WEB_TRUST_FINDINGS = {'lookalike_brand', 'new_domain', 'page_claims_brand'}


def good_site_reasons(result, codes, age_days):
    """What a clean site did right, each backed by a check that ran: never a guess."""
    tls, trust, crawl, posture = (mapping(result.get(k)) for k in ('tls', 'trust', 'crawl', 'posture'))
    risk, provider = mapping(trust.get('web_risk')), mapping(result.get('provider'))
    good = []
    if tls.get('status') == 'completed' and not codes & {'https_downgrade', 'unencrypted_entry', 'invalid_certificate', 'tls_http_failure'}:
        good.append(reason('ok', 'Secure connection', 'The site uses HTTPS with a valid certificate, so what you send is encrypted.'))
    if provider.get('status') in ('completed', 'partial') or risk.get('status') == 'not_found':
        good.append(reason('ok', 'Not on any threat list', 'None of the malware and phishing lists we checked include this site.'))
    if age_days is not None and age_days >= 730:
        good.append(reason('ok', 'A long-established site', f'The address was registered {age_text(age_days)} ago.'))
    if crawl.get('policy') == 'site-crawl-v1' and crawl.get('privacy_notice') is True:
        good.append(reason('ok', 'It has a privacy notice', 'Its pages mention a privacy or KVKK notice, as Turkish law asks of sites that collect personal data.'))
    read = crawl.get('pages_read') if isinstance(crawl.get('pages_read'), int) and not isinstance(crawl.get('pages_read'), bool) else 0
    if posture.get('policy') == 'site-posture-v1' and posture.get('status') != 'not_performed' and read \
            and posture.get('outside_scripts') == [] and not posture.get('copied_scripts'):
        good.append(reason('ok', 'No code from other sites', 'Its pages load scripts only from its own address.'))
    return good


def plain_web_report(result, source='link'):
    """For the website check and for links read from QR codes (source='qr')."""
    result = mapping(result)
    url = result.get('url') if isinstance(result.get('url'), str) else ''
    verdict = result.get('verdict')
    provider = mapping(result.get('provider'))
    tls = mapping(result.get('tls'))
    http = mapping(result.get('http'))
    findings = [f for f in result.get('findings') or [] if isinstance(f, dict) and f.get('code') in WEB_FINDINGS]
    every = [f for f in result.get('findings') or [] if isinstance(f, dict)]
    codes = {f.get('code') for f in every}
    trust = mapping(result.get('trust'))
    risk = mapping(trust.get('web_risk'))
    brand = trust.get('brand') if isinstance(trust.get('brand'), str) else ''
    # page-brand-v1: a page that calls itself a known company on someone else's address, with prizes or fake comments.
    pretends = trust.get('page_brand') if isinstance(trust.get('page_brand'), str) and 0 < len(trust.get('page_brand')) <= 40 \
        and 'page_claims_brand' in {f.get('code') for f in result.get('findings') or [] if isinstance(f, dict)} else ''
    age = mapping(trust.get('domain_age'))
    age_days = age.get('age_days') if isinstance(age.get('age_days'), int) and not isinstance(age.get('age_days'), bool) else None
    new_finding = next((f for f in every if f.get('code') == 'new_domain'), None)
    hops = len(http.get('chain')) - 1 if isinstance(http.get('chain'), list) and http.get('chain') else None
    final = http.get('final_url') if isinstance(http.get('final_url'), str) else ''
    host = (urlsplit(url).hostname or '') if url else ''
    final_host = (urlsplit(final).hostname or '') if final else ''

    reasons = []
    if pretends:
        reasons.append(reason('bad', f'It pretends to be {pretends}', f'The page shows the {pretends} brand, but the address doesn’t belong to {pretends}.'))
    if verdict == 'malicious' and not pretends and not codes & {'web_risk_listed', 'usom_listed', 'urlhaus_listed'}:
        reasons.append(reason('bad', 'Listed as a threat', 'A threat-intelligence source reports this link as malicious.'))
    if brand and 'lookalike_brand' in codes:
        reasons.append(reason('warn', f'The address copies {brand}', f'It uses the name {brand}, but it isn’t one of {brand}’s sites.'))
    if new_finding and age_days is not None:
        reasons.append(reason('warn' if new_finding.get('severity') == 'warning' else 'info', 'The site is brand new',
                              f'Its domain was registered {age_days} days ago. Scam shops and fake login pages rarely live longer than a few months.'))
    crawl = mapping(result.get('crawl'))
    pages_read = crawl.get('pages_read') if isinstance(crawl.get('pages_read'), int) and not isinstance(crawl.get('pages_read'), bool) else 0
    for item in every:
        # site-crawl-v1 findings carry their own sentences (with counts and names); see i18n_tr.
        code = str(item.get('code', ''))
        if code.startswith(('crawl_', 'fake_shop')) or code in POSTURE_FINDINGS or code in LOCAL_LIST_FINDINGS:
            if not (isinstance(item.get('title'), str) and isinstance(item.get('detail'), str)):
                continue
            kind = 'bad' if code in ('crawl_page_listed', 'crawl_malware_download') or code in LOCAL_LIST_FINDINGS else 'warn' if item.get('severity') == 'warning' else 'info'
            reasons.append(reason(kind, item['title'], item['detail']))
    for item in findings:
        kind, title, detail = WEB_FINDINGS[item['code']]
        reasons.append(reason(kind, title, detail + (f' It ends at {final_host}.' if item['code'] == 'host_change' and final_host else '')))
    if verdict == 'clean':
        reasons += good_site_reasons(result, codes, age_days) or [
            reason('ok', 'No warning signs found', 'The connection, redirects and page form checks found nothing suspicious.')]
    if verdict == 'unknown' and result.get('assessment_status') != 'completed':
        reasons.insert(0, reason('na', 'Some checks couldn’t run', 'Not every check finished, so we can’t call it safe.'))

    opening = 'this QR code’s link' if source == 'qr' else 'this website' if source == 'site' else 'this link'
    if verdict == 'malicious':
        tone, label, headline = 'danger', 'DANGEROUS', 'Don’t open this link' if source != 'site' else 'Don’t use this website'
        summary = ('Google lists it as a phishing or malware site.' if risk.get('status') == 'matched' else
                   f'It pretends to be {pretends} to collect your details.' if pretends else
                   'USOM, Türkiye’s national cyber security centre, lists it as dangerous.' if 'usom_listed' in codes else
                   'URLhaus lists it as a source of malware.' if 'urlhaus_listed' in codes else 'A threat source reports it as malicious.')
        actions = ['Don’t open it or enter any information on it.',
                   'If it is a QR code in a public place, tell the business: stickers over real codes are a common scam.' if source == 'qr'
                   else 'Tell the person who sent it.']
    elif verdict == 'suspicious':
        tone, label, headline = 'caution', 'BE CAREFUL', f'Be careful with {opening}'
        summary = (f'It copies {brand}’s name but isn’t its site.' if brand and 'lookalike_brand' in codes
                   else 'We found warning signs on the page or its connection.')
        actions = ['Don’t enter passwords or payment details on it.',
                   'For payments, type the company’s address yourself instead of using the QR code.' if source == 'qr'
                   else 'Open important sites by typing the address yourself.']
    elif verdict == 'clean':
        tone, label, headline = 'safe', 'NO WARNING SIGNS', 'No warning signs found'
        summary = (f'We read {pages_read} of its pages and checked the sites they link to; nothing looked suspicious. This isn’t a guarantee.'
                   if pages_read > 1 else 'Its connection and page looked normal. This isn’t a guarantee.')
        actions = ['Check that the address shown is the one you expected before signing in or paying.']
    else:
        tone, label, headline = 'unknown', 'NOT SURE', f'We couldn’t fully check {opening}'
        summary = 'Not every check finished, so we can’t say it is safe.'
        actions = ['Check the address carefully before entering anything.', 'Try again in a few minutes.']

    tls_status = tls.get('status')
    checks = [
        check('Threat lists', 'bad', 'Listed') if verdict == 'malicious' and (not pretends or codes & {'web_risk_listed', 'usom_listed', 'urlhaus_listed'}) else
        check('Threat lists', 'info', 'Unconfirmed report') if 'unverified_phishing_report' in codes else
        check('Threat lists', 'ok', 'Not listed') if provider.get('status') in ('completed', 'partial') or risk.get('status') == 'not_found'
        or (mapping(trust.get('lists')) and all(v == 'not_found' for v in mapping(trust.get('lists')).values())) else
        check('Threat lists', 'na', 'Not checked') if risk.get('status') == 'unavailable' else
        check('Threat lists', 'na', 'Not requested') if provider.get('status') == 'not_requested' else check('Threat lists', 'na', 'Not checked'),
        check('Secure connection', 'ok', 'Valid HTTPS') if tls_status == 'completed' and not codes & {'https_downgrade', 'unencrypted_entry'} else
        check('Secure connection', 'warn', 'Not secure') if tls_status == 'invalid' or codes & {'https_downgrade', 'unencrypted_entry', 'invalid_certificate', 'tls_http_failure'} else
        check('Secure connection', 'na', 'Not checked'),
        check('Password forms', 'warn', 'Unsafe') if codes & {'external_password_form', 'password_http'} else check('Password forms', 'ok', 'Nothing unsafe'),
        check('Redirects', 'info', f'{hops}') if hops else check('Redirects', 'ok', 'None') if hops == 0 else check('Redirects', 'na', 'Not checked'),
    ]
    if crawl.get('policy') == 'site-crawl-v1' and crawl.get('status') != 'not_performed':
        downloads = [d for d in crawl.get('downloads') or [] if isinstance(d, dict)]
        shop = mapping(crawl.get('shop'))
        found = crawl.get('downloads_found') if isinstance(crawl.get('downloads_found'), int) else len(downloads)
        checks += [
            check('Pages read', 'ok' if pages_read else 'na', f'{pages_read}' if pages_read else 'Not checked'),
            check('Links to other sites', 'bad', 'Dangerous') if crawl.get('listed_links') else
            check('Links to other sites', 'warn', 'Look-alike') if crawl.get('lookalike_links') else
            check('Links to other sites', 'info', 'Betting') if crawl.get('betting_links') else
            check('Links to other sites', 'ok', f'{crawl.get("external_sites", 0)} sites') if crawl.get('external_sites') else
            check('Links to other sites', 'ok', 'None'),
            check('Downloads', 'bad', 'Malware') if 'crawl_malware_download' in codes else
            check('Downloads', 'info', f'{found} files') if found else check('Downloads', 'ok', 'None'),
        ]
        libraries = mapping(crawl.get('libraries'))
        if libraries:
            checks.append(check('JavaScript libraries', 'info', 'Known flaws') if libraries.get('found') else
                          check('JavaScript libraries', 'ok', 'No known flaws') if libraries.get('status') == 'checked' else
                          check('JavaScript libraries', 'na', 'Not checked'))
        signs = mapping(crawl.get('hack_signs'))
        if 'hack_signs' in crawl:
            checks.append(check('Signs of hacking', 'warn', 'Spread malware') if 'crawl_malware_host' in codes else
                          check('Signs of hacking', 'info', f'{len(signs)} signs' if len(signs) > 1 else '1 sign') if signs else
                          check('Signs of hacking', 'ok', 'None found'))
        if shop.get('not_judged'):
            checks.append(check('Online shop', 'na', 'Foreign version'))
        elif shop:
            have = 5 - len(shop.get('missing') or [])
            checks.append(check('Online shop', 'warn', 'Fake shop signs') if shop.get('fake_signs') else
                          check('Online shop', 'ok' if have >= 3 else 'info', f'{have} of 5 details'))
    posture = mapping(result.get('posture'))
    if posture.get('policy') == 'site-posture-v1' and posture.get('status') != 'not_performed':
        place, mail = mapping(posture.get('hosting')), mapping(posture.get('mail'))
        where = ', '.join(str(v) for v in (place.get('country'), place.get('network')) if isinstance(v, str) and v)
        software = [t for t in posture.get('technology') or [] if isinstance(t, dict) and t.get('source') != 'Server']
        outside = posture.get('outside_scripts') if isinstance(posture.get('outside_scripts'), list) else []
        checks += [
            check('Hosted in', 'info', f'Behind {place.get("network")}'[:60]) if place.get('cdn') and isinstance(place.get('network'), str) else
            check('Hosted in', 'info', where[:60]) if place.get('status') == 'completed' and where else check('Hosted in', 'na', 'Not checked'),
            check('Email in its name', 'ok', 'Protected') if mail.get('protected') is True else
            check('Email in its name', 'info', 'Not protected') if mail.get('status') == 'completed' else check('Email in its name', 'na', 'Not checked'),
            check('Software', 'info', 'Old version') if posture.get('old_software') else
            check('Software', 'ok', str(software[0].get('name'))[:40]) if software else check('Software', 'na', 'Not shown'),
            check('Scripts from other sites', 'warn', 'Copied address') if posture.get('copied_scripts') else
            check('Scripts from other sites', 'ok', f'{len(outside)} sites') if outside else check('Scripts from other sites', 'ok', 'None'),
        ]
        if 'crawl' in result and mapping(result.get('crawl')).get('pages_read'):
            checks.append(check('Privacy notice', 'ok', 'Found') if mapping(result.get('crawl')).get('privacy_notice') else check('Privacy notice', 'info', 'Not found'))
    if trust:
        scam = codes & {'gambling_site', 'prize_offer', 'fake_comments', 'collects_card'}
        checks += [
            check('Copies a brand’s name', 'warn', brand) if brand else check('Copies a brand’s name', 'bad', pretends) if pretends else
            check('Copies a brand’s name', 'ok', 'No'),
            check('Domain age', 'warn' if new_finding and new_finding.get('severity') == 'warning' else 'info' if new_finding else 'ok',
                  f'{age_days} days') if age_days is not None and age_days < 365 else
            check('Domain age', 'ok', f'{age_days // 365} years' if age_days >= 730 else '1 year') if age_days is not None else
            check('Domain age', 'na', 'Not published'),
            check('Page content', 'warn', 'Scam signs') if scam else
            check('Page content', 'ok', 'Nothing suspicious') if mapping(result.get('content')).get('status') == 'completed' else
            check('Page content', 'na', 'Not checked'),
        ]
    if source == 'site':  # a website check is shared as a website, with the site checker at the end
        share = (f'Warning: MyScanner rates this website as dangerous: {defang(url)}. Don’t use it.' if tone == 'danger'
                 else f'Careful: MyScanner found warning signs on this website: {defang(url)}.' if tone == 'caution'
                 else f'MyScanner found no warning signs on this website: {defang(url)}.' if tone == 'safe'
                 else f'MyScanner couldn’t fully check this website: {defang(url)}.')
        return {'tone': tone, 'label': label, 'headline': headline, 'summary': summary,
                'url': url_parts(url) if url else {'prefix': '', 'host': host, 'rest': ''},
                'reasons': ordered(reasons, limit=5), 'actions': actions, 'checks': checks, 'tally': tally(checks),
                'share_text': share + ' Check sites free at https://myscanners.com'}
    share = (f'Warning: MyScanner rates this link as dangerous: {defang(url)}. Don’t open it.' if tone == 'danger'
             else f'Careful: MyScanner found warning signs on this link: {defang(url)}.' if tone == 'caution'
             else f'MyScanner found no warning signs on this link: {defang(url)}.' if tone == 'safe'
             else f'MyScanner couldn’t fully check this link: {defang(url)}.')
    return {'tone': tone, 'label': label, 'headline': headline, 'summary': summary,
            'url': url_parts(url) if url else {'prefix': '', 'host': host, 'rest': ''},
            'reasons': ordered(reasons, limit=5), 'actions': actions, 'checks': checks, 'tally': tally(checks),
            'share_text': share + ' Check links free at https://myscanners.com'}


def plain_subdomain_report(result):
    """Discovery lists hostnames; it is not a safety verdict, so the tone is informational."""
    result = mapping(result)
    domain = result.get('domain') if isinstance(result.get('domain'), str) else ''
    count = lambda key: result.get(key) if isinstance(result.get(key), int) and not isinstance(result.get(key), bool) else 0
    found, active, redirects = count('total_found'), count('active_count'), count('redirect_count')
    errors, checked = count('dns_error_count'), count('total_checked')
    groups = mapping(result.get('subdomains'))
    dns_only = len(groups.get('dns_only') or []) if isinstance(groups.get('dns_only'), list) else 0
    http_errors = len(groups.get('http_error') or []) if isinstance(groups.get('http_error'), list) else 0
    wildcard = mapping(result.get('wildcard')).get('detected') is True
    sources = [s for s in result.get('sources') or [] if isinstance(s, dict)]
    ct = next((s for s in sources if 'Certificate' in str(s.get('name'))), {})
    partial = result.get('assessment_status') != 'completed'
    if result.get('domain_exists') is False and not found:
        return {'tone': 'info', 'label': 'NO SUCH DOMAIN', 'headline': 'This domain doesn’t exist',
                'summary': f'{domain} isn’t registered or has no DNS, so it has no subdomains. Check the spelling.',
                'url': {'prefix': '', 'host': domain, 'rest': ''}, 'why_title': 'What we found',
                'reasons': [reason('info', 'The domain doesn’t exist', 'DNS has no record of it, so no name under it can exist either.')],
                'actions': ['Check the spelling of the domain.',
                            'If a message or a link used this name, it was made up: treat it as a scam.'],
                'checks': [check('Domain exists', 'bad', 'No'), check('Subdomains found', 'info', '0')],
                'tally': f'{checked} names checked' if checked else '', 'share_text': ''}

    # subdomain-evidence-v4: threat lists for each name, takeover evidence, certificate problems.
    listed = [h for h in result.get('listed') or [] if isinstance(h, str)]
    takeover = mapping(result.get('takeover'))
    at_risk = takeover.get('count') if isinstance(takeover.get('count'), int) and not isinstance(takeover.get('count'), bool) else 0
    details = [mapping(d) for d in takeover.get('details') or [] if isinstance(d, dict)] if takeover.get('owner') is True else []
    risky = [d for d in details if d.get('confidence') != 'possible']
    possible = [d for d in details if d.get('confidence') == 'possible' and isinstance(d.get('host'), str)]
    problems = [mapping(p) for p in result.get('certificate_problems') or [] if isinstance(p, dict) and isinstance(p.get('host'), str)]
    invalid = [p['host'] for p in problems if p.get('problem') == 'invalid']
    expiring = [p['host'] for p in problems if p.get('problem') == 'expires_soon']
    lists = mapping(result.get('lists'))
    names = lambda hosts: ', '.join(defang(h) for h in hosts[:3]) + (f' (+{len(hosts) - 3})' if len(hosts) > 3 else '')

    reasons = []
    if listed:
        reasons.append(reason('bad', 'Listed as harmful', f'{names(listed)} ' + ('is' if len(listed) == 1 else 'are')
                              + ' on a threat list (USOM or URLhaus): likely hacked or used for scams.'))
    if risky:
        for item in risky[:3]:
            host = item.get('host') if isinstance(item.get('host'), str) else ''
            provider = item.get('provider') if isinstance(item.get('provider'), str) else 'a hosting service'
            reasons.append(reason('warn', f'{defang(host)} can be taken over',
                                  f'It points to {provider}, where nothing is set up any more: anyone could claim it there and publish under your name. '
                                  'Delete the DNS record or set the service up again.'))
    for item in possible[:2]:
        reasons.append(reason('info', f'{defang(item["host"])} points to an unused GitHub Pages address',
                              'Unless the domain is verified in your GitHub organisation, anyone could publish there. Verify it at GitHub or delete the DNS record.'))
    if at_risk and not risky:
        reasons.append(reason('warn', 'A subdomain may be open to takeover',
                              f'{at_risk} name' + (' points' if at_risk == 1 else 's point') + ' to a hosting service where nothing is set up any more. '
                              'To protect the owner we don’t name it here; the owner sees it here after verifying the domain in MyScanner Business.'))
    if invalid:
        reasons.append(reason('info', 'Certificates that don’t verify', f'{names(invalid)}: fine if these aren’t websites (mail, VPN); if people open them in a browser, they get a security warning.'))
    if expiring:
        reasons.append(reason('info', 'Certificates expire soon', f'{names(expiring)}: less than 14 days left.'))
    if found:
        reasons.append(reason('info', f'{found} subdomain' + ('' if found == 1 else 's') + ' found',
                              f'{active} answer as websites' + (f', {redirects} redirect elsewhere' if redirects else '') + '.'))
    else:
        reasons.append(reason('info', 'No subdomains found', f'None of the {checked} names we tried exist.'))
    if wildcard:
        reasons.append(reason('warn', 'Every name seems to exist', 'The domain answers for any made-up name (a wildcard), so some results may not be real separate sites.'))
    if http_errors:
        reasons.append(reason('info', f'{http_errors} show' + ('s' if http_errors == 1 else '') + ' an error page', 'Error pages can mean forgotten or broken services.'))
    if partial:
        reasons.insert(0, reason('na', 'This is a sample', 'We check a limited set of likely names, so there may be more subdomains.'))

    actions = ['Check any subdomain you don’t recognise with the “Inspect URL” button.',
               'If this is your domain, remove subdomains you no longer use: forgotten ones are a common way in for attackers.']
    if wildcard:
        actions.insert(0, 'Treat the list with care: the wildcard makes made-up names look real.')
    if at_risk and not risky:
        actions.insert(0, 'If this is your domain, verify it in MyScanner Business to see which name is at risk.')
    if risky:
        actions.insert(0, 'Remove the DNS record of each name at risk, or claim it again at the hosting service, today.')
    if listed:
        actions.insert(0, 'Don’t open the listed subdomains. If this is your domain, clean the hacked site and ask USOM or URLhaus to remove it.')
    checks = [check('Subdomains found', 'info', str(found)), check('Answer as websites', 'info', str(active))]
    if 'unavailable' in lists.values():
        checks.append(check('On threat lists', 'bad', str(len(listed))) if listed else check('On threat lists', 'na', 'Partly checked'))
    elif lists:
        checks.append(check('On threat lists', 'bad' if listed else 'ok', str(len(listed)) if listed else 'None'))
    if 'takeover' in result:
        checks.append(check('Takeover risk', 'warn' if at_risk else 'ok', str(at_risk) if at_risk else 'None found'))
    if 'certificate_problems' in result:
        checks.append(check('Certificate problems', 'info' if problems else 'ok',
                            str(len(invalid) + len(expiring)) if problems else 'None'))
    if redirects:
        checks.append(check('Redirect elsewhere', 'info', str(redirects)))
    if dns_only:
        checks.append(check('Name only, no website', 'info', str(dns_only)))
    checks.append(check('Wildcard', 'warn', 'Yes') if wildcard else check('Wildcard', 'ok', 'No'))
    checks.append(check('Certificate history', 'ok', 'Used') if ct.get('status') == 'completed'
                  else check('Certificate history', 'na', 'Not requested' if ct.get('status') == 'not_requested' else 'Not available'))
    if errors:
        checks.append(check('Lookups that failed', 'na', str(errors)))
    tone, label, headline = 'info', 'DISCOVERY', f'{found} subdomain' + ('' if found == 1 else 's') + ' found'
    summary = 'This lists names under the domain. It is not a safety check of each one; inspect the ones you don’t recognise.'
    if listed:
        tone, label = 'danger', 'LISTED SUBDOMAIN'
        headline = f'{len(listed)} subdomain' + (' is' if len(listed) == 1 else 's are') + ' listed as harmful'
        summary = 'A threat list reports harmful pages under this domain. The main site may be fine, but avoid the listed names.'
    elif at_risk:
        tone, label = 'caution', 'TAKEOVER RISK'
        headline = 'A subdomain can be taken over' if at_risk == 1 else f'{at_risk} subdomains can be taken over'
        summary = 'A name under this domain points to a hosting service where nothing is set up any more, so someone else could claim it.'
    return {'tone': tone, 'label': label, 'headline': headline,
            'summary': summary,
            'url': {'prefix': '', 'host': domain, 'rest': ''},
            'why_title': 'What we found',
            'reasons': ordered(reasons, limit=5), 'actions': actions, 'checks': checks, 'tally': f'{checked} names checked' if checked else '',
            'share_text': ''}


# qr-payload-v1: what each signal means, in plain words (keys are services/qr_payload.py codes).
QR_SIGNALS = {
    'listed_link': ('bad', 'A link in it is on a threat list', 'USOM or URLhaus lists a link inside this code as dangerous.'),
    'script': ('bad', 'It tries to run code', 'Real QR codes don’t contain scripts. This one could run code in your browser or app.'),
    'install_outside_store': ('bad', 'It installs an app from outside the App Store', 'Apps installed this way skip Apple’s checks. Scammers use them to take over phones.'),
    'payment_damaged': ('warn', 'The payment code is damaged', 'It starts like a bank payment code but its contents don’t follow the standard.'),
    'crc_mismatch': ('warn', 'The payment code’s check digits don’t match', 'Its contents were changed after it was made, or it is damaged. Don’t pay with it.'),
    'iban_invalid': ('warn', 'The IBAN isn’t valid', 'Its check digits don’t add up, so it was mistyped or changed.'),
    'crypto': ('warn', 'Crypto payments can’t be undone', 'If this code isn’t from someone you trust, the money can’t be cancelled or refunded. Scams often ask for crypto.'),
    'premium_number': ('warn', 'A premium-rate number', 'Numbers starting 0900 or 0898 charge high fees per minute or per message.'),
    'short_code': ('warn', 'A short SMS number', 'Texting a short number can sign you up for a paid service.'),
    'otp': ('warn', 'It adds a sign-in code to your authenticator app', 'Only scan it on the site where you are setting up two-step login. A code from a message or a stranger could let someone else into your account.'),
    'file_link': ('warn', 'It points to a file on your phone', 'Normal QR codes don’t open files on the phone.'),
    'wifi_open': ('warn', 'An open network without a password', 'Others on it may see what you do. Don’t sign in to your bank on it.'),
    'wifi_wep': ('warn', 'Outdated Wi-Fi security (WEP)', 'WEP can be broken in minutes, so others could read your traffic.'),
    'wifi_free_name': ('info', 'A “free” or guest network name', 'Anyone can name a network this way. Ask the staff whether it is really theirs.'),
    'wifi_hidden': ('info', 'A hidden network', 'The network doesn’t show its name. That is unusual for a public network.'),
    'foreign_number': ('info', 'A foreign number', 'Calls and messages to it may cost more.'),
    'foreign_currency': ('info', 'Not in Turkish lira', 'The payment is in another currency, so your bank may add fees.'),
    'amount_open': ('info', 'No amount is set', 'You type the amount yourself. Check it carefully before you confirm.'),
    'iban_unknown_bank': ('info', 'A bank we don’t recognise', 'The IBAN is valid but its bank code isn’t on our list of Turkish banks.'),
    'app_link': ('info', 'It opens an app', 'Scanning it on your phone would open another app instead of a website.'),
    'app_store': ('info', 'It opens an app store page', 'Check the app’s name and maker before you install it.'),
}
QR_TYPES = {
    # type: (label, headline, summary, actions)
    'payment': ('PAYMENT CODE', 'A payment request', 'This is a bank payment code. Your bank app would fill in these details; nothing has been paid.',
                ['Before you confirm, check that your bank app shows the same name and amount.',
                 'Only pay with codes you got from the business itself, not from a message or a sticker on top of another code.']),
    'iban': ('BANK ACCOUNT', 'A bank account number', 'The code contains an IBAN. Nothing has been sent.',
             ['Before you send money, check that the name your bank app shows is the person or business you expect.']),
    'crypto': ('CRYPTO PAYMENT', 'A crypto payment request', 'The code asks your wallet to send cryptocurrency. Nothing has been sent.',
               ['Only pay if you know who made this code and why.',
                'Check the whole address in your wallet, not just the first and last characters.']),
    'wifi': ('WI-FI', 'A Wi-Fi network', 'The code would connect your phone to a Wi-Fi network. We didn’t connect.',
             ['Ask the staff whether this is really their network.', 'Use mobile data for banking and payments on public Wi-Fi.']),
    'sms': ('TEXT MESSAGE', 'A ready-made text message', 'The code would open your messages app with this text filled in. Nothing was sent.',
            ['Read the number and the message before you press send.']),
    'phone': ('PHONE CALL', 'A phone number to call', 'The code would start a call. We didn’t call.',
              ['Check the number before you call.']),
    'email': ('EMAIL', 'A ready-made email', 'The code would open your email app with a new message. Nothing was sent.',
              ['Check the address before you send anything.']),
    'app': ('APP LINK', 'A link that opens an app', 'The code would open an app on your phone. Nothing was opened.',
            ['Only continue if you expected this app to open.']),
    'otp': ('SIGN-IN CODE', 'A two-step login setup code', 'The code adds an account to an authenticator app. We hid its secret.',
            ['Only add it if you are setting up two-step login right now on that site.']),
    'location': ('LOCATION', 'A place on the map', 'The code would open a map at these coordinates.',
                 ['Check the place on the map before you go there.']),
    'contact': ('CONTACT', 'A contact card', 'The code adds a contact. We didn’t read or keep its details.',
                ['Check the name and number before you save the contact.']),
    'link': ('WEB LINK', 'A web link', 'The code opens a website. Scan the link fully to check the page itself.',
             ['Scan the link fully before you open it.']),
    'script': ('DANGEROUS', 'Don’t use this QR code', 'It contains code that could run in your browser or app.',
               ['Don’t scan it with another app.', 'If it is in a public place, tell the business.']),
    'text': ('TEXT', 'Plain text', 'The code contains only text. Nothing was opened.',
             ['If the text asks you to call, pay or sign in, check that it really came from the business.']),
}
QR_FACTS = {'Pays to', 'City', 'Amount', 'Country', 'IBAN', 'Bank', 'Code type', 'Coin', 'Token', 'Note', 'Network name',
            'Security', 'Password', 'Number', 'Message', 'Sends to', 'Subject', 'Opens', 'Link', 'App', 'Account', 'For',
            'Secret', 'Coordinates', 'Kind', 'Length', 'Links'}
# Fact values that are our own words (translated); every other value is data from the code.
QR_VALUES = {'One payment', 'Reusable', 'Not stated', 'None', 'Included (hidden)', 'An app on the phone',
             'App installer', 'A file on the phone'}


def plain_qr_report(result):
    """A QR code that isn't a web link (services/qr_payload.py): what it would do, and its warning signs."""
    result = mapping(result)
    kind = result.get('type') if result.get('type') in QR_TYPES else 'text'
    signals = [s for s in result.get('signals') or [] if s in QR_SIGNALS]
    name = result.get('name') if isinstance(result.get('name'), str) else ''
    facts = [f for f in result.get('facts') or [] if isinstance(f, (list, tuple)) and len(f) == 2
             and f[0] in QR_FACTS and isinstance(f[1], str)]
    label, headline, summary, actions = QR_TYPES[kind]
    actions = list(actions)
    reasons = [reason(*QR_SIGNALS[s]) for s in signals]
    reasons.append(reason('info', 'Nothing was opened', 'We only read the text inside the code. Nothing was paid, called, sent or connected.'))
    severity = 'bad' if kind == 'script' or any(QR_SIGNALS[s][0] == 'bad' for s in signals) else \
        'warn' if any(QR_SIGNALS[s][0] == 'warn' for s in signals) else 'info'
    if kind == 'payment' and name:
        headline = f'A payment request to {name}'
    if severity == 'bad':
        tone, label, headline = 'danger', 'DANGEROUS', 'Don’t use this QR code'
        if 'listed_link' in signals:
            summary = 'It contains a link on a threat list.'
        elif 'install_outside_store' in signals:
            summary = 'It would install an app from outside the App Store.'
        actions = ['Don’t open it with another app.', 'If it is in a public place, tell the business: stickers over real codes are a common scam.']
    elif severity == 'warn':
        tone = 'caution'
        if set(signals) & {'crc_mismatch', 'payment_damaged', 'iban_invalid'}:
            headline, summary = 'Don’t pay with this code', 'The payment details in it are damaged or were changed.'
            actions = ['Ask the business for a new code, or type the details in your bank app yourself.']
    else:
        tone = 'info'

    weak_wifi = bool({'wifi_open', 'wifi_wep'} & set(signals))
    checks = [check(n, 'warn' if n == 'Security' and weak_wifi else 'info', v) for n, v in facts]
    if kind == 'payment' and 'payment_damaged' not in signals:
        checks.append(check('Check digits', 'warn', 'Don’t match') if 'crc_mismatch' in signals else check('Check digits', 'ok', 'Match'))
    if any(n == 'IBAN' for n, _ in facts):
        checks.append(check('IBAN check', 'warn', 'Not valid') if 'iban_invalid' in signals else check('IBAN check', 'ok', 'Valid'))
    if 'premium_number' in signals:
        checks.append(check('Number type', 'warn', 'Premium rate'))
    elif 'short_code' in signals:
        checks.append(check('Number type', 'warn', 'Short code'))
    lists = mapping(result.get('lists'))
    if lists:
        checks.append(check('Links on threat lists', 'bad', 'Listed') if 'matched' in lists.values() else
                      check('Links on threat lists', 'ok', 'Not listed') if all(v == 'not_found' for v in lists.values()) else
                      check('Links on threat lists', 'na', 'Not checked'))
    # Only a danger is worth sharing; payment details, network names and numbers stay private.
    share = ('Warning: this QR code is dangerous. MyScanner found a threat in it. Don’t scan it. Check QR codes free at https://myscanners.com'
             if tone == 'danger' else '')
    return {'tone': tone, 'label': label, 'headline': headline, 'summary': summary,
            'url': {'prefix': '', 'host': name[:80], 'rest': ''},
            'reasons': ordered(reasons, limit=5), 'actions': actions, 'checks': checks, 'tally': tally(checks),
            'share_text': share}
