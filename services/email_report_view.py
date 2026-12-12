"""Plain-language summary shown at the top of an email address report.

Like the URL and file summaries: every sentence maps to a recorded DNS,
blocklist, registration or probe result, and the verdict itself is never
changed. A well-configured domain says nothing about who is behind an address.
"""
from services.url_assessment import mapping
from services.web_risk import validated_observation
from services.url_report_view import age_text, tally, whole

VERDICTS = {
    'dangerous': ('danger', 'DANGEROUS', 'A threat source flags this domain'),
    'no_domain': ('danger', 'NOT A REAL ADDRESS', 'This address can’t receive email'),
    'review': ('caution', 'BE CAREFUL', 'Be careful with this address'),
    'unknown': ('unknown', 'NOT SURE', 'We couldn’t fully check this address'),
    'no_indicators': ('safe', 'NO WARNING SIGNS', 'No warning signs found'),
}


def plain_email_report(report):
    report = mapping(report)
    assessment, dns = mapping(report.get('assessment')), mapping(report.get('dns'))
    smtp, lists, domain_info = mapping(report.get('smtp')), mapping(report.get('blacklist')), mapping(report.get('domain_info'))
    verdict = assessment.get('verdict') if assessment.get('verdict') in VERDICTS else 'unknown'
    tone, label, headline = VERDICTS[verdict]
    young_disguise = assessment.get('young_disguise') if isinstance(assessment.get('young_disguise'), str) else ''
    email = report.get('email') if isinstance(report.get('email'), str) else ''
    domain = report.get('domain') if isinstance(report.get('domain'), str) else (email.rsplit('@', 1)[-1] if '@' in email else '')
    no_domain = verdict == 'no_domain'
    mx, spf, dmarc = mapping(dns.get('mx')), mapping(dns.get('spf')), mapping(dns.get('dmarc'))
    null_mx = any(isinstance(r, dict) and r.get('exchange') in ('', '.') for r in (mx.get('records') if isinstance(mx.get('records'), list) else []))
    private_mx = any(isinstance(h, dict) and h.get('unsafe_addresses') for h in (mx.get('infrastructure') if isinstance(mx.get('infrastructure'), list) else []))
    spf_missing, dmarc_missing = spf.get('status') == 'not_found', dmarc.get('status') == 'not_found'
    broken = [name for name, value in (('SPF', spf), ('DMARC', dmarc)) if mapping(value.get('audit')).get('configuration_valid') is False]
    monitoring = dmarc.get('status') == 'found' and dmarc.get('policy') == 'none'
    threat_lists = lists.get('kind') == 'threat_lists'  # USOM and URLhaus for the domain (email-evidence-v7)
    listed = lists.get('is_blacklisted') is True
    listed_on = ', '.join(s for s in lists.get('blacklisted_on') or [] if isinstance(s, str))[:120]
    # URLhaus lists links, not domains (email-evidence-v9): malware links on the domain are a warning, or only a note
    # on a domain registered 5+ years ago (a site hacked once).
    malware_links = threat_lists and bool(lists.get('malware_links_on'))
    lists_answered = lists.get('coverage_status') == 'completed' or bool(lists.get('clean_on')) or listed
    disposable, free = report.get('is_disposable') is True, report.get('is_free') is True
    age = whole(domain_info.get('age_days')) if not domain_info.get('error') else None
    rejected = smtp.get('coverage_status') == 'checked' and smtp.get('valid') is False
    accepted = smtp.get('coverage_status') == 'checked' and smtp.get('valid') is True
    missing = [m for m in assessment.get('missing_checks') or [] if isinstance(m, str)]
    names = [n for n in report.get('name_signals') or [] if isinstance(n, dict)]
    copied = next((n for n in names if n.get('code') in ('provider_typo', 'homograph_name', 'lookalike_name', 'brand_in_subdomain', 'scheme_in_name', 'brand_in_name')), None)
    brand = (copied or {}).get('brand_name') or ''
    copy_found = bool(copied) and assessment.get('copies_brand') is True
    local_brand = assessment.get('local_brand') if isinstance(assessment.get('local_brand'), str) else ''
    if local_brand and not brand:
        brand = local_brand
    local_free = any(n.get('code') == 'brand_in_local' and n.get('free') for n in report.get('local_signals') or [] if isinstance(n, dict))
    web_risk = validated_observation(report.get('web_risk'))
    google_listed = web_risk.get('status') == 'matched' and any(t in ('SOCIAL_ENGINEERING', 'MALWARE', 'UNWANTED_SOFTWARE') for t in web_risk.get('threat_types') or [])

    reasons = []
    def add(kind, title, detail):
        reasons.append({'tone': kind, 'title': title, 'detail': detail})
    if google_listed:
        add('bad', 'Google lists this domain as dangerous', 'Google Web Risk lists the website on this domain for phishing or malware.')
    if copy_found:
        code = copied.get('code')
        add('bad' if verdict == 'dangerous' else 'warn', 'It copies a well-known name',
            f'The domain is one letter off {brand}’s ({copied.get("real")}), to pass as a real {brand} address.' if code == 'provider_typo' and brand and isinstance(copied.get('real'), str)
            else 'The domain uses look-alike letters from another alphabet to copy a well-known name.' if code == 'homograph_name'
            else f'The domain copies {brand}’s name with swapped letters or numbers.' if code == 'lookalike_name' and copied.get('strong') and brand
            else f'The domain is one letter away from {brand}’s name.' if code == 'lookalike_name' and brand
            else f'The domain starts with {brand}’s address to look official, but it is a different domain.' if code == 'brand_in_subdomain' and brand
            else f'The domain uses {brand}’s name, but it isn’t one of {brand}’s known domains.' if brand
            else 'The domain is made to look like a well-known company’s.')
    if local_brand:
        add('bad' if verdict == 'dangerous' else 'warn', 'A company name appears before @',
            f'It says {local_brand}, but it is a free email address anyone can open. This does not verify affiliation with {local_brand}.' if local_free
            else f'It says {local_brand}, but the address is on {domain or "another domain"}, which isn’t one of {local_brand}’s domains.')
    elif assessment.get('machine_local') is True:
        add('warn', 'A machine-made sender name', 'The part before @ holds a long random code. Mass phishing mail is sent from addresses like this.')
    if no_domain:
        add('bad', 'The domain doesn’t exist', f'{domain or "The domain"} did not resolve in DNS. Incoming delivery could not be established. Check for a typo.')
    if null_mx:
        add('bad', 'This domain doesn’t accept email', 'Its owner has declared that it never receives mail.')
    elif mx.get('status') == 'not_found' and not no_domain:
        add('warn', 'No mail server listed', 'The domain has no mail (MX) record, so email to this address may not arrive.')
    if private_mx:
        add('warn', 'Its mail server points to a private address', 'A normal mail server is reachable on the internet. This setup is unusual.')
    if disposable:
        add('warn', 'A throwaway address', 'The domain hands out temporary inboxes that disappear after a while. Spammers and fake accounts use them.')
    if listed and threat_lists:
        add('bad', 'Listed as harmful', f'{listed_on or "A threat list"} lists this domain as harmful (phishing or malware).')
    if malware_links and age is not None and age >= 5 * 365:
        add('info', 'Malware links were found on it once', 'URLhaus recorded malware links on this long-standing domain. It may have been hacked once; that says little about its email.')
    elif malware_links:
        add('warn', 'Malware links were found on it', 'URLhaus recorded links on this domain that spread malware. The site may have been hacked; that doesn’t make every message from it a scam.')
    elif listed:
        add('warn', 'Its mail server is on a spam blocklist', (f'{listed_on} lists' if listed_on else 'A blocklist lists') + ' a server this domain uses. That is about the server, not proof this person is a scammer.')
    # A domain that doesn't exist can't be spoofed or misconfigured: "not a real address" says it all.
    if (spf_missing or dmarc_missing) and not no_domain:
        which = 'SPF or DMARC' if spf_missing and dmarc_missing else 'SPF' if spf_missing else 'DMARC'
        add('warn', 'Email from this domain is easy to fake', f'The domain has no {which} protection, so anyone can send mail pretending to be from it.')
    if broken and not no_domain:
        add('warn', 'Its anti-spoofing setup has errors', f'The {" and ".join(broken)} record' + ('s are' if len(broken) > 1 else ' is') + ' misconfigured, so fake mail may not be stopped.')
    if age is not None and age < 30:
        add('warn', 'A brand-new domain', f'It was registered {age_text(age)} ago. Scam addresses often use new domains.')
    if rejected:
        add('warn', 'The mail server rejected this address', 'The mailbox probably doesn’t exist.')
    if verdict == 'no_indicators':
        if mx.get('status') == 'found' and not null_mx:
            add('ok', 'Set up to receive email', 'The domain has working mail servers.')
        if listed is False and lists_answered and not malware_links:
            add('ok', 'Not on threat lists', 'USOM and URLhaus don’t list this domain.') if threat_lists else \
                add('ok', 'Not on spam blocklists', 'None of the blocklists that answered list its mail servers.')
        if age is not None and age >= 730:
            add('ok', 'An established domain', f'It was registered {age_text(age)} ago.')
    if free and not no_domain:
        add('info', 'A free email service', 'Anyone can create an address here, so the name alone doesn’t prove who it belongs to.')
    if monitoring and not dmarc_missing and verdict != 'no_domain':
        add('info', 'Fake-mail protection only monitors', 'Its DMARC policy reports fake mail but doesn’t block it. Common, even at large providers.')
    if verdict == 'unknown' and missing:
        reasons.insert(0, {'tone': 'na', 'title': 'Some checks couldn’t run',
                           'detail': f'{len(missing)} check' + (' was' if len(missing) == 1 else 's were') + ' unavailable, so we can’t say it’s fine.'})
    rank = {'na': 0, 'bad': 1, 'warn': 2, 'ok': 3, 'info': 4}
    reasons = sorted(reasons, key=lambda r: rank[r['tone']])[:4]

    spoofable = spf_missing or dmarc_missing or bool(broken)
    if no_domain:
        summary = 'The part after the @ isn’t a real domain, so no email can reach this address.'
        actions = ['Check the address for a typo.', 'If someone gave you this address, ask them for a working one.',
                   'Don’t trust a message that claims to come from it.']
    elif verdict == 'dangerous':
        summary = ('Google Web Risk flags this domain’s website. This does not verify the sender or every message from this address.' if google_listed
                   else f'{listed_on or "A threat list"} lists this domain as harmful. Treat messages from it as a scam.' if listed and threat_lists
                   else f'The domain was registered recently and is made to look like {young_disguise}’s. Treat messages from it as a scam.' if young_disguise
                   else 'The saved report marked this address as dangerous. Review its recorded evidence before acting.')
        if young_disguise and not google_listed:
            headline = 'This address looks like a scam'
        actions = ['Don’t click links, open attachments or reply to messages from this address.',
                   f'To reach {brand}, use its official app or type its website yourself.' if brand else 'Contact the company through its official website or app.',
                   'Already shared a password or card details? Change the password and call your bank.']
    elif tone == 'caution':
        summary = ('It is a throwaway address, often used for spam and fake sign-ups.' if disposable
                   else 'Its mail server is on a spam blocklist.' if listed and not threat_lists
                   else 'URLhaus recorded malware links on this domain. The site may have been hacked.' if malware_links
                   else 'Email from this domain can be faked easily.' if spoofable and not (null_mx or rejected)
                   else 'We found warning signs about this address.')
        actions = ['Don’t send money, passwords or documents until you’ve confirmed who is behind it.',
                   'Got an unexpected request from this domain? Confirm it by phone or another app: it may be faked.' if spoofable
                   else 'Contact the person through a channel you already trust.',
                   'Never decide on payments based on an email address alone.']
    elif tone == 'unknown':
        summary = 'Some checks couldn’t run, so we can’t say it’s fine.'
        actions = ['Confirm who is behind it through a channel you already trust.', 'Try checking it again in a few minutes.']
    else:
        summary = ('It is an established domain and isn’t on a threat list, but email from it is easy to fake, so a message showing this address may not be real.'
                   if spoofable and threat_lists
                   else 'The domain is set up properly and isn’t on a threat list. This doesn’t prove who is behind the address.' if threat_lists
                   else 'The domain is set up properly and isn’t on a blocklist. This doesn’t prove who is behind the address.')
        actions = ['The address looks properly set up.',
                   'Unexpected request for money or data? Confirm it another way, even from a real address.']

    # A known brand's own domain (email-evidence-v7): the address is real, but a sender can still be faked.
    official = report.get('official_brand') if isinstance(report.get('official_brand'), str) and 0 < len(report['official_brand']) <= 40 else ''
    if official and verdict not in ('dangerous', 'no_domain'):
        tone, label, headline = 'safe', 'OFFICIAL DOMAIN', f'The official email domain of {official}'
        enforced = dmarc.get('status') == 'found' and dmarc.get('policy') in ('reject', 'quarantine') and not broken
        extra = [{'tone': 'ok', 'title': f'It belongs to {official}',
                  'detail': f'This is one of {official}’s own domains. The sender of an email can still be faked, so judge a message by what it asks you to do.'}]
        if enforced:
            extra.append({'tone': 'ok', 'title': 'Protected against fake senders', 'detail': 'Its DMARC policy tells mail services to block forged mail from this domain.'})
        reasons = (extra + reasons)[:4]
        summary = (f'This is {official}’s real domain, and it blocks forged mail. A message can still trick you in other ways.' if enforced
                   else f'This is {official}’s real domain, but its email protection doesn’t block fakes, so scammers can send mail that shows this address.')
        actions = ['Even from a real address, don’t share passwords or card details by email.',
                   f'For payments or account changes, use {official}’s official app or website.']

    def check(name, state, result):
        return {'name': name, 'state': state, 'result': result}
    if no_domain:
        checks = [check('Domain exists', 'bad', 'No'), check('Receives email', 'bad', 'No')]
    else:
        checks = [
            check('Domain exists', 'ok', 'Yes'),
            check('Receives email', 'bad', 'No') if null_mx else check('Receives email', 'warn', 'No mail server') if mx.get('status') == 'not_found'
            else check('Receives email', 'ok', 'Yes') if mx.get('status') == 'found' else check('Receives email', 'na', 'Not checked'),
            check('Fake-mail protection', 'warn', 'Errors' if broken and not (spf_missing or dmarc_missing) else 'None' if spf_missing and dmarc_missing else 'No SPF' if spf_missing else 'No DMARC') if spoofable
            else check('Fake-mail protection', 'info', 'Monitoring only') if monitoring
            else check('Fake-mail protection', 'ok', 'SPF + DMARC') if spf.get('status') == 'found' and dmarc.get('status') == 'found'
            else check('Fake-mail protection', 'na', 'Not checked'),
            (check('Threat lists', 'bad', 'Listed') if listed else check('Threat lists', 'info' if age is not None and age >= 5 * 365 else 'warn', 'Malware links')
             if malware_links else check('Threat lists', 'ok', 'Not listed') if lists_answered else check('Threat lists', 'na', 'Not checked'))
            if threat_lists else
            check('Spam blocklists', 'warn', 'Listed') if listed else check('Spam blocklists', 'ok', 'Not listed') if lists_answered else check('Spam blocklists', 'na', 'Not checked'),
            check('Throwaway address', 'warn', 'Yes') if disposable else check('Throwaway address', 'ok', 'No'),
            check('Copies a brand’s name', 'bad' if verdict == 'dangerous' else 'warn', 'Yes') if copy_found or local_brand
            else check('Copies a brand’s name', 'ok', 'No'),
            *([check('Google Web Risk', 'bad', 'Listed')] if google_listed else [check('Google Web Risk', 'ok', 'Not listed')] if web_risk.get('status') == 'not_found' else []),
            check('Domain age', 'warn' if age < 30 else 'ok', age_text(age)) if age is not None else check('Domain age', 'na', 'Unknown'),
        ]
        if rejected or accepted:
            checks.append(check('Mailbox', 'warn', 'Rejected') if rejected else check('Mailbox', 'ok', 'Accepts mail'))
    local, _, host = email.partition('@')
    share = (f'MyScanner found that the email address {email} is on the official domain of {official}.' if label == 'OFFICIAL DOMAIN'
             else f'MyScanner says the email address {email} can’t receive mail: its domain doesn’t exist.' if no_domain
             else f'Warning: MyScanner says the email address {email} is likely used for scams.' if verdict == 'dangerous'
             else f'Careful: MyScanner found warning signs for the email address {email}.' if tone == 'caution'
             else f'MyScanner found no warning signs for the email address {email}.' if tone == 'safe'
             else f'MyScanner couldn’t fully check the email address {email}.')
    return {'tone': tone, 'label': label, 'headline': headline, 'summary': summary,
            'url': {'prefix': local + '@' if host else '', 'host': host or email, 'rest': ''},
            'reasons': reasons, 'actions': actions, 'checks': checks, 'tally': tally(checks),
            # Defanged, so a chat app never turns the address into a link.
            'share_text': share.replace(email, email.replace('.', '[.]')) + ' Check addresses free at https://myscanners.com' if email
            else share + ' Check addresses free at https://myscanners.com'}
