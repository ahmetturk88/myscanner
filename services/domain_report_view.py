"""Plain-language summary shown at the top of a domain report.

The domain tool reads registration (RDAP or WHOIS), DNS records and the threat lists (domain-evidence-v3: USOM,
URLhaus, Google Web Risk, and what the name itself shows, by the link scanner's rules); it never opens the website.
The summary says so, points to the link scanner for the site itself, and never turns missing data into a reassurance.
"""
from services.country_names import english
from services.url_assessment import mapping
from services.url_report_view import ADDRESS, LISTED, LOOK_ALIKE, REASONS, age_text, tally, whole

HOLD = ('clienthold', 'serverhold')
DELETING = ('pendingdelete', 'redemptionperiod')
# The threat lists, worded for a domain rather than a link.
LIST_REASONS = {
    'usom_listed': ('On Türkiye’s official list of harmful sites', 'USOM, Türkiye’s national cyber security centre, has confirmed this domain as phishing or malware.'),
    'urlhaus_match': ('Reported for spreading malware', 'URLhaus, a public list run by abuse.ch, lists this site’s home address as a malware source.'),
    'web_risk_malware': ('Google lists it as malware', 'Google Web Risk lists this site as spreading malware.'),
    'web_risk_unwanted_software': ('Google lists it as unwanted software', 'Google Web Risk lists this site as spreading unwanted software.'),
    'web_risk_social_engineering': ('Google lists it as a scam', 'Google Web Risk lists this site as phishing or a scam.'),
}
# What the name shows; the age has its own reasons here.
NAME_CODES = (LOOK_ALIKE | ADDRESS) - {'shortener', 'victim_email', 'free_hosting'}
DMARC = {'reject': ('ok', 'Protected'), 'quarantine': ('ok', 'Protected'), 'none': ('info', 'Monitoring only'),
         'missing': ('info', 'Not protected')}


def plain_domain_report(result):
    result = mapping(result)
    domain = result.get('domain') if isinstance(result.get('domain'), str) else ''
    no_domain = result.get('verdict') == 'no_domain'
    coverage = mapping(result.get('coverage'))
    registered = coverage.get('whois') == 'assessed'
    age, expiry = whole(result.get('age_days')), result.get('days_until_expiry')
    expiry = expiry if isinstance(expiry, int) and not isinstance(expiry, bool) else None
    states = [s.lower().replace(' ', '') for s in result.get('status') or [] if isinstance(s, str)]
    on_hold = any(s in HOLD for s in states)
    deleting = any(s in DELETING for s in states)
    records = [r for r in result.get('dns') or [] if isinstance(r, dict)]
    kinds = {r.get('type') for r in records}
    has_site = bool(kinds & {'A', 'AAAA', 'CNAME'})
    mail_hosts = [str(r.get('value') or '').split()[-1:] for r in records if r.get('type') == 'MX']
    # A null MX ("0 .", RFC 7505) says the domain accepts no email at all; it is not a mail server.
    null_mx = bool(mail_hosts) and all(h in ([], ['.']) for h in mail_hosts)
    has_mail = bool(mail_hosts) and not null_mx
    multiple_spf = mapping(result.get('spf_observation')).get('status') == 'multiple_records'
    registrar = result.get('registrar') if isinstance(result.get('registrar'), str) else ''
    registrar = registrar[:60]
    reputation = mapping(result.get('reputation'))
    codes = [c for c in reputation.get('codes') or [] if isinstance(c, str)]
    lists = mapping(reputation.get('lists'))
    official = result.get('official_brand') if isinstance(result.get('official_brand'), str) else ''
    official = official[:40]
    brand = reputation.get('brand') if isinstance(reputation.get('brand'), str) else ''
    brand = brand[:40]
    listed = [c for c in codes if c in LISTED and c in LIST_REASONS]
    malware_host = reputation.get('malware_host') == 'matched' and reputation.get('established') is not True and not official
    names = [c for c in codes if c in NAME_CODES and c in REASONS]
    verdict = reputation.get('verdict') if isinstance(reputation.get('verdict'), str) else 'unknown'
    checked = [v for v in lists.values() if v in ('matched', 'not_found')]

    reasons = []
    def add(kind, title, detail):
        reasons.append({'tone': kind, 'title': title, 'detail': detail})
    for code in listed:
        add('bad', *LIST_REASONS[code])
    if malware_host:
        add('bad', 'It spread malware recently', 'URLhaus, a public list run by abuse.ch, recorded links spreading malware on this site in the past 90 days.')
    for code in names:
        tone, title, detail = REASONS[code]
        if code == 'brand_in_name' and brand:
            title, detail = f'It uses {brand}’s name', f'The name contains {brand}, but this domain doesn’t belong to {brand}.'
        elif code == 'lookalike_name' and brand:
            title, detail = f'It is spelled almost like {brand}', f'The name is one letter away from {brand}’s. Check the spelling carefully.'
        add(tone, title, detail)
    if official and not listed:
        add('ok', f'The official domain of {official}', f'It is on our list of {official}’s own domains.')
    if no_domain:
        add('bad', 'The domain doesn’t exist', 'No DNS server knows this name, so no website or email can work on it. Check the spelling.')
    if on_hold:
        add('warn', 'The registry has suspended it', 'It is on hold, which often happens after abuse complaints or unpaid fees. It won’t load while on hold.')
    if deleting:
        add('warn', 'It is being deleted', 'The registration has expired and the domain is about to be released.')
    if age is not None and age < 30:
        add('warn', 'A brand-new domain', f'It was registered {age_text(age)} ago. Scam sites usually use new domains.')
    elif age is not None and age < 180:
        add('info', 'A young domain', f'It was registered {age_text(age)} ago.')
    if expiry is not None and 0 <= expiry < 30 and not deleting:
        add('info', 'It expires soon', f'The registration ends in {expiry} day' + ('' if expiry == 1 else 's') + '.')
    if multiple_spf:
        add('info', 'Its email setup has an error', 'It publishes more than one SPF record, so some email from it may be rejected.')
    parent = result.get('registered_domain') if isinstance(result.get('registered_domain'), str) else ''
    if parent and registered:
        add('info', 'A subdomain', f'It is part of {parent[:80]}, so its age and expiry are that domain’s registration.')
    if not no_domain and not registered:
        add('na', 'Registration data unavailable', 'The registry has no record for this name, so we can’t see when it was created.'
            if coverage.get('whois') == 'not_found' else 'The registry didn’t answer, so we can’t see when the domain was created.')
    warned = any(r['tone'] in ('bad', 'warn') for r in reasons)
    if not no_domain and not warned and checked and len(checked) == len(lists) == 3:
        add('ok', 'Not on any threat list', 'USOM, URLhaus and Google Web Risk have no report for it.')
    if not no_domain and not warned:
        if age is not None and age >= 730:
            add('ok', 'An established domain', f'It was registered {age_text(age)} ago' + (f' with {registrar}.' if registrar else '.'))
        if has_site or has_mail:
            add('ok', 'Active DNS setup', 'It has ' + ' and '.join(x for x in ('a website address' if has_site else '', 'mail servers' if has_mail else '') if x) + '.')
    rank = {'na': 0, 'bad': 1, 'warn': 2, 'ok': 3, 'info': 4}
    reasons = sorted(reasons, key=lambda r: rank[r['tone']])[:4]

    if no_domain:
        tone, label, headline = 'danger', 'NOT A REAL DOMAIN', 'This domain doesn’t exist'
        summary = 'Nothing is registered under this name, so no website or email can work on it.'
        actions = ['Check the spelling. Scammers count on look-alike names.',
                   'If a message used this address, don’t trust it.']
    elif listed or malware_host:
        tone, label, headline = 'danger', 'DANGEROUS', 'Don’t trust this domain'
        summary = ('A threat list has confirmed this domain as harmful.' if listed
                   else 'It was used to spread malware in the past 90 days.')
        actions = ['Don’t open its website or download anything from it.',
                   'Don’t reply to email from this domain or open its attachments.',
                   'If you entered a password there, change it now.']
    elif verdict in ('malicious', 'high_risk'):
        tone, label, headline = 'danger', 'HIGH RISK', 'Don’t trust this domain'
        summary = (f'Its name copies {brand}, but it doesn’t belong to {brand}, and it shows other scam signs.' if brand
                   else 'Its name shows several signs of a throwaway scam site.')
        actions = ['Don’t enter passwords or payment details on its website.',
                   'Don’t reply to email from this domain.',
                   f'Go to {brand}’s site by typing its address yourself.' if brand else 'Check the website itself with the link scanner.']
    elif warned:
        tone, label, headline = 'caution', 'BE CAREFUL', 'Be careful with this domain'
        summary = ('The registry has suspended it.' if on_hold else 'It is about to be deleted.' if deleting
                   else f'Its name uses {brand}, but it doesn’t belong to {brand}.' if brand
                   else 'It is brand new. Most scam sites use domains that are only days old.' if age is not None and age < 30
                   else 'Its name shows signs often seen on scam sites.')
        actions = ['Don’t enter passwords or payment details on a site using it until you trust it.',
                   'Check the website itself with the link scanner.']
    elif official:
        tone, label, headline = 'safe', 'OFFICIAL DOMAIN', f'The official domain of {official}'
        summary = f'This domain belongs to {official}. This lookup doesn’t open the website.'
        actions = [f'Make sure the address is spelled exactly like this. Fake {official} sites use names that look almost the same.',
                   'To check a specific page, scan its link with the link scanner.']
    elif not registered:
        tone, label, headline = 'unknown', 'NOT SURE', 'We couldn’t fully check this domain'
        summary = 'Registration data wasn’t available, so we can’t tell how old it is.'
        actions = (['Check the website itself with the link scanner.'] if coverage.get('whois') == 'not_found'
                   else ['Try again in a few minutes.', 'Check the website itself with the link scanner.'])
    else:
        tone, label, headline = 'safe', 'NO WARNING SIGNS', 'No warning signs found'
        summary = 'Its registration and DNS look normal. This lookup doesn’t open the website, so it isn’t a safety check of the site.'
        actions = ['To check the website itself, scan its link with the link scanner.',
                   'An old, normal domain can still host a hacked page.' if age is not None and age >= 730
                   else 'A normal registration can still host a scam page.']

    if isinstance(result.get('entered_url'), str) and not no_domain:
        # #115: a link was typed into the domain box; only its domain was looked up.
        actions = [f'You entered a link, so this report covers only its domain, {result.get("domain")}. '
                   'To check the page itself, scan the full link with the link scanner.'] + [
                   a for a in actions if 'link scanner' not in a][:2]

    def check(name, state, value):
        return {'name': name, 'state': state, 'result': value}
    if no_domain:
        checks = [check('Domain exists', 'bad', 'No')]
    else:
        checks = [
            check('Domain exists', 'ok', 'Yes'),
            check('Age', 'warn' if age < 30 else 'ok', age_text(age)) if age is not None else check('Age', 'na', 'Unknown'),
            check('Registration status', 'warn', 'On hold') if on_hold else check('Registration status', 'warn', 'Being deleted') if deleting
            else check('Registration status', 'ok', 'Active') if registered else check('Registration status', 'na', 'Not checked'),
            check('Expires', 'info' if expiry < 30 else 'ok', f'in {age_text(expiry)}') if expiry is not None and expiry >= 0 else check('Expires', 'na', 'Unknown'),
            check('Website address', 'info', 'Yes' if has_site else 'None'),
            check('Receives email', 'info', 'Yes' if has_mail else 'No' if null_mx else 'No mail server'),
        ]
        if registrar:
            checks.append(check('Registrar', 'info', registrar))
        if listed or malware_host:
            checks.insert(1, check('Threat lists', 'bad', 'Listed'))
        elif len(checked) == len(lists) == 3:
            checks.insert(1, check('Threat lists', 'ok', 'Not listed'))
        else:
            checks.insert(1, check('Threat lists', 'na', 'Partly checked' if checked else 'Not checked'))
        bad_name = any(REASONS[c][0] == 'bad' for c in names)
        checks.insert(2, check('Name', 'ok', 'Official') if official and not names
                      else check('Name', 'bad' if bad_name else 'warn', f'Imitates {brand}' if brand else 'Looks unusual') if names
                      else check('Name', 'ok', 'Normal'))
        hosting = mapping(result.get('hosting'))
        host_org = hosting.get('org') if isinstance(hosting.get('org'), str) else ''
        host_country = english(hosting.get('country_code'), hosting.get('country') if isinstance(hosting.get('country'), str) else '')
        if host_org:
            checks.append(check('Hosting company', 'info', host_org[:60]))
        if host_country:
            checks.append(check('Hosted in', 'info', host_country[:60]))
        protection = mapping(result.get('email_protection'))
        if has_mail or protection.get('dmarc') in ('reject', 'quarantine', 'none'):
            state, value = DMARC.get(protection.get('dmarc'), ('na', 'Not checked'))
            checks.append(check('Fake email protection', state, value))
        if isinstance(result.get('dnssec'), bool):
            checks.append(check('DNSSEC', 'ok' if result['dnssec'] else 'info', 'On' if result['dnssec'] else 'Off'))
    share = (f'MyScanner says the domain {domain} doesn’t exist.' if no_domain
             else f'Warning: MyScanner found serious warning signs for the domain {domain}.' if tone == 'danger'
             else f'MyScanner says {domain} is the official domain of {official}.' if label == 'OFFICIAL DOMAIN'
             else f'Careful: MyScanner found warning signs for the domain {domain}.' if tone == 'caution'
             else f'MyScanner found no warning signs in the registration of {domain}.' if tone == 'safe'
             else f'MyScanner couldn’t fully check the domain {domain}.')
    return {'tone': tone, 'label': label, 'headline': headline, 'summary': summary,
            'url': {'prefix': '', 'host': domain, 'rest': ''},
            'reasons': reasons, 'actions': actions, 'checks': checks, 'tally': tally(checks),
            'share_text': (share.replace(domain, domain.replace('.', '[.]')) if domain else share) + ' Check domains free at https://myscanners.com'}
