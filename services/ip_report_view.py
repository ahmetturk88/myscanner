"""Plain-language summary shown at the top of an IP address report.

Built from the blocklists checked on our own server (Feodo Tracker, a list of
criminal networks, USOM, URLhaus, Tor exits; services/ip_lists.py), AbuseIPDB's community
reports and the network metadata the lookup returned. An IP is often shared,
so reports describe the address, not one person.
"""
from services.country_names import english
from services.url_assessment import mapping
from services.url_report_view import tally


def number(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def text(value, limit=80):
    return value[:limit] if isinstance(value, str) and value.strip() else ''


# The blocklists that make an address dangerous, strongest first: (title, detail, headline, summary).
LISTS = {
    'feodo': ('It controls malware', 'abuse.ch’s Feodo Tracker lists it as a server that commands banking malware or botnets right now.',
              'This address controls malware', 'Security researchers list it as a server that gives orders to malware on infected devices.'),
    # Spamhaus's terms forbid its name in any commercial material, so the report never names it.
    'drop': ('A criminal network', 'Its network is on a public list of networks run by criminals or stolen from their owners.',
             'This address belongs to a criminal network', 'Its whole network is listed as run by criminals.'),
    'usom': ('Listed by USOM', 'Türkiye’s USOM lists this address as harmful (phishing or malware).',
             'Türkiye’s USOM lists this address as harmful', 'Türkiye’s cyber security authority lists it as harmful.'),
    'urlhaus': ('It served malware', 'URLhaus recorded malware downloads from this address recently.',
                'This address served malware', 'Malware was downloaded from this address recently.'),
}
# AbuseIPDB's own confidence below this is noise: busy shared addresses (big sites, ISPs) collect stray reports.
LOW_CONFIDENCE = 25
LIST_NAMES = {'feodo': 'Feodo Tracker', 'drop': 'Criminal networks', 'usom': 'USOM', 'urlhaus': 'URLhaus'}


def plain_ip_report(result):
    result = mapping(result)
    reputation = mapping(result.get('reputation'))
    status = reputation.get('status')
    checked = status in ('matched', 'not_found')
    score, reports = number(reputation.get('score')), number(reputation.get('reports'))
    reporters = number(reputation.get('distinct_reporters'))
    whitelisted = reputation.get('is_whitelisted') is True
    discounted = status == 'matched' and (whitelisted or score == 0)
    low = status == 'matched' and not discounted and (score or 0) < LOW_CONFIDENCE
    counts = status == 'matched' and not discounted and not low  # reports that count against the address
    tor = reputation.get('is_tor') is True
    usage = text(reputation.get('usage_type'))
    owner = text(result.get('org')) or text(result.get('isp'))
    asn = number(result.get('asn'))
    country = text(english(result.get('country_code'), result.get('country')), 60)  # one English name per country, so it translates
    ip = text(result.get('ip'), 64)
    hosting = 'hosting' in usage.lower() or 'data center' in usage.lower() or result.get('is_hosting') is True
    lists = mapping(result.get('lists'))
    states = {name: mapping(lists.get(name)) for name in LISTS}
    listed = [name for name in LISTS if states[name].get('status') == 'matched']
    in_use = [name for name in LISTS if states[name].get('reason') != 'disabled_by_operator']
    lists_clean = bool(lists) and bool(in_use) and all(states[name].get('status') == 'not_found' for name in in_use)
    tor = tor or mapping(lists.get('tor')).get('status') == 'matched' or result.get('is_tor') is True
    ptr = text(result.get('ptr'), 120)

    if listed:
        tone, label, headline = 'danger', 'DANGEROUS', LISTS[listed[0]][2]
    elif not checked:
        tone, label, headline = 'unknown', 'NOT SURE', 'We couldn’t check this address’s reputation'
    elif counts and score >= 50:
        tone, label, headline = 'danger', 'BAD REPUTATION', 'This address is often reported for abuse'
    elif counts or tor:
        tone, label, headline = 'caution', 'BE CAREFUL', 'Be careful with this address'
    else:
        tone, label, headline = 'safe', 'NO WARNING SIGNS', 'No warning signs found'

    reasons = []
    def add(kind, title, detail):
        reasons.append({'tone': kind, 'title': title, 'detail': detail})
    for name in listed:
        add('bad', LISTS[name][0], LISTS[name][1])
    if lists_clean:
        add('ok', 'Not on any blocklist', 'It isn’t on USOM, URLhaus, Feodo Tracker or the other blocklists we check.')
    if not checked:
        add('na', 'Reputation couldn’t be checked', 'The abuse-report service didn’t answer, so we can’t say whether this address is trusted.')
    elif low:
        add('info', 'A few reports, low confidence', f'It has {reports} report' + ('' if reports == 1 else 's')
            + f' in 90 days, but AbuseIPDB’s confidence that it is abusive is only {score}/100. Busy shared addresses collect stray reports.')
    elif counts:
        add('bad' if score >= 50 else 'warn', f'Reported for abuse {reports} time' + ('' if reports == 1 else 's'),
            'AbuseIPDB users reported it in the last 90 days' + (f', from {reporters} different reporters' if reporters else '')
            + f'. Their confidence that it is abusive: {score}/100.')
    elif discounted:
        add('info', 'Reports, but discounted', f'It has {reports} report' + ('' if reports == 1 else 's') + ' in 90 days, but AbuseIPDB treats them as noise. '
            'That is typical for big shared services such as public DNS.')
    else:
        add('ok', 'No abuse reports', 'Nobody reported this address to AbuseIPDB in the last 90 days.')
    if tor:
        add('warn', 'Part of the Tor network', 'Tor hides who is really behind a connection. Many people use it for privacy, and attackers use it too.')
    if hosting:
        add('info', 'A server, not a home connection', 'It belongs to a hosting or data-center network. Websites, VPNs and bots use these.')
    if owner:
        add('info', f'Run by {owner}', (f'Network AS{asn}' if asn else 'Network owner') + (f' in {country}' if country else '') + '. The location is approximate and never points to a person.')
    rank = {'na': 0, 'bad': 1, 'warn': 2, 'ok': 3, 'info': 4}
    reasons = sorted(reasons, key=lambda r: rank[r['tone']])[:4]

    if listed:
        summary = LISTS[listed[0]][3]
        actions = ['Block it on your server, firewall or router.',
                   'Don’t open links or files that come from it.',
                   'If one of your devices talks to it, scan that device for malware.']
    elif tone == 'danger':
        summary = 'Many people reported it for attacks, spam or scams in the last 90 days.'
        actions = ['If it is contacting your server or accounts, block it.',
                   'Don’t trust logins, messages or payments coming from it.',
                   'Addresses can be shared or reassigned. Check your own logs before blaming one person.']
    elif tone == 'caution':
        summary = ('It belongs to the Tor network, which hides who is behind a connection.' if tor and not counts
                   else 'It has some abuse reports in the last 90 days.')
        actions = ['Watch activity from this address and block it if it misbehaves.',
                   'Don’t trust it with logins or payments without another check.']
    elif tone == 'unknown':
        summary = 'The reputation source didn’t answer, so we only have network details.'
        actions = ['Try checking it again in a few minutes.']
    else:
        summary = 'It has no abuse reports that count against it in the last 90 days.'
        actions = ['No action needed based on its reputation.',
                   'A clean record isn’t a guarantee: addresses change hands and can be shared.']

    def check(name, state, value):
        return {'name': name, 'state': state, 'result': value}
    if listed:
        named = [name for name in listed if name != 'drop'] or listed  # the criminal-networks reason says the rest
        blocklists = check('Blocklists', 'bad', 'Listed: ' + ', '.join(LIST_NAMES[name] for name in named))
    elif lists_clean:
        blocklists = check('Blocklists', 'ok', 'Not listed')
    elif any(states[name].get('status') == 'not_found' for name in in_use):
        blocklists = check('Blocklists', 'na', 'Partly checked')
    else:
        blocklists = check('Blocklists', 'na', 'Not checked')
    checks = [blocklists,
        check('Abuse reports', 'na', 'Not checked') if not checked else
        check('Abuse reports', 'ok', 'None') if status == 'not_found' else
        check('Abuse reports', 'info' if discounted or low else 'bad' if score >= 50 else 'warn', f'{reports} in 90 days'),
        check('Abuse confidence', 'na', 'Not checked') if not checked else
        check('Abuse confidence', 'ok' if discounted or score == 0 else 'info' if low else 'bad' if score >= 50 else 'warn', f'{score}/100'),
        check('Tor network', 'warn', 'Yes') if tor else check('Tor network', 'ok', 'No') if reputation.get('is_tor') is False else check('Tor network', 'na', 'Unknown'),
    ]
    if usage:
        checks.append(check('Network type', 'info', usage))
    elif hosting:
        checks.append(check('Network type', 'info', 'Hosting or cloud'))
    if owner:
        checks.append(check('Network owner', 'info', owner))
    if country:
        # DB-IP Lite is CC BY 4.0: credit it wherever its location is shown.
        checks.append(check('Approximate location', 'info', country + (' (DB-IP)' if result.get('metadata_source') == 'DB-IP Lite' else '')))
    if ptr:
        checks.append(check('Reverse name', 'info', ptr))
    share = (f'Warning: MyScanner found the IP address {ip} on a blocklist of harmful addresses.' if listed
             else f'Warning: MyScanner shows that the IP address {ip} is often reported for abuse.' if tone == 'danger'
             else f'Careful: MyScanner found warning signs for the IP address {ip}.' if tone == 'caution'
             else f'MyScanner found no abuse reports against the IP address {ip}.' if tone == 'safe'
             else f'MyScanner couldn’t check the reputation of the IP address {ip}.')
    return {'tone': tone, 'label': label, 'headline': headline, 'summary': summary,
            'url': {'prefix': '', 'host': ip, 'rest': ' · IPv6' if result.get('ip_version') == 6 else ' · IPv4' if ip else ''},
            'reasons': reasons, 'actions': actions, 'checks': checks, 'tally': tally(checks),
            'share_text': (share.replace(ip, ip.replace('.', '[.]')) if ip else share) + ' Check addresses free at https://myscanners.com'}
