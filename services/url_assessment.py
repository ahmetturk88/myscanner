"""Versioned, deterministic evidence index. It is not an estimated probability."""
import copy
import math
from urllib.parse import urlparse

from services.web_risk import MESSAGES as WEB_RISK_MESSAGES
from services.url_scan_coverage import apply_phishing_evidence
from services.url_tricks import (BRANDS, IMPERSONATED, owns, split_host, address_signals, brands_in_text, email_in_link, kit_path, login_path, other_site,
                                 program_in_address, risky_ending)

POLICY_VERSION = 'url-evidence-v20'
PROVIDER_REVIEW = 'A provider reports a threat; confirmation details require review'
# v10: url.vet's own overall verdict is a threshold over signals we already read
# one by one (and includes a traffic-rank heuristic that flags small, honest
# sites). Without one of these visible signals it is recorded, not scored.
PROVIDER_NOTE = 'url.vet rated it a risk without a signal we could confirm; it does not change the verdict.'
# Short links whose destination we never reached cannot be called safe (v10).
SHORT_UNRESOLVED = 'Redirect destination of the short link could not be reached'
WEIGHTS = {'transport':20, 'identity':20, 'content':25, 'behavior':15, 'reputation':20}
# A browser warns before these pages, so the report never calls them clean (v6).
TRANSPORT_WARNINGS = {'tls_invalid', 'no_https'}
# An unconfirmed community phishing report counts only with one of these (v7):
# anyone can submit any URL, but a pending report plus a look-alike or
# impersonation signal is how new phishing pages usually appear.
CORROBORATING = {'typosquatting','homoglyph','punycode','brand_mismatch','hidden_iframe','ip_url','domain_randomness','domain_history'}
# v16: DNS answered that the site's name doesn't exist (NXDOMAIN), so there is no page to check.
DOMAIN_MISSING = 'The site name does not exist in DNS, so there is no page to open or check.'
NOT_VISITED = 'The page was not visited because the address uses a port other than 80 or 443; only its reputation was checked.'
UNVERIFIED_REPORT = 'A community phishing database has an unconfirmed report for this URL; reviewers have not confirmed it.'
# v11: signals that are weak alone but together describe a throwaway scam site.
# Escalation needs at least one of CORE; age and traffic alone never flag a site,
# and url.vet's own rating counts but is not core (it is built on age and traffic).
CORE = {'risky_tld', 'domain_randomness', 'content_hidden', 'brand_in_name', 'lookalike_name', 'ip_url', 'device_cloaking',
        'redirect_loop', 'risky_download', 'download_flagged'}
HOST_BLOCKED = {
    'phishing': 'Cloudflare, which serves this site, shows its own warning that the site was reported for phishing.',
    'malware': 'Cloudflare, which serves this site, shows its own warning that the site was reported for spreading malware.',
}
# v12: what a link downloads instead of a page.
DOWNLOAD_SIGNALS = {
    'download_malware': 'The link downloads a file in which the antivirus scan found malware.',
    'download_flagged': 'The antivirus scan flagged risky features in the file this link downloads.',
    'risky_download': 'The link downloads an app or program, which could take over the device it is installed on.',
}
# v12: tricks in the address itself. Each one exists only to fool the reader, so
# any of them makes the link high risk, even on an old domain.
DECEPTION = {
    'userinfo_trick': 'The link shows one site name but really opens another: browsers ignore everything before “@”.',
    'encoded_ip': 'The link hides an IP address by writing it as a number or in code.',
    'encoded_host': 'The site name in the link is written in code (%-encoding) to hide what it really is.',
    'homograph_name': 'The site name uses letters from another alphabet that look like normal ones.',
    'lookalike_name': 'The site name copies a well-known name with swapped letters or numbers.',
    'brand_in_subdomain': 'The link puts a well-known site’s address in front of a different site to fool you.',
    'scheme_in_name': 'The site name starts with “http” or “https” to look like a secure, official address.',
}
# v12: where a redirect really leads.
APP_STORES = {'play.google.com', 'apps.apple.com', 'itunes.apple.com', 'appgallery.huawei.com'}
REDIRECT_SIGNALS = {
    'device_cloaking': (10, 'The link sends phones and computers to different sites, a trick scam links use to hide from checks.'),
    'redirect_loop': (8, 'The link redirects too many times for a browser to reach a page.'),
}
DESTINATION_NOTE = 'The link leads to a different site, and that site shows the signs listed here.'
WEAK_ADDRESS = {
    'lookalike_name': (8, 'The site name is one letter away from a well-known brand.'),
    'brand_in_name': (6, 'The address uses a well-known brand’s name, but the site doesn’t belong to that brand.'),
    'free_hosting': (2, 'The page is on a free hosting service where anyone can publish a page.'),
    'server_hostname': (6, 'The link uses a rented server’s default name instead of a website name.'),
    'random_name': (6, 'The page’s name on a free hosting service looks machine-made, the way phishing kits name their pages.'),
    'credential_bait': (6, 'The page’s name on a free hosting service is about signing in, verifying or paying, the way phishing pages are named.'),
}
ESTABLISHED_DAYS = 5 * 365
TOP_RANK = 50000


def number(value):
    if isinstance(value,bool) or not isinstance(value,(int,float)):return None
    return float(value) if math.isfinite(value) and 0<=value<=100 else None


def mapping(value):
    return value if isinstance(value, dict) else {}


def usable(value):
    return isinstance(value,dict) and bool(value) and not value.get('error')


def host(url):
    name=(urlparse(url).hostname or '').lower() if isinstance(url,str) else ''
    return name[4:] if name.startswith('www.') else name


def upgraded_to_https(behavior):
    """True when an http:// address redirected to HTTPS on the same site (v6)."""
    final=behavior.get('final_url')
    return (behavior.get('error') is None and isinstance(final,str) and final.lower().startswith('https://')
            and bool(host(final)) and host(final)==host(behavior.get('original_url')))


def age_days(local, deep, provider):
    for value in (mapping(deep.get('whois')).get('age_days'), mapping(local.get('whois')).get('age_days'),
                  mapping(provider.get('domain_info')).get('age_days')):
        if isinstance(value,int) and not isinstance(value,bool) and value>0:return value
    return None


def copied_look(page, url_text):
    """The brand whose own icon the page shows while its site isn't that brand's (v20), or None."""
    icon=mapping(page.get('icon'))
    brand=icon.get('brand')
    if not isinstance(brand,str) or brand not in BRANDS:
        return None
    host=icon.get('page_host') if isinstance(icon.get('page_host'),str) and icon.get('page_host') else None
    try:
        host=host or (urlparse(url_text).hostname or '' if isinstance(url_text,str) else '')
    except ValueError:
        return None
    _,registrable,shared=split_host(host.lower().rstrip('.'))
    if not registrable or '.' not in registrable or (owns(brand,registrable) and not shared):
        return None
    return brand


def throwaway_signals(local, deep, provider, provider_flag, reasons, signal):
    """v11 signals for new, unlisted scams. Returns (weak codes, strong scam lure, established)."""
    age=age_days(local,deep,provider)
    rank=provider.get('rank') if isinstance(provider.get('rank'),int) and not isinstance(provider.get('rank'),bool) else None
    established=(age is not None and age>=ESTABLISHED_DAYS) or (rank is not None and 0<rank<=TOP_RANK)
    address=local.get('url') if isinstance(local.get('url'),str) else deep.get('url')
    if any(item['code'] in ('free_hosting','server_hostname') for item in address_signals(address)):
        established=False  # the hosting platform's age and fame are not the page's
    weak=set()
    tld_risky=mapping(provider.get('tld_info')).get('is_risky')
    if tld_risky is True or (tld_risky is None and risky_ending(address)):  # our own list when url.vet can't say
        weak.add('risky_tld');signal('identity','risky_tld',4,'The address ends in a domain type that is cheap and often used for scam sites.')
    if rank==0:weak.add('unranked')
    if age is not None and age<365:
        weak.add('new_domain');signal('identity','new_domain',4,'The site was registered less than a year ago.')
    if 'domain_randomness' in reasons:weak.add('domain_randomness')
    if 'ip_url' in reasons:weak.add('ip_url')
    weak.update({'risky_download','download_flagged'}&set(reasons))
    behavior_data=mapping(deep.get('behavior'))
    mobile_end,desktop_end=behavior_data.get('final_url'),behavior_data.get('desktop_final_url')
    if (isinstance(mobile_end,str) and isinstance(desktop_end,str) and other_site(mobile_end,desktop_end)
            and not {host(mobile_end),host(desktop_end)}&APP_STORES):
        weak.add('device_cloaking');signal('behavior','device_cloaking',*REDIRECT_SIGNALS['device_cloaking'])
    if behavior_data.get('unvisited_destination') is True and isinstance(mobile_end,str):
        try:
            odd=urlparse(mobile_end).port not in (None,80,443)
        except ValueError:
            odd=True
        if odd:signal('behavior','odd_port_destination',10,'The link redirects to a server on an unusual port, the way malware downloads are often delivered.')
    if behavior_data.get('too_many_redirects') is True:
        weak.add('redirect_loop');signal('behavior','redirect_loop',*REDIRECT_SIGNALS['redirect_loop'])
    if provider_flag:weak.add('provider_flag')
    page=mapping(deep.get('page_content'))
    behavior=mapping(deep.get('behavior'))
    final=behavior.get('final_url') if isinstance(behavior.get('final_url'),str) else ''
    try:
        parts=urlparse(final or (deep.get('url') if isinstance(deep.get('url'),str) else ''))
        deep_link=parts.path not in ('','/') or bool(parts.query)
    except ValueError:
        deep_link=False
    status=page.get('status_code')
    text=page.get('visible_text_length')
    short=isinstance(text,int) and not isinstance(text,bool) and text<80
    # v18: a small page our isolated browser saw normally (status 200 and real words: a restaurant's menu splash
    # "Menüye gitmek için tıklayınız") is not hiding; a cloaked page shows the browser nothing either.
    seen=page.get('rendered_text_length')
    if short and status==200 and isinstance(seen,int) and not isinstance(seen,bool) and seen>=20:
        short=False
    # v17: a "not found" page with real text is a site's own error page (a mistyped or cut-off link), not a page
    # hiding from us; a bare 404, a 403/410 or an empty page still counts.
    if usable(page) and deep_link and not established and (
            status in (403,410) or (status==404 and (short or not isinstance(text,int))) or (short and not page.get('forms'))):
        weak.add('content_hidden')
        signal('content','content_hidden',10,'The page showed our scanner an error or an empty page. Scam pages do this to hide from security checks.')
    scam=set(page.get('scam_signals') or []) if isinstance(page.get('scam_signals'),list) else set()
    strong=bool(scam&{'prize_offer','fake_comments'})
    if strong:
        signal('content','scam_content',20,'The page promises free money or prizes, or shows fake comments, the way scam pages do.')
    elif 'collects_phone_or_card' in scam:
        weak.add('collects_details')
    if 'adult_continue' in scam and not established:
        # v17: "nude photos, tap continue" on a new or unknown site: the trap that leads to paid subscriptions,
        # fake apps or blackmail. Established adult sites ask for age too and are not flagged for it.
        weak.add('adult_trap')
        signal('content','adult_trap',25,'The page shows adult content behind a “continue” button on a new or little-known site, the way subscription and blackmail traps start.')
    if 'gambling' in scam and not (rank is not None and 0<rank<=TOP_RANK):  # a top site quoting betting words is news
        signal('content','gambling_site',10,'Casino or betting content. We didn’t verify a licence; unlicensed betting is illegal in Turkey and deposits are often never paid out.')
    return weak,strong,established


def destination_pair(deep):
    """(local, deep) evidence for the other site a redirect ends on, or None."""
    destination=mapping(deep.get('destination'))
    url=destination.get('url')
    if not isinstance(url,str) or not url:
        return None
    pick=lambda key:mapping(destination.get(key))
    local={'url':url,'urlvet':pick('urlvet'),'structure':pick('structure'),'ssl':pick('ssl'),'phishing':pick('phishing')}
    end={'url':url,'page_content':mapping(deep.get('page_content')),'osint':pick('osint'),'whois':pick('whois'),
         'behavior':{'original_url':url,'final_url':url,'behavior_risk_score':0,'error':None}}
    return local,end


def assess_url(local, deep):
    """The verdict for a link; a redirect to another site is judged as that site too, and the worse one wins (v12)."""
    result=_assess(local,deep)
    pair=destination_pair(deep if isinstance(deep,dict) else {})
    if pair is None:
        return result
    ending=_assess(*pair)
    order=['harmless','unknown','suspicious','high_risk','malicious']
    result['destination']={'url':pair[0]['url'],'verdict':ending['verdict']}
    if ending['verdict'] in ('suspicious','high_risk','malicious') and order.index(ending['verdict'])>order.index(result['verdict']):
        result['verdict']=ending['verdict']
        result['threat_override']=result['threat_override'] or ending['threat_override']
        for key in ('score','evidence_score'):
            if isinstance(ending.get(key),(int,float)):result[key]=min(result[key] if isinstance(result.get(key),(int,float)) else 100,ending[key])
        seen={r['code'] for r in result['reasons']}
        result['reasons']+=[r for r in ending['reasons'] if r['code'] not in seen]
        result['reasons'].append({'category':'behavior','code':'destination','deduction':0,'message':DESTINATION_NOTE})
        result['address_details']+=[d for d in ending.get('address_details') or [] if d.get('code') not in {x.get('code') for x in result['address_details']}]
        result['provider_note']=None
    return result


def _assess(local, deep):
    local=local if isinstance(local,dict) else {}
    deep=deep if isinstance(deep,dict) else {}
    upgraded=upgraded_to_https(mapping(deep.get('behavior')))
    components={key:{'weight':weight,'status':'unavailable','deduction':0,'reasons':[]} for key,weight in WEIGHTS.items()}
    reasons={}; missing=[]; confirmed=False; review=False; reported=False; provider_verdicts=[]; seen_provider={}
    def assessed(key):components[key]['status']='assessed'
    def signal(key,code,points,message):
        assessed(key)
        # Stable evidence codes count once across sources. Independent signals add
        # within a capped category, so repeated source scores never add penalties.
        prior=reasons.get(code)
        if prior is None or points>prior['deduction']:
            reasons[code]={'category':key,'code':code,'deduction':points,'message':message}
    sources=[]
    for label,data in [('local',local),('deep',deep)]:
        if not usable(data):missing.append(label+' analysis unavailable');continue
        structure=mapping(data.get('structure'))
        if usable(structure) and type(structure.get('is_https')) is bool:
            assessed('transport');assessed('identity')
            if structure['is_https'] is False and not upgraded:signal('transport','no_https',20,'The URL does not use HTTPS.')
            if structure.get('contains_ip') is True:signal('identity','ip_url',8,'The URL uses an IP address instead of a domain.')
        ssl=mapping(data.get('ssl'))
        if usable(ssl) and type(ssl.get('valid')) is bool:
            assessed('transport')
            if ssl['valid'] is False:signal('transport','tls_invalid',20,'Certificate validation failed.')
        elif structure.get('is_https') is True:missing.append(label+' certificate check unavailable')
        headers=mapping(data.get('security_headers'))
        score=number(headers.get('score')) if usable(headers) else None
        if score is not None:
            assessed('transport')
            if score<50:signal('transport','headers_weak',5,'Some defensive HTTP headers are absent.')
        elif label=='local':missing.append('HTTP header check unavailable')
        phishing=mapping(data.get('phishing'))
        risk=number(phishing.get('risk_score')) if usable(phishing) else None
        if risk is not None:
            assessed('identity')
            # v18: only words in the address ("login", "verify") or a look-alike of a famous name count here; a short
            # link, an IP address or an odd ending have their own signals, so they no longer read as "scam words".
            issues=[i for i in phishing.get('issues') or [] if isinstance(i,str)]
            wordy=[i for i in issues if i=='Suspicious keywords' or i.startswith('Possible typosquatting')]
            if risk>0 and (wordy or not issues):
                signal('identity','url_phishing_patterns',min(15,round(risk*.15,1)) if not issues else min(15,len(wordy)*3),'URL naming patterns resemble phishing heuristics; this is not confirmation.')
        whois=mapping(data.get('whois'))
        age_risk=number(whois.get('whois_risk_score')) if usable(whois) else None
        if age_risk is not None and age_risk>0:signal('identity','domain_history',min(8,round(age_risk*.08,1)),'Domain history contains risk indicators.')
        provider=copy.deepcopy(mapping(data.get('urlvet')))
        if not isinstance(provider,dict):provider={}
        apply_phishing_evidence(provider)
        errors=provider.get('errors')
        # A known WHOIS-only failure leaves the other provider checks usable.
        # Never render upstream error text, which may contain private data.
        whois_only=(usable(provider) and isinstance(errors,list) and bool(errors)
                    and all(isinstance(error,str) and error.startswith('whois_lookup:') for error in errors))
        if whois_only and age_days(local,deep,{}) is None:  # our own WHOIS lookup can stand in (v12)
            missing.append('URLVet domain registration (WHOIS) check unavailable')
        if whois_only:
            provider.pop('domain_info',None)
        if not usable(provider) or ((errors or provider.get('incomplete') is True) and not whois_only):
            missing.append(label+' URLVet assessment unavailable or incomplete')
        else:
            sources.append('url.vet')
            provider_verdicts.append(provider.get('verdict'))
            seen_provider=provider
            features=mapping(provider.get('url_features'))
            for field,code,points,message in [('uses_ip','ip_url',8,'The URL uses an IP address instead of a domain.'),('contains_punycode','punycode',3,'Internationalized domain spelling requires review.'),('has_homoglyph','homoglyph',8,'The domain contains look-alike characters.'),('has_keywords','url_phishing_patterns',5,'URL naming patterns resemble phishing heuristics; this is not confirmation.')]:
                if features.get(field) is True:signal('identity',code,points,message)
            if features.get('url_shortener') is True:
                signal('identity','shortener',5,'A URL shortener hides the destination in the original URL.')
            if mapping(provider.get('typosquatting')).get('is_suspicious') is True:
                signal('identity','typosquatting',8,'The domain resembles another domain; verify its spelling independently.')
            if mapping(provider.get('domain_randomness')).get('is_suspicious') is True:
                signal('identity','domain_randomness',3,'The domain naming pattern is unusually random.')
            provider_content=mapping(provider.get('content'))
            if provider_content.get('brand_mismatch') is True:
                signal('content','brand_mismatch',10,'The page brand differs from its domain; review for impersonation.')
            if provider_content.get('has_hidden_iframe') is True:
                signal('content','hidden_iframe',5,'The provider reports hidden embedded content.')
            provider_behavior=mapping(provider.get('analysis'))
            redirects=provider_behavior.get('chain_length')
            if isinstance(redirects,int) and not isinstance(redirects,bool) and redirects>2:
                signal('behavior','redirect_behavior',3 if redirects>4 else 1.5,'Redirect behavior contains risk indicators.')
            tls=mapping(provider.get('ssl_info'))
            if type(tls.get('chain_valid')) is bool:
                assessed('transport')
                if tls['chain_valid'] is False:signal('transport','tls_invalid',20,'Certificate validation failed.')
            evidence=provider.get('phishing_status')
            if evidence=='verified':
                confirmed=True;signal('reputation','verified_phishing',20,'The provider reports a verified, valid phishing match.')
            elif evidence in ('not_found','not_phishing'):assessed('reputation')
            elif evidence=='unverified':
                assessed('reputation');reported=True;signal('reputation','unverified_report',0,UNVERIFIED_REPORT)
            else:
                review=True;missing.append('Phishing database evidence is unverified or unavailable')
        sources.append(label)
    content=mapping(deep.get('page_content'))
    risk=number(content.get('content_risk_score')) if usable(content) else None
    if risk is not None and 'title' in content and mapping(deep.get('behavior')).get('error') is None:
        assessed('content')
        if type(content.get('has_password_field')) is bool:
            # v10: the analyzer's subtotal counts security vocabulary and outbound
            # links, which every security or news site has. Only a form that asks
            # for credentials counts; scam wording adds weight to such a form.
            password=content['has_password_field'];login=content.get('has_login_form') is True
            words=bool(content.get('suspicious_keywords_found'))
            points=(10 if password else 3 if login else 0)+(5 if (password or login) and words else 0)
            if points:signal('content','content_indicators',points,'The page asks for a password or login; forms alone do not prove a threat.')
        elif risk>0:signal('content','content_indicators',round(risk*.25,1),'Page content contains risk heuristics; forms or keywords alone do not prove a threat.')
    else:missing.append('Deep page content was not assessed')
    host_warning=mapping(content.get('host_warning'))
    if host_warning.get('host')=='shortener' and host_warning.get('kind')=='blocked':
        # The short-link service took the link down after abuse reports (TinyURL, bit.ly…).
        confirmed=True;signal('reputation','shortener_blocked',20,'The short-link service has blocked this link after abuse reports.')
    elif host_warning.get('host')=='shortener' and host_warning.get('kind')=='inactive':
        # v18: its owner switched the QR code or short link off; it opens nothing, which is neither safe nor a scam.
        signal('content','shortener_inactive',0,'The short-link or QR service says its owner switched this link off; it leads nowhere now.')
    elif host_warning.get('host')=='cloudflare' and host_warning.get('kind') in ('phishing','malware'):
        # The site's own host blocked it after reports: as strong as a threat list.
        confirmed=True;signal('reputation','host_blocked_'+host_warning['kind'],20,HOST_BLOCKED[host_warning['kind']])
    page_av=mapping(content.get('antivirus'))
    if page_av.get('status')=='found' and page_av.get('kind')=='malware':  # heuristics flag ordinary pages too
        confirmed=True;signal('reputation','page_malware',20,'The antivirus scan found malware in the page itself.')
    download=mapping(content.get('download'))
    antivirus=mapping(download.get('antivirus'))
    if antivirus.get('status')=='found' and antivirus.get('kind')=='malware':
        confirmed=True;signal('reputation','download_malware',20,DOWNLOAD_SIGNALS['download_malware'])
    elif antivirus.get('status')=='found':signal('content','download_flagged',10,DOWNLOAD_SIGNALS['download_flagged'])
    if download.get('program') is True:signal('content','risky_download',8,DOWNLOAD_SIGNALS['risky_download'])
    behavior=mapping(deep.get('behavior'))
    risk=number(behavior.get('behavior_risk_score')) if usable(behavior) else None
    if risk is not None:
        assessed('behavior')
        # The old behavior subtotal includes the URL-shortener penalty. Remove
        # it here and assign that signal once to identity.
        adjusted=max(0,risk-(15 if behavior.get('is_shortened') is True else 0))
        if adjusted:signal('behavior','redirect_behavior',round(adjusted*.15,1),'Redirect behavior contains risk indicators.')
    else:missing.append('Redirect behavior was not assessed')
    if local.get('is_shortened') is True or behavior.get('is_shortened') is True:
        signal('identity','shortener',5,'A URL shortener hides the destination in the original URL.')
        # Some shorteners answer automated visits with their own preview page, so
        # the scan stays on the shortener and never sees the real destination.
        ends=[host(behavior.get(k)) for k in ('original_url','final_url')]
        if risk is not None and all(ends) and ends[0]==ends[1]:
            missing.append(SHORT_UNRESOLVED)
    for hop in deep.get('chain_reputation') or []:
        if isinstance(hop,dict) and hop.get('matched') is True and hop.get('carried') is True:
            confirmed=True;signal('reputation','carried_listed',20,'The link carries an address inside it that URLhaus lists as malware.')
        elif isinstance(hop,dict) and hop.get('matched') is True:
            confirmed=True;signal('reputation','chain_listed',20,'An address the link passes through on the way is listed by URLhaus as malware.')
    osint=mapping(deep.get('osint'))
    if usable(osint) and osint.get('urlhaus') is True:
        confirmed=True;signal('reputation','urlhaus_match',20,'URLhaus reports a malware URL match.')
    # Legacy reports did not preserve URLhaus availability: never infer success
    # from their default false/zero values.
    if osint.get('urlhaus_reason')=='disabled_by_operator':
        pass  # switched off on purpose (MYSCANNER_DISABLED_SOURCES): not a gap in this scan
    elif osint.get('urlhaus_status') not in ('matched','not_found'):
        reason={'not_configured':'authentication is not configured','authentication_rejected':'authentication was rejected','rate_limited':'provider rate limit reached','configuration_error':'credential configuration could not be read','connection_or_response_error':'connection or response failed','http_error':'provider returned an HTTP error'}.get(osint.get('urlhaus_reason'),'check unavailable or not recorded')
        missing.append('URLhaus: '+reason)
    elif osint.get('urlhaus_status')=='not_found':assessed('reputation')
    # v19: USOM (Türkiye's national CERT) confirms a threat; an optional source, so its absence is not a gap.
    usom=mapping(osint.get('usom'))
    if usom.get('status')=='matched':
        confirmed=True;signal('reputation','usom_listed',20,'Türkiye’s national cyber security centre (USOM) lists this address as harmful.')
        sources.append('usom')
    elif usom.get('status')=='not_found':
        assessed('reputation');sources.append('usom')
    # v9: a Google Web Risk match confirms a threat. The source is optional, so a missing key
    # or an unavailable lookup is not a coverage gap; URLhaus and URLVet still cover reputation.
    web_risk=mapping(osint.get('web_risk'))
    if web_risk.get('status')=='matched' and isinstance(web_risk.get('threat_types'),list) and web_risk['threat_types']:
        confirmed=True
        for kind in web_risk['threat_types']:
            if kind in WEB_RISK_MESSAGES:signal('reputation','web_risk_'+kind.lower(),20,WEB_RISK_MESSAGES[kind])
        sources.append('google_web_risk')
    elif web_risk.get('status')=='not_found':
        assessed('reputation');sources.append('google_web_risk')
    # v5: analyzer thresholds (local/deep verdicts) are not evidence of a threat.
    # Only a verified phishing entry or a URLhaus match confirms one; any other
    # provider threat verdict asks for review.
    provider_flag=any(v in ('malicious','suspicious','high_risk') for v in provider_verdicts)
    weak,strong_scam,established=throwaway_signals(local,deep,seen_provider,provider_flag,reasons,signal)
    # v12: tricks removed from the pasted address, and what the address itself shows.
    deceptive=False;details=[];impersonated=False
    for trick in local.get('address_tricks') or []:
        if isinstance(trick,dict) and trick.get('code') in DECEPTION:
            deceptive=True;signal('identity',trick['code'],20,DECEPTION[trick['code']]);details.append(trick)
    url_text=local.get('url') if isinstance(local.get('url'),str) else deep.get('url')
    found=address_signals(url_text)
    if any(item['code'] in ('free_hosting','server_hostname') for item in found):established=False  # the platform's age is not the page's
    for item in found:
        code=item['code']
        if item.get('tld_swap') and established:  # an old defensive registration, not a fresh fake
            item=dict(item,strong=False)
        if code=='lookalike_name' and not item['strong'] and not established:
            item=dict(item,strong=True)  # one letter off a brand on a new site: robloxc.com.es
        if item['strong']:
            deceptive=True;signal('identity',code,20,DECEPTION[code]);details.append(item)
        elif code in WEAK_ADDRESS and not established:  # e.g. apple.stackexchange.com
            weak.add(code);signal('identity',code,*WEAK_ADDRESS[code]);details.append(item)
        elif code=='brand_in_name' and item.get('brand') in IMPERSONATED and item.get('subdomain') is True:
            # An old site with a bank's or cargo company's name in front (dhl.smarthub.vuelogix.ai).
            impersonated=True;signal('identity',code,*WEAK_ADDRESS[code]);details.append(item)
    page=mapping(deep.get('page_content'))
    asks_login=page.get('has_password_field') is True or page.get('has_login_form') is True
    targeted=email_in_link(url_text)
    if targeted:
        signal('identity','victim_email',10,'The link carries an email address, so a fake sign-in page can show it pre-filled for its target.')
    fake_brand=next((item for item in found if item['code']=='brand_in_name' and item.get('brand') in IMPERSONATED),None)
    if {'free_hosting','random_name'}&weak and 'brand_in_name' not in weak:
        named=brands_in_text(page.get('title'),url_text)
        if named:
            # A free-host page titled with a brand it doesn't belong to ("WhatsApp Web" on someone.github.io).
            weak.add('brand_in_page')
            signal('content','brand_in_page',6,'The page is titled with a well-known brand’s name, but it is on a free hosting service, not that brand’s site.')
    claimed=page.get('brand_claimed') if isinstance(page.get('brand_claimed'),str) and page.get('brand_claimed') in BRANDS else None
    if claimed and (strong_scam or (asks_login and not established)) and not {'brand_in_name','brand_in_page'}&weak:
        # page-brand-v1: a page that calls itself a known company on someone else's address, with prizes,
        # fake comments or a sign-in form (a fake Migros gift page on a random name, its logo a picture).
        weak.add('page_claims_brand');details.append({'code':'page_claims_brand','brand':claimed})
        signal('content','page_claims_brand',15,'The page presents itself as a well-known company that doesn’t own this site.')
    look=copied_look(page,url_text) if not established else None
    if look:
        # v20: the page wears a brand's own icon on a site that isn't the brand's (a copied bank page).
        weak.add('brand_look');details.append({'code':'brand_look','brand':look})
        signal('content','brand_look',15,'The page uses a well-known brand’s own icon, but the site doesn’t belong to that brand.')
    sign_in_link=not established and 'risky_tld' in weak and login_path(url_text)  # a new shop's own /login is normal
    if sign_in_link:
        signal('identity','login_path',6,'The link points to a sign-in or verification page on a site with a cheap ending, the way phishing links are built.')
    hacked_site=kit_path(url_text)
    if hacked_site:
        signal('content','kit_path',10,'The page is served from inside a website’s WordPress folders, where hacked sites hide phishing pages.')
    if 'risky_download' not in reasons and program_in_address(url_text):
        # The address itself names an app or program, even when the file couldn't be fetched (…/SS.ps1).
        signal('content','risky_download',8,DOWNLOAD_SIGNALS['risky_download'])
    if 'risky_download' in reasons:weak.add('risky_download')
    try:
        parts=urlparse(url_text if isinstance(url_text,str) else '')
        deep_link=parts.path not in ('','/') or bool(parts.query)
    except ValueError:
        deep_link=False
    # v16: a name DNS says doesn't exist: nothing opens, so nothing can be called safe.
    missing_domain=any(mapping(mapping(d).get('host_dns')).get('status')=='not_found' for d in (local,deep))
    if missing_domain:
        signal('identity','domain_missing',0,DOMAIN_MISSING)
    if established:
        # v12: app stores, shops and news sites show other companies' brands all
        # the time; on an established site that is not impersonation.
        reasons.pop('brand_mismatch',None)
    for item in reasons.values():components[item['category']]['reasons'].append(item['code'])
    for key,component in components.items():
        component['deduction']=min(component['weight'],round(sum(v['deduction'] for v in reasons.values() if v['category']==key),1))
        if component['status']=='unavailable':missing.append(key+' evidence unavailable')
    count=sum(c['status']=='assessed' for c in components.values())
    provider_note=provider_flag and not confirmed and not CORROBORATING&set(reasons)
    missing=list(dict.fromkeys(missing))
    score=round(100-sum(c['deduction'] for c in components.values())) if count else None
    deducted=sum(c['deduction'] for c in components.values())>0
    if confirmed:
        score=min(score if score is not None else 100,10);verdict='malicious'
    elif score is not None and deducted and score<75:
        verdict='high_risk' if score<40 else 'suspicious'
    elif provider_flag and not provider_note:verdict='suspicious'
    elif missing or review:verdict='unknown'
    else:verdict='harmless'
    if verdict in ('harmless','unknown') and TRANSPORT_WARNINGS & set(reasons):verdict='suspicious'
    if reported and verdict in ('harmless','unknown') and CORROBORATING & set(reasons):verdict='suspicious'
    # v11: one verdict from all evidence. A scam lure on the page, or several weak
    # signs including one that throwaway scam sites typically show, raise it.
    escalated=None
    if not confirmed and deceptive:escalated='high_risk'
    elif not confirmed and impersonated and (TRANSPORT_WARNINGS&set(reasons) or asks_login or 'collects_details' in weak
                                             or mapping(mapping(deep.get('page_content')).get('download')).get('program') is True):
        escalated='high_risk'  # a bank's or cargo name on someone else's site, plus a broken certificate, a form or an app
    elif not confirmed and impersonated:escalated='suspicious'
    elif not confirmed and not established:
        if strong_scam and weak:escalated='high_risk'
        elif 'brand_in_name' in weak and ('collects_details' in weak or asks_login or 'free_hosting' in weak):escalated='high_risk'
        elif 'credential_bait' in weak:escalated='high_risk'
        elif {'free_hosting','server_hostname'}&weak and asks_login:escalated='high_risk' if {'brand_in_name','brand_in_page'}&weak else 'suspicious'
        elif 'free_hosting' in weak and 'content_hidden' in weak:escalated='suspicious'  # a free-host page hiding from scanners
        elif 'server_hostname' in weak and deep_link:escalated='suspicious'
        elif {'risky_download','download_flagged'}&weak and len(weak)>=2:escalated='high_risk' if len(weak)>=3 else 'suspicious'
        elif len(weak)>=4 and CORE&weak:escalated='high_risk'
        elif strong_scam or (len(weak)>=3 and CORE&weak):escalated='suspicious'
    if not confirmed and not established and fake_brand and escalated!='high_risk':
        # A bank's or cargo company's name on a site that isn't theirs (mydpd.kslud.top): each
        # sign of a throwaway site makes it worse, even when the page itself can't be reached.
        signs=len({'risky_tld','new_domain','content_hidden','domain_randomness'}&weak)+(fake_brand.get('subdomain') is True)
        if signs>=2 or (signs and (asks_login or 'collects_details' in weak)):escalated='high_risk'
        elif signs:escalated=escalated or 'suspicious'
    if not confirmed and not escalated and 'redirect_loop' in weak:escalated='suspicious'  # a browser never reaches a page
    if not confirmed and not escalated and 'device_cloaking' in weak:escalated='suspicious'  # computers are shown a decoy
    if not confirmed and look and escalated!='high_risk':
        escalated='high_risk' if asks_login or 'collects_details' in weak else escalated or 'suspicious'
    if not confirmed and not escalated and 'brand_in_page' in weak:
        escalated='high_risk' if asks_login or 'collects_details' in weak else 'suspicious'
    if not confirmed and sign_in_link and escalated!='high_risk':escalated='high_risk' if asks_login else escalated or 'suspicious'
    if not confirmed and not escalated and hacked_site:  # even on an old site: that is how hacked sites are used
        escalated='high_risk' if asks_login or 'collects_details' in weak or 'brand_in_name' in reasons else 'suspicious'
    if not confirmed and not escalated and targeted:  # how targeted password-theft links are built
        escalated='high_risk' if asks_login or {'free_hosting','random_name','risky_tld','new_domain'}&weak or hacked_site else 'suspicious'
    if not confirmed and not escalated and 'random_name' in weak:
        escalated='high_risk' if asks_login or 'collects_details' in weak or 'brand_in_name' in weak else 'suspicious'
    if not confirmed and not escalated and 'odd_port_destination' in reasons:escalated='suspicious'
    # v14: betting is a warning for our users, not a neutral category: unlicensed betting is illegal in Turkey
    # and often keeps deposits. It is never 'dangerous' on its own (that needs a listing or malware).
    if not confirmed and not escalated and 'gambling_site' in reasons:escalated='suspicious'
    if not confirmed and 'adult_trap' in weak and escalated!='high_risk':
        escalated='high_risk' if {'new_domain','redirect_loop','risky_tld','domain_randomness','unranked'}&weak else 'suspicious'
    rank_order=['harmless','unknown','suspicious','high_risk','malicious']
    if escalated and rank_order.index(escalated)>rank_order.index(verdict):
        verdict=escalated
        score=min(score if score is not None else 100,35 if verdict=='high_risk' else 60)
    if missing_domain and verdict=='harmless':verdict='unknown'
    if verdict in ('suspicious','high_risk') and 'provider_flag' in weak:
        provider_note=False  # url.vet's rating counted as one of the signs
    # Coverage deductions are separate from threat evidence. Missing categories
    # use their full weight; missing checks within an assessed category cost 5
    # each, deduplicated across quick/deep sources and capped by that category.
    coverage_codes={key:set() for key in WEIGHTS}
    for message in missing:
        normalized=message.removeprefix('local ').removeprefix('deep ')
        key='identity' if 'WHOIS' in message else 'transport' if 'certificate' in message or 'header' in message else 'content' if 'content' in message else 'behavior' if 'Redirect' in message else 'reputation'
        if normalized in ('analysis unavailable','evidence unavailable') or message==PROVIDER_REVIEW:
            continue
        coverage_codes[key].add(normalized)
    coverage_deductions={}
    for key,component in components.items():
        requested=component['weight'] if component['status']=='unavailable' else 5*len(coverage_codes[key])
        coverage_deductions[key]=min(max(0,component['weight']-component['deduction']),requested)
    coverage_penalty=sum(coverage_deductions.values())
    final_score=max(0,score-coverage_penalty) if score is not None else None
    if local.get('reputation_only') is True:
        # One plain reason replaces the page checks that were never meant to run (v8).
        missing=[NOT_VISITED]+[m for m in missing if m.startswith('URLhaus')]
    elif missing_domain:
        # One plain reason replaces the page checks that had nothing to visit (v16).
        missing=[DOMAIN_MISSING]+[m for m in missing if m.startswith('URLhaus')]
    return {'policy_version':POLICY_VERSION,'score':final_score,
            'coverage_penalty':coverage_penalty,'coverage_deductions':coverage_deductions,
            'evidence_score':score,'verdict':verdict,
            'coverage':'partial' if missing else 'completed','provisional':bool(missing),
            'assessed_categories':count,'total_categories':len(WEIGHTS),
            'components':components,'reasons':list(reasons.values()),'missing_checks':missing,
            'sources':list(dict.fromkeys(sources)),
            'threat_override':bool(confirmed),
            'provider_note':PROVIDER_NOTE if provider_note else None,
            'address_details':details,
            'domain_exists':False if missing_domain else None,
            'warning':'Heuristic evidence index, not a probability or a guarantee of safety.'}


def saved_assessment(saved, local, deep):
    """Return the verdict recorded at scan time; never re-score it silently.

    Reports saved before an assessment was stored are scored with the current
    policy and marked as such. When the stored policy is older, the current
    policy's result is attached separately so readers can see both.
    """
    stored = saved.get('aggregate_assessment') if isinstance(saved, dict) else None
    if not isinstance(stored, dict) or not isinstance(stored.get('policy_version'), str):
        current = assess_url(local, deep)
        current['assessed_at_read_time'] = True
        return current
    result = copy.deepcopy(stored)
    if stored['policy_version'] != POLICY_VERSION:
        current = assess_url(local, deep)
        result['current_policy'] = {'policy_version': POLICY_VERSION, 'verdict': current['verdict'],
                                    'score': current['score'], 'coverage': current['coverage']}
    return result
