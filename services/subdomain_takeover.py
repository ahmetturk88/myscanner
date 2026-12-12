"""Subdomain takeover: a name that points (CNAME) at a hosting service where the account behind it is gone.

Anyone can then claim that spot at the provider and serve pages under the company's own name. Only two kinds
of evidence count, both strong and both documented by the providers themselves:
- the CNAME target no longer exists (NXDOMAIN) at a provider whose names anyone can register (Azure, Elastic
  Beanstalk);
- the provider's own "nothing here" page answers on the subdomain (GitHub Pages, Heroku, S3, Bitbucket, ...).
A CNAME to a provider alone is never a finding.

GitHub Pages is only 'possible': an organisation that verified its domain at GitHub blocks anyone else from
claiming it, and that can't be seen from outside (github.com itself showed the unclaimed page in our
measurement). Possible findings never change the verdict and go only to the verified owner, as advice.

Who may see which name is decided elsewhere: a public discovery only learns how many names are at risk;
the verified owner of the domain (İşletme) gets the names and the evidence.
"""
import time

import requests

# (provider, CNAME suffixes, evidence): 'nxdomain', or text from the provider's unclaimed page (lower case).
PROVIDERS = (
    ('Microsoft Azure', ('.azurewebsites.net', '.cloudapp.net', '.cloudapp.azure.com', '.trafficmanager.net',
                         '.blob.core.windows.net', '.azure-api.net', '.azureedge.net', '.azurecontainer.io'), 'nxdomain'),
    ('AWS Elastic Beanstalk', ('.elasticbeanstalk.com',), 'nxdomain'),
    ('GitHub Pages', ('.github.io',), "there isn't a github pages site here"),
    ('Heroku', ('.herokuapp.com', '.herokudns.com', '.herokussl.com'), 'no such app'),
    ('Amazon S3', ('.s3.amazonaws.com', '.amazonaws.com'), 'nosuchbucket'),
    ('Bitbucket', ('.bitbucket.io',), 'repository not found'),
    ('Surge.sh', ('.surge.sh',), 'project not found'),
    ('Pantheon', ('.pantheonsite.io',), 'the gods are wise'),
)
# Providers where the owner can verify the domain to stop others claiming it.
VERIFIABLE = {'GitHub Pages'}
MAX_CHECKS = 10
BODY_LIMIT = 64 * 1024


def provider_for(target):
    target = (target or '').lower().rstrip('.')
    for name, suffixes, evidence in PROVIDERS:
        if any(target.endswith(suffix) for suffix in suffixes):
            if name == 'Amazon S3' and '.s3' not in target:
                continue  # other amazonaws.com names (load balancers, API Gateway) can't be claimed by name
            return name, evidence
    return None


def _missing(target, deadline):
    from services.web_assessment import dns_records
    records = dns_records(target, ('A', 'AAAA'), deadline)
    return all(r.get('status') == 'not_found' for r in records.values())


def _unclaimed_page(host, text, deadline):
    from services.safe_http import PublicHTTPSession, ResponseTooLarge
    for scheme in ('http', 'https'):
        if time.monotonic() >= deadline:
            return False
        try:
            with PublicHTTPSession(response_limit=BODY_LIMIT, deadline=deadline) as session:
                session.headers['User-Agent'] = 'MyScanner/1.0 (read-only discovery)'
                response = session.get(f'{scheme}://{host}/', timeout=(1.5, 3), allow_redirects=False)
                body = response.text[:BODY_LIMIT].lower().replace('&#39;', "'").replace('’', "'")
                response.close()
        except ResponseTooLarge:
            continue  # a real site, not a provider's short error page
        except requests.exceptions.RequestException:
            continue
        if text in body:
            return True
    return False


def check(rows, deadline):
    """Mark rows whose CNAME shows strong takeover evidence: row['takeover'] = {provider, evidence, target}."""
    checked = 0
    for row in rows:
        cnames = (row.get('dns') or {}).get('CNAME', {}).get('values') or []
        if not cnames or checked >= MAX_CHECKS or time.monotonic() >= deadline:
            continue
        target = cnames[0].lower().rstrip('.')
        match = provider_for(target)
        if not match:
            continue
        checked += 1
        name, evidence = match
        try:
            if evidence == 'nxdomain':
                found = _missing(target, deadline)
            else:
                found = _unclaimed_page(row['full_domain'], evidence, deadline)
        except Exception:
            found = False
        if found:
            row['takeover'] = {'provider': name, 'target': target[:253],
                               'evidence': 'cname_target_missing' if evidence == 'nxdomain' else 'provider_unclaimed_page',
                               'confidence': 'possible' if name in VERIFIABLE else 'strong'}
    return checked


def threat_lists(rows):
    """USOM and URLhaus for each found name, from our own copies; only the exact name (or a path under it) counts."""
    from services import urlhaus_feed, usom
    status = {'usom': 'not_found', 'urlhaus': 'not_found'}
    for row in rows:
        host = row['full_domain']
        listed = []
        try:
            found = usom.check('http://' + host + '/')
        except Exception:
            found = {'status': 'unavailable'}
        entry = str(found.get('entry') or '')
        if found.get('status') == 'matched' and (entry == host or entry.startswith(host + '/')):
            listed.append('USOM')
        elif found.get('status') not in ('matched', 'not_found'):
            status['usom'] = 'unavailable'
        try:
            found = urlhaus_feed.check_host(host)
        except Exception:
            found = {'status': 'unavailable'}
        if found.get('status') == 'matched':
            listed.append('URLhaus')
        elif found.get('status') not in ('not_found', 'shared'):
            status['urlhaus'] = 'unavailable'
        if listed:
            row['listed_on'] = listed
    return status


def for_viewer(result, owner):
    """Keep takeover names only for the domain's verified owner; everyone else learns the count."""
    rows = [r for r in result.get('results') or [] if isinstance(r, dict)]
    found = [r for r in rows if r.get('takeover')]
    details = [{'host': r['full_domain'], **r['takeover']} for r in found]
    strong = sum(d.get('confidence') != 'possible' for d in details)
    if not owner:
        for row in rows:
            row.pop('takeover', None)
    result['takeover'] = {'count': strong, 'owner': bool(owner), 'details': details if owner else []}
    return result
