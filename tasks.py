# tasks.py
import sys
import os

# أضف مسار المشروع إلى sys.path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from celery_app import celery
from datetime import datetime
import json
from services.upload_validation import FILE_MAX_SIZE, remove_temporary_upload

# Network phases are budgeted (services.url_analyzer); this is the hard stop.
@celery.task(bind=True, name='scan_url_task', soft_time_limit=300, time_limit=330)
def scan_url_task(self, url, user_id, scan_id, task_id, tricks=None):
    from app import app
    from services.url_scan_storage import claim_url_scan, save_url_scan, fail_url_scan
    claimed = False
    analyzer = None
    stage = 'claim'
    try:
        with app.app_context():
            claimed = claim_url_scan(scan_id, user_id, url, task_id)
        if not claimed:
            return {'status': 'failed', 'error': 'URL scan is not eligible for processing.'}
        from services.url_analyzer import URLDeepAnalyzer
        from services.safe_http import needs_reputation_only
        analyzer = URLDeepAnalyzer()
        if needs_reputation_only(url):
            # Never connect to other ports; ask reputation sources only.
            stage = 'reputation_only'
            local, deep = analyzer.reputation_only_analysis(url)
        else:
            stage = 'local_analysis'
            local = analyzer.comprehensive_analysis(url)
            stage = 'deep_analysis'
            deep = analyzer.comprehensive_deep_analysis(url)
            stage = 'screenshot'
            from services.url_screenshot import capture_screenshot
            shot = capture_screenshot(url, scan_id)
            stage = 'rendered_text'
            from services.url_screenshot import add_rendered_text
            add_rendered_text(url, deep, rendered=shot is True)
        stage = 'save_report'
        if tricks and isinstance(local, dict):
            local['address_tricks'] = tricks
        with app.app_context():
            saved = save_url_scan(scan_id, user_id, url, local, deep)
            from services.page_memory import observe_safely
            observe_safely(scan_id, url, local, deep)  # shadow mode: never changes or fails the scan
        queue_url_judge(scan_id)
        return saved
    except Exception as error:
        from services.error_reporting import report_exception
        report_exception(error)
        from services.url_failure_diagnostic import failure_diagnostic
        diagnostic = failure_diagnostic(error, stage)
        app.logger.error('URL scan failed; scan_id=%s; diagnostic=%s', scan_id, diagnostic)
        if claimed:
            try:
                with app.app_context():
                    fail_url_scan(scan_id, user_id, url)
            except Exception:
                app.logger.error('URL failure could not be persisted; scan_id=%s', scan_id)
        return {'status': 'failed', 'error': 'URL analysis could not finish. Please start a new scan.'}
    finally:
        if analyzer is not None:
            try:
                analyzer.session.close()
            except Exception:
                app.logger.warning('URL analyzer cleanup failed; scan_id=%s', scan_id)


def queue_url_judge(scan_id):
    """Shadow verdict for the sampled scans (services/url_judge.py). It never delays or fails the scan."""
    try:
        from services.url_judge import sampled
        if sampled(scan_id):
            judge_url_scan.delay(scan_id)
    except Exception:
        pass


@celery.task(name='judge_url_scan', soft_time_limit=120, time_limit=150)
def judge_url_scan(scan_id):
    """Ask the AI judge about one finished scan and store its answer next to the scanner's (never shown)."""
    from app import app
    from extensions import db
    from models import Scan, UrlJudgement
    from services import url_judge
    from services.message_ai import ai_on
    with app.app_context():
        scan = db.session.get(Scan, scan_id)
        if (not scan or not ai_on() or not url_judge.sampled(scan_id) or scan.status not in ('completed', 'partial')
                or UrlJudgement.query.filter_by(scan_id=scan_id).first()):
            return {'status': 'skipped'}
        try:
            raw = json.loads(scan.raw_report or '{}')
        except ValueError:
            return {'status': 'skipped'}
        url = scan.url
    if not isinstance(raw, dict):
        return {'status': 'skipped'}
    from services.url_screenshot import rendered_text
    image = url_judge.screenshot(scan_id, raw)
    text = rendered_text(url)  # the isolated browser's saved text of the public page
    answer, provider = url_judge.judge(url, raw, image=image, text=text)
    if not answer:
        return {'status': 'no_answer'}
    with app.app_context():
        scan = db.session.get(Scan, scan_id)
        if not scan:
            return {'status': 'skipped'}
        row = url_judge.record(scan, answer, provider)
    return {'status': 'recorded' if row else 'skipped'}


@celery.task(name='expire_url_scan_jobs')
def expire_url_scan_jobs():
    from app import app
    from services.url_scan_storage import expire_url_scans
    with app.app_context():
        return {'expired': expire_url_scans()}


@celery.task(name='refresh_usom_list', soft_time_limit=1200, time_limit=1260)
def refresh_usom_list():
    """Download USOM's list of harmful addresses into the shared cache (services/usom.py)."""
    from services.source_switches import source_enabled
    if not source_enabled('usom'):
        return {'skipped': 'disabled_by_operator'}
    from services.usom import refresh
    try:
        return {'entries': refresh()}
    except Exception as error:
        return {'error': type(error).__name__}


@celery.task(name='refresh_ip_lists', soft_time_limit=300, time_limit=330)
def refresh_ip_lists():
    """Download the Tor exit, Spamhaus DROP and Feodo Tracker IP lists into the shared cache (services/ip_lists.py)."""
    from services.ip_lists import refresh_all
    return refresh_all()


@celery.task(name='refresh_disposable_domains', soft_time_limit=120, time_limit=150)
def refresh_disposable_domains():
    """Download the open list of throwaway email domains into the shared cache (services/disposable_domains.py)."""
    from services.disposable_domains import refresh
    try:
        return {'entries': refresh()}
    except Exception as error:
        return {'error': type(error).__name__}


@celery.task(name='refresh_intermediate_certs', soft_time_limit=300, time_limit=330)
def refresh_intermediate_certs():
    """Download CCADB's public intermediate certificates into the shared cache (services/intermediate_certs.py)."""
    from services.intermediate_certs import refresh
    try:
        return {'entries': refresh()}
    except Exception as error:
        return {'error': type(error).__name__}


@celery.task(name='refresh_js_libraries', soft_time_limit=120, time_limit=150)
def refresh_js_libraries():
    """Download the Retire.js repository of JavaScript library flaws into the shared cache (services/js_libraries.py)."""
    from services.js_libraries import refresh
    try:
        return {'libraries': refresh()}
    except Exception as error:
        return {'error': type(error).__name__}


@celery.task(name='learn_brand_icons', soft_time_limit=900, time_limit=960)
def learn_brand_icons(force=False):
    """Fingerprint the icons of the brands scam pages copy (services/brand_icons.py), at most once a week."""
    from services import brand_icons
    if not force and brand_icons.fresh():
        return {'skipped': 'up_to_date'}
    try:
        return {'brands': brand_icons.learn()}
    except Exception as error:
        return {'error': type(error).__name__}


@celery.task(name='refresh_yara_rules', soft_time_limit=300, time_limit=330)
def refresh_yara_rules(force=False):
    """YARA Forge's core rules, with only the repositories whose licence allows our use (services/yara_forge.py), weekly."""
    from services import yara_forge
    if not force and yara_forge.fresh():
        return {'skipped': 'up_to_date'}
    try:
        return yara_forge.refresh()
    except yara_forge.RulesError as error:
        return {'error': 'RulesError', 'detail': str(error)}
    except Exception as error:
        return {'error': type(error).__name__}


@celery.task(name='refresh_urlhaus_feed', soft_time_limit=300, time_limit=330)
def refresh_urlhaus_feed():
    """Download URLhaus's list of malware links into the shared cache (services/urlhaus_feed.py)."""
    from services.source_switches import source_enabled
    if not source_enabled('urlhaus'):
        return {'skipped': 'disabled_by_operator'}
    from services.urlhaus_feed import FeedError, refresh
    try:
        return refresh()  # the full dump once a day, the recent export in between; nothing when neither is due
    except FeedError as error:
        return {'error': 'FeedError', 'detail': str(error)}  # its message never holds the key
    except Exception as error:
        return {'error': type(error).__name__}


@celery.task(name='prune_url_screenshots')
def prune_url_screenshots():
    from services.url_screenshot import prune_screenshots
    removed = prune_screenshots()
    from app import app
    from services.url_judge import prune
    from services.saved_reports import prune as prune_reports
    with app.app_context():
        judgements = prune()
        from services.page_memory import prune as prune_memory
        judgements += prune_memory()
        from services.yara_forge import prune as prune_yara
        judgements += prune_yara()
        reports = prune_reports()
        from services.saved_reports import prune_chosen
        reports += prune_chosen()
        from services.public_share import prune as prune_shares
        shares = prune_shares()
    return {'shares': shares, 'removed': removed, 'judgements': judgements, 'saved_reports': reports}


@celery.task(bind=True, name='scan_site_task')
def scan_site_task(self, domain, user_id, scan_id):
    """Persist the complete site report before returning a success state."""
    from app import app
    from services.site_scan_storage import claim_site_scan, save_site_scan, fail_site_scan
    claimed = False
    try:
        with app.app_context():
            claimed = claim_site_scan(scan_id, user_id, domain)
        if not claimed:
            return {'status': 'failed', 'error': 'Site scan is not eligible for processing.'}
        self.update_state(state='RUNNING', meta={'progress': 0, 'status': 'Starting site scan...'})
        from services.site_analyzer import SiteAnalyzer
        result = SiteAnalyzer().comprehensive_analysis(domain)
        self.update_state(state='RUNNING', meta={'progress': 80, 'status': 'Saving results...'})
        with app.app_context():
            stored = save_site_scan(scan_id, user_id, domain, result)
        return {'status': stored['status'], 'result': stored,
                'message': 'Site analysis report saved'}
    except Exception as error:
        from services.error_reporting import report_exception
        report_exception(error)
        app.logger.error('Site scan failed; scan_id=%s', scan_id)
        if claimed:
            try:
                with app.app_context():
                    fail_site_scan(scan_id, user_id, domain)
            except Exception:
                app.logger.error('Site scan failure could not be persisted; scan_id=%s', scan_id)
        return {'status': 'failed', 'error': 'Site analysis failed. Please retry.'}


@celery.task(bind=True, name='scan_file_task')
def scan_file_task(self, file_path, filename, user_id):
    """فحص ملف في الخلفية"""
    try:
        self.update_state(state='RUNNING', meta={'progress': 0, 'status': 'Starting file scan...'})
        
        from services.file_deep_analyzer import FileDeepAnalyzer
        
        with open(file_path, 'rb') as f:
            file_content = f.read(FILE_MAX_SIZE + 1)
        if len(file_content) > FILE_MAX_SIZE:
            raise ValueError('File too large for file scan')
        
        analyzer = FileDeepAnalyzer(use_exiftool=True)
        result = analyzer.comprehensive_analysis(file_content, filename)
        from app import app
        from services.yara_forge import observe
        with app.app_context():
            observe(file_content, result)  # shadow mode: recorded for /admin/yara, the result is never touched
        return {
            'status': 'completed',
            'result': result,
            'message': 'File scan completed successfully'
        }
    except Exception as e:
        from services.error_reporting import report_exception
        report_exception(e)
        return {'status': 'failed', 'error': str(e)}
    finally:
        remove_temporary_upload(file_path)


@celery.task(bind=True, name='evidence_job_task', soft_time_limit=300, time_limit=330)
def evidence_job_task(self, kind, params, user_id):
    """Site, subdomain and file evidence collected outside the web process."""
    from app import app
    from services.evidence_jobs import run_evidence_job
    with app.app_context():
        return run_evidence_job(kind, params, user_id)


@celery.task(bind=True, name='bulk_email_task', soft_time_limit=600, time_limit=630)
def bulk_email_task(self, emails, user_id):
    """Check up to 20 addresses; each accepted item was charged before queuing."""
    from services.email_checker import AdvancedEmailChecker
    checker = AdvancedEmailChecker(None)
    results = []
    for index, email in enumerate(emails[:20]):
        self.update_state(state='RUNNING', meta={'progress': int(index / len(emails) * 100),
                                                 'status': f'Checking {index + 1}/{len(emails)}...'})
        try:
            result = checker.check_all(email)
        except Exception:
            result = {'email': email, 'valid': False, 'verdict': 'unknown', 'error': 'Check unavailable'}
        results.append({
            "email": result.get("email", email),
            "valid": result.get("valid", False),
            "verdict": result.get("verdict", "unknown"),
            "quality_score": result.get("quality_score", 0),
            "is_disposable": result.get("is_disposable", False),
            "deliverability": result.get("deliverability", "unknown"),
        })
    stats = {
        "total": len(results),
        "valid": sum(1 for r in results if r["valid"]),
        "invalid": sum(1 for r in results if not r["valid"]),
        "disposable": sum(1 for r in results if r.get("is_disposable", False)),
        "safe": sum(1 for r in results if r.get("verdict") == "safe"),
        "average_score": sum(r.get("quality_score", 0) for r in results) / len(results) if results else 0,
    }
    return {'status': 'completed', 'stats': stats, 'results': results}


@celery.task(bind=True, name='sandbox_file_task', soft_time_limit=600, time_limit=630)
def sandbox_file_task(self, file_path, filename, user_id, environment_id):
    """Static analysis plus hash reputation for one uploaded Sandbox file."""
    from routes.sandbox_routes import MAX_SIZE, sandbox_file_report
    try:
        self.update_state(state='RUNNING', meta={'progress': 10, 'status': 'Analyzing file...'})
        with open(file_path, 'rb') as handle:
            content = handle.read(MAX_SIZE + 1)
        if len(content) > MAX_SIZE:
            raise ValueError('File too large for Sandbox analysis')
        return {'status': 'completed', 'result': sandbox_file_report(content, filename, environment_id)}
    except Exception:
        return {'status': 'failed', 'error': 'Sandbox analysis failed. Please retry.'}
    finally:
        remove_temporary_upload(file_path)


@celery.task(bind=True, name='batch_scan_task')
def batch_scan_task(self, urls, user_id):
    """فحص مجموعة روابط دفعة واحدة"""
    results = []
    total = len(urls)
    
    for i, url in enumerate(urls):
        self.update_state(state='RUNNING', meta={'progress': int((i/total)*100), 'status': f'Scanning {i+1}/{total}...'})
        
        from services.url_analyzer import URLDeepAnalyzer
        analyzer = URLDeepAnalyzer()
        result = analyzer.comprehensive_analysis(url)
        results.append(result)
    
    return {'status': 'completed', 'results': results, 'total': total}


@celery.task(bind=True, name='scan_large_file_task')
def scan_large_file_task(self, file_path, filename, user_id):
    """فحص ملف كبير في الخلفية"""
    try:
        self.update_state(state='RUNNING', meta={'progress': 0, 'status': 'Starting large file scan...'})
        
        from services.file_deep_analyzer import FileDeepAnalyzer
        
        analyzer = FileDeepAnalyzer()
        result = analyzer.analyze_large_file(file_path)
        
        
        return {
            'status': 'completed',
            'result': result,
            'message': 'Large file scan completed'
        }
    except Exception as e:
        from services.error_reporting import report_exception
        report_exception(e)
        return {'status': 'failed', 'error': str(e)}
    finally:
        remove_temporary_upload(file_path)
    

# ================================================================
# TIP Celery Tasks — أضف هذا الكود في نهاية ملف tasks.py
# ================================================================
#
# المهام المضافة:
#   fetch_ioc_source_task   — جلب مصدر IoC واحد
#   fetch_all_ioc_sources   — جلب كل المصادر المستحقة (يومي)
#   cleanup_expired_iocs    — تنظيف IoCs المنتهية (يومي)
#   misp_pull_task          — مزامنة من MISP
#   misp_push_task          — تصدير IoC إلى MISP
#   initialize_tip_sources  — تهيئة المصادر الافتراضية (مرة واحدة)
# ================================================================


@celery.task(bind=True, name='fetch_ioc_source_task', max_retries=3, default_retry_delay=300)
def fetch_ioc_source_task(self, source_id: int):
    """
    جلب IoCs من مصدر واحد محدد.
    يُستدعى يدوياً أو من fetch_all_ioc_sources.
    """
    try:
        self.update_state(state='RUNNING', meta={'progress': 0, 'status': f'Fetching source {source_id}...'})

        from services.tip_collector import TIPCollector
        from app import app

        with app.app_context():
            collector = TIPCollector()
            result = collector.fetch_source(source_id)

        self.update_state(state='RUNNING', meta={'progress': 100, 'status': 'Done'})
        return {'status': 'completed', **result}

    except Exception as e:
        try:
            self.retry(exc=e)
        except self.MaxRetriesExceededError:
            return {'status': 'failed', 'error': str(e)}


@celery.task(bind=True, name='fetch_all_ioc_sources')
def fetch_all_ioc_sources(self):
    """
    جلب كل المصادر النشطة التي حان وقتها.
    يُجدوَل بواسطة Celery Beat كل ساعة.
    """
    try:
        from services.tip_collector import TIPCollector
        from app import app

        with app.app_context():
            collector = TIPCollector()
            result = collector.fetch_all_due()

        return {'status': 'completed', **result}

    except Exception as e:
        return {'status': 'failed', 'error': str(e)}


@celery.task(bind=True, name='cleanup_expired_iocs')
def cleanup_expired_iocs(self):
    """
    تعطيل IoCs المنتهية الصلاحية.
    يُجدوَل يومياً في Celery Beat.
    """
    try:
        from services.tip_collector import TIPCollector
        from app import app

        with app.app_context():
            collector = TIPCollector()
            deactivated = collector.cleanup_expired()

        return {'status': 'completed', 'deactivated': deactivated}

    except Exception as e:
        return {'status': 'failed', 'error': str(e)}


@celery.task(bind=True, name='misp_pull_task')
def misp_pull_task(self, days_back: int = 7):
    """
    استيراد Events من MISP.
    يُجدوَل يومياً في Celery Beat.
    """
    try:
        from services.misp_client import MISPClient
        from app import app

        with app.app_context():
            client = MISPClient()
            if not client.is_configured:
                return {'status': 'skipped', 'reason': 'MISP not configured'}
            result = client.pull_events(days_back=days_back)

        return {'status': 'completed', **result}

    except Exception as e:
        return {'status': 'failed', 'error': str(e)}


@celery.task(bind=True, name='misp_push_task')
def misp_push_task(self, ioc_value: str, ioc_type: str, severity: str = 'medium',
                   threat_type: str = 'suspicious', description: str = ''):
    """
    تصدير IoC واحدة إلى MISP.
    يُستدعى يدوياً عند اكتشاف IoC جديدة ذات أهمية.
    """
    try:
        from services.misp_client import MISPClient
        from app import app

        with app.app_context():
            client = MISPClient()
            if not client.is_configured:
                return {'status': 'skipped', 'reason': 'MISP not configured'}
            result = client.push_ioc(
                ioc_value   = ioc_value,
                ioc_type    = ioc_type,
                severity    = severity,
                threat_type = threat_type,
                description = description,
            )

        return {'status': 'completed', **result}

    except Exception as e:
        return {'status': 'failed', 'error': str(e)}


@celery.task(bind=True, name='initialize_tip_sources')
def initialize_tip_sources(self):
    """
    تهيئة المصادر الافتراضية في قاعدة البيانات.
    استدع مرة واحدة بعد النشر الأول.
    """
    try:
        from services.tip_collector import TIPCollector
        from app import app

        with app.app_context():
            collector = TIPCollector()
            added = collector.initialize_default_sources()

        return {'status': 'completed', 'sources_added': added}

    except Exception as e:
        return {'status': 'failed', 'error': str(e)}



@celery.task(name='business_monitor_due', soft_time_limit=1500, time_limit=1560)
def business_monitor_due():
    """MyScanner İşletme: run the daily checks of every verified domain that is due (oldest first)."""
    from app import app
    from services.business_monitor import due_domains, run_domain
    done = 0
    with app.app_context():
        from services.business_alerts import send_instant
        for domain in due_domains():
            try:
                run_domain(domain)
                send_instant(domain)
                done += 1
            except Exception:
                from extensions import db
                db.session.rollback()
                app.logger.exception('Business monitoring failed for domain #%s', domain.id)
    return {'checked': done}


@celery.task(name='business_free_check', soft_time_limit=150, time_limit=180)
def business_free_check(row_id):
    """A free check someone started from /isletme/ucretsiz-kontrol."""
    from app import app
    from services.business_free_check import finish
    with app.app_context():
        finish(row_id)
        return {'status': 'done'}


@celery.task(name='business_check_now', soft_time_limit=240, time_limit=270)
def business_check_now(domain_id):
    """A run the owner asked for from the workspace."""
    from app import app
    from extensions import db
    from models import BusinessDomain
    from services.business_monitor import run_domain
    with app.app_context():
        domain = db.session.get(BusinessDomain, int(domain_id))
        if domain is None or domain.verified_at is None:
            return {'status': 'skipped'}
        run_domain(domain)
        from services.business_monitor import run_first_checks
        run_first_checks(domain)  # KVKK and exposed files, if this domain never had them
        try:  # names found before their facts were read (or whose lookup failed) get them now
            from services.business_lookalike import fill_missing_facts
            fill_missing_facts(domain)
        except Exception:
            db.session.rollback()
            app.logger.exception('Look-alike facts failed for domain #%s', domain.id)
        from services.business_alerts import send_instant
        send_instant(domain)
        return {'status': 'done'}


@celery.task(name='business_test_alert', soft_time_limit=60, time_limit=90)
def business_test_alert(workspace_id, user_id):
    """A test alert the owner asked for from the workspace settings."""
    from app import app
    from extensions import db
    from models import BusinessWorkspace, User
    from services.business_alerts import send_test
    with app.app_context():
        workspace = db.session.get(BusinessWorkspace, int(workspace_id))
        user = db.session.get(User, int(user_id))
        if workspace is None or user is None or workspace.owner_id != user.id:
            return {'status': 'skipped'}
        return {'status': 'done', **send_test(workspace, user)}


@celery.task(name='business_admin_notice', soft_time_limit=60, time_limit=90)
def business_admin_notice(domain_id):
    """Tell administrators on Telegram that a company proved a domain (a new customer)."""
    from app import app
    from extensions import db
    from models import BusinessDomain, BusinessWorkspace
    from services.business_alerts import defang
    from services.business_telegram import notify_admins
    with app.app_context():
        domain = db.session.get(BusinessDomain, int(domain_id))
        if domain is None or domain.verified_at is None:
            return {'status': 'skipped'}
        workspace = db.session.get(BusinessWorkspace, domain.workspace_id)
        text = (f'🆕 MyScanner İşletme: yeni doğrulanmış alan adı\n{defang(domain.domain)}'
                f' · {workspace.name if workspace else "?"}')
        return {'status': 'done', 'sent': notify_admins(text)}


@celery.task(name='business_weekly_due', soft_time_limit=1500, time_limit=1560)
def business_weekly_due():
    """MyScanner İşletme: the weekly full site inspection, a few domains per hour."""
    from app import app
    from extensions import db
    from services.business_alerts import send_instant
    from services.business_monitor import run_weekly, weekly_due
    done = 0
    with app.app_context():
        for domain in weekly_due():
            try:
                run_weekly(domain)
                try:  # the KVKK / legal pages checklist rides along with the weekly inspection
                    from services.business_compliance import run_compliance
                    run_compliance(domain)
                except Exception:
                    db.session.rollback()
                    app.logger.exception('KVKK checklist failed for domain #%s', domain.id)
                try:  # files that should never be public (.env, .git, backups…)
                    from services.business_exposure import run_exposure
                    run_exposure(domain)
                except Exception:
                    db.session.rollback()
                    app.logger.exception('Exposure check failed for domain #%s', domain.id)
                send_instant(domain)
                done += 1
            except Exception:
                db.session.rollback()
                app.logger.exception('Weekly site inspection failed for domain #%s', domain.id)
    return {'inspected': done}


@celery.task(name='business_send_digests', soft_time_limit=600, time_limit=630)
def business_send_digests():
    """MyScanner İşletme: the daily summaries that are due."""
    from app import app
    from extensions import db
    from services.business_alerts import digests_due, send_digest
    sent = 0
    with app.app_context():
        for workspace in digests_due():
            try:
                sent += 1 if send_digest(workspace) else 0
            except Exception:
                db.session.rollback()
                app.logger.exception('Business digest failed for workspace #%s', workspace.id)
    return {'sent': sent}


@celery.task(name='business_lookalike_due', soft_time_limit=1500, time_limit=1560)
def business_lookalike_due():
    """MyScanner İşletme: the daily look-alike watch, a few domains per hour."""
    from app import app
    from extensions import db
    from services.business_alerts import send_instant
    from services.business_lookalike import lookalike_due, run_lookalikes
    done = 0
    with app.app_context():
        for domain in lookalike_due():
            try:
                run_lookalikes(domain)
                send_instant(domain)
                done += 1
            except Exception:
                db.session.rollback()
                app.logger.exception('Look-alike watch failed for domain #%s', domain.id)
    return {'watched': done}


@celery.task(name='business_incident_evidence', soft_time_limit=150, time_limit=180)
def business_incident_evidence(incident_id):
    """MyScanner İşletme: the public facts and a picture of the page for one incident."""
    from app import app
    from extensions import db
    from models import BusinessIncident
    from services.business_incident import collect_evidence
    with app.app_context():
        incident = db.session.get(BusinessIncident, incident_id)
        if incident is None:
            return {'found': False}
        try:
            collect_evidence(incident)
        except Exception:
            db.session.rollback()
            incident = db.session.get(BusinessIncident, incident_id)
            if incident is not None:
                incident.evidence_state = 'failed'
                db.session.commit()
            app.logger.exception('Incident evidence failed for #%s', incident_id)
        return {'found': True}


@celery.task(name='business_incident_due', soft_time_limit=1500, time_limit=1560)
def business_incident_due():
    """MyScanner İşletme: the daily follow-up of open incidents (and closed ones still watched)."""
    from app import app
    from extensions import db
    from models import BusinessDomain
    from services.business_alerts import send_instant
    from services.business_incident import due, track
    domains, done = set(), 0
    with app.app_context():
        for incident in due():
            try:
                if track(incident):
                    domains.add(incident.domain_id)
                done += 1
            except Exception:
                db.session.rollback()
                app.logger.exception('Incident follow-up failed for #%s', incident.id)
        for domain_id in domains:
            domain = db.session.get(BusinessDomain, domain_id)
            if domain is not None:
                try:
                    send_instant(domain)
                except Exception:
                    db.session.rollback()
    return {'followed': done}


@celery.task(name='business_uptime_due', soft_time_limit=200, time_limit=230, expires=280)
def business_uptime_due():
    """MyScanner İşletme: is each verified site up? Every 5 minutes; alerts on outages and recoveries."""
    from app import app
    from extensions import db
    from services.business_alerts import send_instant
    from services.business_uptime import due_domains, run_uptime
    with app.app_context():
        domains = due_domains()
        try:
            found = run_uptime(domains)
        except Exception:
            db.session.rollback()
            app.logger.exception('Uptime run failed')
            return {'checked': 0}
        for domain in domains:
            if domain.id in found:
                try:
                    send_instant(domain)
                except Exception:
                    db.session.rollback()
                    app.logger.exception('Uptime alert failed for domain #%s', domain.id)
        return {'checked': len(domains), 'changed': len(found)}


@celery.task(name='business_telegram_poll', soft_time_limit=40, time_limit=50, expires=55)
def business_telegram_poll():
    """MyScanner İşletme: link Telegram chats that pressed Start with a valid code; handle /stop."""
    from app import app
    from extensions import db
    from services.business_telegram import bot_token, poll
    if not bot_token():
        return {'handled': 0, 'configured': False}
    with app.app_context():
        try:
            return {'handled': poll()}
        except Exception:
            db.session.rollback()
            app.logger.error('Telegram poll failed')  # no traceback: request details can carry the bot token
            return {'handled': 0}


@celery.task(name='business_monthly_reports', soft_time_limit=600, time_limit=630)
def business_monthly_reports():
    """MyScanner İşletme: tell each team that its monthly report is ready (start of the month)."""
    from app import app
    from extensions import db
    from services.business_report import reports_due, send_monthly
    sent = 0
    with app.app_context():
        for workspace in reports_due():
            try:
                sent += send_monthly(workspace)
            except Exception:
                db.session.rollback()
                app.logger.exception('Monthly report email failed for workspace #%s', workspace.id)
    return {'emails': sent}
