"""One Celery instance for publishers, workers, results and Beat."""
import os
import ssl
from urllib.parse import urlsplit, parse_qs
from celery import Celery
from kombu import Queue
from dotenv import load_dotenv


def production_mode(env):
    mode = env.get('APP_ENV', 'production' if env.get('RENDER', '').lower() == 'true' else 'development').lower()
    if mode not in {'development', 'testing', 'production'}:
        raise RuntimeError('APP_ENV must be development, testing, or production')
    return mode == 'production'


if not production_mode(os.environ):
    load_dotenv()

SCAN_TASKS = ('scan_url_task', 'expire_url_scan_jobs', 'prune_url_screenshots', 'scan_site_task', 'scan_file_task',
              'scan_large_file_task', 'sandbox_file_task', 'evidence_job_task')
# Multi-item jobs run on their own queue so one batch cannot delay single scans.
BULK_TASKS = ('batch_scan_task', 'bulk_email_task', 'business_monitor_due', 'business_check_now', 'business_free_check',
              'business_weekly_due', 'business_send_digests', 'business_lookalike_due',
              'business_monthly_reports', 'business_uptime_due', 'business_telegram_poll', 'business_test_alert', 'business_admin_notice',
              'business_incident_evidence', 'business_incident_due',
              'judge_url_scan', 'refresh_urlhaus_feed')
TIP_TASKS = ('refresh_usom_list', 'refresh_ip_lists', 'refresh_disposable_domains', 'refresh_intermediate_certs', 'refresh_js_libraries', 'learn_brand_icons', 'refresh_yara_rules', 'fetch_ioc_source_task', 'fetch_all_ioc_sources', 'cleanup_expired_iocs',
             'misp_pull_task', 'misp_push_task', 'initialize_tip_sources')


def _redis_url(value, setting, testing=False):
    if testing and value in {'memory://', 'cache+memory://'}:
        return value
    try:
        if any(ord(character) <= 32 for character in value):
            raise ValueError()
        parsed = urlsplit(value)
        if parsed.scheme not in {'redis', 'rediss'} or not parsed.hostname or parsed.fragment or parsed.port == 0:
            raise ValueError()
        if parsed.path not in {'', '/'} and not parsed.path[1:].isdigit():
            raise ValueError()
        _ = parsed.port
        if parsed.scheme == 'rediss':
            requirements = parse_qs(parsed.query).get('ssl_cert_reqs', ['required'])
            if requirements != ['required'] and requirements != ['CERT_REQUIRED']:
                raise ValueError()
    except (TypeError, ValueError):
        raise RuntimeError(setting + ' must be a valid Redis connection URL') from None
    return value


def celery_settings(environ=None):
    env = os.environ if environ is None else environ
    production = production_mode(env)
    testing = env.get('APP_ENV', '').lower() == 'testing'
    # Explicit Celery settings win over the shared Redis setting.
    broker = env.get('CELERY_BROKER_URL', env.get('REDIS_URL', '')).strip()
    enabled = bool(broker) or not production
    if not broker:
        broker = 'memory://' if production else 'redis://localhost:6379/0'
    backend = env.get('CELERY_RESULT_BACKEND', broker).strip()
    if enabled:
        broker = _redis_url(broker, 'CELERY_BROKER_URL/REDIS_URL', testing)
        backend = _redis_url(backend, 'CELERY_RESULT_BACKEND', testing)
    elif backend != 'memory://':
        # Reject a misleading backend-only configuration rather than ignoring it.
        raise RuntimeError('Configure a broker before setting CELERY_RESULT_BACKEND')
    else:
        backend = 'cache+memory://'
    settings = {
        'broker_url': broker, 'result_backend': backend,
        'myscanner_queue_enabled': enabled,
        'task_serializer': 'json', 'accept_content': ['json'], 'result_serializer': 'json',
        'timezone': 'UTC', 'enable_utc': True, 'task_track_started': True,
        'include': ['tasks'], 'task_default_queue': 'celery',
        'task_queues': (Queue('celery'), Queue('scans'), Queue('tip'), Queue('bulk')),
        'task_create_missing_queues': False,
        'task_routes': {**{name: {'queue': 'scans'} for name in SCAN_TASKS},
                        **{name: {'queue': 'bulk'} for name in BULK_TASKS},
                        **{name: {'queue': 'tip'} for name in TIP_TASKS}},
        'beat_schedule': {
            'expire-url-scan-jobs': {'task': 'expire_url_scan_jobs', 'schedule': 60, 'options': {'queue': 'scans'}},
            'prune-url-screenshots-daily': {'task': 'prune_url_screenshots', 'schedule': 86400, 'options': {'queue': 'scans'}},
            'fetch-ioc-sources-hourly': {'task': 'fetch_all_ioc_sources', 'schedule': 3600, 'options': {'queue': 'tip'}},
            # URLhaus's list of malware links, on the bulk queue (the worker that holds the URLhaus key): checked every 30 minutes,
            # downloaded only when due (the full dump once a day, recent links in between; services/urlhaus_feed.py).
            'refresh-urlhaus-feed': {'task': 'refresh_urlhaus_feed', 'schedule': 1800, 'options': {'queue': 'bulk'}},
            # Türkiye's official list of harmful addresses (USOM / Siber Güvenlik Başkanlığı API): a fresh copy once a day (services/usom.py).
            'refresh-usom-list': {'task': 'refresh_usom_list', 'schedule': 86400, 'options': {'queue': 'tip'}},
            # Tor exits, Spamhaus DROP and Feodo Tracker IP lists: a fresh copy every 6 hours (services/ip_lists.py).
            'refresh-ip-lists': {'task': 'refresh_ip_lists', 'schedule': 6 * 3600, 'options': {'queue': 'tip'}},
            # The open list of throwaway email domains (CC0): a fresh copy once a day (services/disposable_domains.py).
            'refresh-disposable-domains': {'task': 'refresh_disposable_domains', 'schedule': 86400, 'options': {'queue': 'tip'}},
            # CCADB's public intermediate certificates (CDLA-Permissive-2.0), to complete chains servers send
            # without their intermediate, once a day (services/intermediate_certs.py).
            'refresh-intermediate-certs': {'task': 'refresh_intermediate_certs', 'schedule': 86400, 'options': {'queue': 'tip'}},
            # Retire.js repository of JavaScript library flaws (Apache-2.0), once a day (services/js_libraries.py).
            'refresh-js-libraries': {'task': 'refresh_js_libraries', 'schedule': 86400, 'options': {'queue': 'tip'}},
            # The icons of the brands scam pages copy: checked daily, learned again once a week (services/brand_icons.py).
            'learn-brand-icons': {'task': 'learn_brand_icons', 'schedule': 86400, 'options': {'queue': 'tip'}},
            # YARA Forge's malware rules: checked daily, downloaded again once a week (services/yara_forge.py; shadow mode).
            'refresh-yara-rules': {'task': 'refresh_yara_rules', 'schedule': 86400, 'options': {'queue': 'tip'}},
            'cleanup-expired-iocs-daily': {'task': 'cleanup_expired_iocs', 'schedule': 86400, 'options': {'queue': 'tip'}},
            # MyScanner İşletme: due domains are picked every 15 minutes, so daily checks spread over the day.
            'business-monitor-due': {'task': 'business_monitor_due', 'schedule': 900, 'options': {'queue': 'bulk'}},
            'business-weekly-due': {'task': 'business_weekly_due', 'schedule': 3600, 'options': {'queue': 'bulk'}},
            'business-send-digests': {'task': 'business_send_digests', 'schedule': 1800, 'options': {'queue': 'bulk'}},
            'business-lookalike-due': {'task': 'business_lookalike_due', 'schedule': 3600, 'options': {'queue': 'bulk'}},
            'business-monthly-reports': {'task': 'business_monthly_reports', 'schedule': 3600, 'options': {'queue': 'bulk'}},
            'business-incident-due': {'task': 'business_incident_due', 'schedule': 3600, 'options': {'queue': 'bulk'}},
            'business-uptime-due': {'task': 'business_uptime_due', 'schedule': 300, 'options': {'queue': 'bulk', 'expires': 280}},
            'business-telegram-poll': {'task': 'business_telegram_poll', 'schedule': 60, 'options': {'queue': 'bulk', 'expires': 55}},
            'misp-pull-daily': {'task': 'misp_pull_task', 'schedule': 86400, 'kwargs': {'days_back': 7}, 'options': {'queue': 'tip'}},
        },
        'worker_prefetch_multiplier': 1,
        # Existing tasks are not universally retry/idempotency-safe yet.
        'task_acks_late': False,
        'task_time_limit': 1800, 'task_soft_time_limit': 1500,
        'broker_transport_options': {'visibility_timeout': 3600},
        'broker_connection_retry_on_startup': True,
        'task_publish_retry_policy': {'max_retries': 2, 'interval_start': 0, 'interval_step': 0.2, 'interval_max': 0.5},
    }

    if broker.startswith('rediss://'):
        settings['broker_use_ssl'] = {'ssl_cert_reqs': ssl.CERT_REQUIRED}
    if backend.startswith('rediss://'):
        settings['redis_backend_use_ssl'] = {'ssl_cert_reqs': ssl.CERT_REQUIRED}
    return settings


def require_broker(app):
    if not app.conf.myscanner_queue_enabled:
        raise RuntimeError('Background jobs require CELERY_BROKER_URL or REDIS_URL. No production localhost fallback is used.')


class MyScannerCelery(Celery):
    def send_task(self, *args, **kwargs):
        require_broker(self)
        return super().send_task(*args, **kwargs)


celery = MyScannerCelery('myscanner')
celery.conf.update(celery_settings())

from services.error_reporting import init_error_reporting  # noqa: E402
init_error_reporting('worker')


def make_celery(app):
    """Compatibility binding; never create another application or task registry."""
    app.extensions['celery'] = celery
    return celery
