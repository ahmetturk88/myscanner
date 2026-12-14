"""Shared atomic daily permissions. Counters are stored in the application DB."""
from functools import wraps
from flask import current_app, jsonify, request
from flask_login import current_user
from sqlalchemy import inspect
from extensions import db
from services.quota_policy import DAILY_LIMITS, SERVICE_COST
from services.daily_quota import (SERVICES, DailyQuotaExceeded, DailyQuotaUnavailable,
    QuotaUserMissing, consume_quota, refund_after_failure, remaining_quota, reset_expired_quotas)


def _status(response):
    """Status code of any value a Flask view may return."""
    if isinstance(response, tuple):
        return next((part for part in response[1:] if isinstance(part, int)), getattr(response[0], 'status_code', 200))
    return getattr(response, 'status_code', 200)


def _refresh_cached_user():
    # A request may already hold this User in its ORM identity map. Expire only
    # quota fields so a subsequent unrelated commit cannot restore old balances.
    user = current_user._get_current_object()
    if inspect(user, raiseerr=False) is not None and inspect(user).persistent:
        db.session.expire(user, [name + '_remaining' for name in SERVICES] + ['remaining_scans', 'scans_reset_date'])


def reserve_request_quota(service, cost=1):
    if not current_user.is_authenticated:
        return jsonify(error='Authentication required'), 401
    try:
        consume_quota(current_user.id, service, cost)
        _refresh_cached_user()
    except QuotaUserMissing:
        return jsonify(error='User not found'), 401
    except DailyQuotaExceeded as error:
        return jsonify(error="Today's allowance for this tool is used up. It resets at 00:00 UTC.", service=service, remaining=error.remaining), 429
    except DailyQuotaUnavailable:
        current_app.logger.error('Daily quota storage unavailable')
        return jsonify(error='Scan allowance temporarily unavailable. Please try again later.'), 503
    return None


def check_permission(service_name, cost=1):
    if service_name not in SERVICES:
        raise ValueError('Service does not have a persistent daily quota.')
    def decorator(view):
        @wraps(view)
        def checked(*args, **kwargs):
            if not current_user.is_authenticated:
                return jsonify(error='Authentication required'), 401
            # Reject malformed JSON before charging. Service-specific format
            # checks and upload validation remain in their endpoint handlers.
            if service_name != 'file_scan':
                data = request.get_json(silent=True)
                field = {'site_scan':'domain','email_check':'email','ip_check':'ip',
                         'domain_lookup':'domain','ssl_check':'domain',
                         'subdomain_finder':'domain','password_check':'password','url_analyzer':'url'}.get(service_name)
                if not isinstance(data, dict) or field and (not isinstance(data.get(field), str) or not data[field].strip() or len(data[field]) > (1024 if field == 'password' else 2048)):
                    return jsonify(error='Provide a valid scan request.'), 400
                # An IP address in the email box, a domain in the IP box... (#92): say which tool it belongs to, uncharged.
                from services.input_kind import mismatch
                wrong = mismatch(service_name, data[field]) if field else None
                if wrong:
                    return jsonify(wrong), 400
                if service_name == 'ip_check':  # a home-network or reserved address: nothing to look up, nothing charged (#93)
                    from services.ip_analyzer import not_public
                    reason = not_public(data[field])
                    if reason:
                        return jsonify(error=reason), 400
            failure = reserve_request_quota(service_name, cost)
            if failure is not None:
                return failure
            user_id = current_user.id
            try:
                response = view(*args, **kwargs)
            except Exception:
                refund_after_failure(user_id, service_name, cost)
                raise
            if _status(response) >= 500:
                refund_after_failure(user_id, service_name, cost)
            return response
        return checked
    return decorator


def reset_daily_scans():
    return reset_expired_quotas()


def check_permission_manual(service_name):
    if not current_user.is_authenticated:
        return False, 'Authentication required', 0
    remaining = remaining_quota(current_user.id, service_name)
    allowed = remaining is None or remaining > 0
    return allowed, 'OK' if allowed else 'Daily scan limit reached.', remaining


def deduct_scan(service_name):
    return reserve_request_quota(service_name) is None


def get_remaining_scans(service_name):
    if not current_user.is_authenticated:
        return 0
    return remaining_quota(current_user.id, service_name)


def get_user_limits():
    if not current_user.is_authenticated:
        return {}
    role = 'admin' if current_user.is_admin else current_user.role if current_user.role in DAILY_LIMITS else 'user'
    limits = {name: None if role == 'admin' else DAILY_LIMITS[role][name] for name in SERVICES}
    limits.update({name + '_remaining': get_remaining_scans(name) for name in SERVICES})
    return {'role':role, 'limits':limits, 'is_premium':role == 'premium', 'is_admin':role == 'admin', 'unlimited':role == 'admin'}
