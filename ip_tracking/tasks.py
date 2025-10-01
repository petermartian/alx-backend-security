from celery import shared_task
from django.utils import timezone
from datetime import timedelta
from django.db.models import Count
from .models import RequestLog, SuspiciousIP

@shared_task
def detect_suspicious_activity():
    one_hour_ago = timezone.now() - timedelta(hours=1)
    
    # 1. Flag IPs with more than 100 requests in the last hour
    high_request_ips = RequestLog.objects.filter(timestamp__gte=one_hour_ago) \
        .values('ip_address') \
        .annotate(request_count=Count('id')) \
        .filter(request_count__gt=100)

    for item in high_request_ips:
        reason = f"Exceeded 100 requests in one hour ({item['request_count']} requests)."
        SuspiciousIP.objects.update_or_create(
            ip_address=item['ip_address'],
            defaults={'reason': reason}
        )

    # 2. Flag IPs accessing sensitive paths
    sensitive_paths = ['/admin/', '/login/']
    sensitive_access_ips = RequestLog.objects.filter(
        timestamp__gte=one_hour_ago,
        path__in=sensitive_paths
    ).values('ip_address').distinct()

    for item in sensitive_access_ips:
        reason = "Accessed sensitive paths (e.g., /admin/, /login/)."
        SuspiciousIP.objects.update_or_create(
            ip_address=item['ip_address'],
            defaults={'reason': reason}
        )

    return "Suspicious activity detection complete."