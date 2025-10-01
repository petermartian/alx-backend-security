from django.http import HttpResponseForbidden
from django.core.cache import cache
from .models import RequestLog, BlockedIP
from ipware import get_client_ip
from ip_geolocation.api import ip_geolocation

class IPLoggingMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        client_ip, _ = get_client_ip(request)
        
        if not client_ip:
            return self.get_response(request)

        # Check if the IP is blacklisted
        if BlockedIP.objects.filter(ip_address=client_ip).exists():
            return HttpResponseForbidden("Access denied.")

        # Geolocation logic with 24-hour caching
        cache_key = f"geolocation_{client_ip}"
        geo_data = cache.get(cache_key)

        if geo_data is None:
            try:
                geo_info = ip_geolocation(request)
                geo_data = {
                    'country': geo_info.get('country'),
                    'city': geo_info.get('city')
                }
                cache.set(cache_key, geo_data, timeout=60 * 60 * 24)
            except Exception:
                geo_data = {'country': None, 'city': None}
        
        # Log the request with geolocation data
        RequestLog.objects.create(
            ip_address=client_ip,
            path=request.path,
            country=geo_data.get('country'),
            city=geo_data.get('city')
        )

        return self.get_response(request)