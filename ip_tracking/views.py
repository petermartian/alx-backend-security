from django.http import HttpResponse
from ratelimit.decorators import ratelimit

def get_ratelimit_rate(group, request):
    """Dynamically determine rate limit based on user authentication."""
    if request.user.is_authenticated:
        return '10/m'  # 10 requests per minute for authenticated users
    return '5/m'   # 5 requests per minute for anonymous users

@ratelimit(key='ip', rate=get_ratelimit_rate, block=True)
def sensitive_view(request):
    return HttpResponse("This is a rate-limited view.")