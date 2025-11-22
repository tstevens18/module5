import requests
from urllib.parse import urlparse
import ipaddress

# Allowed domains the program is permitted to access
ALLOWED_DOMAINS = {"example.com", "api.example.com"}

def is_safe_url(url):
    try:
        parsed = urlparse(url)

        # Only allow http or https
        if parsed.scheme not in ("http", "https"):
            return False

        # Resolve the hostname to an IP address
        host_ip = ipaddress.ip_address(requests.get(f"https://dns.google/resolve?name={parsed.hostname}").json()['Answer'][0]['data'])

        # Block private, local, loopback, or reserved IP ranges
        if host_ip.is_private or host_ip.is_loopback or host_ip.is_reserved or host_ip.is_link_local:
            return False

        # Check if domain is in the allow list
        if parsed.hostname not in ALLOWED_DOMAINS:
            return False

        return True
    except Exception:
        return False


url = input("Enter URL: ")

if not is_safe_url(url):
    print("Blocked: Unsafe or unauthorized URL")
else:
    response = requests.get(url, timeout=5)
    print(response.text)
