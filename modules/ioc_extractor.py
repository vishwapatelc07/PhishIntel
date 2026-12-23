
import re
import ipaddress
from urllib.parse import urlparse


def extract_iocs(email_data):

    body = email_data["body"]

    # Extract URLs
    url_pattern = r'https?://[^\s<>"\']+'

    urls = re.findall(
        url_pattern,
        body,
        re.IGNORECASE
    )

    # Remove punctuation from URL endings
    urls = list(set(
        url.rstrip(".,;:!?)]}")
        for url in urls
    ))

    domains = set()
    ips = set()

    # Extract domains from URLs
    for url in urls:

        parsed_url = urlparse(url)

        hostname = parsed_url.hostname

        if hostname:

            try:
                ipaddress.ip_address(hostname)
                ips.add(hostname)

            except ValueError:
                domains.add(hostname.lower())

    # Extract IP addresses from email body
    ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'

    found_ips = re.findall(ip_pattern, body)

    for ip in found_ips:

        try:
            ipaddress.ip_address(ip)
            ips.add(ip)

        except ValueError:
            pass

    return {
        "urls": sorted(urls),
        "domains": sorted(domains),
        "ips": sorted(ips)
    }
