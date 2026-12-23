import requests
import base64
import ipaddress


VT_BASE_URL = "https://www.virustotal.com/api/v3"


def get_virustotal_report(indicator, indicator_type, api_key):

    if not api_key:
        return {"status": "error", "message": "VirusTotal API key missing"}

    headers = {
        "x-apikey": api_key,
        "Accept": "application/json"
    }

    if indicator_type == "url":

        encoded_url = base64.urlsafe_b64encode(
            indicator.encode()
        ).decode().strip("=")

        endpoint = f"{VT_BASE_URL}/urls/{encoded_url}"

    elif indicator_type == "domain":

        endpoint = f"{VT_BASE_URL}/domains/{indicator}"

    elif indicator_type == "ip":

        endpoint = f"{VT_BASE_URL}/ip_addresses/{indicator}"

    elif indicator_type == "hash":

        endpoint = f"{VT_BASE_URL}/files/{indicator}"

    else:
        return {
            "status": "error",
            "message": "Unsupported indicator type"
        }

    try:

        response = requests.get(
            endpoint,
            headers=headers,
            timeout=15
        )

        if response.status_code == 404:
            return {
                "status": "not_found",
                "message": "Indicator not found in VirusTotal"
            }

        if response.status_code == 429:
            return {
                "status": "rate_limited",
                "message": "VirusTotal rate limit reached"
            }

        if response.status_code in (401, 403):
            return {
                "status": "error",
                "message": "API key invalid or access denied"
            }

        response.raise_for_status()

        data = response.json()

        attributes = data["data"]["attributes"]

        stats = attributes.get(
            "last_analysis_stats", {}
        )

        return {
            "status": "success",
            "indicator": indicator,
            "type": indicator_type,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "reputation": attributes.get("reputation", 0)
        }

    except requests.exceptions.Timeout:

        return {
            "status": "error",
            "message": "VirusTotal request timed out"
        }

    except requests.exceptions.RequestException as error:

        return {
            "status": "error",
            "message": str(error)
        }

    except (ValueError, KeyError, TypeError):

        return {
            "status": "error",
            "message": "Unexpected VirusTotal response"
        }


def check_urlhaus(url, auth_key):

    if not auth_key:
        return {
            "status": "error",
            "message": "URLhaus Auth-Key missing"
        }

    endpoint = "https://urlhaus-api.abuse.ch/v1/url/"

    headers = {
        "Auth-Key": auth_key
    }

    payload = {
        "url": url
    }

    try:

        response = requests.post(
            endpoint,
            data=payload,
            headers=headers,
            timeout=15
        )

        if response.status_code in (401, 403):
            return {
                "status": "error",
                "message": "URLhaus authentication failed"
            }

        if response.status_code == 429:
            return {
                "status": "rate_limited",
                "message": "URLhaus rate limit reached"
            }

        response.raise_for_status()

        data = response.json()

        if data.get("query_status") == "no_results":

            return {
                "status": "not_found",
                "message": "URL not found in URLhaus"
            }

        if data.get("query_status") != "ok":

            return {
                "status": "error",
                "message": data.get("query_status", "Unknown response")
            }

        return {
            "status": "success",
            "url": data.get("url"),
            "threat": data.get("threat"),
            "url_status": data.get("url_status"),
            "tags": data.get("tags", []),
            "date_added": data.get("date_added")
        }

    except requests.exceptions.RequestException as error:

        return {
            "status": "error",
            "message": str(error)
        }

def check_abuseipdb(ip, api_key):

    if not api_key:
        return {
            "status": "error",
            "message": "AbuseIPDB API key missing"
        }

    # Validate the IP address
    try:
        address = ipaddress.ip_address(ip)

    except ValueError:
        return {
            "status": "error",
            "message": "Invalid IP address"
        }

    # Do not query private or reserved IP addresses
    if not address.is_global:
        return {
            "status": "skipped",
            "message": "Non-public IP address; external lookup skipped"
        }

    endpoint = "https://api.abuseipdb.com/api/v2/check"

    headers = {
        "Key": api_key,
        "Accept": "application/json"
    }

    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90
    }

    try:

        response = requests.get(
            endpoint,
            headers=headers,
            params=params,
            timeout=15
        )

        if response.status_code in (401, 403):
            return {
                "status": "error",
                "message": "AbuseIPDB authentication failed"
            }

        if response.status_code == 429:
            return {
                "status": "rate_limited",
                "message": "AbuseIPDB request limit reached"
            }

        response.raise_for_status()

        data = response.json()["data"]

        return {
            "status": "success",
            "ip": data.get("ipAddress"),
            "abuse_score": data.get("abuseConfidenceScore"),
            "total_reports": data.get("totalReports"),
            "country": data.get("countryCode"),
            "isp": data.get("isp"),
            "last_reported": data.get("lastReportedAt")
        }

    except requests.exceptions.RequestException as error:

        return {
            "status": "error",
            "message": str(error)
        }
