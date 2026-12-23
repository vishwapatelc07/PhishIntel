
import re
from email.utils import parseaddr


def analyze_headers(email_data):

    headers = email_data["headers"]

    authentication_results = headers.get(
        "Authentication-Results", ""
    )

    received_spf = headers.get("Received-SPF", "")

    results = {}

    # Extract SPF
    spf_match = re.search(
        r'\bspf=(pass|fail|softfail|neutral|none|temperror|permerror)\b',
        authentication_results,
        re.IGNORECASE
    )

    if spf_match:
        results["SPF"] = spf_match.group(1).lower()

    else:
        spf_match = re.search(
            r'\b(pass|fail|softfail|neutral|none|temperror|permerror)\b',
            received_spf,
            re.IGNORECASE
        )

        results["SPF"] = (
            spf_match.group(1).lower()
            if spf_match else "unknown"
        )

    # Extract DKIM
    dkim_match = re.search(
        r'\bdkim=(pass|fail|softfail|neutral|none|temperror|permerror)\b',
        authentication_results,
        re.IGNORECASE
    )

    results["DKIM"] = (
        dkim_match.group(1).lower()
        if dkim_match else "unknown"
    )

    # Extract DMARC
    dmarc_match = re.search(
        r'\bdmarc=(pass|fail|softfail|bestguesspass|none|temperror|permerror)\b',
        authentication_results,
        re.IGNORECASE
    )

    results["DMARC"] = (
        dmarc_match.group(1).lower()
        if dmarc_match else "unknown"
    )

    # Compare sender and reply-to
    sender = parseaddr(email_data["sender"])[1].lower()

    reply_to = parseaddr(email_data["reply_to"])[1].lower()

    mismatch = (
        bool(sender)
        and bool(reply_to)
        and sender != reply_to
    )

    return {
        "authentication": results,
        "sender": sender,
        "reply_to": reply_to,
        "reply_to_mismatch": mismatch
    }
