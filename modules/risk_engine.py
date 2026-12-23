def calculate_risk(
    header_results,
    vt_results,
    urlhaus_results,
    abuseipdb_results,
    attachment_results
):

    score = 0
    findings = []

    def add_finding(category, description, points, evidence):

        nonlocal score

        score += points

        findings.append({
            "category": category,
            "description": description,
            "points": points,
            "evidence": evidence
        })

    def safe_number(value):

        try:
            return int(value)

        except (ValueError, TypeError):
            return 0

    # ---------------------------------
    # 1. Analyze URL reputation
    # ---------------------------------

    confirmed_malicious_url = False
    suspicious_url = False

    malicious_urls = []

    for result in vt_results:

        if result.get("status") != "success":
            continue

        if result.get("type") != "url":
            continue

        malicious = safe_number(result.get("malicious"))
        suspicious = safe_number(result.get("suspicious"))

        if malicious >= 3:

            confirmed_malicious_url = True

            malicious_urls.append(
                result.get("indicator", "Unknown URL")
            )

        elif malicious > 0 or suspicious > 0:

            suspicious_url = True

    for result in urlhaus_results:

        if result.get("status") == "success":

            confirmed_malicious_url = True

            malicious_urls.append(
                result.get("url", "Listed URL")
            )

    if confirmed_malicious_url:

        add_finding(
            "URL",
            "Malicious URL identified by threat intelligence",
            40,
            list(set(malicious_urls))
        )

    elif suspicious_url:

        add_finding(
            "URL",
            "URL received suspicious threat intelligence results",
            15,
            "Low-level or suspicious detections"
        )

    # ---------------------------------
    # 2. Analyze IP reputation
    # ---------------------------------

    highest_abuse_score = 0
    reported_ip = None

    for result in abuseipdb_results:

        if result.get("status") != "success":
            continue

        abuse_score = safe_number(
            result.get("abuse_score")
        )

        if abuse_score > highest_abuse_score:

            highest_abuse_score = abuse_score
            reported_ip = result.get("ip")

    if highest_abuse_score >= 50:

        add_finding(
            "IP",
            "IP address has high reported abuse confidence",
            20,
            {
                "ip": reported_ip,
                "abuse_score": highest_abuse_score
            }
        )

    elif highest_abuse_score >= 10:

        add_finding(
            "IP",
            "IP address has moderate reported abuse confidence",
            10,
            {
                "ip": reported_ip,
                "abuse_score": highest_abuse_score
            }
        )

    # ---------------------------------
    # 3. Analyze attachment reputation
    # ---------------------------------

    malicious_attachment = False
    suspicious_attachment = False

    malicious_hashes = []

    for result in vt_results:

        if result.get("status") != "success":
            continue

        if result.get("type") != "hash":
            continue

        malicious = safe_number(result.get("malicious"))
        suspicious = safe_number(result.get("suspicious"))

        if malicious >= 3:

            malicious_attachment = True

            malicious_hashes.append(
                result.get("indicator", "Unknown hash")
            )

        elif malicious > 0 or suspicious > 0:

            suspicious_attachment = True

    if malicious_attachment:

        add_finding(
            "Attachment",
            "Attachment hash has malicious detections",
            40,
            list(set(malicious_hashes))
        )

    elif suspicious_attachment:

        add_finding(
            "Attachment",
            "Attachment hash has suspicious detections",
            15,
            "Low-level or suspicious detections"
        )

    # ---------------------------------
    # 4. Analyze email headers
    # ---------------------------------

    if header_results.get("reply_to_mismatch"):

        add_finding(
            "Sender",
            "Sender and Reply-To addresses do not match",
            15,
            {
                "sender": header_results.get("sender"),
                "reply_to": header_results.get("reply_to")
            }
        )

    authentication = header_results.get(
        "authentication", {}
    )

    for mechanism in ["SPF", "DKIM", "DMARC"]:

        result = authentication.get(
            mechanism, "unknown"
        )

        if isinstance(result, str) and result.lower() == "fail":

            add_finding(
                "Authentication",
                mechanism + " authentication reported failure",
                10,
                mechanism + ": fail"
            )

    # ---------------------------------
    # 5. Calculate final risk score
    # ---------------------------------

    final_score = min(score, 100)

    # ---------------------------------
    # 6. Determine risk level
    # ---------------------------------

    if final_score >= 75:

        risk_level = "Critical"

    elif final_score >= 50:

        risk_level = "High"

    elif final_score >= 25:

        risk_level = "Medium"

    else:

        risk_level = "Low"

    return {
        "risk_score": final_score,
        "risk_level": risk_level,
        "total_findings": len(findings),
        "findings": findings
    }
