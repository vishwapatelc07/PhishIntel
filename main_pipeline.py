import os
import json
from datetime import datetime
from dotenv import load_dotenv

from modules.email_parser import parse_email
from modules.ioc_extractor import extract_iocs
from modules.header_analyzer import analyze_headers
from modules.attachment_analyzer import analyze_attachments

from modules.threat_intelligence import (
    get_virustotal_report,
    check_urlhaus,
    check_abuseipdb
)

from modules.risk_engine import calculate_risk


# Load API keys
load_dotenv()


def investigate_email(file_path):

    print("\n======================================")
    print("       PHISHINTEL INVESTIGATION")
    print("======================================")

    if not os.path.isfile(file_path):
        print("Error: Email file not found.")
        return None

    # ----------------------------------
    # STEP 1: Parse email
    # ----------------------------------

    print("\n[1/6] Parsing email...")

    email_data = parse_email(file_path)

    if not email_data:
        print("Email parsing failed.")
        return None

    print("Email successfully parsed.")

    # ----------------------------------
    # STEP 2: Extract IOCs
    # ----------------------------------

    print("\n[2/6] Extracting indicators...")

    iocs = extract_iocs(email_data)

    print("IOC extraction completed.")

    # ----------------------------------
    # STEP 3: Analyze headers
    # ----------------------------------

    print("\n[3/6] Analyzing email headers...")

    header_results = analyze_headers(email_data)

    print("Header analysis completed.")

    # ----------------------------------
    # STEP 4: Analyze attachments
    # ----------------------------------

    print("\n[4/6] Analyzing attachments...")

    attachment_results = analyze_attachments(email_data)

    print("Attachment analysis completed.")

    # ----------------------------------
    # STEP 5: Threat intelligence
    # ----------------------------------

    print("\n[5/6] Performing threat intelligence checks...")

    vt_key = os.getenv("VIRUSTOTAL_API_KEY")
    urlhaus_key = os.getenv("URLHAUS_AUTH_KEY")
    abuse_key = os.getenv("ABUSEIPDB_API_KEY")

    vt_results = []
    urlhaus_results = []
    abuseipdb_results = []

    # Limit VirusTotal lookups to control free API usage.
    # One URL, one IP and one attachment hash per email.

    urls = iocs.get("urls", [])
    ips = iocs.get("ips", [])

    if vt_key:

        for url in urls[:1]:

            print("Checking URL with VirusTotal...")

            result = get_virustotal_report(
                url, "url", vt_key
            )

            vt_results.append(result)

        for ip in ips[:1]:

            print("Checking IP with VirusTotal...")

            result = get_virustotal_report(
                ip, "ip", vt_key
            )

            vt_results.append(result)

        # Check one attachment hash if available
        if isinstance(attachment_results, list):

            for attachment in attachment_results[:1]:

                file_hash = attachment.get("sha256")

                if file_hash:

                    print("Checking attachment hash with VirusTotal...")

                    result = get_virustotal_report(
                        file_hash, "hash", vt_key
                    )

                    vt_results.append(result)

    else:
        print("VirusTotal API key missing. Skipping lookup.")

    # URLhaus URL lookup
    if urlhaus_key:

        for url in urls[:1]:

            print("Checking URL with URLhaus...")

            result = check_urlhaus(url, urlhaus_key)

            urlhaus_results.append(result)

    else:
        print("URLhaus API key missing. Skipping lookup.")

    # AbuseIPDB lookup
    if abuse_key:

        for ip in ips[:1]:

            print("Checking IP with AbuseIPDB...")

            result = check_abuseipdb(ip, abuse_key)

            abuseipdb_results.append(result)

    else:
        print("AbuseIPDB API key missing. Skipping lookup.")

    print("Threat intelligence checks completed.")

    # ----------------------------------
    # STEP 6: Risk assessment
    # ----------------------------------

    print("\n[6/6] Calculating risk score...")

    risk_results = calculate_risk(
        header_results,
        vt_results,
        urlhaus_results,
        abuseipdb_results,
        attachment_results
    )

    print("Risk assessment completed.")

    # ----------------------------------
    # Generate investigation report
    # ----------------------------------

    report = {

        "investigation_date": datetime.now().isoformat(),

        "email_information": {
            "sender": email_data.get("sender"),
            "recipient": email_data.get("recipient"),
            "subject": email_data.get("subject"),
            "reply_to": email_data.get("reply_to"),
            "date": email_data.get("date")
        },

        "indicators": iocs,

        "header_analysis": header_results,

        "attachment_analysis": attachment_results,

        "threat_intelligence": {
            "virustotal": vt_results,
            "urlhaus": urlhaus_results,
            "abuseipdb": abuseipdb_results
        },

        "risk_assessment": risk_results

    }

    # ----------------------------------
    # Save report
    # ----------------------------------

    os.makedirs("reports", exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    report_path = os.path.join(
        "reports",
        f"investigation_{timestamp}.json"
    )

    with open(report_path, "w", encoding="utf-8") as file:

        json.dump(
            report,
            file,
            indent=4,
            default=str
        )

    # ----------------------------------
    # Display final results
    # ----------------------------------

    print("\n======================================")
    print("       INVESTIGATION SUMMARY")
    print("======================================")

    print("Sender:", email_data.get("sender"))
    print("Subject:", email_data.get("subject"))

    print("URLs found:", len(iocs.get("urls", [])))
    print("Domains found:", len(iocs.get("domains", [])))
    print("IPs found:", len(iocs.get("ips", [])))

    print("\nRisk Score:",
          risk_results["risk_score"], "/ 100")

    print("Risk Level:",
          risk_results["risk_level"])

    print("Total Findings:",
          risk_results["total_findings"])

    print("\nInvestigation report saved at:")
    print(report_path)

    print("\n======================================")
    print("       INVESTIGATION COMPLETED")
    print("======================================")

    return report


# ----------------------------------
# Run the investigation
# ----------------------------------

if __name__ == "__main__":

    email_path = input(
        "\nEnter the EML file path: "
    ).strip().strip('"')

    investigate_email(email_path)
