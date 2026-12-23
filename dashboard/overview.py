import streamlit as st
import os
import json

def show_overview():

    st.title("PhishIntel Dashboard")
    st.write("Phishing Email Investigation and Threat Intelligence Platform")

    report_folder = "reports"
    reports = []

    if os.path.exists(report_folder):
        for filename in os.listdir(report_folder):
            if filename.endswith(".json"):
                path = os.path.join(report_folder, filename)

                try:
                    with open(path, "r", encoding="utf-8") as file:
                        data = json.load(file)

                    reports.append(data)

                except Exception:
                    continue

    latest = st.session_state.get("report")

    if latest is None and reports:
        latest = reports[-1]

    st.divider()

    col1, col2, col3 = st.columns(3)

    col1.metric("Total Investigations", len(reports))

    if latest:
        risk = latest.get("risk_assessment", {})

        col2.metric(
            "Latest Risk Score",
            str(risk.get("risk_score", 0)) + "/100"
        )

        col3.metric(
            "Latest Risk Level",
            risk.get("risk_level", "Unknown")
        )
    else:
        col2.metric("Latest Risk Score", "N/A")
        col3.metric("Latest Risk Level", "N/A")

    st.divider()

    st.subheader("Project Modules")

    st.write("""
    - Email parsing and information extraction
    - Email header authentication analysis
    - IOC extraction
    - Attachment hashing
    - Threat intelligence integration
    - Rule-based risk assessment
    - Investigation report generation
    """)

    st.divider()

    st.subheader("Recent Investigations")

    if reports:

        for index, data in enumerate(reversed(reports[-5:]), 1):

            email = data.get("email_information", {})
            risk = data.get("risk_assessment", {})

            with st.expander(
                f"Investigation {index}: "
                f"{email.get('subject', 'No subject')}"
            ):
                st.write("Sender:", email.get("sender"))
                st.write("Risk Score:", risk.get("risk_score"))
                st.write("Risk Level:", risk.get("risk_level"))

    else:
        st.info("No saved investigation reports found yet.")
