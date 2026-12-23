import streamlit as st
import tempfile
import os
import json

from main_pipeline import investigate_email

def show_investigation():

    st.title("Email Investigation")
    st.write("Upload an email file to begin the investigation.")

    st.info(
        "Use authorized sample emails. External threat-intelligence "
        "lookups may share extracted indicators with third-party services."
    )

    uploaded_file = st.file_uploader(
        "Upload an email file",
        type=["eml"]
    )

    if uploaded_file is not None:

        st.success("Uploaded: " + uploaded_file.name)

        if st.button("Start Investigation", type="primary"):

            temp_path = None

            try:

                with tempfile.NamedTemporaryFile(
                    delete=False,
                    suffix=".eml"
                ) as temp_file:

                    temp_file.write(uploaded_file.getbuffer())
                    temp_path = temp_file.name

                with st.spinner("Investigating email..."):

                    report = investigate_email(temp_path)

                if report:

                    st.session_state["report"] = report

                    st.success("Investigation completed!")

                    risk = report.get("risk_assessment", {})

                    st.subheader("Investigation Summary")

                    col1, col2, col3 = st.columns(3)

                    col1.metric(
                        "Risk Score",
                        str(risk.get("risk_score", 0)) + "/100"
                    )

                    col2.metric(
                        "Risk Level",
                        risk.get("risk_level", "Unknown")
                    )

                    col3.metric(
                        "Total Findings",
                        risk.get("total_findings", 0)
                    )

                    report_json = json.dumps(
                        report,
                        indent=4,
                        default=str
                    )

                    st.download_button(
                        "Download Investigation Report",
                        data=report_json,
                        file_name="phishintel_report.json",
                        mime="application/json"
                    )

                    st.info(
                        "Open the Overview, Email Analysis and IOC Analysis "
                        "pages to explore the results."
                    )

                else:
                    st.error("Investigation could not be completed.")

            except Exception as error:
                st.error("Investigation error: " + str(error))

            finally:

                if temp_path and os.path.exists(temp_path):
                    os.remove(temp_path)
