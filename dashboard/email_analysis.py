import streamlit as st

def show_email_analysis():

    st.title("Email Analysis")
    st.write("Detailed analysis of the uploaded email.")

    report = st.session_state.get("report")

    if not report:
        st.warning("No investigation available. Run an investigation first.")
        return

    email = report.get("email_information", {})
    headers = report.get("header_analysis", {})
    attachments = report.get("attachment_analysis", [])

    st.subheader("Email Information")

    st.write("**Sender:**", email.get("sender"))
    st.write("**Recipient:**", email.get("recipient"))
    st.write("**Subject:**", email.get("subject"))
    st.write("**Reply-To:**", email.get("reply_to"))
    st.write("**Date:**", email.get("date"))

    st.divider()

    st.subheader("Header Security Analysis")

    if isinstance(headers, dict):

        authentication = headers.get("authentication", {})

        if isinstance(authentication, dict):
            st.write("**Authentication Results**")

            for name, result in authentication.items():
                st.write(f"{name}: {result}")

        st.write("**Reply-To Mismatch:**",
                 headers.get("reply_to_mismatch", "Not available"))

        st.json(headers)

    else:
        st.info("Header analysis is unavailable.")

    st.divider()

    st.subheader("Attachment Analysis")

    if attachments:
        st.json(attachments)
    else:
        st.info("No attachment information available.")
