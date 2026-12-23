import streamlit as st

from dashboard.overview import show_overview
from dashboard.email_analysis import show_email_analysis
from dashboard.ioc import show_ioc
from dashboard.investigation import show_investigation

st.set_page_config(
    page_title="PhishIntel",
    page_icon="🛡️",
    layout="wide"
)

# Initialize session state
if "report" not in st.session_state:
    st.session_state["report"] = None

# Sidebar navigation
st.sidebar.title("🛡️ PhishIntel")

st.sidebar.write("Email Security Investigation")

page = st.sidebar.radio(
    "Navigation",
    [
        "Overview",
        "Investigation",
        "Email Analysis",
        "IOC Analysis"
    ]
)

st.sidebar.divider()

st.sidebar.caption(
    "PhishIntel | Cybersecurity Project"
)

# Display selected page
if page == "Overview":
    show_overview()

elif page == "Investigation":
    show_investigation()

elif page == "Email Analysis":
    show_email_analysis()

elif page == "IOC Analysis":
    show_ioc()
