import streamlit as st

def show_ioc():

    st.title("IOC Analysis")
    st.write("Extracted Indicators of Compromise")

    report = st.session_state.get("report")

    if not report:
        st.warning("Run an email investigation first.")
        return

    indicators = report.get("indicators", {})

    urls = indicators.get("urls", [])
    domains = indicators.get("domains", [])
    ips = indicators.get("ips", [])

    st.subheader("Indicator Summary")

    col1, col2, col3 = st.columns(3)

    col1.metric("URLs Found", len(urls))
    col2.metric("Domains Found", len(domains))
    col3.metric("IP Addresses Found", len(ips))

    st.divider()

    st.subheader("Extracted URLs")

    if urls:
        for url in urls:
            st.write("- ", url)
    else:
        st.info("No URLs found.")

    st.divider()

    st.subheader("Extracted Domains")

    if domains:
        for domain in domains:
            st.write("- ", domain)
    else:
        st.info("No domains found.")

    st.divider()

    st.subheader("Extracted IP Addresses")

    if ips:
        for ip in ips:
            st.write("- ", ip)
    else:
        st.info("No IP addresses found.")
