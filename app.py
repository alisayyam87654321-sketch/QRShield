
import streamlit as st
import cv2
import numpy as np
import requests
import socket
import ipaddress
import pandas as pd

from PIL import Image
from urllib.parse import urlparse, urljoin
from datetime import datetime


# ================= PAGE CONFIG =================

st.set_page_config(
    page_title="QRShield",
    page_icon="🛡️",
    layout="wide"
)

# ================= SESSION STORAGE =================

if "scan_history" not in st.session_state:
    st.session_state.scan_history = []

if "current_result" not in st.session_state:
    st.session_state.current_result = None


# ================= QR SCANNER =================

def scan_qr(image):

    image_array = np.array(image.convert("RGB"))
    image_array = cv2.cvtColor(
        image_array,
        cv2.COLOR_RGB2BGR
    )

    detector = cv2.QRCodeDetector()

    data, points, _ = detector.detectAndDecode(image_array)

    return data.strip() if data else None


# ================= URL RISK ANALYSIS =================

def analyze_url(url):

    score = 0
    findings = []

    parsed = urlparse(url)
    hostname = parsed.hostname

    if parsed.scheme not in ["http", "https"]:
        score += 30
        findings.append("Unsupported URL protocol.")

    if not hostname:
        score += 40
        findings.append("Hostname is missing.")
        return min(score, 100), findings

    if parsed.scheme == "http":
        score += 20
        findings.append("URL does not use HTTPS.")

    if "@" in url:
        score += 25
        findings.append("URL contains an @ symbol.")

    if len(url) > 100:
        score += 10
        findings.append("Unusually long URL.")

    suspicious_words = [
        "login", "verify", "password", "account",
        "secure", "banking", "update", "confirm",
        "free-gift", "winner", "signin"
    ]

    matched_words = [
        word for word in suspicious_words
        if word in url.lower()
    ]

    if matched_words:
        score += min(len(matched_words) * 5, 25)
        findings.append(
            "Suspicious keywords: " + ", ".join(matched_words)
        )

    shorteners = [
        "bit.ly", "tinyurl.com", "t.co", "is.gd",
        "shorturl.at", "cutt.ly", "rebrand.ly", "rb.gy"
    ]

    if hostname.lower() in shorteners:
        score += 25
        findings.append("Known URL shortening service detected.")

    try:
        ipaddress.ip_address(hostname)
        score += 25
        findings.append("IP address used instead of a domain.")
    except ValueError:
        pass

    if "xn--" in hostname.lower():
        score += 25
        findings.append("Punycode domain detected.")

    if len(hostname.split(".")) > 4:
        score += 15
        findings.append("Many subdomains detected.")

    if hostname.count("-") >= 3:
        score += 10
        findings.append("Multiple hyphens in domain.")

    return min(score, 100), findings


# ================= RISK LEVEL =================

def get_risk_level(score):

    if score >= 60:
        return "HIGH"

    elif score >= 30:
        return "MEDIUM"

    return "LOW"


# ================= PUBLIC URL CHECK =================

def is_public_url(url):

    try:

        parsed = urlparse(url)

        if parsed.scheme not in ["http", "https"]:
            return False

        if not parsed.hostname:
            return False

        if parsed.username or parsed.password:
            return False

        addresses = socket.getaddrinfo(
            parsed.hostname,
            parsed.port or (
                443 if parsed.scheme == "https" else 80
            ),
            type=socket.SOCK_STREAM
        )

        if not addresses:
            return False

        for address in addresses:

            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                return False

        return True

    except Exception:
        return False


# ================= REDIRECT ANALYSIS =================

def expand_redirects(url, max_redirects=5):

    chain = [url]
    current_url = url

    session = requests.Session()
    session.trust_env = False

    try:

        for _ in range(max_redirects):

            if not is_public_url(current_url):
                return chain, "Blocked: Not a verified public address."

            response = session.get(
                current_url,
                allow_redirects=False,
                timeout=(3, 5),
                stream=True,
                headers={
                    "User-Agent": "QRShield-Educational-Scanner"
                }
            )

            try:

                if response.status_code not in [301, 302, 303, 307, 308]:
                    return chain, "No further redirect detected."

                location = response.headers.get("Location")

                if not location:
                    return chain, "Redirect destination not provided."

                next_url = urljoin(current_url, location)

            finally:
                response.close()

            if next_url in chain:
                return chain, "Redirect loop detected."

            chain.append(next_url)
            current_url = next_url

        return chain, "Maximum redirect limit reached."

    except requests.RequestException:
        return chain, "Network or server error during inspection."

    except Exception:
        return chain, "Redirect inspection failed."

    finally:
        session.close()


# ================= SAVE SCAN RECORD =================

def save_scan(url, score, risk, findings):

    record = {
        "Date & Time": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        ),
        "URL": url,
        "Risk Score": score,
        "Risk Level": risk,
        "Findings": "; ".join(findings) if findings else "No suspicious patterns detected"
    }

    st.session_state.scan_history.insert(0, record)


# ================= HEADER =================

st.title("🛡️ QRShield")

st.subheader(
    "QR Code Phishing Analyzer & Safe Previewer"
)

st.caption(
    "Educational Cybersecurity Project | QR Phishing Detection"
)

st.warning(
    "QRShield uses basic URL heuristics. A LOW score does not guarantee safety."
)

# ================= NAVIGATION TABS =================

scan_tab, dashboard_tab, history_tab = st.tabs([
    "🔍 QR Scanner",
    "📊 Dashboard",
    "📁 History & Reports"
])


# =====================================================
# TAB 1 — QR SCANNER
# =====================================================

with scan_tab:

    st.header("Scan QR Code")

    uploaded_file = st.file_uploader(
        "Upload QR Code Image",
        type=["png", "jpg", "jpeg", "bmp"]
    )

    if uploaded_file is not None:

        if uploaded_file.size > 5 * 1024 * 1024:

            st.error("File is too large. Maximum size is 5 MB.")

        else:

            try:

                image = Image.open(uploaded_file)

                st.image(
                    image,
                    caption="Uploaded QR Code",
                    width=250
                )

                if st.button(
                    "🔍 Scan QR Code",
                    type="primary"
                ):

                    extracted_data = scan_qr(image)

                    if extracted_data:

                        parsed = urlparse(extracted_data)

                        if (
                            parsed.scheme in ["http", "https"]
                            and parsed.hostname
                        ):

                            score, findings = analyze_url(extracted_data)
                            risk = get_risk_level(score)

                            result = {
                                "url": extracted_data,
                                "score": score,
                                "risk": risk,
                                "findings": findings
                            }

                            st.session_state.current_result = result

                            save_scan(
                                extracted_data,
                                score,
                                risk,
                                findings
                            )

                        else:

                            st.session_state.current_result = {
                                "url": extracted_data,
                                "score": None,
                                "risk": "NOT A URL",
                                "findings": []
                            }

                            st.warning(
                                "QR contains text, not a standard HTTP/HTTPS URL."
                            )

                    else:

                        st.session_state.current_result = None
                        st.error("No QR code detected.")

            except Exception as error:

                st.error(f"Image processing error: {error}")

    # DISPLAY CURRENT RESULT

    result = st.session_state.current_result

    if result is not None:

        st.divider()

        st.subheader("📄 Extracted QR Data")
        st.code(result["url"])

        if result["score"] is not None:

            st.subheader("🛡️ Security Risk Analysis")

            col1, col2 = st.columns(2)

            with col1:
                st.metric(
                    "Risk Score",
                    f'{result["score"]}/100'
                )

            with col2:
                st.metric(
                    "Risk Level",
                    result["risk"]
                )

            if result["risk"] == "HIGH":
                st.error("HIGH RISK — Suspicious patterns detected.")

            elif result["risk"] == "MEDIUM":
                st.warning("MEDIUM RISK — Review this URL carefully.")

            else:
                st.success("LOW RISK — No major patterns detected.")

            st.write("**Security Findings:**")

            if result["findings"]:

                for finding in result["findings"]:
                    st.write("⚠️", finding)

            else:
                st.write("No suspicious patterns detected by current checks.")

            st.divider()

            st.subheader("🔗 Redirect Analysis")

            st.write(
                "Manually inspect the redirect chain of this URL."
            )

            st.warning(
                "This button sends network requests to the URL's server. "
                "Only test URLs you are comfortable contacting."
            )

            if st.button("Check Redirect Destination"):

                with st.spinner("Checking redirect chain..."):

                    chain, message = expand_redirects(result["url"])

                st.write("**Redirect Chain:**")

                for index, link in enumerate(chain):
                    st.write(f"{index + 1}. {link}")

                st.info(message)

            st.divider()

            st.subheader("👁️ Safe Preview")

            st.write(
                "QRShield extracted and analyzed the URL. "
                "It has not opened the destination in your browser."
            )

        else:

            st.info(
                "This QR code contains text or other data rather than a web URL."
            )


# =====================================================
# TAB 2 — DASHBOARD
# =====================================================

with dashboard_tab:

    st.header("📊 Security Dashboard")

    history = st.session_state.scan_history

    total = len(history)

    high = sum(
        1 for item in history
        if item["Risk Level"] == "HIGH"
    )

    medium = sum(
        1 for item in history
        if item["Risk Level"] == "MEDIUM"
    )

    low = sum(
        1 for item in history
        if item["Risk Level"] == "LOW"
    )

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Scans", total)
    col2.metric("High Risk", high)
    col3.metric("Medium Risk", medium)
    col4.metric("Low Risk", low)

    st.divider()

    st.subheader("Risk Distribution")

    if total > 0:

        chart_data = pd.DataFrame({
            "Risk Level": ["HIGH", "MEDIUM", "LOW"],
            "Number of Scans": [high, medium, low]
        })

        st.bar_chart(
            chart_data.set_index("Risk Level")
        )

        st.subheader("Latest Scan")

        latest = history[0]

        st.write("**URL:**", latest["URL"])
        st.write("**Risk Level:**", latest["Risk Level"])
        st.write("**Risk Score:**", f'{latest["Risk Score"]}/100')
        st.write("**Date:**", latest["Date & Time"])

    else:

        st.info(
            "No scan data available. Scan a QR code to populate the dashboard."
        )


# =====================================================
# TAB 3 — HISTORY AND REPORTS
# =====================================================

with history_tab:

    st.header("📁 Scan History & Reports")

    history = st.session_state.scan_history

    if history:

        dataframe = pd.DataFrame(history)

        st.subheader("All Scan Records")

        st.dataframe(
            dataframe,
            use_container_width=True,
            hide_index=True
        )

        st.divider()

        st.subheader("Download Security Report")

        csv_data = dataframe.to_csv(index=False).encode("utf-8")

        st.download_button(
            label="⬇️ Download CSV Report",
            data=csv_data,
            file_name="QRShield_Security_Report.csv",
            mime="text/csv",
            type="primary"
        )

        st.caption(
            "Open this CSV report in Microsoft Excel or Google Sheets."
        )

        st.divider()

        if st.button("🗑️ Clear Scan History"):

            st.session_state.scan_history = []
            st.session_state.current_result = None

            st.rerun()

    else:

        st.info(
            "No scan history yet. Scan QR codes to create records."
        )


# ================= FOOTER =================

st.divider()

st.caption(
    "QRShield | Version 3 | Educational Cybersecurity Project"
)

st.caption(
    "This tool is not an antivirus or a production-grade threat detection system."
)
