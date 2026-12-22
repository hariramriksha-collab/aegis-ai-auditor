import streamlit as st
import subprocess
import requests
import socket
import ssl
from datetime import datetime
from fpdf import FPDF
from google import genai

# 1. पेज कॉन्फ़िगरेशन (Global Enterprise Look)
st.set_page_config(page_title="AegisAI | Enterprise Security Auditor", page_icon="🛡️", layout="wide")

st.title("🛡️ AegisAI — Autonomous Web Security & Compliance Auditor")
st.markdown("**AI-Powered Attack Surface Analysis, SSL Inspection & Remediation Engine for Modern Businesses.**")
st.divider()

# 2. सुरक्षित API Key लोडिंग (Local और Cloud दोनों के लिए)
try:
    API_KEY = st.secrets["GEMINI_API_KEY"]
except Exception:
    API_KEY = "YOUR_API_KEY"  # लोकल टेस्टिंग के लिए यहाँ अपनी Key डालें

client = genai.Client(api_key=API_KEY)

# 3. Domain Validation (फर्जी नामों पर API खर्च होने से रोकने के लिए)
def is_valid_domain(domain):
    try:
        socket.gethostbyname(domain)
        return True
    except socket.gaierror:
        return False

# 4. SSL/TLS Certificate Checker
def check_ssl_certificate(domain):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                expire_date = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                days_left = (expire_date - datetime.utcnow()).days
                issuer = dict(x[0] for x in cert['issuer']).get('organizationName', 'Unknown')
                return f"VALID SSL | Issuer: {issuer} | Expires in: {days_left} days ({expire_date.strftime('%Y-%m-%d')})"
    except Exception as e:
        return f"SSL ISSUE / NO HTTPS: {str(e)}"

# 5. HTTP Security Headers Check
def check_security_headers(domain):
    for protocol in ["https://", "http://"]:
        try:
            response = requests.get(f"{protocol}{domain}", timeout=10)
            headers = response.headers
            important_headers = [
                "Strict-Transport-Security",
                "Content-Security-Policy",
                "X-Frame-Options",
                "X-Content-Type-Options",
                "Referrer-Policy",
                "Permissions-Policy"
            ]
            report = [f"Protocol Used: {protocol.upper()}"]
            for h in important_headers:
                if h in headers:
                    report.append(f"PRESENT: {h} -> {headers[h]}")
                else:
                    report.append(f"MISSING: {h}")
            return "\n".join(report)
        except Exception:
            continue
    return "Failed to fetch HTTP headers."

# 6. Nmap Fast Port Scan
def run_nmap_scan(domain):
    try:
        result = subprocess.run(
            ["nmap", "-F", domain],
            capture_output=True,
            text=True,
            timeout=60
        )
        return result.stdout
    except Exception as e:
        return f"Nmap scan unavailable: {e}"

# 7. AI Executive Audit Report (Global English)
def generate_ai_report(domain, ssl_data, headers_data, nmap_data):
    prompt = f"""
    You are a Senior Principal Cybersecurity Auditor preparing an executive report for an international client for the domain '{domain}'.
    Write a crisp, authoritative, boardroom-ready security audit report in professional English.

    --- SSL/TLS CERTIFICATE STATUS ---
    {ssl_data}

    --- HTTP SECURITY HEADERS ---
    {headers_data}

    --- NMAP OPEN PORTS SCAN ---
    {nmap_data}

    Structure the report clearly with:
    1. Executive Summary & Overall Security Score (0-100).
    2. Critical & High-Risk Findings (if any).
    3. Medium & Low-Risk Findings (Missing Security Headers / Exposed Services).
    4. Actionable Remediation Code (Exact Nginx and Apache configuration snippets to patch issues).
    """
    response = client.models.generate_content(
        model="gemini-3.5-flash-lite",
        contents=prompt,
    )
    return response.text

# 8. Professional PDF Generator
def create_pdf(domain, report_text):
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, f"AegisAI - Security Audit Report: {domain}", ln=True)
    pdf.set_font("Helvetica", "I", 10)
    pdf.cell(0, 8, f"Generated on: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}", ln=True)
    pdf.ln(5)
    pdf.set_font("Helvetica", size=11)
    # गैर-ASCII कैरेक्टर्स हटाकर साफ PDF टेक्स्ट बनाना
    clean_text = report_text.encode('latin-1', 'replace').decode('latin-1')
    pdf.multi_cell(0, 7, clean_text)
    return bytes(pdf.output())

# 9. UI & Legal Authorization Gate
col1, col2 = st.columns([2, 1])
with col1:
    raw_domain = st.text_input("Target Domain (e.g., example.com):", placeholder="scanme.nmap.org")
with col2:
    st.info("🔒 **Zero-Storage Policy:** Scan data is processed in memory and never stored.")

authorized = st.checkbox(
    "I legally own this domain or have explicit written authorization from the owner to perform this non-intrusive security assessment."
)

if st.button("🚀 Run Enterprise Security Audit", type="primary"):
    clean_domain = raw_domain.strip().replace("https://", "").replace("http://", "").split("/")[0]
    
    if not clean_domain:
        st.warning("Please enter a valid domain name.")
    elif not authorized:
        st.error("⚖️ Legal Compliance Required: Please confirm authorization before scanning.")
    elif not is_valid_domain(clean_domain):
        st.error(f"❌ DNS Resolution Failed: '{clean_domain}' is not a valid or live domain. API credits saved!")
    else:
        with st.spinner(f"Auditing '{clean_domain}' (SSL, Security Headers, Attack Surface & AI Remediation)..."):
            ssl_res = check_ssl_certificate(clean_domain)
            headers_res = check_security_headers(clean_domain)
            nmap_res = run_nmap_scan(clean_domain)
            ai_report = generate_ai_report(clean_domain, ssl_res, headers_res, nmap_res)
        
        st.success("✅ Enterprise Security Audit Completed!")
        st.markdown(ai_report)
        
        pdf_bytes = create_pdf(clean_domain, ai_report)
        st.download_button(
            label="📄 Download Executive PDF Report",
            data=pdf_bytes,
            file_name=f"{clean_domain}_Security_Audit.pdf",
            mime="application/pdf"
        )
