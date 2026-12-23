import streamlit as st
import subprocess
import requests
import socket
import ssl
import re
from datetime import datetime
from fpdf import FPDF
from google import genai

st.set_page_config(page_title="AegisAI v1.2 | Enterprise Security Auditor", page_icon="🛡️", layout="wide")

st.title("🛡️ AegisAI — Autonomous Web & Attack Surface Auditor (v1.2)")
st.markdown("**AI-Powered Attack Surface Discovery, SSL/Header Inspection, Email Spoofing Defense & Remediation Engine.**")
st.divider()

try:
    API_KEY = st.secrets["GEMINI_API_KEY"]
except Exception:
    API_KEY = "YOUR_GEMINI_API_KEY"

client = genai.Client(api_key=API_KEY)

def is_valid_domain(domain):
    try:
        socket.gethostbyname(domain)
        return True
    except socket.gaierror:
        return False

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

def discover_subdomains(domain):
    try:
        resp = requests.get("https://crt.sh", params={"q": f"%.{domain}", "output": "json"}, timeout=12)
        if resp.status_code == 200:
            data = resp.json()
            subdomains = set()
            for entry in data:
                name_val = entry.get("name_value", "")
                for sub in name_val.split("\n"):
                    clean_sub = sub.strip().lower().replace("*.", "")
                    if clean_sub.endswith(domain) and clean_sub != domain:
                        subdomains.add(clean_sub)
            sorted_subs = sorted(list(subdomains))
            if sorted_subs:
                sample = ", ".join(sorted_subs[:15])
                return f"Total Public Subdomains Found: {len(sorted_subs)} | Exposed Examples: {sample}"
            return "No public subdomains indexed in Certificate Transparency logs."
        return "Subdomain lookup service busy; skipped."
    except Exception as e:
        return f"Subdomain lookup skipped: {str(e)}"

def check_email_security(domain):
    results = []
    try:
        spf_resp = requests.get("https://dns.google", params={"name": domain, "type": "TXT"}, timeout=6).json()
        spf_records = [ans["data"] for ans in spf_resp.get("Answer", []) if "v=spf1" in ans.get("data", "").lower()]
        if spf_records:
            results.append(f"SPF RECORD PRESENT: {spf_records[0]}")
        else:
            results.append("SPF RECORD MISSING: Domain vulnerable to email spoofing.")
    except Exception:
        results.append("SPF lookup failed.")

    try:
        dmarc_resp = requests.get("https://dns.google", params={"name": f"_dmarc.{domain}", "type": "TXT"}, timeout=6).json()
        dmarc_records = [ans["data"] for ans in dmarc_resp.get("Answer", []) if "v=dmarc1" in ans.get("data", "").lower()]
        if dmarc_records:
            results.append(f"DMARC RECORD PRESENT: {dmarc_records[0]}")
        else:
            results.append("DMARC RECORD MISSING: No anti-phishing enforcement policy detected.")
    except Exception:
        results.append("DMARC lookup failed.")

    return "\n".join(results)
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

def generate_ai_report(domain, ssl_data, headers_data, subdomain_data, email_data, nmap_data):
    prompt = (
        f"You are a Senior Principal Cybersecurity Auditor preparing a boardroom-ready executive audit report for an international client for the domain '{domain}'.\n"
        "Write a crisp, authoritative security report in professional English.\n\n"
        f"--- SSL/TLS CERTIFICATE STATUS ---\n{ssl_data}\n\n"
        f"--- HTTP SECURITY HEADERS ---\n{headers_data}\n\n"
        f"--- PASSIVE SUBDOMAIN ATTACK SURFACE ---\n{subdomain_data}\n\n"
        f"--- EMAIL ANTI-SPOOFING SECURITY (SPF/DMARC) ---\n{email_data}\n\n"
        f"--- NMAP OPEN PORTS SCAN ---\n{nmap_data}\n\n"
        "Structure the report clearly with:\n"
        "1. Executive Summary & Overall Security Score (0-100).\n"
        "2. Critical & High-Risk Findings (Exposed Ports, SSL Issues, or Missing Email Anti-Spoofing).\n"
        "3. Attack Surface & Medium/Low-Risk Findings (Subdomains & Missing HTTP Security Headers).\n"
        "4. Actionable Remediation Code (Exact Nginx, Apache, and DNS TXT records for SPF/DMARC to patch all issues)."
    )
    response = client.models.generate_content(
        model="gemini-3.5-flash-lite",
        contents=prompt,
    )
    return response.text

class CorporatePDF(FPDF):
    def header(self):
        self.set_fill_color(15, 23, 42)
        self.rect(0, 0, 210, 28, 'F')
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 15)
        self.set_xy(12, 7)
        self.cell(0, 7, "AEGIS AI  |  ENTERPRISE SECURITY & COMPLIANCE AUDIT", ln=True)
        self.set_font("Helvetica", "", 9)
        self.set_text_color(148, 163, 184)
        self.set_x(12)
        self.cell(0, 5, "CONFIDENTIAL EXECUTIVE ASSESSMENT  |  ATTACK SURFACE & REMEDIATION REPORT", ln=True)
        self.ln(10)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(120, 120, 120)
        self.cell(0, 10, f"Generated by AegisAI v1.2 Autonomous Auditor  |  Confidential  |  Page {self.page_no()}", align="C")

def create_corporate_pdf(domain, report_text):
    pdf = CorporatePDF()
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()
    page_width = 190

    pdf.set_fill_color(241, 245, 249)
    pdf.set_draw_color(203, 213, 225)
    pdf.rect(10, 32, page_width, 18, 'FD')
    pdf.set_xy(14, 34)
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 6, f"Target Domain Audited: {domain}", ln=True)
    pdf.set_x(14)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(71, 85, 105)
    pdf.cell(0, 6, f"Assessment Date: {datetime.utcnow().strftime('%B %d, %Y at %H:%M UTC')}  |  Modules: SSL, Headers, Subdomains, SPF/DMARC, Ports", ln=True)
    pdf.ln(8)

    in_code_block = False
    code_fence = chr(96) * 3
    for raw_line in report_text.split("\n"):
        line = raw_line.encode('latin-1', 'replace').decode('latin-1')
        stripped = line.strip()

        if stripped.startswith(code_fence):
            in_code_block = not in_code_block
            pdf.ln(2)
            continue

        pdf.set_x(10)

        if in_code_block:
            pdf.set_fill_color(243, 244, 246)
            pdf.set_text_color(30, 41, 59)
            pdf.set_font("Courier", size=8)
            safe_code = ("  " + line) if line.strip() else " "
            pdf.multi_cell(page_width, 5, safe_code, fill=True, wrapmode="CHAR")
            continue

        if not stripped:
            pdf.ln(3)
            continue

        clean_line = stripped.replace("**", "").replace(chr(96), "")

        if stripped.startswith("#"):
            heading_text = re.sub(r"^#+\s*", "", clean_line)
            pdf.ln(3)
            pdf.set_x(10)
            pdf.set_font("Helvetica", "B", 12)
            pdf.set_text_color(15, 76, 129)
            pdf.multi_cell(page_width, 7, heading_text, wrapmode="CHAR")
            pdf.set_draw_color(15, 76, 129)
            pdf.line(10, pdf.get_y(), 200, pdf.get_y())
            pdf.ln(2)
        elif stripped.startswith(("* ", "- ")):
            bullet_text = "  -  " + clean_line[2:].strip()
            pdf.set_font("Helvetica", size=10)
            pdf.set_text_color(30, 41, 59)
            pdf.multi_cell(page_width, 5.5, bullet_text, wrapmode="CHAR")
        else:
            pdf.set_font("Helvetica", size=10)
            pdf.set_text_color(30, 41, 59)
            pdf.multi_cell(page_width, 5.5, clean_line, wrapmode="CHAR")

    return bytes(pdf.output())

col1, col2 = st.columns([2, 1])
with col1:
    raw_domain = st.text_input("Target Domain (e.g., example.com):", placeholder="scanme.nmap.org")
with col2:
    st.info("🔒 **Zero-Storage Policy:** Scan data is processed in memory and never stored.")

authorized = st.checkbox("I legally own this domain or have explicit written authorization from the owner to perform this non-intrusive security assessment.")

if st.button("🚀 Run Enterprise Security Audit", type="primary"):
    clean_domain = raw_domain.strip().replace("https://", "").replace("http://", "").split("/")[0]
    if not clean_domain:
        st.warning("Please enter a valid domain name.")
    elif not authorized:
        st.error("⚖️ Legal Compliance Required: Please confirm authorization before scanning.")
    elif not is_valid_domain(clean_domain):
        st.error(f"❌ DNS Resolution Failed: '{clean_domain}' is not a valid or live domain. API credits saved!")
    else:
        with st.spinner(f"Auditing '{clean_domain}' (SSL, Headers, Subdomains, Email SPF/DMARC, Ports & AI Remediation)..."):
            ssl_res = check_ssl_certificate(clean_domain)
            headers_res = check_security_headers(clean_domain)
            subdomain_res = discover_subdomains(clean_domain)
            email_res = check_email_security(clean_domain)
            nmap_res = run_nmap_scan(clean_domain)
            ai_report = generate_ai_report(clean_domain, ssl_res, headers_res, subdomain_res, email_res, nmap_res)
        st.success("✅ Enterprise Security Audit Completed!")
        st.markdown(ai_report)
        pdf_bytes = create_corporate_pdf(clean_domain, ai_report)
        st.download_button(
            label="📄 Download Corporate Executive PDF Report",
            data=pdf_bytes,
            file_name=f"{clean_domain}_Executive_Security_Audit.pdf",
            mime="application/pdf"
        )

