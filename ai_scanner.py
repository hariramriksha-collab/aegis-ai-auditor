import subprocess
import requests
from google import genai

# 1. यहाँ अपनी Google AI Studio की फ्री API Key डालें
API_KEY = "AQ.Ab8RN6I2t0dMHUjsNPAnUHVdCQd3Z9SCm73DjBF4N_7fKbcwVA"
client = genai.Client(api_key=API_KEY)

def check_security_headers(url):
    print(f"[*] {url} के Security Headers चेक किए जा रहे हैं...")
    try:
        response = requests.get(url, timeout=10)
        headers = response.headers
        important_headers = [
            "Strict-Transport-Security",
            "Content-Security-Policy",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Referrer-Policy"
        ]
        report = []
        for h in important_headers:
            if h in headers:
                report.append(f"PRESENT: {h} -> {headers[h]}")
            else:
                report.append(f"MISSING: {h}")
        return "\n".join(report)
    except Exception as e:
        return f"Header check failed: {e}"

def run_nmap_scan(domain):
    print(f"[*] {domain} पर Nmap तेज़ पोर्ट स्कैन चलाया जा रहा है...")
    try:
        # केवल टॉप 100 पोर्ट्स का तेज़ स्कैन (-F)
        result = subprocess.run(
            ["nmap", "-F", domain],
            capture_output=True,
            text=True,
            timeout=60
        )
        return result.stdout
    except Exception as e:
        return f"Nmap scan failed: {e}"

def generate_ai_report(domain, headers_data, nmap_data):
    print("[*] AI (Gemini) द्वारा सुरक्षा रिपोर्ट और फिक्स कोड तैयार किया जा रहा है...\n")
    prompt = f"""
    You are an expert Cybersecurity Consultant. Analyze the following scan results for the target '{domain}' and generate a clean, actionable report in simple Hindi-English (Hinglish).

    --- HTTP SECURITY HEADERS ---
    {headers_data}

    --- NMAP PORT SCAN ---
    {nmap_data}

    Please provide:
    1. Overall Security Risk Score (out of 10).
    2. Key Vulnerabilities / Missing Protections found (with High/Medium/Low risk tags).
    3. Exact configuration code (for Nginx/Apache) to fix the missing security headers.
    """
    response = client.models.generate_content(
        model="gemini-2.5-flash",
        contents=prompt,
    )
    return response.text

if __name__ == "__main__":
    # केवल अपनी खुद की साइट या कानूनी टेस्ट टारगेट (जैसे scanme.nmap.org) पर ही चलाएं
    target_domain = input("टारगेट डोमेन डालें (उदाहरण: scanme.nmap.org): ").strip()
    target_url = f"http://{target_domain}"

    headers_result = check_security_headers(target_url)
    nmap_result = run_nmap_scan(target_domain)
    final_report = generate_ai_report(target_domain, headers_result, nmap_result)

    print("=" * 60)
    print(final_report)
    print("=" * 60)

    # रिपोर्ट को एक फाइल में सेव करें
    with open(f"{target_domain}_security_report.txt", "w", encoding="utf-8") as f:
        f.write(final_report)
    print(f"\n[+] रिपोर्ट '{target_domain}_security_report.txt' में सेव हो गई है!")
