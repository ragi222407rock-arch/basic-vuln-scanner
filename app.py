import streamlit as st
import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse

# Set page config
st.set_page_config(page_title="Vuln Scanner Web App", page_icon="🛡️", layout="centered")

# Custom CSS for aesthetics
st.markdown("""
    <style>
    .stButton>button {
        width: 100%;
        background-color: #4CAF50;
        color: white;
        border-radius: 5px;
        font-weight: bold;
    }
    .stTextInput>div>div>input {
        border-radius: 5px;
    }
    </style>
""", unsafe_allow_html=True)

# Common SQL Injection Payloads
SQLI_PAYLOADS = [
    "'", "\"", "''", "\"\"", "' OR 1=1--", "\" OR 1=1--",
    "' OR '1'='1", "\" OR \"1\"=\"1", "admin' --", "'; EXEC xp_cmdshell('dir');--"
]

# Common SQL Error Messages
SQL_ERRORS = [
    "you have an error in your sql syntax", "warning: mysql",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated", "sqlexception",
    "syntax error", "fatal error", "ora-01756"
]

# Common XSS Payloads
XSS_PAYLOADS = [
    "<script>alert('XSS')</script>", "<script>alert(1)</script>",
    "\"<script>alert(1)</script>", "<img src=x onerror=alert('XSS')>",
    "<svg/onload=alert('XSS')>", "javascript:alert('XSS')"
]

class WebScanner:
    def __init__(self, target_url):
        self.target_url = target_url
        self.session = requests.Session()
        self.session.headers["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/91.0.4472.124 Safari/537.36"

    def get_all_forms(self, url):
        try:
            res = self.session.get(url, timeout=10)
            soup = BeautifulSoup(res.content, "html.parser")
            return soup.find_all("form")
        except requests.RequestException:
            return []

    def form_details(self, form):
        details = {}
        action = form.attrs.get("action", "").lower()
        method = form.attrs.get("method", "get").lower()
        inputs = []
        for input_tag in form.find_all("input"):
            input_type = input_tag.attrs.get("type", "text")
            input_name = input_tag.attrs.get("name")
            input_value = input_tag.attrs.get("value", "")
            inputs.append({"type": input_type, "name": input_name, "value": input_value})
        details["action"] = action
        details["method"] = method
        details["inputs"] = inputs
        return details

    def submit_form(self, form_details, url, value):
        target_url = urljoin(url, form_details["action"])
        inputs = form_details["inputs"]
        data = {}
        for input_field in inputs:
            if input_field["type"].lower() in ["text", "search", "password", "email", "hidden"]:
                if input_field["name"]:
                    data[input_field["name"]] = value
            elif input_field["type"].lower() == "submit":
                if input_field["name"]:
                    data[input_field["name"]] = input_field["value"]
        try:
            if form_details["method"] == "post":
                return self.session.post(target_url, data=data, timeout=10)
            else:
                return self.session.get(target_url, params=data, timeout=10)
        except requests.RequestException:
            return None

    def scan_sqli(self):
        vulnerabilities = []
        forms = self.get_all_forms(self.target_url)
        vulnerabilities.append(f"ℹ️ Found **{len(forms)}** forms on {self.target_url}.")
        
        is_vulnerable = False
        
        # Test forms
        for i, form in enumerate(forms):
            form_info = self.form_details(form)
            for payload in SQLI_PAYLOADS:
                res = self.submit_form(form_info, self.target_url, payload)
                if not res:
                    continue
                content = res.content.decode(errors='ignore').lower()
                for error in SQL_ERRORS:
                    if error in content:
                        vulnerabilities.append(f"🚨 **SQL Injection Detected!**\n- **Form #**: {i + 1}\n- **Action URL**: `{urljoin(self.target_url, form_info['action'])}`\n- **Payload**: `{payload}`\n- **Match Error**: `{error}`")
                        is_vulnerable = True
                        break
                if is_vulnerable:
                    break
                    
        # Test URL parameters
        parsed_url = urlparse(self.target_url)
        if parsed_url.query:
            query_params = parsed_url.query.split('&')
            for payload in SQLI_PAYLOADS:
                for param in query_params:
                    if "=" in param:
                        key, val = param.split('=', 1)
                        new_query = self.target_url.replace(f"{key}={val}", f"{key}={val}{payload}")
                        try:
                            res = self.session.get(new_query, timeout=10)
                            content = res.content.decode(errors='ignore').lower()
                            for error in SQL_ERRORS:
                                if error in content:
                                    vulnerabilities.append(f"🚨 **SQL Injection Detected in URL!**\n- **Parameter**: `{key}`\n- **Payload URL**: `{new_query}`")
                                    is_vulnerable = True
                                    break
                        except:
                            pass
                        if is_vulnerable:
                            break
                if is_vulnerable:
                    break
        
        return is_vulnerable, vulnerabilities

    def scan_xss(self):
        vulnerabilities = []
        forms = self.get_all_forms(self.target_url)
        vulnerabilities.append(f"ℹ️ Found **{len(forms)}** forms on {self.target_url}.")
        
        is_vulnerable = False
        
        for i, form in enumerate(forms):
            form_info = self.form_details(form)
            for payload in XSS_PAYLOADS:
                res = self.submit_form(form_info, self.target_url, payload)
                if not res:
                    continue
                content = res.content.decode(errors='ignore')
                if payload in content:
                    vulnerabilities.append(f"🚨 **XSS Detected!**\n- **Form #**: {i + 1}\n- **Action URL**: `{urljoin(self.target_url, form_info['action'])}`\n- **Payload Reflect**: `{payload}`")
                    is_vulnerable = True
                    break
                    
        parsed_url = urlparse(self.target_url)
        if parsed_url.query:
            query_params = parsed_url.query.split('&')
            for payload in XSS_PAYLOADS:
                for param in query_params:
                    if "=" in param:
                        key, val = param.split('=', 1)
                        new_query = self.target_url.replace(f"{key}={val}", f"{key}={payload}")
                        try:
                            res = self.session.get(new_query, timeout=10)
                            content = res.content.decode(errors='ignore')
                            if payload in content:
                                vulnerabilities.append(f"🚨 **XSS Detected in URL!**\n- **Parameter**: `{key}`\n- **Payload URL**: `{new_query}`")
                                is_vulnerable = True
                                break
                        except:
                            pass
                        if is_vulnerable:
                            break
                if is_vulnerable:
                    break

        return is_vulnerable, vulnerabilities

# Streamlit UI Construction
st.title("🛡️ Basic Web Vulnerability Scanner")
st.markdown("Easily scan a website for basic **SQL Injection (SQLi)** and **Cross-Site Scripting (XSS)** vulnerabilities with a click of a button.")

st.markdown("---")
target_url = st.text_input("🔗 Enter Target URL:", placeholder="http://example.com/login.php")

col1, col2 = st.columns(2)
with col1:
    scan_sqli = st.checkbox("Scan for SQL Injection (SQLi)", value=True)
with col2:
    scan_xss = st.checkbox("Scan for Cross-Site Scripting (XSS)", value=True)

if st.button("🚀 Start Scan"):
    if not target_url:
        st.warning("⚠️ Please enter a Target URL first.")
    elif not target_url.startswith("http://") and not target_url.startswith("https://"):
        st.error("⚠️ URL must start with http:// or https://")
    elif not scan_sqli and not scan_xss:
        st.warning("⚠️ Please select at least one vulnerability type to scan.")
    else:
        scanner = WebScanner(target_url)
        
        if scan_sqli:
            st.subheader("🔍 SQL Injection Scan Results")
            with st.spinner('Scanning for SQL Injection...'):
                is_vuln, msgs = scanner.scan_sqli()
                for msg in msgs:
                    st.write(msg)
                if not is_vuln:
                    st.success("✅ No SQL Injection vulnerabilities detected.")
                    
        if scan_xss:
            st.subheader("🔍 XSS Scan Results")
            with st.spinner('Scanning for XSS...'):
                is_vuln, msgs = scanner.scan_xss()
                for msg in msgs:
                    st.write(msg)
                if not is_vuln:
                    st.success("✅ No XSS vulnerabilities detected.")
                    
        st.markdown("---")
        st.info("💡 **Disclaimer:** Only use this tool on websites you have explicit authorization to test.")
