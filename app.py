################################################################################
# FINAL APP.PY (Windows Selenium Fix + No False Positives + Stable Behavior)
# + CSV saving for checked URLs + /history + /download_csv
################################################################################
import asyncio
# WINDOWS FIX (prevents WinError 10038)
asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

from flask import Flask, request, jsonify, render_template, redirect, url_for, session, send_file
import joblib, pandas as pd
from urllib.parse import urlparse, parse_qs, unquote
import re, traceback, whois, datetime, dns.resolver
import socket, ssl, math, requests, os, glob, time, csv
from bs4 import BeautifulSoup
import tldextract

# ========= FIXED SELENIUM CHROME DRIVER ==========
from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.chrome.options import Options
from webdriver_manager.chrome import ChromeDriverManager
from selenium.webdriver.chrome.service import Service

# =================================================
from werkzeug.security import generate_password_hash, check_password_hash
from pymongo import MongoClient
from fpdf import FPDF

import cv2
import numpy as np



# Optional SSIM
try:
    from skimage.metrics import structural_similarity as ssim
    HAVE_SSIM = True
except:
    HAVE_SSIM = False

app = Flask(__name__)
app.secret_key = "your_secret_key"

# ---------- Mongo (left as you had it) ----------
client = MongoClient("mongodb+srv://myuser:anu2005@cluster0.8zt7c53.mongodb.net/")
db = client["users_db"]
users_collection = db["users"]
MONGO_URI = os.getenv("MONGO_URI")
if MONGO_URI:
    client = MongoClient(MONGO_URI)
    db = client["users_db"]
    users_collection = db["users"]

################################################################################
# LOAD MODEL
################################################################################

loaded = joblib.load('phishing_model_with_features.pkl')

if isinstance(loaded, tuple):
    model, feature_cols = loaded
elif isinstance(loaded, dict):
    model = loaded['model']
    feature_cols = loaded['feature_cols']
else:
    model = loaded
    # best-effort for older sklearn versions
    try:
        feature_cols = model.feature_names_in_
    except:
        feature_cols = []

################################################################################
# CSV HISTORY SETTINGS
################################################################################

CSV_PATH = "checked_urls.csv"
CSV_HEADER = ["timestamp", "url", "is_phishing", "ml_percent", "behavior_score", "behavior_result", "details"]

def ensure_csv_exists():
    if not os.path.exists(CSV_PATH):
        with open(CSV_PATH, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(CSV_HEADER)

# Create CSV if missing on startup
ensure_csv_exists()

def save_url_report(url, ml_result, behavior_result):
    """
    Save a row to checked_urls.csv with fields:
    timestamp,url,is_phishing,ml_percent,behavior_score,behavior_result,details
    """
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    is_phish = ml_result.get("phishing") if isinstance(ml_result, dict) else ml_result
    ml_percent = ml_result.get("phishing_percent") if isinstance(ml_result, dict) else ""
    behavior_score = behavior_result.get("score") if isinstance(behavior_result, dict) else ""
    behavior_result_text = behavior_result.get("result") if isinstance(behavior_result, dict) else ""
    details = behavior_result.get("details") if isinstance(behavior_result, dict) else ""

    # Ensure strings and avoid newlines breaking CSV
    details = (details or "").replace("\r", " ").replace("\n", " | ")

    with open(CSV_PATH, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([ts, url, is_phish, ml_percent, behavior_score, behavior_result_text, details])
        ################################################################################
# CSV HISTORY
################################################################################

CSV_PATH = "checked_urls.csv"
CSV_HEADER = ["timestamp", "url", "is_phishing", "ml_percent", "behavior_score", "behavior_result", "details"]

def ensure_csv_exists():
    if not os.path.exists(CSV_PATH):
        with open(CSV_PATH, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(CSV_HEADER)

ensure_csv_exists()

def save_url_report(url, ml_result, behavior_result):
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    is_phish = ml_result.get("phishing")
    ml_percent = ml_result.get("phishing_percent")
    behavior_score = behavior_result.get("score")
    behavior_result_text = behavior_result.get("result")
    details = (behavior_result.get("details") or "").replace("\n", " | ")

    with open(CSV_PATH, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            ts, url, is_phish, ml_percent, behavior_score, behavior_result_text, details
        ])


################################################################################
# HELPERS
################################################################################

def normalize_netloc(netloc):
    if not netloc:
        return netloc
    if "@" in netloc:
        netloc = netloc.split("@")[-1]
    if ":" in netloc:
        netloc = netloc.split(":")[0]
    if netloc.startswith("www."):
        netloc = netloc[4:]
    return netloc.lower()

def root_domain_of(value):
    try:
        parsed = urlparse(value)
        netloc = parsed.netloc if parsed.netloc else value
    except:
        netloc = value

    netloc = normalize_netloc(netloc)
    e = tldextract.extract(netloc)
    return f"{e.domain}.{e.suffix}" if e.suffix else netloc

def shannon_entropy(s):
    if not s:
        return 0
    prob = [s.count(c)/len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in prob if p > 0)

def has_suspicious_keywords(url):
    bad = ['login','secure','bank','free','urgent','bonus']
    return int(any(k in url.lower() for k in bad))

def ssl_expiry_days(domain):
    try:
        d = normalize_netloc(domain)
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=d) as s:
            s.settimeout(4)
            s.connect((d, 443))
            cert = s.getpeercert()
            expiry = datetime.datetime.strptime(cert['notAfter'], "%b %d %H:%M:%S %Y %Z")
            return (expiry - datetime.datetime.now()).days
    except:
        return -1

################################################################################
# WHITELIST
################################################################################

WHITELIST = {
    "google.com","youtube.com","m.youtube.com","youtu.be",
    "facebook.com","instagram.com",
    "amazon.com","amazon.in","smile.amazon.com",
    "microsoft.com","linkedin.com","apple.com",
    "github.com",
    "gstatic.com","ggpht.com","ytimg.com","googlevideo.com"
}

################################################################################
# TRUSTED PROFILE
################################################################################

TRUSTED_BEHAVIOR_PROFILES = {
    "youtube.com": {
        "allow_iframes": True,
        "allow_many_scripts": True,
        "allow_form_actions": True,
        "allow_external_resources": True,
        "ignore_js_obfuscation": True,
        "allow_redirects": True
    },
    "amazon.com": {
        "allow_many_scripts": True,
        "allow_redirects": True,
        "allow_external_resources": True,
        "ignore_js_obfuscation": True
    },
    "amazon.in": {
        "allow_many_scripts": True,
        "allow_redirects": True,
        "allow_external_resources": True,
        "ignore_js_obfuscation": True
    },
    "google.com": {
        "allow_redirects": True,
        "ignore_js_obfuscation": True
    },
    "instagram.com": {
        "allow_login_form": True,
        "allow_many_scripts": True,
        "ignore_js_obfuscation": True,
        "allow_external_resources": True,
        "allow_redirects": True
    }
}

def profile_for(domain):
    return TRUSTED_BEHAVIOR_PROFILES.get(root_domain_of(domain), {})

################################################################################
# REDIRECT DETECTOR
################################################################################

def extract_redirect_target(url):
    try:
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)
    except:
        return None

    if "q" in qs:
        t = qs["q"][0]
        t = unquote(t)
        if t.startswith("http"):
            return t

    for k in ["url", "redirect", "next", "dest", "r", "u"]:
        if k in qs:
            t = unquote(qs[k][0])
            if t.startswith("http"):
                return t

    return None

################################################################################
# FEATURE EXTRACTION
################################################################################

def extract_features(url):
    p = urlparse(url)
    domain = normalize_netloc(p.netloc)

    f = {
        "UsingIP": int(bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain))),
        "LongURL": int(len(url) >= 75),
        "ShortURL": int(len(url) <= 54),
        "Symbol": int("@" in url),
        "Redirecting": int(url[7:].count("//") > 0) if len(url) > 7 else 0,
        "PrefixSuffix-SubDomains": int("-" in domain),
        "HTTPS": int(p.scheme == "https"),
        "SubDomains": max(domain.count(".") - 1, 0),
        "EntropyURL": shannon_entropy(url),
        "SuspiciousKeywords": has_suspicious_keywords(url),
    }

    days = ssl_expiry_days(domain)
    f["SSL_ExpDays"] = max(days, 0)
    f["SSL_Expired"] = int(0 <= days < 30)

    try:
        dns.resolver.resolve(domain, "A")
        f["DNSRecording"] = 1
    except:
        f["DNSRecording"] = 0

    for c in feature_cols:
        f.setdefault(c, 0)

    return f

################################################################################
# SCREENSHOT + TEMPLATE MATCH
################################################################################

TEMPLATE_DIR = os.path.join(os.path.dirname(__file__), "templates")

def take_screenshot(driver, out_path):
    open(out_path, "wb").write(driver.get_screenshot_as_png())

def orb_match(a, b):
    try:
        A = cv2.imread(a, 0)
        B = cv2.imread(b, 0)
        if A is None or B is None:
            return 0
        orb = cv2.ORB_create(1500)
        kp1, d1 = orb.detectAndCompute(A, None)
        kp2, d2 = orb.detectAndCompute(B, None)
        if d1 is None or d2 is None:
            return 0
        bf = cv2.BFMatcher(cv2.NORM_HAMMING, crossCheck=True)
        matches = bf.match(d1, d2)
        good = [m for m in matches if m.distance < 60]
        base = min(len(kp1), len(kp2)) or 1
        return len(good)/base
    except:
        return 0

def ssim_match(a, b):
    if not HAVE_SSIM:
        return 0
    try:
        A = cv2.imread(a, 0)
        B = cv2.imread(b, 0)
        h = min(A.shape[0], B.shape[0])
        w = min(A.shape[1], B.shape[1])
        return ssim(cv2.resize(A, (w,h)), cv2.resize(B, (w,h)))
    except:
        return 0

def compare_with_templates(snap):
    best = {"template": None, "score": 0}
    if not os.path.isdir(TEMPLATE_DIR):
        return best
    for tpl in glob.glob(os.path.join(TEMPLATE_DIR, "*")):
        combo = 0.6 * orb_match(snap, tpl) + 0.4 * ssim_match(snap, tpl)
        if combo > best["score"]:
            best = {"template": tpl, "score": combo}
    return best

################################################################################
# BEHAVIOR ANALYSIS (WINDOWS FIX)
################################################################################

def analyze_behavior(url):

    if not url.startswith("http"):
        url = "http://" + url
    if url.lower().startswith("http://"):
        return {
            "score": 100,
            "result": "MALICIOUS",
            "details": "❌ Website uses HTTP (no encryption). Forced MALICIOUS."
        }


    p = urlparse(url)
    domain = normalize_netloc(p.netloc)
    root = root_domain_of(domain)
    profile = profile_for(domain)

    score = 0
    details = ""

    import dns.resolver
    try:
        dns.resolver.resolve(domain, "A")
    except:
        return {
            "score": 70,
            "result": "MALICIOUS",
            "details": "Domain does not exist (NXDOMAIN) — Likely phishing / fake domain."
        }
    suspicious_keywords = ["phish", "verify", "login", "account", "update", "secure", "bank"]
    if any(k in url.lower() for k in suspicious_keywords):
        score += 25
        details += "Suspicious keyword found in URL path.\n"

    # SAFE redirect detection
    redirect_target = extract_redirect_target(url)
    if redirect_target:
        rt_root = root_domain_of(redirect_target)
        if rt_root not in WHITELIST:
            return {"score": 95, "result": "MALICIOUS",
                    "details": f"Redirect to external: {redirect_target}"}
        else:
            details += f"Trusted redirect: {redirect_target}\n"

    # ---------- WINDOWS FIXED SELENIUM OPTIONS ----------
    opts = Options()
    opts.add_argument("--headless")

    opts.add_argument("--no-sandbox")
    opts.add_argument("--disable-dev-shm-usage")
    opts.add_argument("--disable-gpu")
    opts.add_argument("--remote-debugging-port=9222")
    opts.add_argument("--disable-blink-features=AutomationControlled")

    # -------- WINDOWS NETWORK FIX --------
    opts.add_argument("--disable-features=NetworkService")
    opts.add_argument("--disable-features=VizDisplayCompositor")
    opts.add_argument("--allow-insecure-localhost")
    opts.add_argument("--ignore-certificate-errors")
    opts.add_argument("--disable-web-security")
    opts.add_argument("--allow-running-insecure-content")
    opts.add_argument("--proxy-server='direct://'")
    opts.add_argument("--proxy-bypass-list=*")
    # -------------------------------------

    # Create driver
    try:
        service = Service(ChromeDriverManager().install())
        driver = webdriver.Chrome(service=service, options=opts)
    except Exception as e:
        return {
            "score": 5,
            "result": "SAFE",
            "details": f"Chrome failed to start: {str(e)}"
        }
    # ---------- OPEN PAGE ----------
    try:
        driver.get(url)
        time.sleep(3)

        html = driver.page_source
        final_url = driver.current_url

        # redirect detection (root based)
        if root_domain_of(final_url) != root and not profile.get("allow_redirects", False):
            score += 10
            details += f"Redirected to {final_url}\n"

        # JS detection
        if "eval(" in html and not profile.get("ignore_js_obfuscation", False):
            score += 10
            details += "Suspicious JS\n"

        # password fields
        inputs = driver.find_elements(By.TAG_NAME, "input")
        if any((i.get_attribute("type") or "").lower() == "password" for i in inputs):
            if not profile.get("allow_login_form", False):
                score += 3
                details +=  "⚠ Fake login frame detected\n"

        # screenshot + template match
        snap_dir = "snaps"
        os.makedirs(snap_dir, exist_ok=True)

        snap = os.path.join(snap_dir, f"{int(time.time()*1000)}.png")
        take_screenshot(driver, snap)

        best = compare_with_templates(snap)
        if best["score"] > 0.55:
            score += 20
            details += f"Template match: {best['template']}\n"

    except Exception as e:
        details += f"Browser error: {str(e)}\n"

    finally:
        try:
            driver.quit()
        except:
            pass

    # SSL check
    ssl_days = ssl_expiry_days(domain)
    if ssl_days < 0:
        score += 3
        details += "No SSL\n"

    result = "SAFE" if score < 5 else "SUSPICIOUS" if score < 40 else "MALICIOUS"
    return {"score": score, "result": result, "details": details}

def create_report(url, ml_result, behavior_result):
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", size=12)
    pdf.cell(200, 10, txt="Phishing Detection Report", ln=True, align='C')
    pdf.ln(8)
    pdf.cell(200, 8, txt=f"URL: {url}", ln=True)
    pdf.ln(6)
    pdf.cell(200, 8, txt="=== ML Result ===", ln=True)
    pdf.multi_cell(0, 6, txt=str(ml_result))
    pdf.ln(4)
    pdf.cell(200, 8, txt="=== Behavior Result ===", ln=True)
    pdf.multi_cell(0, 6, txt=str(behavior_result))
    pdf.output("report.pdf")

################################################################################
# ROUTES
################################################################################
# (Login/Register/Logout routes are intentionally commented-out/removed as requested)

@app.route('/')
def home():
    return render_template("index.html")

@app.route('/predict', methods=['POST'])
def predict():
    url = request.get_json().get("url")
    feats = extract_features(url)
    df = pd.DataFrame([feats]).reindex(columns=feature_cols, fill_value=0)

    # NOTE: depending on your model class order, you might want the probability for class 'phishing' index.
    # I kept your original behavior but you may want to check which index corresponds to phishing class.
    proba = float(model.predict_proba(df)[0][0])
    phishing = bool(proba >= 0.5)

    return jsonify({
        "phishing": phishing,
        "phishing_percent": float(round(proba * 100, 2))
    })

@app.route('/behavior', methods=['POST'])
def behavior():
    url = request.get_json().get("url")
    return jsonify(analyze_behavior(url))

@app.route("/generate_report", methods=["POST"])
def generate_report():
    data = request.get_json()
    url = data.get("url")
    ml = data.get("ml_result")
    behavior = data.get("behavior_result")

    # Save to CSV (simple history)
    try:
        save_url_report(url, ml or {}, behavior or {})
    except Exception as e:
        # don't break report generation if save fails
        print("Failed to save CSV row:", e)

    # Create PDF report (same as before)
    create_report(url, ml, behavior)
    return jsonify({"status": "ok"})

@app.route('/download_report')
def download_report():
    report_path = "report.pdf"   # Change this to your report save location

    if not os.path.exists(report_path):
        return "<h3>No report found. Please run analysis first.</h3>"

    return send_file(
        report_path,
        as_attachment=True,
        download_name="Phishing_Report.pdf"
    )

# -------- History view (reads CSV and shows table) --------
@app.route('/history')
def history():
    rows = []
    try:
        with open(CSV_PATH, "r", encoding="utf-8") as f:
            reader = csv.reader(f)
            header = next(reader, None)  # skip header
            for r in reader:
                # Ensure length; pad if necessary
                if len(r) < len(CSV_HEADER):
                    r += [""] * (len(CSV_HEADER) - len(r))
                rows.append(r)
    except FileNotFoundError:
        rows = []

    return render_template("history.html", rows=rows)

# -------- Download CSV route --------
@app.route('/download_csv')
def download_csv():
    if not os.path.exists(CSV_PATH):
        return "<h3>No history found.</h3>"
    return send_file(CSV_PATH, as_attachment=True, download_name="checked_urls.csv")

################################################################################
# RUN
################################################################################

if __name__ == "__main__":
    app.run(debug=True)
