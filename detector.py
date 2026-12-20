
import re
import ipaddress
import joblib

from pathlib import Path
from difflib import SequenceMatcher
from urllib.parse import urlparse


# =====================================
# LOAD MACHINE LEARNING MODEL
# =====================================

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "dataset" / "phishing_model.pkl"

ml_model = None

if MODEL_PATH.exists():
    try:
        ml_model = joblib.load(MODEL_PATH)
        print("Machine Learning Model Loaded Successfully!")
    except Exception as error:
        print("Model loading error:", error)


# =====================================
# KNOWN BRANDS
# =====================================

BRANDS = {
    "google": ["google.com", "google.co.in"],
    "paypal": ["paypal.com"],
    "facebook": ["facebook.com"],
    "amazon": ["amazon.com", "amazon.in"],
    "microsoft": ["microsoft.com"],
    "instagram": ["instagram.com"],
    "netflix": ["netflix.com"],
    "apple": ["apple.com"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi"],
}


# =====================================
# OFFICIAL DOMAIN CHECK
# =====================================

def is_official_domain(hostname):

    hostname = hostname.lower().rstrip(".")

    for brand, domains in BRANDS.items():

        for domain in domains:

            if hostname == domain or hostname.endswith("." + domain):
                return True

    return False


# =====================================
# NORMALIZE DOMAIN NAME
# =====================================

def normalize_name(name):

    name = name.lower()
    name = name.replace("0", "o")
    name = name.replace("1", "l")
    name = name.replace("3", "e")
    name = name.replace("5", "s")
    name = name.replace("7", "t")

    return name


# =====================================
# EXTRACT URL FEATURES
# =====================================

def extract_features(url):

    url = url.strip()

    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "https://" + url

    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()

    suspicious_words = [
        "login", "verify", "account", "update",
        "secure", "banking", "password", "confirm"
    ]

    try:
        ipaddress.ip_address(hostname)
        has_ip = True
    except ValueError:
        has_ip = False

    features = {
        "url_length": len(url),
        "https": parsed.scheme.lower() == "https",
        "has_ip": has_ip,
        "has_at_symbol": "@" in url,
        "has_hyphen": "-" in hostname,
        "subdomain_count": max(0, hostname.count(".") - 1),
        "suspicious_words": sum(
            word in url.lower() for word in suspicious_words
        ),
        "hostname": hostname
    }

    return features


# =====================================
# BRAND IMPERSONATION DETECTION
# =====================================

def check_brand_impersonation(hostname):

    hostname = hostname.lower().rstrip(".")

    # Official domains should not be flagged
    if is_official_domain(hostname):
        return None

    parts = hostname.split(".")

    if len(parts) >= 2:
        domain_name = parts[-2]
    else:
        domain_name = hostname

    normalized_domain = normalize_name(domain_name)

    for brand in BRANDS:

        similarity = SequenceMatcher(
            None, normalized_domain, brand
        ).ratio()

        if similarity >= 0.65:
            return brand

    return None


# =====================================
# MAIN PHISHING DETECTION
# =====================================

def detect_phishing(url):

    original_url = url.strip()

    if not original_url:
        return {
            "url": original_url,
            "score": 100,
            "result": "Potential Phishing",
            "risk": "High Risk",
            "reasons": ["Please enter a valid website URL"]
        }

    # Add HTTPS when scheme is missing
    if not re.match(r"^https?://", original_url, re.IGNORECASE):
        url = "https://" + original_url
    else:
        url = original_url

    features = extract_features(url)

    hostname = features["hostname"]

    if not hostname:
        return {
            "url": original_url,
            "score": 100,
            "result": "Potential Phishing",
            "risk": "High Risk",
            "reasons": ["Invalid or missing website hostname"]
        }

    # =================================
    # OFFICIAL WEBSITE CHECK
    # =================================

    if is_official_domain(hostname):

        return {
            "url": original_url,
            "score": 0,
            "result": "Likely Legitimate",
            "risk": "Low Risk",
            "reasons": [
                "Domain matches a known official brand domain"
            ]
        }

    # =================================
    # RULE-BASED DETECTION
    # =================================

    score = 0
    reasons = []

    if features["has_ip"]:
        score += 30
        reasons.append("Website uses an IP address")

    if features["has_at_symbol"]:
        score += 25
        reasons.append("URL contains an @ symbol")

    if features["url_length"] > 75:
        score += 15
        reasons.append("URL is unusually long")

    if features["has_hyphen"]:
        score += 10
        reasons.append("Domain contains a hyphen")

    if features["subdomain_count"] >= 3:
        score += 15
        reasons.append("Multiple subdomains detected")

    if features["suspicious_words"] >= 2:
        score += 15
        reasons.append("Contains suspicious keywords")

    if not features["https"]:
        score += 10
        reasons.append("HTTPS is not used")

    # =================================
    # BRAND IMPERSONATION
    # =================================

    fake_brand = check_brand_impersonation(hostname)

    if fake_brand:
        score += 60
        reasons.append(
            f"Possible impersonation of {fake_brand}"
        )

    score = min(score, 100)

    # =================================
    # MACHINE LEARNING PREDICTION
    # =================================

    if ml_model is not None:

        try:
            ml_prediction = int(ml_model.predict([url])[0])

            if ml_prediction == 1:

                score = max(score, 60)

                reasons.append(
                    "Machine Learning model detected a suspicious URL"
                )

            else:

                reasons.append(
                    "Machine Learning model classified URL as legitimate"
                )

        except Exception as error:

            print("Prediction error:", error)

            reasons.append(
                "Machine Learning prediction unavailable"
            )

    # =================================
    # FINAL RESULT
    # =================================

    if score >= 70:

        result = "Potential Phishing"
        risk = "High Risk"

    elif score >= 40:

        result = "Potential Phishing"
        risk = "Medium Risk"

    else:

        result = "Likely Legitimate"
        risk = "Low Risk"

    if not reasons:
        reasons.append("No suspicious URL patterns detected")

    return {
        "url": original_url,
        "score": score,
        "result": result,
        "risk": risk,
        "reasons": reasons
    }
