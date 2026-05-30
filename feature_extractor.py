# feature_extractor.py
import math
import re
from urllib.parse import urlparse
import tldextract
import socket
import pandas as pd


def is_ip_address(host: str) -> int:
    try:
        socket.inet_aton(host)
        return 1
    except OSError:
        return 0


def sanitize_url(url: str) -> str:
    url = (url or "").strip()
    url = re.sub(r'[<>;"`]', "", url)
    if not url.lower().startswith(("http://", "https://")):
        url = "http://" + url
    return url


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {char: value.count(char) for char in set(value)}
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )


def max_repeated_char_run(value: str) -> int:
    if not value:
        return 0
    longest = current = 1
    for previous, char in zip(value, value[1:]):
        if char == previous:
            current += 1
            longest = max(longest, current)
        else:
            current = 1
    return longest


def extract_url_features_raw(url: str) -> dict:
    url = sanitize_url(url)
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    ext = tldextract.extract(host)
    subdomain = ext.subdomain or ""
    path = parsed.path or ""
    query = parsed.query or ""
    full_domain = ".".join(part for part in [ext.domain, ext.suffix] if part)

    shortening_services = [
        "bit.ly",
        "tinyurl",
        "goo.gl",
        "t.co",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "tiny.cc",
    ]
    suspicious_tlds = {
        "zip",
        "mov",
        "top",
        "xyz",
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "icu",
        "click",
        "work",
        "support",
    }
    sensitive_terms = [
        "login",
        "signin",
        "verify",
        "account",
        "password",
        "secure",
        "bank",
        "wallet",
        "payment",
        "update",
    ]
    brand_terms = [
        "paypal",
        "microsoft",
        "office",
        "google",
        "apple",
        "amazon",
        "facebook",
        "netflix",
        "dhl",
        "bank",
    ]

    feats = {
        "length_url": len(url),
        "length_hostname": len(host),
        "length_path": len(path),
        "length_query": len(query),
        "nb_dots": url.count("."),
        "nb_hyphens": url.count("-"),
        "nb_at": url.count("@"),
        "nb_qm": url.count("?"),
        "nb_and": url.count("&"),
        "nb_eq": url.count("="),
        "nb_underscore": url.count("_"),
        "nb_slash": url.count("/"),
        "nb_percent": url.count("%"),
        "nb_colon": url.count(":"),
        "nb_semicolon": url.count(";"),
        "nb_comma": url.count(","),
        "nb_dollar": url.count("$"),
        "nb_space": url.count(" "),
        "https_token": 1 if url.lower().startswith("https://") else 0,
        "ratio_digits_url": sum(c.isdigit() for c in url) / len(url) if len(url) else 0,
        "ratio_digits_host": (
            sum(c.isdigit() for c in host) / len(host) if len(host) else 0
        ),
        "tld_length": len(ext.suffix or ""),
        "suspicious_tld": 1 if ext.suffix in suspicious_tlds else 0,
        "url_entropy": shannon_entropy(url),
        "host_entropy": shannon_entropy(host),
        "is_ip": is_ip_address(host),
        "has_punycode": 1 if "xn--" in host else 0,
        "nb_subdomains": len(subdomain.split(".")) if subdomain else 0,
        "prefix_suffix": 1 if "-" in ext.domain else 0,
        "shortening_service": 1 if any(s in url for s in shortening_services) else 0,
        "path_depth": len([part for part in path.split("/") if part]),
        "has_sensitive_term": (
            1 if any(term in url.lower() for term in sensitive_terms) else 0
        ),
        "brand_in_subdomain": (
            1
            if any(term in subdomain.lower() for term in brand_terms)
            and not any(term in full_domain for term in brand_terms)
            else 0
        ),
        "max_repeated_char_run": max_repeated_char_run(url),
    }
    return feats


def extract_url_features_df(urls, feature_names=None) -> pd.DataFrame:
    rows = [extract_url_features_raw(u) for u in urls]
    df = pd.DataFrame(rows)
    if feature_names is not None:
        for col in feature_names:
            if col not in df.columns:
                df[col] = 0
        df = df[feature_names]
    return df
