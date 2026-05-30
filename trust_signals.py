from urllib.parse import urlparse

import tldextract

ALLOWLISTED_DOMAINS = {
    "google.com",
    "microsoft.com",
    "github.com",
    "apple.com",
    "amazon.com",
    "paypal.com",
    "netflix.com",
}

BRAND_DOMAINS = {
    "google": "google.com",
    "microsoft": "microsoft.com",
    "office": "microsoft.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "paypal": "paypal.com",
    "facebook": "facebook.com",
    "netflix": "netflix.com",
    "dhl": "dhl.com",
}


def registered_domain_from_host(host: str) -> str:
    ext = tldextract.extract(host or "")
    return ".".join(part for part in [ext.domain, ext.suffix] if part)


def is_allowlisted_url(url: str) -> bool:
    host = urlparse(url).hostname or ""
    registered = registered_domain_from_host(host)
    return registered in ALLOWLISTED_DOMAINS


def normalize_lookalike(value: str) -> str:
    return (
        value.lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("!", "l")
        .replace("3", "e")
        .replace("5", "s")
        .replace("@", "a")
    )


def edit_distance_one_or_less(left: str, right: str) -> bool:
    if abs(len(left) - len(right)) > 1:
        return False
    if left == right:
        return True
    if len(left) == len(right):
        return sum(a != b for a, b in zip(left, right)) <= 1
    if len(left) > len(right):
        left, right = right, left
    index_left = index_right = edits = 0
    while index_left < len(left) and index_right < len(right):
        if left[index_left] == right[index_right]:
            index_left += 1
            index_right += 1
        else:
            edits += 1
            index_right += 1
            if edits > 1:
                return False
    return True


def find_brand_impersonation(url: str):
    host = urlparse(url).hostname or ""
    ext = tldextract.extract(host)
    registered = registered_domain_from_host(host)
    normalized_domain = normalize_lookalike(ext.domain)
    host_tokens = [
        token
        for token in normalize_lookalike(host).replace(".", "-").split("-")
        if token
    ]
    signals = []
    for brand, legitimate_domain in BRAND_DOMAINS.items():
        legitimate_name = legitimate_domain.split(".")[0]
        if registered == legitimate_domain:
            continue
        if brand in host.lower():
            signals.append(f"References {brand} outside {legitimate_domain}")
        elif edit_distance_one_or_less(normalized_domain, legitimate_name):
            signals.append(f"Possible lookalike of {legitimate_domain}")
        elif any(
            edit_distance_one_or_less(token, legitimate_name) for token in host_tokens
        ):
            signals.append(f"Possible lookalike of {legitimate_domain}")
    return sorted(set(signals))
