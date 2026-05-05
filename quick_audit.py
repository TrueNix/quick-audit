#!/usr/bin/env python3
"""
quick-audit — One-command web vulnerability scanner.

Single-file, zero-dependency CLI that checks a URL for common security
issues and generates a beautiful HTML report.

Usage:
    python quick_audit.py https://example.com
    python quick_audit.py https://example.com -o report.html
    python quick_audit.py --help
"""

import argparse
import base64
import datetime
import html as html_mod
import http.client
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from http.client import HTTPResponse
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, urljoin, urlencode

# ─── version ───────────────────────────────────────────────────────────────
__version__ = "1.0.0"

# ─── constants ─────────────────────────────────────────────────────────────

SECURITY_HEADERS = {
    "Content-Security-Policy": {
        "severity": "HIGH",
        "description": "Content Security Policy prevents XSS and data injection attacks",
    },
    "Strict-Transport-Security": {
        "severity": "HIGH",
        "description": "HSTS enforces HTTPS connections preventing downgrade attacks",
    },
    "X-Frame-Options": {
        "severity": "MEDIUM",
        "description": "Prevents clickjacking by controlling iframe embedding",
    },
    "X-Content-Type-Options": {
        "severity": "MEDIUM",
        "description": "Prevents MIME-type sniffing attacks",
    },
    "Referrer-Policy": {
        "severity": "LOW",
        "description": "Controls how much referrer information is shared",
    },
    "Permissions-Policy": {
        "severity": "LOW",
        "description": "Controls which browser features can be used",
    },
    "X-XSS-Protection": {
        "severity": "INFO",
        "description": "Legacy XSS filter (deprecated but worth noting)",
    },
}

XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "\"><script>alert('XSS')</script>",
    "<img src=x onerror=alert(1)>",
    "javascript:alert(1)",
    "<svg onload=alert(1)>",
    "<body onload=alert(1)>",
]

OPEN_REDIRECT_PARAMS = [
    "url",
    "next",
    "redirect",
    "redir",
    "return",
    "returnTo",
    "return_url",
    "continue",
    "dest",
    "destination",
    "go",
    "location",
    "redirect_uri",
    "redirect_url",
    "forward",
    "view",
    "image_url",
    "target",
    "out",
    "page",
    "uri",
    "path",
    "rurl",
    "n",
]

# ─── utility ───────────────────────────────────────────────────────────────

def safe_urlparse(url: str) -> urllib.parse.ParseResult:
    """Parse URL ensuring scheme is present."""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return urlparse(url)


def make_request(
    url: str,
    timeout: int = 10,
    headers: Optional[Dict[str, str]] = None,
    follow_redirects: bool = True,
    allow_redirect_error: bool = True,
) -> Optional[Dict[str, Any]]:
    """Perform an HTTP request and return structured response data."""
    try:
        req_headers = {
            "User-Agent": "Mozilla/5.0 (compatible; quick-audit/1.0; +https://github.com/TrueNix/quick-audit)",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Accept-Encoding": "identity",
        }
        if headers:
            req_headers.update(headers)

        req = urllib.request.Request(url, headers=req_headers)

        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED

        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx)
        )

        try:
            response = opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as e:
            # Read error body if possible
            body = b""
            try:
                body = e.read()
            except Exception:
                pass
            return {
                "url": str(e.url) if hasattr(e, "url") else url,
                "status_code": e.code,
                "headers": dict(e.headers) if hasattr(e, "headers") else {},
                "body": body.decode("utf-8", errors="replace"),
                "is_error": True,
                "redirect_chain": [],
            }
        except urllib.error.URLError as e:
            return {
                "url": url,
                "status_code": 0,
                "headers": {},
                "body": "",
                "is_error": True,
                "error_reason": str(e.reason),
                "redirect_chain": [],
            }

        body = response.read()
        resp_headers = dict(response.headers) if hasattr(response, "headers") else {}

        redirect_chain = []
        resp_url = response.geturl() if hasattr(response, "geturl") else url
        if resp_url != url:
            redirect_chain.append({"from": url, "to": resp_url})

        return {
            "url": resp_url,
            "original_url": url,
            "status_code": response.status if hasattr(response, "status") else 200,
            "headers": resp_headers,
            "body": body.decode("utf-8", errors="replace"),
            "is_error": False,
            "redirect_chain": redirect_chain,
        }

    except Exception as e:
        return {
            "url": url,
            "status_code": 0,
            "headers": {},
            "body": "",
            "is_error": True,
            "error_reason": str(e),
            "redirect_chain": [],
        }


def make_request_with_origin(
    url: str, origin: str, timeout: int = 10
) -> Optional[Dict[str, Any]]:
    """Make a request with a custom Origin header for CORS testing."""
    return make_request(url, timeout, headers={"Origin": origin})


# ─── TLS check ─────────────────────────────────────────────────────────────

def check_tls(url: str) -> Dict[str, Any]:
    """Check TLS/SSL configuration of the target."""
    parsed = safe_urlparse(url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    result = {
        "findings": [],
        "tls_version": None,
        "cipher": None,
        "cert_info": {},
        "protocol_support": {},
        "grade": "N/A",
    }

    if parsed.scheme != "https":
        result["findings"].append({
            "severity": "HIGH",
            "title": "No TLS/HTTPS",
            "description": f"URL uses {parsed.scheme}:// — all traffic is unencrypted. Use HTTPS.",
        })
        result["grade"] = "F"
        return result

    # Test TLS connection
    for proto_name, proto_ver in [
        ("TLS 1.0", ssl.TLSVersion.TLSv1),
        ("TLS 1.1", ssl.TLSVersion.TLSv1_1),
        ("TLS 1.2", ssl.TLSVersion.TLSv1_2),
        ("TLS 1.3", ssl.TLSVersion.TLSv1_3),
    ]:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = proto_ver
            ctx.maximum_version = proto_ver
            with ctx.wrap_socket(
                __import__("socket").socket(), server_hostname=host
            ) as s:
                s.settimeout(8)
                s.connect((host, port))
                result["protocol_support"][proto_name] = True
        except Exception:
            result["protocol_support"][proto_name] = False

    # Get active TLS info
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(
            __import__("socket").socket(), server_hostname=host
        ) as s:
            s.settimeout(8)
            s.connect((host, port))
            result["tls_version"] = s.version()
            result["cipher"] = s.cipher()[0] if s.cipher() else "Unknown"

            # Certificate info
            cert = s.getpeercert()
            if cert:
                result["cert_info"] = {
                    "subject": str(dict(cert.get("subject", {}))),
                    "issuer": str(dict(cert.get("issuer", {}))),
                    "notBefore": cert.get("notBefore", "N/A"),
                    "notAfter": cert.get("notAfter", "N/A"),
                    "version": cert.get("version", "N/A"),
                    "serialNumber": cert.get("serialNumber", "N/A"),
                }
    except Exception as e:
        result["findings"].append({
            "severity": "HIGH",
            "title": "TLS Connection Failed",
            "description": f"Could not establish TLS connection: {e}",
        })

    # Evaluate grade
    if result["protocol_support"].get("TLS 1.0"):
        result["findings"].append({
            "severity": "HIGH",
            "title": "TLS 1.0 Supported",
            "description": "TLS 1.0 is deprecated and vulnerable. Disable it.",
        })
    if result["protocol_support"].get("TLS 1.1"):
        result["findings"].append({
            "severity": "MEDIUM",
            "title": "TLS 1.1 Supported",
            "description": "TLS 1.1 is deprecated. Disable it and use TLS 1.2+.",
        })
    if result.get("tls_version"):
        if result["tls_version"].startswith("TLSv1.3"):
            result["grade"] = "A+"
        elif result["tls_version"].startswith("TLSv1.2"):
            result["grade"] = "B"
        else:
            result["grade"] = "D"

    return result


# ─── CORS check ────────────────────────────────────────────────────────────

def check_cors(url: str, timeout: int = 10) -> Dict[str, Any]:
    """Check for CORS misconfigurations."""
    parsed = safe_urlparse(url)
    origin_test = f"{parsed.scheme}://evil.com"
    result = {"findings": [], "cors_enabled": False}

    resp = make_request_with_origin(url, origin_test, timeout)
    if not resp or resp.get("is_error"):
        return result

    headers = {k.lower(): v for k, v in resp["headers"].items()}

    acao = headers.get("access-control-allow-origin", "")
    acac = headers.get("access-control-allow-credentials", "")

    if acao:
        result["cors_enabled"] = True

        # Wildcard origin
        if acao == "*":
            sev = "HIGH"
            if acac.lower() == "true":
                sev = "CRITICAL"
                result["findings"].append({
                    "severity": "CRITICAL",
                    "title": "CORS: Wildcard Origin + Credentials",
                    "description": (
                        f"Access-Control-Allow-Origin: * with "
                        f"Access-Control-Allow-Credentials: true. "
                        f"Attackers can make authenticated cross-origin requests."
                    ),
                })
            else:
                result["findings"].append({
                    "severity": "HIGH",
                    "title": "CORS: Wildcard Origin (*)",
                    "description": (
                        "Access-Control-Allow-Origin is set to *. "
                        "Any website can make cross-origin requests."
                    ),
                })

        # Reflected origin
        elif acao == origin_test:
            sev = "HIGH"
            if acac.lower() == "true":
                sev = "CRITICAL"
                result["findings"].append({
                    "severity": "CRITICAL",
                    "title": "CORS: Origin Reflection + Credentials",
                    "description": (
                        f"Server reflects arbitrary origins and allows credentials. "
                        f"Tested with Origin: {origin_test}. "
                        f"An attacker-controlled site can make authenticated requests."
                    ),
                })
            else:
                result["findings"].append({
                    "severity": "HIGH",
                    "title": "CORS: Origin Reflection",
                    "description": (
                        f"Server reflects the Origin header (echoed back '{acao}'). "
                        f"This effectively allows any origin to access resources."
                    ),
                })

        # null origin
        elif acao.lower() == "null":
            result["findings"].append({
                "severity": "HIGH",
                "title": "CORS: Null Origin Allowed",
                "description": (
                    "Access-Control-Allow-Origin: null allows requests from "
                    "sandboxed iframes and data URLs."
                ),
            })

    # Check for overly permissive methods
    acam = headers.get("access-control-allow-methods", "")
    if acam:
        methods = [m.strip().upper() for m in acam.split(",")]
        dangerous = [m for m in methods if m in ("DELETE", "PUT", "PATCH")]
        if dangerous and acao in ("*", origin_test):
            result["findings"].append({
                "severity": "MEDIUM",
                "title": "CORS: Dangerous Methods Allowed",
                "description": (
                    f"CORS allows dangerous methods: {', '.join(dangerous)}. "
                    f"Combined with loose origin policy, this is risky."
                ),
            })

    return result


# ─── Security Headers ──────────────────────────────────────────────────────

def check_security_headers(url: str, timeout: int = 10) -> Dict[str, Any]:
    """Check for missing or misconfigured security headers."""
    resp = make_request(url, timeout=timeout)
    result = {"findings": [], "headers_present": {}, "headers_missing": []}

    if not resp or resp.get("is_error"):
        return result

    resp_headers = {k: v for k, v in resp["headers"].items()}
    resp_headers_lower = {k.lower(): v for k, v in resp_headers.items()}

    for header, info in SECURITY_HEADERS.items():
        val = resp_headers_lower.get(header.lower(), "")
        if val:
            result["headers_present"][header] = val

            # Check for misconfigurations
            if header == "Content-Security-Policy":
                if "unsafe-inline" in val:
                    result["findings"].append({
                        "severity": "MEDIUM",
                        "title": "CSP: unsafe-inline detected",
                        "description": (
                            "CSP contains 'unsafe-inline' which weakens XSS protection."
                        ),
                    })
                if "unsafe-eval" in val:
                    result["findings"].append({
                        "severity": "MEDIUM",
                        "title": "CSP: unsafe-eval detected",
                        "description": (
                            "CSP contains 'unsafe-eval' which allows eval() usage."
                        ),
                    })
            elif header == "Strict-Transport-Security":
                max_age_match = re.search(r"max-age=(\d+)", val, re.IGNORECASE)
                if max_age_match:
                    max_age = int(max_age_match.group(1))
                    if max_age < 31536000:
                        result["findings"].append({
                            "severity": "LOW",
                            "title": "HSTS: Short max-age",
                            "description": (
                                f"HSTS max-age is {max_age}s. Recommended: 31536000s (1 year)."
                            ),
                        })
                if "includeSubDomains" not in val:
                    result["findings"].append({
                        "severity": "LOW",
                        "title": "HSTS: Missing includeSubDomains",
                        "description": "HSTS does not include includeSubDomains directive.",
                    })
            elif header == "X-Frame-Options":
                if val.upper() not in ("DENY", "SAMEORIGIN"):
                    result["findings"].append({
                        "severity": "MEDIUM",
                        "title": "X-Frame-Options: Weak value",
                        "description": (
                            f"X-Frame-Options value '{val}' is not DENY or SAMEORIGIN."
                        ),
                    })
        else:
            result["headers_missing"].append(header)
            result["findings"].append({
                "severity": info["severity"],
                "title": f"Missing: {header}",
                "description": info["description"],
            })

    return result


# ─── Open Redirect ─────────────────────────────────────────────────────────

def check_open_redirect(url: str, timeout: int = 10) -> Dict[str, Any]:
    """Test for open redirect vulnerabilities via query parameters."""
    parsed = safe_urlparse(url)
    base_domain = parsed.netloc
    evil_url = "https://evil.com"
    result = {"findings": [], "tested_params": [], "vulnerable_params": []}

    # Test each common redirect parameter
    for param in OPEN_REDIRECT_PARAMS:
        test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{param}={evil_url}"
        resp = make_request(test_url, timeout=timeout, follow_redirects=False)
        if not resp or resp.get("is_error"):
            continue

        result["tested_params"].append(param)

        # Check Location header
        location = resp["headers"].get("Location", resp["headers"].get("location", ""))
        if location:
            loc_lower = location.lower()
            if evil_url in location or loc_lower.startswith("https://evil"):
                result["vulnerable_params"].append({
                    "param": param,
                    "redirect_to": location,
                })
                result["findings"].append({
                    "severity": "HIGH",
                    "title": f"Open Redirect via '{param}' parameter",
                    "description": (
                        f"The '{param}' parameter redirects to an external domain: {location}. "
                        f"This can be used for phishing attacks."
                    ),
                })

        # Also check if body contains a redirect
        if not location and resp.get("body"):
            # Check for meta refresh
            meta_match = re.search(
                r'<meta[^>]+http-equiv=["\']refresh["\'][^>]+content=["\']\d+;\s*url=([^"\'>]+)',
                resp["body"],
                re.IGNORECASE,
            )
            if meta_match and evil_url in meta_match.group(1):
                result["vulnerable_params"].append({
                    "param": param,
                    "redirect_to": meta_match.group(1),
                    "method": "meta-refresh",
                })
                result["findings"].append({
                    "severity": "HIGH",
                    "title": f"Open Redirect via '{param}' (meta refresh)",
                    "description": (
                        f"The '{param}' parameter triggers a meta-refresh redirect to: "
                        f"{meta_match.group(1)}"
                    ),
                })

            # Check for JS redirect
            js_match = re.search(
                r'window\.location\s*=\s*["\']([^"\']+)["\']',
                resp["body"],
            )
            if js_match and evil_url in js_match.group(1):
                result["vulnerable_params"].append({
                    "param": param,
                    "redirect_to": js_match.group(1),
                    "method": "javascript",
                })
                result["findings"].append({
                    "severity": "HIGH",
                    "title": f"Open Redirect via '{param}' (JS redirect)",
                    "description": (
                        f"The '{param}' parameter triggers a JS redirect to: "
                        f"{js_match.group(1)}"
                    ),
                })

    return result


# ─── XSS Reflected ─────────────────────────────────────────────────────────

def check_xss_reflected(url: str, timeout: int = 10) -> Dict[str, Any]:
    """Test for reflected XSS via query parameter injection."""
    parsed = safe_urlparse(url)
    result = {"findings": [], "tested_params": [], "vulnerable_params": []}

    # Identify existing params to inject into
    existing_params = urllib.parse.parse_qs(parsed.query) if parsed.query else {}

    # If no existing params, add a test param
    test_param_names = ["q", "search", "keyword", "query", "term", "test", "s", "input"]
    if not existing_params:
        existing_params = {test_param_names[0]: [""]}

    for param_name in existing_params:
        for payload in XSS_PAYLOADS:
            params = dict(existing_params)
            params[param_name] = [payload]
            query_string = urlencode(params, doseq=True)
            test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{query_string}"

            resp = make_request(test_url, timeout=timeout)
            if not resp or resp.get("is_error"):
                continue

            body = resp.get("body", "")

            # Check if payload is reflected without proper encoding
            # Look for unencoded script tags
            if payload in body:
                # Check if it's in a dangerous context
                dangerous_contexts = [
                    f"<script>{payload}</script>",
                    f"<script>alert(1)</script>",
                    f'"{payload}"',
                    f"'{payload}'",
                    f"value=\"{payload}\"",
                    f"value='{payload}'",
                ]
                for ctx in dangerous_contexts:
                    if ctx in body:
                        result["vulnerable_params"].append({
                            "param": param_name,
                            "payload": payload,
                            "context": ctx[:80],
                        })
                        result["findings"].append({
                            "severity": "HIGH",
                            "title": f"Reflected XSS via '{param_name}'",
                            "description": (
                                f"Payload was reflected in a dangerous context. "
                                f"Payload: {html_mod.escape(payload[:60])}..."
                            ),
                        })
                        break
                else:
                    # Still reflected but context unclear — lower severity
                    result["vulnerable_params"].append({
                        "param": param_name,
                        "payload": payload,
                        "context": "reflected (context unclear)",
                    })
                    result["findings"].append({
                        "severity": "MEDIUM",
                        "title": f"Possible Reflected XSS via '{param_name}'",
                        "description": (
                            f"Payload was reflected in response body. "
                            f"Payload: {html_mod.escape(payload[:60])}. "
                            f"Manual verification recommended."
                        ),
                    })
                    break  # One finding per param is enough

            # Check if HTML entities encoded (good)
            elif "<script>" not in body.lower() and "alert(" not in body.lower():
                result["tested_params"].append(param_name)

    return result


# ─── Cookie Flags ──────────────────────────────────────────────────────────

def check_cookies(url: str, timeout: int = 10) -> Dict[str, Any]:
    """Check cookie security flags."""
    result = {"findings": [], "cookies_checked": []}

    # Get cookies from initial response
    resp = make_request(url, timeout=timeout)
    if not resp or resp.get("is_error"):
        return result

    # Collect Set-Cookie headers
    raw_headers = resp["headers"]
    cookie_headers = []

    if isinstance(raw_headers, dict):
        for k, v in raw_headers.items():
            if k.lower() == "set-cookie":
                if isinstance(v, list):
                    cookie_headers.extend(v)
                else:
                    cookie_headers.append(v)
    elif hasattr(raw_headers, "items"):
        for k, v in raw_headers.items():
            if k.lower() == "set-cookie":
                if isinstance(v, list):
                    cookie_headers.extend(v)
                else:
                    cookie_headers.append(v)

    for cookie_str in cookie_headers:
        cookie_name = cookie_str.split(";")[0].split("=")[0] if "=" in cookie_str else "unknown"
        cookie_lower = cookie_str.lower()

        findings = {
            "name": cookie_name,
            "flags": {},
            "issues": [],
        }

        if "secure" not in cookie_lower:
            findings["flags"]["secure"] = False
            findings["issues"].append("Missing Secure flag")
        else:
            findings["flags"]["secure"] = True

        if "httponly" not in cookie_lower:
            findings["flags"]["httponly"] = False
            findings["issues"].append("Missing HttpOnly flag")
        else:
            findings["flags"]["httponly"] = True

        if "samesite" not in cookie_lower:
            findings["flags"]["samesite"] = False
            findings["issues"].append("Missing SameSite flag")
        else:
            findings["flags"]["samesite"] = True

        result["cookies_checked"].append(findings)

        if findings["issues"]:
            for issue in findings["issues"]:
                result["findings"].append({
                    "severity": "MEDIUM" if "Secure" in issue or "HttpOnly" in issue else "LOW",
                    "title": f"Cookie '{cookie_name}': {issue}",
                    "description": f"Cookie '{cookie_name}' is missing the {issue.split()[-1]} flag.",
                })

    if not cookie_headers:
        result["findings"].append({
            "severity": "INFO",
            "title": "No Set-Cookie headers found",
            "description": "No cookies were set in the initial response.",
        })

    return result


# ─── Directory Listing ─────────────────────────────────────────────────────

def check_directory_listing(url: str, timeout: int = 10) -> Dict[str, Any]:
    """Check if directory listing is enabled."""
    parsed = safe_urlparse(url)
    path = parsed.path or "/"

    # If path doesn't end with /, try parent
    test_paths = []
    if path.endswith("/"):
        test_paths.append(path)
    else:
        # Try the path as-is and its parent
        test_paths.append(path)
        parent = path.rsplit("/", 1)[0] + "/" if "/" in path else "/"
        if parent != path:
            test_paths.append(parent)

    # Also try common directories
    common_dirs = ["/admin/", "/backup/", "/uploads/", "/images/", "/static/", "/css/", "/js/"]
    test_paths.extend(common_dirs)

    result = {"findings": [], "directories_checked": [], "listed_directories": []}

    dir_listing_indicators = [
        re.compile(r"Index\s+of\s+", re.IGNORECASE),
        re.compile(r"<title>\s*Index\s+of", re.IGNORECASE),
        re.compile(r"Directory\s+listing\s+for", re.IGNORECASE),
        re.compile(r"Last\s+modified\s*<\/a>", re.IGNORECASE),
        re.compile(r"Parent\s+Directory", re.IGNORECASE),
        re.compile(r"\[DIR\]", re.IGNORECASE),
        re.compile(r"<a\s+href=\"?\.\./?", re.IGNORECASE),
    ]

    checked = set()
    for test_path in test_paths:
        if test_path in checked:
            continue
        checked.add(test_path)

        test_url = f"{parsed.scheme}://{parsed.netloc}{test_path}"
        resp = make_request(test_url, timeout=timeout)
        if not resp or resp.get("is_error"):
            continue

        result["directories_checked"].append(test_path)
        body = resp.get("body", "")

        for indicator in dir_listing_indicators:
            if indicator.search(body):
                result["listed_directories"].append(test_path)
                result["findings"].append({
                    "severity": "MEDIUM",
                    "title": f"Directory Listing Enabled: {test_path}",
                    "description": (
                        f"Directory listing is enabled at {test_path}. "
                        f"This exposes file structure and may leak sensitive files."
                    ),
                })
                break

    return result


# ─── Tech Fingerprint ──────────────────────────────────────────────────────

def check_tech_fingerprint(url: str, timeout: int = 10) -> Dict[str, Any]:
    """Fingerprint technologies used by the target."""
    resp = make_request(url, timeout=timeout)
    result = {"findings": [], "technologies": []}

    if not resp or resp.get("is_error"):
        return result

    headers = {k: v for k, v in resp["headers"].items()}
    body = resp.get("body", "")

    tech_signatures = [
        # Headers
        {"source": "header", "header": "Server", "pattern": r"(.+)", "name": "Server: {match}"},
        {"source": "header", "header": "X-Powered-By", "pattern": r"(.+)", "name": "X-Powered-By: {match}"},
        {"source": "header", "header": "X-AspNet-Version", "pattern": r"(.+)", "name": "ASP.NET: {match}"},
        {"source": "header", "header": "X-AspNetMvc-Version", "pattern": r"(.+)", "name": "ASP.NET MVC: {match}"},
        {"source": "header", "header": "X-Django", "pattern": r"(.+)", "name": "Django: {match}"},
        {"source": "header", "header": "X-Generator", "pattern": r"(.+)", "name": "CMS/Generator: {match}"},
        {"source": "header", "header": "X-Runtime", "pattern": r"(.+)", "name": "Rails/Rack: {match}"},
        {"source": "header", "header": "X-LiteSpeed-Cache", "pattern": r"(.+)", "name": "LiteSpeed Cache"},
        {"source": "header", "header": "CF-RAY", "pattern": r"(.+)", "name": "Cloudflare CDN"},
        {"source": "header", "header": "X-Amz-Cf-Id", "pattern": r"(.+)", "name": "AWS CloudFront"},
        {"source": "header", "header": "X-Varnish", "pattern": r"(.+)", "name": "Varnish Cache"},
        {"source": "header", "header": "X-Drupal-Cache", "pattern": r"(.+)", "name": "Drupal"},
        {"source": "header", "header": "X-Wordpress", "pattern": r"(.+)", "name": "WordPress"},
        {"source": "header", "header": "WPO-Cache-Status", "pattern": r"(.+)", "name": "WP Optimize"},
        {"source": "header", "header": "X-Magento-Tags", "pattern": r"(.+)", "name": "Magento"},

        # Body patterns
        {"source": "body", "pattern": r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\'>]+)', "name": "Meta Generator: {match}"},
        {"source": "body", "pattern": r'<link[^>]+stylesheet[^>]+wp-content', "name": "WordPress (wp-content)"},
        {"source": "body", "pattern": r'/wp-includes/', "name": "WordPress (wp-includes)"},
        {"source": "body", "pattern": r'<[^>]+class="[^"]*django', "name": "Django templates"},
        {"source": "body", "pattern": r'laravel_session', "name": "Laravel PHP"},
        {"source": "body", "pattern": r'/rails/', "name": "Ruby on Rails"},
        {"source": "body", "pattern": r'__NEXT_DATA__', "name": "Next.js"},
        {"source": "body", "pattern": r'<!--\s*React', "name": "React"},
        {"source": "body", "pattern": r'angular\.module', "name": "AngularJS"},
        {"source": "body", "pattern": r'vue\.js|vue\.min\.js', "name": "Vue.js"},
        {"source": "body", "pattern": r'jquery', "name": "jQuery"},
        {"source": "body", "pattern": r'bootstrap', "name": "Bootstrap"},
        {"source": "body", "pattern": r'tailwind', "name": "Tailwind CSS"},
        {"source": "body", "pattern": r'__reactFiber', "name": "React Fiber"},
        {"source": "body", "pattern": r'ng-app', "name": "Angular (ng-app)"},
        {"source": "body", "pattern": r'data-sveltekit', "name": "SvelteKit"},
        {"source": "body", "pattern": r'_astro', "name": "Astro"},
    ]

    for sig in tech_signatures:
        if sig["source"] == "header":
            header_name = sig["header"]
            header_lower = header_name.lower()
            for k, v in headers.items():
                if k.lower() == header_lower:
                    match_str = v
                    tech_name = sig["name"].format(match=v)
                    result["technologies"].append(tech_name)

        elif sig["source"] == "body":
            match = re.search(sig["pattern"], body, re.IGNORECASE)
            if match:
                match_str = match.group(1) if match.lastindex else match.group(0)
                tech_name = sig["name"].format(match=match_str)
                if tech_name not in result["technologies"]:
                    result["technologies"].append(tech_name)

    # Info finding about Server header
    for k, v in headers.items():
        if k.lower() == "server":
            result["findings"].append({
                "severity": "INFO",
                "title": f"Server Header Exposed: {v}",
                "description": (
                    f"Server header reveals '{v}'. Consider removing or obfuscating it."
                ),
            })
        if k.lower() == "x-powered-by":
            result["findings"].append({
                "severity": "INFO",
                "title": f"X-Powered-By Exposed: {v}",
                "description": (
                    f"X-Powered-By header reveals technology: '{v}'. "
                    f"Remove to reduce information disclosure."
                ),
            })

    return result


# ─── Report Generator ──────────────────────────────────────────────────────

def generate_html_report(scan_data: Dict[str, Any]) -> str:
    """Generate a beautiful HTML report from scan results."""

    sev_colors = {
        "CRITICAL": "#dc2626",
        "HIGH": "#ef4444",
        "MEDIUM": "#f59e0b",
        "LOW": "#3b82f6",
        "INFO": "#6b7280",
    }

    sev_icons = {
        "CRITICAL": "🔴",
        "HIGH": "🟠",
        "MEDIUM": "🟡",
        "LOW": "🔵",
        "INFO": "⚪",
    }

    # Count findings by severity
    all_findings = scan_data.get("all_findings", [])
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in all_findings:
        sev = f.get("severity", "INFO")
        if sev in sev_counts:
            sev_counts[sev] += 1

    total_issues = sev_counts["CRITICAL"] + sev_counts["HIGH"] + sev_counts["MEDIUM"] + sev_counts["LOW"]

    # Calculate overall score (0-100, lower = worse)
    score = 100
    score -= sev_counts["CRITICAL"] * 25
    score -= sev_counts["HIGH"] * 15
    score -= sev_counts["MEDIUM"] * 8
    score -= sev_counts["LOW"] * 3
    score = max(0, score)

    if score >= 90:
        score_color = "#10b981"
        score_label = "Excellent"
    elif score >= 70:
        score_color = "#3b82f6"
        score_label = "Good"
    elif score >= 50:
        score_color = "#f59e0b"
        score_label = "Fair"
    elif score >= 30:
        score_color = "#ef4444"
        score_label = "Poor"
    else:
        score_color = "#dc2626"
        score_label = "Critical"

    # Build findings HTML
    findings_html = ""
    if all_findings:
        # Sort by severity
        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        sorted_findings = sorted(all_findings, key=lambda x: sev_order.get(x.get("severity", "INFO"), 5))

        for i, f in enumerate(sorted_findings):
            sev = f.get("severity", "INFO")
            color = sev_colors.get(sev, "#6b7280")
            icon = sev_icons.get(sev, "⚪")

            findings_html += f"""
            <div class="finding-card" style="border-left: 4px solid {color};">
                <div class="finding-header">
                    <span class="severity-badge" style="background: {color};">{sev}</span>
                    <h3 class="finding-title">{html_mod.escape(f.get('title', 'Unknown'))}</h3>
                </div>
                <p class="finding-desc">{html_mod.escape(f.get('description', ''))}</p>
            </div>"""
    else:
        findings_html = '<p class="no-findings">✅ No security issues detected! (Limited by scan scope)</p>'

    # Build module sections
    module_html = ""
    modules = scan_data.get("modules", {})

    for mod_name, mod_data in modules.items():
        mod_title = mod_name.replace("_", " ").title()
        findings = mod_data.get("findings", [])
        finding_count = len(findings)

        module_html += f"""
        <details class="module-detail">
            <summary>
                <span class="module-icon">{'🔍' if finding_count > 0 else '✅'}</span>
                <span class="module-title">{html_mod.escape(mod_title)}</span>
                <span class="module-count">{finding_count} finding{'s' if finding_count != 1 else ''}</span>
            </summary>
            <div class="module-body">"""

        if findings:
            for f in findings:
                sev = f.get("severity", "INFO")
                color = sev_colors.get(sev, "#6b7280")
                module_html += f"""
                <div style="padding: 10px 14px; margin: 6px 0; background: #1e1e2e; border-radius: 8px; border-left: 3px solid {color};">
                    <strong style="color: {color};">{html_mod.escape(f.get('title', ''))}</strong><br>
                    <span style="color: #a0a0b8; font-size: 13px;">{html_mod.escape(f.get('description', ''))}</span>
                </div>"""
        else:
            module_html += '<p style="color: #6b7280; padding: 10px;">No issues found in this module.</p>'

        module_html += "</div></details>"

    # TLS details
    tls_data = modules.get("tls_check", {})
    tls_html = ""
    if tls_data:
        cert_info = tls_data.get("cert_info", {})
        tls_html = f"""
        <div class="tls-info">
            <table>
                <tr><th>TLS Version</th><td>{html_mod.escape(str(tls_data.get('tls_version', 'N/A')))}</td></tr>
                <tr><th>Cipher Suite</th><td>{html_mod.escape(str(tls_data.get('cipher', 'N/A')))}</td></tr>
                <tr><th>TLS Grade</th><td><span style="color: {score_color}; font-weight: bold;">{html_mod.escape(str(tls_data.get('grade', 'N/A')))}</span></td></tr>
            </table>
        </div>"""

    # Cookie details
    cookie_data = modules.get("cookie_check", {})
    cookies_html = ""
    if cookie_data.get("cookies_checked"):
        cookies_html = '<div class="cookie-table"><table><tr><th>Cookie</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th></tr>'
        for c in cookie_data["cookies_checked"]:
            secure = '✅' if c["flags"].get("secure") else '❌'
            httponly = '✅' if c["flags"].get("httponly") else '❌'
            samesite = '✅' if c["flags"].get("samesite") else '❌'
            cookies_html += f"<tr><td>{html_mod.escape(c['name'])}</td><td>{secure}</td><td>{httponly}</td><td>{samesite}</td></tr>"
        cookies_html += "</table></div>"

    # Security header details
    header_data = modules.get("security_headers", {})
    headers_html = ""
    if header_data:
        headers_html = '<div class="header-table"><table><tr><th>Header</th><th>Status</th><th>Value</th></tr>'
        for h_name, info in SECURITY_HEADERS.items():
            present = h_name in header_data.get("headers_present", {})
            status = "✅ Present" if present else "❌ Missing"
            value = header_data.get("headers_present", {}).get(h_name, "—")
            headers_html += f"<tr><td>{html_mod.escape(h_name)}</td><td>{status}</td><td style='font-size: 11px; max-width: 300px; word-break: break-all;'>{html_mod.escape(value)}</td></tr>"
        headers_html += "</table></div>"

    # Tech fingerprint
    tech_data = modules.get("tech_fingerprint", {})
    tech_html = ""
    if tech_data.get("technologies"):
        tech_items = " ".join(f'<span class="tech-tag">{html_mod.escape(t)}</span>' for t in tech_data["technologies"])
        tech_html = f'<div class="tech-tags">{tech_items}</div>'

    # Directory listing
    dir_data = modules.get("directory_listing", {})
    dir_html = ""
    if dir_data.get("directories_checked"):
        dir_html = f'<p style="color: #a0a0b8;">Checked {len(dir_data["directories_checked"])} paths, {len(dir_data.get("listed_directories", []))} had directory listing enabled.</p>'

    # Open redirect
    redir_data = modules.get("open_redirect", {})
    redir_html = ""
    if redir_data.get("tested_params"):
        redir_html = f'<p style="color: #a0a0b8;">Tested {len(redir_data["tested_params"])} parameters, {len(redir_data.get("vulnerable_params", []))} were vulnerable.</p>'

    # XSS
    xss_data = modules.get("xss_reflected", {})
    xss_html = ""
    if xss_data.get("tested_params"):
        xss_html = f'<p style="color: #a0a0b8;">Tested {len(xss_data.get("tested_params", []))} parameters with {len(XSS_PAYLOADS)} payloads, {len(xss_data.get("vulnerable_params", []))} showed reflection.</p>'

    timestamp = scan_data.get("timestamp", datetime.datetime.now().isoformat())

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>quick-audit Report — {html_mod.escape(scan_data.get('url', ''))}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, sans-serif;
            background: #0f0f1a;
            color: #e0e0e8;
            line-height: 1.6;
            padding: 20px;
        }}
        .container {{ max-width: 960px; margin: 0 auto; }}
        .header {{
            text-align: center;
            padding: 40px 20px;
            border-bottom: 1px solid #2a2a3e;
            margin-bottom: 30px;
        }}
        .header h1 {{
            font-size: 2.2em;
            background: linear-gradient(135deg, #667eea, #764ba2);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
            margin-bottom: 8px;
        }}
        .header .subtitle {{ color: #8888a8; font-size: 1.1em; }}
        .header .url {{
            display: inline-block;
            background: #1a1a2e;
            padding: 8px 20px;
            border-radius: 20px;
            margin-top: 12px;
            font-family: 'Courier New', monospace;
            color: #a0a0ff;
            font-size: 0.95em;
        }}
        .score-section {{
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 40px;
            padding: 30px;
            background: #141425;
            border-radius: 16px;
            margin-bottom: 30px;
            flex-wrap: wrap;
        }}
        .score-circle {{
            width: 120px;
            height: 120px;
            border-radius: 50%;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            border: 4px solid {score_color};
            background: rgba(0,0,0,0.3);
        }}
        .score-number {{ font-size: 2.5em; font-weight: bold; color: {score_color}; }}
        .score-label {{ font-size: 0.85em; color: #8888a8; text-transform: uppercase; letter-spacing: 1px; }}
        .severity-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
            gap: 12px;
        }}
        .sev-card {{
            background: #1a1a2e;
            padding: 14px;
            border-radius: 10px;
            text-align: center;
        }}
        .sev-count {{ font-size: 1.8em; font-weight: bold; }}
        .sev-name {{ font-size: 0.8em; color: #8888a8; text-transform: uppercase; }}
        .section {{
            background: #141425;
            border-radius: 16px;
            padding: 24px;
            margin-bottom: 24px;
        }}
        .section-title {{
            font-size: 1.3em;
            margin-bottom: 16px;
            color: #d0d0e0;
            border-bottom: 1px solid #2a2a3e;
            padding-bottom: 8px;
        }}
        details.module-detail {{
            background: #1a1a2e;
            border-radius: 10px;
            margin: 8px 0;
            overflow: hidden;
        }}
        details.module-detail summary {{
            padding: 14px 18px;
            cursor: pointer;
            display: flex;
            align-items: center;
            gap: 12px;
            list-style: none;
        }}
        details.module-detail summary::-webkit-details-marker {{ display: none; }}
        .module-icon {{ font-size: 1.2em; }}
        .module-title {{ font-weight: 600; flex: 1; }}
        .module-count {{
            background: #2a2a3e;
            padding: 2px 10px;
            border-radius: 12px;
            font-size: 0.8em;
            color: #8888a8;
        }}
        .module-body {{ padding: 0 14px 14px 14px; }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 10px 0;
        }}
        th {{
            text-align: left;
            padding: 8px 12px;
            background: #1e1e2e;
            color: #a0a0b8;
            font-size: 0.85em;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}
        td {{
            padding: 8px 12px;
            border-bottom: 1px solid #2a2a3e;
            font-size: 0.95em;
        }}
        .tech-tags {{ display: flex; flex-wrap: wrap; gap: 8px; }}
        .tech-tag {{
            background: #2a2a3e;
            padding: 4px 12px;
            border-radius: 14px;
            font-size: 0.85em;
            color: #a0a0ff;
        }}
        .finding-card {{
            background: #1a1a2e;
            border-radius: 10px;
            padding: 16px;
            margin: 8px 0;
        }}
        .finding-header {{
            display: flex;
            align-items: center;
            gap: 10px;
            margin-bottom: 8px;
        }}
        .severity-badge {{
            padding: 2px 10px;
            border-radius: 12px;
            font-size: 0.75em;
            font-weight: bold;
            color: white;
            text-transform: uppercase;
        }}
        .finding-title {{ color: #e0e0e8; font-size: 1em; }}
        .finding-desc {{ color: #a0a0b8; font-size: 0.9em; margin: 0; }}
        .no-findings {{
            text-align: center;
            padding: 20px;
            color: #10b981;
            font-size: 1.1em;
        }}
        .footer {{
            text-align: center;
            padding: 30px;
            color: #555;
            font-size: 0.85em;
            border-top: 1px solid #2a2a3e;
        }}
        .footer a {{ color: #667eea; text-decoration: none; }}
        .footer a:hover {{ text-decoration: underline; }}
        .timestamp {{ color: #666; font-size: 0.85em; margin-top: 8px; }}
    </style>
</head>
<body>
<div class="container">
    <div class="header">
        <h1>🔒 quick-audit</h1>
        <div class="subtitle">Web Vulnerability Scanner Report</div>
        <div class="url">{html_mod.escape(scan_data.get('url', ''))}</div>
        <div class="timestamp">Scan performed: {html_mod.escape(timestamp)}</div>
    </div>

    <div class="score-section">
        <div class="score-circle">
            <div class="score-number">{score}</div>
            <div class="score-label">{score_label}</div>
        </div>
        <div class="severity-grid">
            <div class="sev-card"><div class="sev-count" style="color: {sev_colors['CRITICAL']};">{sev_counts['CRITICAL']}</div><div class="sev-name">Critical</div></div>
            <div class="sev-card"><div class="sev-count" style="color: {sev_colors['HIGH']};">{sev_counts['HIGH']}</div><div class="sev-name">High</div></div>
            <div class="sev-card"><div class="sev-count" style="color: {sev_colors['MEDIUM']};">{sev_counts['MEDIUM']}</div><div class="sev-name">Medium</div></div>
            <div class="sev-card"><div class="sev-count" style="color: {sev_colors['LOW']};">{sev_counts['LOW']}</div><div class="sev-name">Low</div></div>
            <div class="sev-card"><div class="sev-count" style="color: {sev_colors['INFO']};">{sev_counts['INFO']}</div><div class="sev-name">Info</div></div>
        </div>
    </div>

    <div class="section">
        <div class="section-title">📋 All Findings ({len(all_findings)} total)</div>
        {findings_html}
    </div>

    <div class="section">
        <div class="section-title">🛡️ Security Headers</div>
        {headers_html}
    </div>

    <div class="section">
        <div class="section-title">🔐 TLS / SSL Details</div>
        {tls_html}
    </div>

    <div class="section">
        <div class="section-title">🍪 Cookie Security Flags</div>
        {cookies_html}
    </div>

    <div class="section">
        <div class="section-title">🔍 Detailed Module Results</div>
        {module_html}
    </div>

    <div class="section">
        <div class="section-title">🏗️ Technology Fingerprint</div>
        {tech_html}
        {dir_html}
        {redir_html}
        {xss_html}
    </div>

    <div class="footer">
        <p>Generated by <a href="https://github.com/TrueNix/quick-audit">quick-audit v{__version__}</a></p>
        <p>Single-file, zero-dependency web vulnerability scanner</p>
    </div>
</div>
</body>
</html>"""

    return html


# ─── Main scanner ──────────────────────────────────────────────────────────

def run_scan(target_url: str, output: str = None, timeout: int = 10, verbose: bool = False) -> Dict[str, Any]:
    """Run all security checks and return scan data."""

    parsed = safe_urlparse(target_url)
    url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

    scan_data = {
        "url": target_url,
        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "version": __version__,
        "modules": {},
        "all_findings": [],
    }

    modules = [
        ("TLS/SSL Check", check_tls),
        ("CORS Misconfiguration", check_cors),
        ("Security Headers", check_security_headers),
        ("Cookie Flags", check_cookies),
        ("Open Redirect", check_open_redirect),
        ("Reflected XSS", check_xss_reflected),
        ("Directory Listing", check_directory_listing),
        ("Tech Fingerprint", check_tech_fingerprint),
    ]

    for mod_name, mod_func in modules:
        if verbose:
            print(f"  [{mod_name}] Running...", file=sys.stderr)
        try:
            result = mod_func(url, timeout=timeout)
            scan_data["modules"][mod_func.__name__] = result
            scan_data["all_findings"].extend(result.get("findings", []))
        except Exception as e:
            scan_data["modules"][mod_func.__name__] = {
                "findings": [{
                    "severity": "INFO",
                    "title": f"Error in {mod_name}",
                    "description": str(e),
                }],
            }
            if verbose:
                print(f"  [{mod_name}] Error: {e}", file=sys.stderr)

    return scan_data


def main():
    parser = argparse.ArgumentParser(
        prog="quick-audit",
        description="One-command web vulnerability scanner — zero dependencies",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python quick_audit.py https://example.com
  python quick_audit.py https://example.com -o report.html
  python quick_audit.py https://example.com --timeout 15 --verbose
  python quick_audit.py example.com              # auto-adds https://
        """,
    )
    parser.add_argument("url", help="Target URL to scan (scheme optional)")
    parser.add_argument("-o", "--output", help="Output HTML report file (default: quick-audit-report.html)")
    parser.add_argument("--timeout", type=int, default=10, help="Request timeout in seconds (default: 10)")
    parser.add_argument("--verbose", "-v", action="store_true", help="Show progress messages")
    parser.add_argument("--version", action="version", version=f"quick-audit v{__version__}")

    args = parser.parse_args()

    target = args.url
    output_file = args.output or "quick-audit-report.html"

    print(f"""
 ╔══════════════════════════════════════════════════════════╗
 ║  🔒 quick-audit v{__version__}                               ║
 ║  One-Command Web Vulnerability Scanner                   ║
 ╚══════════════════════════════════════════════════════════╝
""")

    parsed = safe_urlparse(target)
    print(f"  Target: {target}")
    print(f"  Output: {output_file}")
    print(f"  Timeout: {args.timeout}s")
    print()

    if args.verbose:
        print("Starting scan...\n", file=sys.stderr)

    scan_data = run_scan(target, output_file, args.timeout, args.verbose)

    # Print summary to console
    all_findings = scan_data["all_findings"]
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in all_findings:
        sev = f.get("severity", "INFO")
        if sev in sev_counts:
            sev_counts[sev] += 1

    print(f"\n ── Scan Summary ──────────────────────────────────────────")
    print(f"  🔴 Critical: {sev_counts['CRITICAL']}")
    print(f"  🟠 High:     {sev_counts['HIGH']}")
    print(f"  🟡 Medium:   {sev_counts['MEDIUM']}")
    print(f"  🔵 Low:      {sev_counts['LOW']}")
    print(f"  ⚪ Info:     {sev_counts['INFO']}")
    print(f"  📊 Total:    {len(all_findings)}")
    print(f" ───────────────────────────────────────────────────────────")

    # Generate HTML report
    report_html = generate_html_report(scan_data)

    try:
        with open(output_file, "w", encoding="utf-8") as f:
            f.write(report_html)
        print(f"\n  ✅ Report saved to: {output_file}")
    except IOError as e:
        print(f"\n  ❌ Failed to write report: {e}", file=sys.stderr)
        sys.exit(1)

    print(f"  🌐 Open in browser: file://{os.path.abspath(output_file)}\n")

    return scan_data


if __name__ == "__main__":
    main()
