#!/usr/bin/env python3
from __future__ import annotations
"""
reporter.py — VAPT Report Generator
Produces a Burp Suite-style HTML report + Markdown summary from scan findings.

Usage:
    python3 reporter.py <findings_dir>
    python3 reporter.py <findings_dir> --client "Acme Corp" --consultant "J. Smith" --title "Web App VAPT"
    python3 reporter.py --manual --type xss --url https://example.com/search?q=test
"""

import argparse
import ipaddress
import json
import os
import re
import shutil
import sys
from datetime import datetime
from html import escape as _html_escape

# v10.6.0 — verification-based severity gating + weighted risk scoring / framework
# mapping (finding_schema.py, report_synthesis.py; adapted from xalgorix MIT). Both
# are pure-stdlib and optional — the report renders unchanged if they're absent.
try:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from finding_schema import VerificationMethod, adjust_severity, should_report
    import report_synthesis
    _SCHEMA_OK = True
except Exception:
    _SCHEMA_OK = False

BASE_DIR    = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR = os.path.join(BASE_DIR, "reports")

# ── Vulnerability templates ────────────────────────────────────────────────────
# MITRE ATT&CK technique IDs per vuln class (Decepticon kill-chain tagging)
ATTACK_IDS = {
    "sqli":         "T1190",   # Exploit Public-Facing Application
    "xss":          "T1059.007",  # Command & Scripting: JavaScript
    "ssti":         "T1059",   # Command & Scripting Interpreter
    "upload":       "T1105",   # Ingress Tool Transfer → RCE
    "rce":          "T1190",   # Exploit Public-Facing Application
    "lfi":          "T1083",   # File & Directory Discovery
    "idor":         "T1078",   # Valid Accounts (privilege abuse)
    "ssrf":         "T1090",   # Proxy / Internal pivot
    "cors":         "T1557",   # Adversary-in-the-Middle
    "takeover":     "T1584",   # Compromise Infrastructure
    "exposure":     "T1552",   # Unsecured Credentials
    "cves":         "T1190",   # Exploit Public-Facing Application
    "misconfig":    "T1562",   # Impair Defenses
    "xss_dom":      "T1059.007",
    "csrf":         "T1185",   # Browser Session Hijacking
    "auth_bypass":  "T1078",   # Valid Accounts
    "open_redirect":"T1598",   # Phishing for Information
    "upload_type_bypass": "T1105",  # Ingress Tool Transfer → File type evasion
}

VULN_TEMPLATES = {
    # v7.4.4 — classes surfaced by scanner.sh that previously rendered
    # without a dedicated template. Severity / CVSS / CWE pinned to
    # conservative defaults; reporters are free to override per-finding.
    "deserialization": {
        "title": "Insecure Deserialization on {host}",
        "severity": "high", "cvss": "8.8", "cwe": "CWE-502",
        "impact": (
            "Untrusted data is deserialized into native objects, enabling "
            "remote code execution via gadget chains (ysoserial, marshalsec) "
            "or object-injection attacks that bypass authentication and "
            "authorization controls."
        ),
        "remediation": (
            "Avoid deserializing untrusted input. If unavoidable, sign payloads "
            "with a server-side HMAC, constrain the deserializer to an allowlist "
            "of types, and upgrade deserialization libraries to versions that "
            "enforce safe defaults."
        ),
        "references": [
            ("OWASP Deserialization Cheat Sheet",
             "https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html"),
            ("CWE-502", "https://cwe.mitre.org/data/definitions/502.html"),
        ],
    },
    "supply_chain": {
        "title": "Supply-Chain / Third-Party Component Exposure on {host}",
        "severity": "high", "cvss": "7.5", "cwe": "CWE-1357",
        "impact": (
            "Outdated or vulnerable third-party components (JS libraries, "
            "CDN-hosted scripts, exposed package manifests) let attackers "
            "chain known CVEs in the dependency set or substitute the fetched "
            "artefact through a compromised registry."
        ),
        "remediation": (
            "Pin dependency versions and checksum-verify them. Subscribe to "
            "CVE feeds for every package in the tree. Serve vendored JS from "
            "same-origin rather than third-party CDNs."
        ),
        "references": [
            ("OWASP A06:2021 Vulnerable and Outdated Components",
             "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/"),
        ],
    },
    "jwt": {
        "title": "JWT Handling Flaw on {host}",
        "severity": "high", "cvss": "8.1", "cwe": "CWE-347",
        "impact": (
            "Weak signature handling (alg=none, algorithm confusion, weak HMAC "
            "secret, missing expiry validation) lets an attacker forge JWTs and "
            "impersonate arbitrary users or escalate privileges."
        ),
        "remediation": (
            "Pin the expected algorithm server-side. Use asymmetric signatures "
            "(RS256/EdDSA). Enforce aud/iss/exp claim validation. Rotate secrets."
        ),
        "references": [
            ("OWASP JWT Cheat Sheet",
             "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html"),
        ],
    },
    "graphql": {
        "title": "GraphQL Exposure on {host}",
        "severity": "medium", "cvss": "6.5", "cwe": "CWE-915",
        "impact": (
            "Introspection enabled in production exposes the full schema. "
            "Unbounded queries or unbatched aliases enable DoS. Missing "
            "field-level authorization exposes internal objects via the "
            "resolver graph."
        ),
        "remediation": (
            "Disable introspection in production. Add query-depth and "
            "complexity limits. Enforce field-level authZ, not just "
            "object-level. Rate-limit mutations."
        ),
        "references": [
            ("OWASP GraphQL Cheat Sheet",
             "https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html"),
        ],
    },
    "smuggling": {
        "title": "HTTP Request Smuggling on {host}",
        "severity": "high", "cvss": "9.0", "cwe": "CWE-444",
        "impact": (
            "Disagreement between front-end and back-end on request framing "
            "(Content-Length vs Transfer-Encoding) allows an attacker to "
            "smuggle a second request that bypasses WAF rules, poisons the "
            "cache, or hijacks another user's session."
        ),
        "remediation": (
            "Normalize Transfer-Encoding and Content-Length handling across "
            "all proxies. Reject ambiguous combinations. Upgrade front/back "
            "to matching HTTP/1.1 semantics."
        ),
        "references": [
            ("PortSwigger Smuggling Research",
             "https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn"),
        ],
    },
    "sqli": {
        "title": "SQL Injection on {host}",
        "severity": "critical", "cvss": "9.8", "cwe": "CWE-89",
        "impact": (
            "An attacker can read, modify, or delete all data in the database. "
            "Depending on the database server configuration, this may escalate to "
            "remote code execution via xp_cmdshell, UDF, or outfile techniques."
        ),
        "remediation": (
            "Use parameterized queries or prepared statements for all database interactions. "
            "Apply input validation and a WAF as defence-in-depth."
        ),
        "references": [
            ("OWASP SQL Injection", "https://owasp.org/www-community/attacks/SQL_Injection"),
            ("Prevention Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"),
        ],
    },
    "xss": {
        "title": "Cross-Site Scripting (XSS) on {host}",
        "severity": "medium", "cvss": "6.1", "cwe": "CWE-79",
        "impact": (
            "An attacker can execute arbitrary JavaScript in the victim's browser session, "
            "enabling session hijacking, credential theft, or redirection to a malicious site."
        ),
        "remediation": (
            "Apply context-aware output encoding for all user-supplied data. "
            "Implement a strict Content-Security-Policy header. "
            "Set HttpOnly and Secure flags on session cookies."
        ),
        "references": [
            ("OWASP XSS", "https://owasp.org/www-community/attacks/xss/"),
            ("XSS Prevention Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"),
        ],
    },
    "ssti": {
        "title": "Server-Side Template Injection (SSTI) on {host}",
        "severity": "high", "cvss": "8.8", "cwe": "CWE-1336",
        "impact": (
            "An attacker can inject malicious template directives evaluated server-side. "
            "Depending on the engine (Jinja2, Freemarker, Thymeleaf, Twig), this typically "
            "leads to remote code execution."
        ),
        "remediation": (
            "Never pass user-controlled input directly to a template engine. "
            "Use sandboxed execution environments. "
            "Reject inputs containing template syntax characters."
        ),
        "references": [
            ("PortSwigger SSTI", "https://portswigger.net/web-security/server-side-template-injection"),
        ],
    },
    "upload": {
        "title": "Unrestricted File Upload on {host}",
        "severity": "high", "cvss": "8.8", "cwe": "CWE-434",
        "impact": (
            "An attacker can upload files with malicious content (PHP webshells, HTML with "
            "JavaScript, executable scripts) by bypassing file type validation. If the storage "
            "backend serves files with executable content-types or if server-side processing "
            "(image resize, thumbnail generation) parses the content, this escalates to RCE or stored XSS."
        ),
        "remediation": (
            "Validate file content (magic bytes), not just extension. Restrict allowed MIME types "
            "via allowlist. Strip metadata and re-encode images. Serve uploads from a separate "
            "cookieless domain with Content-Disposition: attachment."
        ),
        "references": [
            ("OWASP File Upload Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html"),
        ],
    },
    "upload_type_bypass": {
        "title": "File Type Validation Bypass on {host}",
        "severity": "critical", "cvss": "9.1", "cwe": "CWE-434",
        "owasp": "A04:2021",
        "impact": (
            "The server's file type validation can be bypassed using evasion techniques "
            "(double extensions, MIME mismatch, magic byte polyglots, or case variations). "
            "An attacker can upload executable content (PHP webshells, JSP, shell scripts) "
            "disguised as benign file types. Magika AI analysis confirmed the uploaded file's "
            "true content type differs from the claimed type."
        ),
        "remediation": (
            "Validate file content server-side using magic byte analysis (not Content-Type "
            "header or extension alone). Use a deep-learning file classifier like Google Magika "
            "for accurate detection. Implement an allowlist of permitted content types. "
            "Re-encode uploaded images. Serve uploads from a separate cookieless domain "
            "with Content-Disposition: attachment and X-Content-Type-Options: nosniff."
        ),
        "references": [
            ("OWASP File Upload Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html"),
            ("Google Magika", "https://github.com/google/magika"),
        ],
    },
    "rce": {
        "title": "Remote Code Execution on {host}",
        "severity": "critical", "cvss": "9.8", "cwe": "CWE-78",
        "impact": (
            "An attacker can execute arbitrary OS commands on the server, "
            "gaining full control of the system and potentially the internal network."
        ),
        "remediation": (
            "Apply the vendor patch immediately. Disable unnecessary features. "
            "Implement network segmentation and egress filtering."
        ),
        "references": [
            ("OWASP OS Command Injection", "https://owasp.org/www-community/attacks/Command_Injection"),
        ],
    },
    "lfi": {
        "title": "Local File Inclusion (LFI) on {host}",
        "severity": "high", "cvss": "7.5", "cwe": "CWE-22",
        "impact": "An attacker can read sensitive server files including /etc/passwd, config files, and SSH keys.",
        "remediation": (
            "Use an allowlist for any file path derived from user input. "
            "Never pass raw user values to filesystem functions."
        ),
        "references": [
            ("OWASP Path Traversal", "https://owasp.org/www-community/attacks/Path_Traversal"),
        ],
    },
    "idor": {
        "title": "Insecure Direct Object Reference (IDOR) on {host}",
        "severity": "high", "cvss": "8.1", "cwe": "CWE-639",
        "impact": "An attacker can access or modify data belonging to other users by manipulating object identifiers.",
        "remediation": "Implement server-side authorisation checks on every request. Use indirect references (GUIDs) and verify ownership.",
        "references": [
            ("OWASP IDOR Testing", "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References"),
        ],
    },
    "ssrf": {
        "title": "Server-Side Request Forgery (SSRF) on {host}",
        "severity": "high", "cvss": "8.6", "cwe": "CWE-918",
        "impact": "An attacker can make the server issue requests to internal services, cloud metadata endpoints, or restricted systems.",
        "remediation": "Allowlist outbound destinations. Block RFC-1918 and link-local ranges. Disable redirects in server-side HTTP clients.",
        "references": [
            ("OWASP SSRF", "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery"),
        ],
    },
    "xxe": {
        "title": "XML External Entity (XXE) Injection on {host}",
        "severity": "critical", "cvss": "9.1", "cwe": "CWE-611",
        "impact": (
            "An attacker can craft XML input that defines external entities resolved by a "
            "misconfigured parser, enabling local file disclosure, SSRF against internal "
            "services and cloud metadata endpoints, denial of service (billion laughs/entity "
            "expansion), and in some parser/library combinations remote code execution."
        ),
        "remediation": (
            "Disable external entity resolution and DTD processing in the XML parser "
            "(e.g. disallow-doctype-decl, XMLConstants.FEATURE_SECURE_PROCESSING). Prefer a "
            "hardened parser or a data format (JSON) that has no entity concept. Keep XML "
            "libraries patched."
        ),
        "references": [
            ("OWASP XXE Prevention Cheat Sheet",
             "https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html"),
        ],
    },
    "cors": {
        "title": "CORS Misconfiguration on {host}",
        "severity": "medium", "cvss": "6.5", "cwe": "CWE-942",
        "impact": "The server reflects arbitrary Origin headers with credentials, allowing cross-origin reads of authenticated API responses.",
        "remediation": "Implement a strict Origin allowlist. Never reflect the Origin header directly. Avoid wildcard origins with credentials.",
        "references": [
            ("PortSwigger CORS", "https://portswigger.net/web-security/cors"),
        ],
    },
    "takeover": {
        "title": "Subdomain Takeover on {host}",
        "severity": "high", "cvss": "7.5", "cwe": "CWE-284",
        "impact": "A dangling DNS record points to an unclaimed service. An attacker can claim it and serve malicious content on the subdomain.",
        "remediation": "Remove dangling DNS records. Audit all CNAME records. Implement DNS monitoring.",
        "references": [
            ("HackTricks Subdomain Takeover", "https://book.hacktricks.xyz/pentesting-web/domain-subdomain-takeover"),
        ],
    },
    "exposure": {
        "title": "Sensitive Data Exposure on {host}",
        "severity": "high", "cvss": "7.5", "cwe": "CWE-200",
        "impact": "Sensitive information (credentials, API keys, PII) is exposed without authentication.",
        "remediation": "Remove exposed secrets and rotate all credentials immediately. Add secret scanning to CI/CD.",
        "references": [
            ("OWASP Cryptographic Failures", "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"),
        ],
    },
    "exposed_credentials": {
        "title": "Verified Cloud Credential Exposed on {host}",
        "severity": "critical", "cvss": "9.8", "cwe": "CWE-798",
        "impact": "A live cloud credential was found exposed and validated; read-only enumeration "
                  "confirmed the access it grants (e.g. account-wide S3 read, downloadable database "
                  "backups). An attacker can use it directly against the cloud account.",
        "remediation": "Disable/rotate the key immediately, review CloudTrail for use, remove it "
                       "from source, and re-architect to short-lived/scoped credentials.",
        "references": [
            ("OWASP Secrets Management", "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"),
        ],
    },
    "cves": {
        "title": "Known CVE Vulnerability on {host}",
        "severity": "critical", "cvss": "9.0", "cwe": "CWE-1035",
        "impact": "A publicly known vulnerability with an available exploit was identified. May lead to RCE, data breach, or service disruption.",
        "remediation": "Apply the vendor patch or upgrade to a non-vulnerable version immediately. Apply compensating controls if patching is delayed.",
        "references": [
            ("NVD", "https://nvd.nist.gov/"),
        ],
    },
    "email_auth": {
        "title": "Email Authentication Posture on {host}",
        "severity": "medium", "cvss": "5.3", "cwe": "CWE-290",
        "impact": (
            "Missing or weak email authentication (SPF/DKIM/DMARC) can increase "
            "the risk that receivers accept spoofed mail. A DNS posture observation "
            "does not, by itself, prove successful spoofing or mail delivery."
        ),
        "remediation": "Publish a DMARC record (start p=none with rua reporting, then move to quarantine/reject), tighten SPF toward -all once all senders are covered, and ensure DKIM signing on all sending sources.",
        "references": [
            ("DMARC.org", "https://dmarc.org/"),
            ("RFC 7489 (DMARC)", "https://datatracker.ietf.org/doc/html/rfc7489"),
        ],
    },
    "misconfig": {
        "title": "Security Misconfiguration on {host}",
        "severity": "medium", "cvss": "5.3", "cwe": "CWE-16",
        "impact": "The application or server is insecurely configured, exposing sensitive information or additional attack vectors.",
        "remediation": "Follow CIS hardening benchmarks. Disable default credentials, debug endpoints, and unnecessary services.",
        "references": [
            ("OWASP Security Misconfiguration", "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"),
        ],
    },
    "xss_dom": {
        "title": "DOM-Based Cross-Site Scripting (XSS) on {host}",
        "severity": "high", "cvss": "7.5", "cwe": "CWE-79",
        "impact": (
            "An attacker can execute arbitrary JavaScript in the victim's browser by "
            "manipulating client-side DOM sinks such as innerHTML, document.write, or eval."
        ),
        "remediation": (
            "Avoid writing user-controlled data to dangerous DOM sinks. "
            "Prefer textContent over innerHTML. "
            "Use DOMPurify for unavoidable HTML rendering and deploy a strict CSP."
        ),
        "references": [
            ("OWASP DOM XSS", "https://owasp.org/www-community/attacks/DOM_Based_XSS"),
        ],
    },
    "csrf": {
        "title": "Cross-Site Request Forgery (CSRF) on {host}",
        "severity": "medium", "cvss": "6.5", "cwe": "CWE-352",
        "impact": (
            "An attacker can trick an authenticated user into submitting unintended "
            "state-changing actions without the victim noticing."
        ),
        "remediation": (
            "Implement CSRF tokens on all state-changing forms. "
            "Set SameSite=Lax or SameSite=Strict on session cookies and validate Origin/Referer."
        ),
        "references": [
            ("OWASP CSRF", "https://owasp.org/www-community/attacks/csrf"),
        ],
    },
    # NOTE: "auth_bypass" is deliberately NOT defined here. It is set once, below,
    # via `VULN_TEMPLATES["auth_bypass"] = {...}` (critical/9.8, "Broken
    # Authentication"). A previous stale high/8.1 literal at this position was
    # silently overwritten by that reassignment — editing it had no runtime effect
    # (the footgun behind the MFA/SAML markers shipping at 9.8). Keep exactly one.
    "open_redirect": {
        "title": "Open Redirect on {host}",
        "severity": "medium", "cvss": "6.1", "cwe": "CWE-601",
        "impact": (
            "An attacker can redirect victims to a malicious site using a trusted-looking "
            "link from the legitimate domain, which increases phishing risk."
        ),
        "remediation": (
            "Validate redirect destinations against an allowlist and avoid "
            "redirecting directly from user-controlled parameters."
        ),
        "references": [
            (
                "OWASP Unvalidated Redirects",
                "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
            ),
        ],
    },
}

VULN_TEMPLATES["race_condition"] = {
    "title": "Race Condition on {host}",
    "severity": "high", "cvss": "7.5", "cwe": "CWE-362",
    "impact": (
        "An attacker can exploit a time-of-check to time-of-use (TOCTOU) race "
        "to bypass business logic controls such as balance checks, coupon limits, "
        "or rate limiting on critical actions."
    ),
    "remediation": (
        "Implement database-level locking (SELECT FOR UPDATE) or optimistic concurrency "
        "control with version counters. Use idempotency keys for financial operations."
    ),
    "references": [
        ("OWASP Race Conditions", "https://owasp.org/www-community/vulnerabilities/Race_condition"),
    ],
}
VULN_TEMPLATES["oauth"] = {
    "title": "OAuth/OIDC Misconfiguration on {host}",
    "severity": "high", "cvss": "8.1", "cwe": "CWE-287",
    "impact": (
        "An attacker can bypass authentication or steal authorization codes via "
        "redirect_uri manipulation, weak state parameters, or missing PKCE enforcement, "
        "leading to account takeover."
    ),
    "remediation": (
        "Enforce strict redirect_uri validation (exact match), require PKCE for public clients, "
        "use high-entropy state parameters (32+ bytes), and validate state on callback."
    ),
    "references": [
        ("OAuth 2.0 Security Best Practices", "https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics"),
    ],
}
VULN_TEMPLATES["auth_bypass"] = {
    "title": "Broken Authentication on {host}",
    "severity": "critical", "cvss": "9.8", "cwe": "CWE-287",
    "impact": (
        "An attacker can access protected API endpoints without valid authentication, "
        "potentially reading or modifying all data in the system including PII, credentials, "
        "and administrative functions."
    ),
    "remediation": (
        "Enforce server-side JWT validation on every endpoint. Verify signature, expiry, "
        "issuer, and audience claims. Reject tokens with alg=none or tampered signatures."
    ),
    "references": [
        ("OWASP Broken Authentication", "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/"),
    ],
}
VULN_TEMPLATES["business_logic"] = {
    "title": "Business Logic Flaw on {host}",
    "severity": "high", "cvss": "8.1", "cwe": "CWE-840",
    "impact": (
        "An attacker can manipulate application business logic to bypass intended controls, "
        "such as modifying scores, skipping workflow steps, or escalating privileges through "
        "parameter tampering."
    ),
    "remediation": (
        "Validate all business-critical values server-side. Enforce workflow state machines. "
        "Never trust client-submitted scores, totals, or status values."
    ),
    "references": [
        ("OWASP Business Logic", "https://owasp.org/www-community/vulnerabilities/Business_logic_vulnerability"),
    ],
}

## ── Autopilot-specific finding types ──────────────────────────────────────────

VULN_TEMPLATES["django_debug"] = {
    "title": "Django DEBUG Mode Enabled on {host}",
    "severity": "critical", "cvss": "7.5", "cwe": "CWE-215",
    "owasp": "A05:2021",
    "impact": (
        "Django DEBUG=True exposes full stack traces, database settings, SECRET_KEY, "
        "installed apps, URL patterns, and middleware to any user who triggers an error. "
        "An attacker can use this to map the entire application, extract credentials, "
        "and craft targeted exploits."
    ),
    "remediation": (
        "Set DEBUG=False in production settings. Use ALLOWED_HOSTS to restrict valid hostnames. "
        "Configure proper error handling with custom 404/500 pages. "
        "Ensure settings.py does not contain hardcoded secrets — use environment variables."
    ),
    "references": [
        ("Django Deployment Checklist", "https://docs.djangoproject.com/en/4.2/howto/deployment/checklist/"),
    ],
}

VULN_TEMPLATES["score_manipulation"] = {
    "title": "Score/Grade Manipulation on {host}",
    "severity": "high", "cvss": "8.1", "cwe": "CWE-20",
    "owasp": "A04:2021",
    "impact": (
        "The server accepts client-supplied scores, grades, or test results without validation. "
        "An attacker can submit tampered values (e.g., correct_answers=999, total_score=99999) "
        "to inflate their grades, pass assessments without study, or manipulate other users' "
        "academic records if combined with an IDOR vulnerability."
    ),
    "remediation": (
        "Never trust client-submitted scores. Calculate all grades, totals, and results "
        "server-side from the actual answer submissions. Validate that values are within "
        "expected ranges (e.g., correct_answers <= total_questions)."
    ),
    "references": [
        ("OWASP Input Validation", "https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html"),
    ],
}

VULN_TEMPLATES["refresh_token_bypass"] = {
    "title": "Token Refresh Logic Bypass on {host}",
    "severity": "high", "cvss": "7.5", "cwe": "CWE-613",
    "owasp": "A07:2021",
    "impact": (
        "The application accepts an invalid/expired access token when a valid refresh token "
        "is present, silently re-authenticating the user. This extends the window for session "
        "hijacking — an attacker who steals a refresh token can maintain persistent access "
        "even after the access token expires."
    ),
    "remediation": (
        "Validate access tokens independently of refresh tokens. When an access token is expired "
        "or invalid, require an explicit token refresh request — do not silently re-authenticate. "
        "Implement refresh token rotation (invalidate old refresh token on each use)."
    ),
    "references": [
        ("OWASP Session Management", "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html"),
    ],
}

VULN_TEMPLATES["timing_oracle_user_enum"] = {
    "title": "User Enumeration via Timing Oracle on {host}",
    "severity": "medium", "cvss": "5.3", "cwe": "CWE-208",
    "owasp": "A07:2021",
    "impact": (
        "The password reset endpoint responds significantly slower for valid email addresses "
        "than for invalid ones (e.g., 6.8s vs 0.1s). An attacker can enumerate valid user "
        "accounts by measuring response times, then target those accounts for credential "
        "stuffing or phishing attacks."
    ),
    "remediation": (
        "Return the same response in constant time regardless of whether the email exists. "
        "Use background task queues for sending reset emails so the HTTP response time is "
        "independent of the email lookup and SMTP send."
    ),
    "references": [
        ("OWASP Authentication Testing", "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/"),
    ],
}

VULN_TEMPLATES["missing_rate_limit"] = {
    "title": "Missing Rate Limiting on {host}",
    "severity": "medium", "cvss": "5.3", "cwe": "CWE-307",
    "owasp": "A07:2021",
    "impact": (
        "The endpoint accepts unlimited rapid requests without throttling, CAPTCHA, or lockout. "
        "An attacker can brute-force credentials, spam OTPs, or exhaust resources."
    ),
    "remediation": (
        "Implement rate limiting (e.g., 5 attempts per minute) on authentication endpoints. "
        "Use progressive delays or account lockout after repeated failures. "
        "Add CAPTCHA after 3-5 failed attempts."
    ),
    "references": [
        ("OWASP Brute Force", "https://owasp.org/www-community/attacks/Brute_force_attack"),
    ],
}

VULN_TEMPLATES["server_version"] = {
    "title": "Server Version Disclosure on {host}",
    "severity": "low", "cvss": "2.5", "cwe": "CWE-200",
    "impact": "The server discloses its software version in HTTP headers, aiding attackers in finding known CVEs.",
    "remediation": "Remove or obfuscate the Server header. For nginx: server_tokens off; For Apache: ServerSignature Off.",
    "references": [],
}

VULN_TEMPLATES["exploit_chain"] = {
    "title": "Exploit Chain on {host}",
    "severity": "critical", "cvss": "9.0", "cwe": "CWE-284",
    "owasp": "A01:2021",
    "impact": (
        "Multiple individual vulnerabilities can be chained together to achieve a higher-impact "
        "attack than any single finding alone. The chain escalates from information gathering "
        "to data breach or account takeover."
    ),
    "remediation": (
        "Fix each individual vulnerability in the chain. Defense in depth — even if one control "
        "fails, the others should prevent escalation."
    ),
    "references": [
        ("OWASP Broken Access Control", "https://owasp.org/Top10/A01_2021-Broken_Access_Control/"),
    ],
}

VULN_TEMPLATES["xss_dalfox_confirmed"] = {
    "title": "Cross-Site Scripting (dalfox Confirmed) on {host}",
    "severity": "high", "cvss": "7.5", "cwe": "CWE-79",
    "owasp": "A03:2021",
    "impact": (
        "XSS confirmed by dalfox. An attacker can inject JavaScript that executes in victims' "
        "browsers — stealing session cookies, redirecting to phishing pages, or performing "
        "actions as the victim (account takeover via session hijacking)."
    ),
    "remediation": (
        "Encode all user input on output using context-appropriate encoding (HTML entity, "
        "JavaScript, URL). Use Content-Security-Policy headers. Use frameworks' built-in "
        "auto-escaping (Django templates, React JSX)."
    ),
    "references": [
        ("OWASP XSS Prevention", "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"),
    ],
}

VULN_TEMPLATES["nuclei_finding"] = {
    "title": "Vulnerability Detected (nuclei) on {host}",
    "severity": "high", "cvss": "7.5", "cwe": "CWE-200",
    "owasp": "A06:2021",
    "impact": (
        "Nuclei detected a known vulnerability or misconfiguration matching a public template. "
        "Impact depends on the specific finding — see evidence for CVE details."
    ),
    "remediation": (
        "Apply the vendor patch for the identified CVE. Update affected software to the latest "
        "version. Review nuclei template details for specific remediation steps."
    ),
    "references": [
        ("Nuclei Templates", "https://github.com/projectdiscovery/nuclei-templates"),
    ],
}

VULN_TEMPLATES["sqli_sqlmap_confirmed"] = {
    "title": "SQL Injection (sqlmap Confirmed) on {host}",
    "severity": "critical", "cvss": "9.8", "cwe": "CWE-89",
    "owasp": "A03:2021",
    "impact": (
        "SQL injection confirmed by sqlmap. An attacker can extract the entire database "
        "including user credentials, personal data, and application secrets. Depending on "
        "database privileges, this may escalate to remote code execution via xp_cmdshell (MSSQL), "
        "COPY TO PROGRAM (PostgreSQL), or INTO OUTFILE (MySQL)."
    ),
    "remediation": (
        "Use parameterized queries / prepared statements for ALL database interactions. "
        "Never concatenate user input into SQL strings. Use an ORM (Django ORM, SQLAlchemy). "
        "Apply least-privilege database accounts — no FILE, SUPER, or DBA privileges."
    ),
    "references": [
        ("OWASP SQL Injection", "https://owasp.org/www-community/attacks/SQL_Injection"),
    ],
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_COLOR = {
    "critical": "#dc3545",
    "high":     "#fd7e14",
    "medium":   "#e6c229",
    "low":      "#17a2b8",
    "info":     "#6c757d",
}
CVSS_DEFAULT = {"critical": "9.0", "high": "7.5", "medium": "5.0", "low": "2.5", "info": "0.0"}


def _cvss_score_text(value) -> str | None:
    """Accept recorded numeric scores, including zero, but never invent a vector."""
    if value is None or isinstance(value, bool):
        return None
    text = str(value).strip()
    if text.upper() in {"N/A", "NOT SCORED"}:
        return "N/A"
    if not re.fullmatch(r"\d+(?:\.\d+)?", text):
        return None
    return text if 0 <= float(text) <= 10 else None


def _finding_cvss(finding: dict, template: dict | None = None) -> str:
    """Use one score policy in every report table and finding detail.

    Legacy CVE evidence embeds its actual score in the PoC. Explicit per-item
    values (including 0.0 and N/A) otherwise take precedence. A template score
    is only a compatible fallback when its severity matches the finding; e.g.
    a LOW CSP observation must not inherit the generic MEDIUM misconfig score.
    Unknown scores stay unscored rather than synthesizing a severity-band score.
    """
    for match in re.finditer(r"\bCVSS:\s*(\d+(?:\.\d+)?)(?![\d/]|\.\d)",
                             str(finding.get("poc") or "")):
        score = _cvss_score_text(match.group(1))
        return score or "N/A"
    if finding.get("cvss") is not None and str(finding["cvss"]).strip():
        return _cvss_score_text(finding["cvss"]) or "N/A"
    template = template or VULN_TEMPLATES.get(finding.get("vtype"), {})
    severity = str(finding.get("severity") or "").strip().lower()
    if severity == str(template.get("severity") or "").strip().lower():
        return _cvss_score_text(template.get("cvss")) or "N/A"
    return "N/A"


def _severity_counts(findings: list) -> dict:
    """Per-severity counts for the Executive Summary table that ALWAYS reconcile
    with len(findings). Loaders normalize severity, but as defense-in-depth any
    finding whose severity is not a canonical SEVERITY_COLOR key is folded into
    the 'info' bucket here so the table can never silently sum to less than Total
    (which would happen with a bare exact-match comprehension)."""
    counts = {s: 0 for s in SEVERITY_COLOR}
    for f in findings:
        sev = str(f.get("severity", "")).strip().lower()
        if sev in ("informational", "information"):
            sev = "info"
        if sev not in counts:
            sev = "info"
        counts[sev] += 1
    return counts
SUBDIR_VTYPE = {
    "sqli": "sqli", "xss": "xss", "ssti": "ssti", "upload": "upload",
    "rce": "rce", "lfi": "lfi", "idor": "idor", "ssrf": "ssrf",
    "race": "race_condition", "oauth": "oauth",
    "auth_bypass": "auth_bypass", "business_logic": "business_logic",
    "cors": "cors", "takeover": "takeover", "exposure": "exposure",
    "cves": "cves", "cloud": "misconfig", "metasploit": "rce",
    "browser/xss_dom": "xss_dom", "browser/csrf": "csrf",
    "browser/auth_bypass": "auth_bypass", "browser/open_redirect": "open_redirect",
    "misconfig": "misconfig",
    "upload_type_bypass": "upload_type_bypass",
    # v7.4.4 — scanner.sh writes to these five dirs but the reporter
    # silently ignored them, causing empty HTML reports even when real
    # findings existed. Reported as issue #2 (Harry53); mapped here:
    "deserialize": "deserialization",
    "import_export": "business_logic",
    "mfa": "auth_bypass",            # MFA bypass is an auth-bypass variant
    "saml": "auth_bypass",           # SAML/SSO misconfig → auth-bypass class
    "supply_chain": "supply_chain",
    "jwt": "jwt",                    # hunt.py JWT audit
    "graphql": "graphql",            # upstream graphql findings dir
    "smuggling": "smuggling",        # HTTP request smuggling
    # recon-skills-adoption batch (Task 9/10) — new hunt.py phases:
    "xxe": "xxe",                    # xxe_hunt phase — [XXE-CONFIRMED]/[XXE-OOB-CONFIRMED]/
                                      # [XXE-UPLOAD-CONFIRMED]; the -CANDIDATE variants in the
                                      # same dir are suppressed via NON_FINDING_PREFIXES above.
    "redirects": "open_redirect",    # open_redirect_hunt phase — [OPEN-REDIRECT-CONFIRMED]
    "actuator": "misconfig",         # springboot_actuator_probe phase — [ACTUATOR-ENV-SECRET-
                                      # CONFIRMED]/[SPEL-CONFIRMED]
    "ldap": "auth_bypass",           # ldap_injection_tester phase — [LDAP-INJECTION-CONFIRMED]/
                                      # [LDAP-BYPASS-CONFIRMED]
    "nextjs_bypass": "auth_bypass",  # whitebox/nextjs_bypass phase — CONFIRMED CVE-2025-29927
                                      # middleware auth bypass, written as `[CRITICAL] ... url`.
                                      # Was unmapped → every confirmed bypass silently dropped.
    # NOTE: saml_xsw's [SAML-XSW-CONFIRMED] findings land in findings/saml/ — the SAME dir the
    # "saml" entry above already covers. No separate saml_xsw key is needed.
    # NOTE: email_auth/ is intentionally NOT mapped here. Its findings.json is parsed by
    # the dedicated Method 1d loader (which sets per-finding cvss); routing it through the
    # generic Method-1 .txt scan would mis-score any .txt that appears (parse_custom_line
    # sets no cvss → template's fixed 5.3 for every severity). It is suppressed from the
    # unmapped-subdir warning via meta_dirs instead — same pattern as sqlmap/cves_custom.
}


# ── Parsing ────────────────────────────────────────────────────────────────────

def parse_custom_line(line: str, default_vtype: str = "misconfig") -> dict:
    # Start with the template severity for this vulnerability type, not a hardcoded default
    tmpl = VULN_TEMPLATES.get(default_vtype, {})
    sev = tmpl.get("severity", "medium")

    url = "N/A"
    m = re.search(r'https?://\S+', line)
    if m:
        url = m.group(0).rstrip(".,;)")
    # v10.6.1 ANTI-FABRICATION: strip ALL URLs before the severity-keyword scan so a
    # benign URL PATH segment can never promote severity — e.g. a misconfig line for
    # `https://h/api/CONFIRMED/status` was scored CRITICAL, and `/HIGH-availability/`
    # was scored HIGH, purely because the path text contained the keyword.
    text = re.sub(r'https?://\S+', ' ', line)

    # Override with explicit severity keywords in the NON-URL finding text.
    # Use word-boundary regex so severity tokens are not matched inside
    # payload/evidence text — e.g. INFORMATION_SCHEMA must not match "INFO",
    # HIGHCHARTS must not match "HIGH", SLOWLORIS/yellow must not match "LOW".
    # Hyphen counts as a \b boundary, so RCE-POC / SSTI-CONFIRMED still match.
    if re.search(r'\b(SQLI-POC-VERIFIED|RCE-POC|CRITICAL|CONFIRMED)\b', text):
        sev = "critical"
    elif re.search(r'\bHIGH\b', text):
        sev = "high"
    elif re.search(r'\bINFO\b', text):
        # Explicit INFO is context, not a low-severity vuln. Mapping it to "low"
        # turned benign informational lines (e.g. "CORS-INFO" for a wildcard
        # ACAO without credentials) into LOW findings in the report.
        sev = "info"
    elif re.search(r'\bLOW\b', text):
        sev = "low"
    tags = [tag.strip().lower() for tag in re.findall(r'\[([^\]]+)\]', text)]
    if len(tags) > 1 and tags[1] in SEVERITY_ORDER:
        sev = tags[1]
    elif tags and tags[0] in SEVERITY_ORDER:
        sev = tags[0]
    return {"raw": line, "url": url, "severity": sev,
            "template_id": tags[0] if tags else default_vtype,
            "vtype": default_vtype}


# ANTI-FABRICATION: scanner STATE/summary lines that must NEVER become findings.
# A "Label: <count>" tally ("Confirmed RCE: 0", "Java targets: 2") and SKIPPED/N/A/none
# markers are probe state, not vulnerabilities — the generic loader used to promote each
# to a CRITICAL via the subdir's template default (16 fake CVSS-9.8 RCEs, 2026-07-19).
_STATE_LINE_RE = re.compile(r'^[A-Za-z][A-Za-z0-9 ()/_.-]*:\s*\d+\s*$')

# A line whose LEADING bracket is a bare HTTP status code ("[302] https://h | header=User-Agent",
# "[401] https://h/admin — auth required") is a PROBE-RESPONSE echo, never a confirmation.
# hunt.py's Log4Shell/JBoss RCE probes append one such line per request; the real signal is
# written elsewhere — the "# OOB CALLBACKS" section, JBOSS_EXPOSED_*.txt, or a NAMED marker
# ([POC-RCE-CONFIRMED]/[VULN]). Every genuine confirmation across the codebase uses a NAMED
# bracket ([POC], [VULN], [CVE-...], nuclei [template-id]), so a pure-numeric leading bracket is
# safe to suppress fail-closed. (2026-07-25 engagement: 10 fake CVSS-9.8 RCEs on one host,
# each from a [302] probe echo, while the phase's own tally said "Confirmed RCE: 0".)
_PROBE_STATUS_LINE_RE = re.compile(r'^\[\d{3}\]\s')

# ── Fail-closed confirmation gate (v10.7) ───────────────────────────────────────────────
# The generic Method-1 loader is fail-OPEN: it stamps every surviving line in findings/<vtype>/
# with that vtype's template severity. For the ACTIVE-EXPLOITATION classes a Medium+/Critical
# claim REQUIRES a proof-of-concept by definition — a probe echo, a discovery hit, or a tool log
# line is NOT a confirmed exploit. So a line in one of these dirs keeps its parsed Medium+
# severity ONLY if it is producer-verified per _is_verified_finding_line() (a leading confirmation
# marker, a leading [SEVERITY] prefix, or the nuclei result grammar); otherwise it is CAPPED to
# LOW and relabelled a "lead" — kept visible, never dropped (hiding a real finding is worse than
# demoting an unproven one). This kills the whole fabrication class instead of deny-listing each
# new probe/state/log shape one at a time. Loaders that carry their OWN verification (sqlmap CSV,
# nuclei-confirmed, Burp confidence gate, brain-active grounding gate, email_auth JSON) do not
# pass through here.
_ACTIVE_EXPLOIT_VTYPES = frozenset({
    "rce", "sqli", "xxe", "ssti", "lfi", "idor", "ssrf", "auth_bypass",
    "upload", "upload_type_bypass", "deserialization", "business_logic",
    "smuggling", "oauth", "race_condition", "exploit_chain",
})
# A line keeps its parsed Medium+ severity only if it matches one of THREE producer grammars
# that mean "verified", each anchored to line-START (a trailing/quoted marker in captured console
# output must NOT count — friends-review, codex):
#   1. a LEADING confirmation marker — [X-CONFIRMED] / [X-VERIFIED] / [..POC..] / [VULN] /
#      [EXPLOITED]. The (?<!UN) guard stops [..-UNVERIFIED] (an explicit NON-finding) counting.
#   2. a LEADING severity prefix — [CRITICAL]/[HIGH]/[MEDIUM]/[LOW]/[INFO]. This is the
#      auth_utils.FindingSaver.save_txt() convention the API scanners (idor/oauth/auth_bypass/
#      business_logic/upload/exploit_chain) use to persist findings they already assessed. The raw
#      infra scanner (scanner.sh/hunt.py) never leads an active-exploit line with a bare severity
#      tag (it uses named markers), so trusting this prefix keeps real API findings without
#      re-opening the probe/state/log fabrication path.
#   3. a nuclei result line — [template-id] [proto] [severity] URL (three leading brackets).
_LEADING_CONFIRMED_RE = re.compile(
    r'^\s*\[[A-Z0-9_-]*(?:CONFIRMED|(?<!UN)VERIFIED|EXPLOITED)\]'
    r'|^\s*\[[A-Z0-9_-]*POC[A-Z0-9_-]*\]'
    r'|^\s*\[VULN\]',
    re.I)
_SEVERITY_PREFIX_RE = re.compile(
    r'^\s*\[(?:CRITICAL|HIGH|MEDIUM|LOW|INFO|INFORMATIONAL)\]', re.I)
# nuclei result grammar: [template-id] [proto] [severity] <matched-URL>. The trailing URL is
# REQUIRED — a three-bracket LOG line with no URL ("[probe-log] [http] [critical] request failed")
# is not a hit (codex pass-2).
_NUCLEI_LINE_RE = re.compile(
    r'^\s*\[[^\]]+\]\s*\[[a-z0-9-]+\]\s*\[(?:critical|high|medium|low|info)\]\S*\s.*https?://', re.I)
# A leading marker that LOOKS positive but is explicitly NEGATIVE — [UNCONFIRMED]/[NOT-CONFIRMED]/
# [NO-POC]/[POC-FAILED]/[NOT-VERIFIED]/[UN-VERIFIED] — must NOT count as verified even though it
# syntactically contains CONFIRMED/VERIFIED/POC. Checked FIRST, wins over the positive grammars.
_NEGATIVE_MARKER_RE = re.compile(
    r'^\s*\[[^\]]*(?:UN-?CONFIRMED|UN-?VERIFIED|NOT-?CONFIRMED|NOT-?VERIFIED'
    r'|NO-?POC|POC-?FAILED|FAILED|INVALID|NEGATIVE)[^\]]*\]', re.I)


def _is_verified_finding_line(line: str) -> bool:
    """True when a findings/<active-exploit>/ line is producer-verified and may keep its parsed
    Medium+ severity — it matches a leading confirmation marker, a leading severity prefix
    (FindingSaver), or the nuclei result grammar. An explicit NEGATIVE marker never counts.
    Everything else is an unproven lead."""
    if _NEGATIVE_MARKER_RE.match(line):
        return False
    return bool(_LEADING_CONFIRMED_RE.match(line)
                or _SEVERITY_PREFIX_RE.match(line)
                or _NUCLEI_LINE_RE.match(line))


def _demote_to_lead(finding: dict, note: str) -> dict:
    """Fail-closed: cap an UNCONFIRMED active-exploit finding to LOW and relabel it a lead, so it
    stays visible for manual verification instead of shipping as a fabricated Medium+/Critical."""
    orig = finding.get("severity")
    if orig and str(orig).lower() != "low":
        finding["original_severity"] = orig
    finding["severity"] = "low"
    finding["cvss"] = CVSS_DEFAULT.get("low", "3.1")
    finding["_unconfirmed_lead"] = True
    finding["title"] = f"Unconfirmed {note} lead — manual verification required"
    finding["detail"] = ((finding.get("detail") or finding.get("raw") or "").rstrip()
                         + "  [NOT a confirmed PoC: no confirmation marker in the scanner output "
                           "for this active-exploitation class — verify before reporting]")
    return finding


def _is_state_line(line: str) -> bool:
    """True for a scanner state/summary line that is never a finding (fail-closed)."""
    s = line.strip()
    if not s:
        return True
    u = s.upper()
    if u.startswith(("SKIPPED", "N/A", "(NONE)", "NONE FOUND", "NO TARGETS", "NO HOSTS")):
        return True
    return bool(_STATE_LINE_RE.match(s))   # "Label: <count>" tally


def _load_poc_blocks(poc_path: str) -> dict:
    """Load PoC blocks from a .poc file. Format: ### FINDING_TEXT\\n(poc lines)\\n###"""
    pocs = {}
    if not os.path.isfile(poc_path):
        return pocs
    current_key = None
    current_lines = []
    with open(poc_path, errors="replace") as f:
        for line in f:
            if line.startswith("### "):
                if current_key and current_lines:
                    pocs[current_key] = "\n".join(current_lines).strip()
                current_key = line[4:].strip()
                current_lines = []
            elif current_key is not None:
                current_lines.append(line.rstrip())
    if current_key and current_lines:
        pocs[current_key] = "\n".join(current_lines).strip()
    return pocs


def _dedupe_exact_findings(results: list) -> list:
    """Remove repeated parsed records without erasing distinct evidence.

    Resume runs append scanner lines. Compare the entire parsed record, not only
    title/URL: different parameters, CVEs, PoCs or observations remain distinct.
    This only changes the in-memory report collection, never source artifacts.
    """
    import json as _json
    seen = set()
    unique = []
    for finding in results:
        identity = _json.dumps(finding, sort_keys=True, ensure_ascii=False,
                               separators=(",", ":"))
        if identity not in seen:
            seen.add(identity)
            unique.append(finding)
    return unique


def _consolidate_repeated_findings(results: list, threshold: int = 4) -> list:
    """Collapse many near-identical findings (same vtype+severity+reason across DIFFERENT
    hosts — e.g. 'Missing CSP header' on 71 hosts) into ONE finding with an aggregated host
    list, so the report shows the issue once instead of flooding N per-host rows (a real run
    reported 104 findings, 100 of them per-host header dupes). Only groups with >= threshold
    members collapse; everything else passes through unchanged, so distinct findings and small
    fixtures are unaffected."""
    from collections import OrderedDict

    def _host_of(f) -> str:
        m = re.search(r'https?://([^/\s"\']+)', (f.get("url") or "") + " " + (f.get("raw") or ""))
        return m.group(1) if m else ""

    def _reason_key(f):
        # strip URLs/hosts so the same issue on different hosts groups together
        txt = f.get("raw") or f.get("title") or f.get("description") or ""
        txt = re.sub(r'https?://\S+', '', txt)
        txt = re.sub(r'\s+', ' ', txt).strip().lower()
        return (f.get("vtype", ""), f.get("severity", ""), txt)

    groups = OrderedDict()
    for f in results:
        groups.setdefault(_reason_key(f), []).append(f)

    out = []
    for members in groups.values():
        # Exact duplicates were removed before grouping. Multiple remaining
        # observations of one endpoint have distinct evidence and must survive.
        unique_urls = {f.get("url") for f in members}
        if len(members) >= threshold and len(unique_urls) == len(members):
            hosts = []
            for m in members:
                h = _host_of(m)
                if h and h not in hosts:
                    hosts.append(h)
            rep = dict(members[0])
            rep["_affected_hosts"] = hosts
            rep["_consolidated_count"] = len(members)
            note = f"  [consolidated: {len(members)} occurrences across {len(hosts)} host(s): {', '.join(hosts[:8])}{' …' if len(hosts) > 8 else ''}]"
            rep["raw"] = (rep.get("raw", "") or rep.get("title", "")).rstrip() + note
            out.append(rep)
        else:
            out.extend(members)
    return out


def load_findings(findings_dir: str) -> list:
    import json as _json
    results = []

    # v7.4.4 — surface any finding subdirs that aren't mapped. Previously,
    # scanner.sh would write findings to dirs like ``mfa/``, ``saml/``,
    # ``deserialize/``, ``supply_chain/``, ``import_export/`` that the
    # reporter had no entry for, and every finding silently vanished.
    # Warn loudly when a known-finding-shaped dir isn't recognised so
    # future drift is obvious instead of invisible (tracked: issue #2).
    try:
        known_tops = {s.split("/")[0] for s in SUBDIR_VTYPE}
        # Meta dirs that are never findings — suppress from the warning.
        meta_dirs = {"summary", "manual_review", "ordered_scan_targets", "brain",
                      "exploits", "screenshots", ".async", ".tmp",
                      "cves_custom",   # cves_custom/ is handled by Method 1c below
                      "brain_active",  # brain_active/ is handled by Method 1e below
                      "sqlmap",        # sqlmap/ is handled by Method 1f below
                      "sqlmap_reqfile",  # --request-file confirmed results — Method 1f below
                      "sqlmap_post",   # POST-path confirmed results — Method 1f below
                      "email_auth",    # email_auth/findings.json handled by Method 1d below
                      "exposed_credentials",  # handled by Method 1h below
                      "burp",          # burp/findings.json handled by Method 1g below
                      "authz"}         # authz/findings.json handled by Method 1i below
        for entry in sorted(os.listdir(findings_dir)):
            full = os.path.join(findings_dir, entry)
            if not os.path.isdir(full):
                continue
            if entry in known_tops or entry in meta_dirs:
                continue
            # Only warn when the dir actually contains .txt/.json files.
            has_payload = any(
                f.endswith(".txt") or f.endswith(".json")
                for f in os.listdir(full)
            )
            if has_payload:
                print(f"[reporter] WARNING: findings subdir '{entry}/' is not "
                      f"in SUBDIR_VTYPE — its contents will be IGNORED. "
                      f"Add to reporter.py::SUBDIR_VTYPE + VULN_TEMPLATES.")
    except OSError:
        pass

    # Collected here so Method 1's cves/ loader can divert bare/unverified CVE-ID
    # lines into the SAME "unconfirmed keyword match" collapse that Method 1b uses,
    # instead of promoting each one to a CRITICAL cves finding (see below).
    unconfirmed_cves = []

    # ANY line that merely REFERENCES a CVE ID — bare ("CVE-2021-44228") OR with trailing
    # text ("CVE-2021-44228 CVSS:10.0 Log4Shell") — in a non-allowlisted cves/*.txt is an
    # unverified, unversioned keyword/ID match: the class Method 1b collapses to INFO. The
    # generic .txt loader must NOT promote it to a CRITICAL "Known CVE Vulnerability" 9.0.
    # (friends-review: a prefix-only `^CVE-..$` guard let "CVE-.. CVSS:10 Log4Shell" through.)
    _CVE_REF_RE = re.compile(r'\bCVE-\d{4}-\d{4,}\b', re.IGNORECASE)
    # cves/*.txt files that ARE confirmed findings (allowlist; fail-closed for the rest).
    _CVES_CONFIRMED_TXT = {"nuclei_cve_confirmed.txt"}
    # jwt/ per-token NARRATIVE dumps: hunt.py run_jwt_audit writes jwt_<N>.txt
    # (the raw token) and jwt_<N>_results.txt (jwt_tool decode/alg=none/RS256->
    # HS256/kid-candidate/crack output). jwt_tool `-X a` only *generates* a
    # forged token locally (never sends it), so none of these lines prove server
    # acceptance — they are manual-followup leads, not findings. Pattern-matched
    # (files are numbered per token). A genuinely CONFIRMED weak-secret crack is
    # written separately to jwt/jwt_confirmed.txt (no digit -> not exempted).
    _JWT_NARRATIVE_FILE_RE = re.compile(r'^jwt_\d+(_results)?\.txt$')

    # Method 1: Subdirectory-based findings (scanner.sh output)
    for subdir, vtype in SUBDIR_VTYPE.items():
        path = os.path.join(findings_dir, subdir)
        if not os.path.isdir(path):
            continue
        # Load PoC blocks if .poc file exists alongside .txt
        all_pocs = {}
        for fn in sorted(os.listdir(path)):
            if fn.endswith(".poc"):
                all_pocs.update(_load_poc_blocks(os.path.join(path, fn)))
        # v9.1.2 — non-finding files written by scanner.sh into finding dirs
        # to record probe state (auth-required, candidates, timeouts). These are
        # NOT findings; treating them as such inflates the report (97 fake "Unrestricted
        # File Upload" HIGHs from auth_required.txt during the 03-May clienta run).
        NON_FINDING_FILES = {
            "summary.txt",                # EVERY subdir's per-phase tally (e.g. rce/summary.txt:
                                          # "Confirmed RCE: 0", "Java targets: 2") — pure state, never
                                          # a finding. Its lines were promoted to CRITICAL RCEs (16 fake
                                          # CVSS-9.8 on a real 2026-07-19 run). Global blacklist.
            "auth_required.txt",          # upload/ — paths protected by auth, not vulnerable
            "auth-required.txt",
            # NOTE: timebased_candidates.txt is deliberately NOT blacklisted — it can carry a
            # [SQLI-POC-VERIFIED] line (an EMPIRICALLY-CONFIRMED time-based SQLi PoC) alongside
            # the unverified [SQLI-CANDIDATE]/[SQLI-TIMEOUT-CANDIDATE] lines. File-level
            # blacklisting silently dropped the CONFIRMED CRITICAL; the per-line
            # NON_FINDING_PREFIXES below still suppress the unverified candidate lines.
            # cves/ — cvemap writes global "high-EPSS CVEs worth testing" (CVE IDs,
            # one per line via -lsi); they are NOT host/version-confirmed, so the
            # generic loader must not promote each ID to a CRITICAL cves finding.
            "cvemap_results.txt",
            # cves/ — check_exposed_configs() (cve.py) writes accessible config-file URLs here, one
            # per line. The generic cves/ loader rendered each as a CRITICAL "Known CVE Vulnerability"
            # CVSS 9.0 — a readable config URL is NOT a CVE (wrong category + inflated severity). The
            # exposed-config signal is better surfaced as a dedicated MEDIUM info-disclosure finding.
            "exposed_configs.txt",
            # supply_chain/ — raw `head -5` of cred-file response BODIES (incl. benign lines like
            # "always-auth=true"). The actual finding is the [CRED-FILE] line in findings.txt; each
            # snippet body line otherwise became a separate HIGH "Supply-Chain Exposure".
            "snippets.txt",
            # xss/ — raw `grep -iE "xss|payload|vulnerable"` of XSStrike PROGRESS output (payload-
            # generation chatter, not a confirmed reflection). Verified XSS comes from dalfox; these
            # raw lines were promoted to MEDIUM XSS findings.
            "xsstrike_results.txt",
            # saml/ — record_saml_metadata() writes the extracted <X509Certificate> evidence blobs
            # here, one per line. saml/ maps to the (critical) auth_bypass template, so each raw
            # cert line was ingested as its OWN CRITICAL "Authentication Bypass". This is evidence
            # for the [SAML-METADATA-EXPOSED] note (itself suppressed below), not a finding.
            "certs.txt",
            "guarded_pages.json", "blocked_requests.jsonl",  # guarded browser metadata
        }
        # Line-prefix markers used by scanner.sh to record state, not findings.
        NON_FINDING_PREFIXES = (
            "[UPLOAD-CANDIDATE",         # open-ended — covers [UPLOAD-CANDIDATE], -POST, -VALIDATION,
                                         # -AUTH. A readable file or probed endpoint in an upload dir is a
                                         # discovery LEAD, not a verified unrestricted-upload vuln. Only a
                                         # confirmed write/exec ([UPLOAD-ONLY-POC], [POC-RCE-CONFIRMED],
                                         # [VULN] — none of which match this prefix) is a finding.
                                         # (Real run: 16 PUBLIC report .html files in an /upload/ dir were
                                         # promoted to HIGH "Unrestricted File Upload" CVSS 8.8 despite the
                                         # scan's own summary.txt saying "Verified Upload Only: 0".)
            "[UPLOAD-ACCEPTED-UNVERIFIED]",  # upload/ — POST accepted (canary path echoed) but the stored
                                         # file was NEVER retrieved at any probed path: no write/exec confirm.
                                         # scanner.sh keeps it ONLY as a manual-review signal in a SEPARATE
                                         # file; without this it shipped as HIGH 8.8 "Unrestricted File Upload".
            "[IMPORT-ENDPOINT",          # import_export/ — endpoint DISCOVERY (fires on 403/405 too), not an
                                         # exploited business-logic flaw; was promoted to HIGH 8.1.
            "[CONVERTER-ENDPOINT",       # import_export/ — converter endpoint guess (bare 200/405), not exploited.
            "[SAML-ENDPOINT",            # saml/ — endpoint DISCOVERY (HTTP 200/302), NOT an exploited auth
                                         # bypass; shipped CRITICAL via the auth_bypass template default.
            "[PROPAGATED]",              # exposure/ — a config/data PATH found reachable (200+textual) and
                                         # "propagated" from another host: a DISCOVERY lead, NOT a content-
                                         # confirmed exposure. The reporter promoted it to HIGH 7.5 "Sensitive
                                         # Data Exposure" — but an SPA/CDN soft-404 (index.html for any path)
                                         # trivially satisfies 200+text/html (a 2026-08-09 engagement: an SPA served
                                         # index.html for /openapi.json). Real exposures come from
                                         # verified_sensitive.txt / [EXPOSED] magika hits (different markers,
                                         # unaffected). hunt.py now also refuses to EMIT [PROPAGATED] for a
                                         # config path that returns text/html (soft-404 guard at the source).
            "[JAVA-DESER]",              # deserialize/ — Content-Type fingerprint only (no gadget sent).
            "[PHP-DESER]",               # deserialize/ — unserialize-error reflection heuristic, not exploited.
            "[SQLI-CANDIDATE]",          # unverified time-based candidate, needs follow-up
            "[SQLI-TIMEOUT-CANDIDATE]",  # timeout was server-side slow, not necessarily SQLi
            "[GIT-FLAG-INJECTION-CANDIDATE]",  # candidate, not confirmed
            "[JAVA-RMI",                 # deserialize/ — open-ended: covers [JAVA-RMI] (path+banner
                                         # fingerprint, no gadget executed) and [JAVA-RMI-CANDIDATE]. A manual
                                         # ysoserial follow-up LEAD, NOT a confirmed HIGH deserialization vuln.
                                         # Confirmed exec uses [POC-RCE-CONFIRMED]/[VULN] (different prefix).
            "[403-BYPASS-CANDIDATE]",    # auth_bypass/403_bypass_hits.txt — nomore403 CALIBRATED bypass
                                         # (40x flipped to 2xx/3xx). A strong LEAD the brain/operator verifies
                                         # (behind-the-403 content may be a login page / soft-200), NOT an
                                         # auto-shipped CRITICAL via the auth_bypass template default.
            "[WAF-BLOCK-DETECTED]",      # misconfig/waf_fingerprint.txt — tls_impersonation.record_waf_block's
                                         # coverage note: a Cloudflare/Akamai/F5 403/429/503 mid-scan, NOT a
                                         # client-side misconfiguration. hunt.py's Task-9 phases (xxe/redirect/
                                         # saml/actuator/ldap) started actually calling this in Fix Round 3 —
                                         # without this suppression it would ship as a fabricated MEDIUM
                                         # "misconfig" finding every time a WAF blocked the scanner.
            "[XXE-CANDIDATE]",           # xxe/ — parser touched the payload (500/XML-error signal) but no
                                         # in-band file content or OOB callback proven. A manual-followup
                                         # LEAD, not a confirmed XXE. [XXE-CONFIRMED]/[XXE-OOB-CONFIRMED]
                                         # are the proven variants (different prefix, not suppressed).
            "[XXE-UPLOAD-CANDIDATE]",    # xxe/ — same as above for the file-upload XXE vector: the upload
                                         # was accepted and the parser touched the payload, but no in-band
                                         # content or OOB proof followed. [XXE-UPLOAD-CONFIRMED] is the
                                         # proven variant.
            "[SPEL-CANDIDATE]",          # actuator/ — arithmetic-only SpEL evaluation proven, no
                                         # system-metadata read confirmed. Reads as theoretical until a
                                         # benign java.version leak also succeeds ([SPEL-CONFIRMED]).
            "[JOLOKIA-REACHABLE]",       # actuator/ — springboot_actuator_probe.py's info-only coverage
                                         # note: the Jolokia JMX-over-HTTP endpoint is reachable, an RCE
                                         # PRECONDITION, not exploitation. Never escalate this on its own.
            "[LDAP-FUZZ-CANDIDATE]",     # ldap/ — ldap_injection_tester.py's RFC 4515 special-char probe:
                                         # the response diverged from baseline, but divergence alone is not
                                         # proof of exploitability. A manual-followup LEAD only.
            "[LDAP-BYPASS-CANDIDATE]",   # ldap/ — an always-true LDAP bypass payload looked un-failed, but
                                         # the strong-proof tier (session-cookie issuance + verified follow-
                                         # up request) did not confirm. [LDAP-BYPASS-CONFIRMED] is the
                                         # proven variant.
            # ── friends full-tool review (Group A): mfa/ and saml/ map to the
            # (critical) auth_bypass template. Three markers there are NOT a
            # confirmed bypass and were shipping as CRITICAL 9.8 fabrications.
            # The genuinely-confirmed siblings ([MFA-WORKFLOW-SKIP],
            # [SAML-SIG-STRIP]) use different prefixes and are NOT suppressed.
            "[MFA-RESPONSE-MANIP]",      # mfa/ — server returns a JSON {"success":false} for a WRONG OTP,
                                         # i.e. SECURE behaviour. scanner.sh's own comment calls it an
                                         # "indicator only" / "candidate"; nothing was manipulated or
                                         # bypassed. Pure false positive. (Now also routed to
                                         # manual_review/ by scanner.sh.)
            "[MFA-NO-RATE-LIMIT]",       # mfa/ — no 429 seen in a burst of OTP POSTs. A real but at-most
                                         # MEDIUM rate-limiting gap, NOT a CRITICAL authentication bypass.
                                         # Re-surfaced as a manual-review lead rather than a fabricated crit.
            "[SAML-METADATA-EXPOSED]",   # saml/ — a public SP/IdP SAML metadata document (EntityDescriptor
                                         # / X509Certificate) is public BY DESIGN; it aids XSW/cert
                                         # extraction as a LEAD but is not itself an auth bypass.
        )
        for fn in sorted(os.listdir(path)):
            if not fn.endswith(".txt"):
                continue
            if fn in NON_FINDING_FILES:
                continue
            if fn.endswith("_targets.txt"):
                # candidate/target host LISTS (java_targets.txt, tomcat_targets.txt, …) —
                # hosts queued for testing, not findings. Their bare-URL lines were rendered
                # as one CRITICAL finding per host via the subdir template default.
                continue
            if vtype == "jwt" and _JWT_NARRATIVE_FILE_RE.match(fn):
                continue
            with open(os.path.join(path, fn), errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if _is_state_line(line):
                        # scanner state/tally/SKIPPED line — never a finding (fail-closed)
                        continue
                    if _PROBE_STATUS_LINE_RE.match(line):
                        # "[302] https://h | header=…" — an HTTP-status probe-response echo
                        # (Log4Shell/JBoss RCE probes), not a confirmation. Fail-closed.
                        continue
                    if any(line.startswith(p) for p in NON_FINDING_PREFIXES):
                        continue
                    # cves/ fail-closed guard: only nuclei_cve_confirmed.txt holds confirmed
                    # findings. Any other cves/*.txt line that REFERENCES a CVE ID (bare or
                    # with trailing CVSS/name text) is an unverified, unversioned keyword/ID
                    # match — divert it into the Method-1b INFO collapse, never a CRITICAL.
                    # EXEMPT lines carrying a URL: a CVE ref WITH a target URL is nuclei
                    # active-confirmation format (e.g. "[CVE-..] [http] [critical] https://h/x"),
                    # a real hit — diverting it would be NEW over-suppression (friends 2nd pass).
                    if vtype == "cves" and fn not in _CVES_CONFIRMED_TXT \
                            and _CVE_REF_RE.search(line) and "http" not in line.lower():
                        unconfirmed_cves.append((line.upper(), "", ""))
                        continue
                    finding = parse_custom_line(line, vtype)
                    # Source-audit output proves what the reviewed source contains, not that
                    # the deployed application is reachable or exploitable. In particular,
                    # a source-only row with no affected URL must remain a manual-review lead
                    # even when its static rule carries a HIGH priority label.
                    if "[SOURCE-AUDIT]" in line.upper() and finding.get("url") == "N/A":
                        _demote_to_lead(finding, "source-audit")
                        finding["verification_method"] = "source_review"
                    # Fail-closed confirmation gate: an active-exploitation line without a
                    # confirmation / structural-exposure marker is a LEAD, not a Medium+ finding.
                    elif vtype in _ACTIVE_EXPLOIT_VTYPES and not _is_verified_finding_line(line):
                        _demote_to_lead(finding, vtype)
                    # #5 dalfox executability: dalfox tags each PoC — [V]=verified via headless
                    # browser (executes), [R]=reflected only, [G]=grep match. Only [V] is a
                    # confirmed XSS; [R]/[G] reflect into an unproven context (an attribute, or a
                    # JS file served as application/x-javascript) — demote to a LOW lead.
                    elif vtype == "xss":
                        _dfx = re.match(r'\[POC\]\[([VRG])\]', line, re.I)
                        if _dfx and _dfx.group(1).upper() != "V":
                            _demote_to_lead(finding, "reflected XSS (dalfox, executable context unproven)")
                    elif vtype == "exposure" and "exposed git repository" in line.lower():
                        # Promoted from recon by hunt.py::_promote_git_exposure_findings
                        # (git-head-sig / git-config-sig body signatures) — give it a
                        # dedicated title instead of the generic exposure template.
                        _gh = re.search(r"https?://([^/\s]+)", line)
                        finding["title"] = ("Exposed Git Repository on "
                                            f"{_gh.group(1) if _gh else 'target'} "
                                            "(source-code and history disclosure)")
                    for poc_key, poc_text in all_pocs.items():
                        if poc_key in line or line[:60] in poc_key:
                            finding["poc"] = poc_text
                            break
                    results.append(finding)

    # Method 1b: CVE database matches (cves/ subdirectory)
    # v9.1.2 — handles both schemas: bare list AND
    # {target, scan_date, technologies_detected, cves_found:[...]} (current cve.py format).
    #
    # v9.23 — cve.py populates cves_found via NVD *keyword* search on bare tech
    # tokens (e.g. "php", "bootstrap", "hsts") with NO version correlation and NO
    # active confirmation. Emitting each as a finding produced 25 bogus rows on
    # clientc.com — including two "CVSS 10.0" php.cgi-1999 entries and the
    # HSTS *header* matched as a product. We now only promote a match to a real
    # finding when it is version-correlated or confirmed (e.g. by nuclei); the
    # remaining unverified keyword matches are collapsed into ONE clearly-labelled
    # INFORMATIONAL context item so the findings table stays trustworthy.
    cve_path = os.path.join(findings_dir, "cves")
    # NOTE: unconfirmed_cves is initialised before Method 1 (above) and may already
    # hold bare-CVE-ID lines diverted from cves/*.txt — do NOT re-initialise it here.
    if os.path.isdir(cve_path):
        for fn in sorted(os.listdir(cve_path)):
            if not fn.endswith(".json"):
                continue
            try:
                with open(os.path.join(cve_path, fn), errors="replace") as f:
                    cve_data = _json.load(f)
                # Normalize to a list of CVE dicts
                if isinstance(cve_data, dict) and "cves_found" in cve_data:
                    cve_list = cve_data["cves_found"]
                elif isinstance(cve_data, list):
                    cve_list = cve_data
                else:
                    cve_list = []
                for item in cve_list:
                    cve_id = item.get("cve_id", item.get("id", ""))
                    if not cve_id:
                        continue
                    desc = item.get("description", item.get("summary", ""))
                    sev = str(item.get("severity", "")).lower()
                    score = item.get("cvss_score", item.get("score", ""))
                    product = item.get("product", item.get("software", item.get("technology", "")))
                    # Only a version-correlated or actively-confirmed match is a finding.
                    confirmed = bool(item.get("confirmed") or item.get("nuclei_confirmed")
                                     or item.get("verified"))
                    version_correlated = bool(item.get("matched_version") or item.get("version"))
                    if confirmed or version_correlated:
                        results.append({
                            "severity": sev if sev in SEVERITY_ORDER else "medium",
                            "vtype": "cves",
                            "title": f"{cve_id} — {product}" if product else cve_id,
                            "detail": desc[:300] if desc else f"Known CVE: {cve_id}",
                            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                            "poc": f"CVE: {cve_id}\nCVSS: {score}\nProduct: {product}\n{desc[:500]}",
                        })
                    else:
                        unconfirmed_cves.append((cve_id, product, score))
            except Exception as e:
                print(f"[reporter] WARNING: failed to load CVE file {fn}: {e!r} — "
                      "CVE findings from this file may be MISSING")

    # Collapse unconfirmed keyword matches into a single INFO context item.
    if unconfirmed_cves:
        sample = ", ".join(f"{c} ({p})" if p else c for c, p, _ in unconfirmed_cves[:8])
        _collapsed_detail = (
            "These CVEs were matched by technology NAME only (NVD keyword search) "
            "with no version correlation and no active confirmation, so they are NOT "
            "verified findings and must not be reported as-is. Validate each against "
            "the actually-deployed version before including it. "
            f"Examples: {sample}.")
        # v10.0.2 — set an explicit per-severity CVSS so this INFO context row does NOT
        # inherit the misconfig template's hardcoded MEDIUM-band 5.3 (the renderer falls
        # back to tmpl.cvss when the finding carries none). Same per-severity approach as
        # the email_auth loader: INFO → "0.0". Also fold the rich detail (matched CVE
        # examples + "validate before reporting" warning) INTO the poc text, because the
        # renderers surface poc-before-detail (`poc or raw or detail`); without this the
        # CVE list and warning never reach the report.
        results.append({
            "severity": "info",
            "cvss": CVSS_DEFAULT.get("info", "0.0"),
            "vtype": "misconfig",
            "title": (f"Unconfirmed tech-stack CVE keyword matches ({len(unconfirmed_cves)}) "
                      "— version verification required"),
            "detail": _collapsed_detail,
            "url": "N/A",
            "poc": (f"{_collapsed_detail}\n\n"
                    "Source: cves/cve_database_matches.json (keyword matches; not version-verified)."),
        })

    # Method 1b-x: Exposed configuration files (cves/exposed_configs.txt).
    # cve.py::check_exposed_configs writes URLs of ACTIVELY-ACCESSIBLE (HTTP 200, non-HTML)
    # config files (.env, .git/config, web.config, appsettings.json, ...). The file is in
    # NON_FINDING_FILES so the generic cves/ loader can't mis-render each as a CRITICAL
    # "Known CVE" — but it IS a real exposure, so emit it here as a dedicated MEDIUM
    # info-disclosure finding instead of dropping it (friends-review: it was silently lost).
    _exposed_cfg = os.path.join(findings_dir, "cves", "exposed_configs.txt")
    if os.path.isfile(_exposed_cfg):
        try:
            _seen_cfg = set()
            with open(_exposed_cfg, errors="replace") as f:
                for _ln in f:
                    _u = _ln.strip()
                    if not _u or _u.startswith("#") or _u in _seen_cfg:
                        continue
                    _seen_cfg.add(_u)                    # de-dup repeated URLs (friends 2nd pass)
                    # Build via parse_custom_line so it inherits the misconfig template's
                    # cwe/impact/remediation/cvss (a bare dict left those empty); force MEDIUM.
                    _f = parse_custom_line(f"Exposed Configuration File {_u}", "misconfig")
                    _f["severity"] = "medium"
                    _f.update({
                        "title": "Exposed Configuration File",
                        "url": _u,
                        "detail": (f"A configuration file is directly accessible without "
                                   f"authentication: {_u} . Config files frequently disclose "
                                   f"credentials, connection strings, framework versions, or "
                                   f"internal paths (CWE-538). Review the content and restrict access."),
                        "poc": f"GET {_u}  ->  HTTP 200 (config file served directly, unauthenticated).",
                    })
                    results.append(_f)
        except OSError:
            pass

    # Method 1c: cves_custom/ — output of scanner.sh Check 1.5 (nuclei custom templates)
    # v9.1.2 — added to surface findings from /Users/venkatasatish/Documents/GitHub/obsidian/nuclei-templates/
    cves_custom_path = os.path.join(findings_dir, "cves_custom")
    if os.path.isdir(cves_custom_path):
        for fn in sorted(os.listdir(cves_custom_path)):
            if not fn.endswith(".txt"):
                continue
            try:
                with open(os.path.join(cves_custom_path, fn), errors="replace") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        # nuclei output format: [template-id] [proto] [severity] url
                        # e.g. "[CVE-2025-68645-zimbra-webxml-lfi] [http] [high] https://mapi..../h/changepass?..."
                        import re as _re
                        m = _re.search(r"\[([^\]]+)\]\s+\[\w+\]\s+\[(\w+)\]\s+(\S+)", line)
                        if m:
                            template_id, sev, url = m.group(1), m.group(2), m.group(3)
                            # Normalize severity (nuclei emits "unknown"/"informational"
                            # for some templates). Without this an "unknown" finding is
                            # counted in `total` but excluded from the per-severity
                            # counts dict (which only iterates SEVERITY_COLOR keys), so
                            # the Executive Summary table fails to reconcile with Total.
                            # Mirrors the Method 1d normalization below.
                            sev = sev.lower()
                            if sev in ("informational", "information"):
                                sev = "info"
                            if sev not in SEVERITY_ORDER:
                                sev = "info"
                            results.append({
                                "severity": sev,
                                "vtype": "cves",
                                "title": f"{template_id} (custom template)",
                                "detail": f"Custom nuclei template fired: {template_id}",
                                "url": url,
                                "poc": line,
                            })
            except Exception as e:
                print(f"[reporter] WARNING: failed to load cves_custom file {fn}: "
                      f"{e!r} — custom-template findings from this file may be MISSING")

    # Method 1c-DAST: dast/ — nuclei -dast (fuzzing) output (hunt.run_nuclei_dast).
    # Same nuclei text format as cves_custom; a fired fuzzing template is a real
    # active-fuzzing detection, shipped at nuclei's own severity (not inflated).
    dast_path = os.path.join(findings_dir, "dast")
    if os.path.isdir(dast_path):
        import re as _re
        for fn in sorted(os.listdir(dast_path)):
            if not fn.endswith(".txt"):
                continue
            try:
                with open(os.path.join(dast_path, fn), errors="replace") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        m = _re.search(r"\[([^\]]+)\]\s+\[\w+\]\s+\[(\w+)\]\s+(\S+)", line)
                        if not m:
                            continue
                        template_id, sev, url = m.group(1), m.group(2).lower(), m.group(3)
                        if sev in ("informational", "information"):
                            sev = "info"
                        if sev not in SEVERITY_ORDER:
                            sev = "info"
                        detail = f"nuclei -dast template fired via active parameter fuzzing: {template_id}"
                        # DAST matches are SINGLE-REQUEST active-fuzzing detections (default
                        # -ni excludes OAST-confirmed classes). Consistent with Vik's proof-gate
                        # (unverified XSS routed to dalfox, [SQLI-CANDIDATE] suppressed, timing
                        # SQLi needs linear-scaling), do NOT auto-ship any of them at native
                        # HIGH/CRITICAL: cap to medium + a verify caveat so they are strong LEADS
                        # the operator confirms, not fabricated criticals.
                        tid = template_id.lower()
                        is_timing = any(k in tid for k in ("time-based", "time_based",
                                                           "timing", "blind-sql", "blind_sql"))
                        if SEVERITY_ORDER.get(sev, 4) < SEVERITY_ORDER["medium"]:
                            sev = "medium"
                        if is_timing:
                            detail += (" [UNCONFIRMED timing — verify with sqlmap "
                                       "linear-scaling before reporting]")
                        else:
                            detail += (" [UNCONFIRMED DAST fuzzing match — verify with "
                                       "dalfox/sqlmap before reporting]")
                        results.append({
                            "severity": sev,
                            "cvss": CVSS_DEFAULT.get(sev, "0.0"),
                            "vtype": "nuclei_finding",
                            "title": f"DAST fuzzing match: {template_id}",
                            "detail": detail,
                            "url": url,
                            "poc": line,
                        })
            except Exception as e:
                print(f"[reporter] WARNING: failed to load dast file {fn}: "
                      f"{e!r} — DAST findings from this file may be MISSING")

    # Method 1d: Email authentication posture (email_auth/findings.json)
    # v9.23 — subspace_sentinel writes SPF/DKIM/DMARC/DNSSEC/MTA-STS results as a
    # JSON list, which Method 1's .txt scan never picked up. These are real,
    # confirmed DNS-level findings (e.g. "No DMARC record published" = MEDIUM) and
    # belong in the report.
    email_auth_path = os.path.join(findings_dir, "email_auth", "findings.json")
    if os.path.isfile(email_auth_path):
        try:
            with open(email_auth_path, errors="replace") as f:
                ea_data = _json.load(f)
            for item in (ea_data if isinstance(ea_data, list) else []):
                declared_sev = str(item.get("severity", "low")).strip().lower()
                sev = declared_sev
                if sev in ("informational", "information"):
                    sev = "info"
                if sev not in SEVERITY_ORDER:
                    sev = "low"
                # This loader records observed DNS and mail-control posture. It does not
                # perform or prove a successful spoofing/delivery exploit. Cap a producer's
                # HIGH/CRITICAL posture score at MEDIUM and label the evidence level plainly.
                # A separately verified exploit belongs in a dedicated exploit finding.
                posture_was_capped = sev in ("critical", "high")
                if posture_was_capped:
                    sev = "medium"
                # v10.0.1 — per-finding CVSS so a LOW/INFO posture item no longer inherits
                # the email_auth template's fixed MEDIUM 5.3 (previously EVERY email_auth
                # finding rendered 5.3 because the loader set severity but not cvss and the
                # renderer fell back to the template). Precedence: explicit per-item cvss →
                # if the finding's severity MATCHES the template's, keep the template's
                # authored score (so MEDIUM stays 5.3 — no needless drift, no split with peer
                # MEDIUM templates) → otherwise the canonical severity→score map.
                _ea_tmpl = VULN_TEMPLATES.get("email_auth", {})
                if posture_was_capped:
                    _ea_cvss = _ea_tmpl.get("cvss", CVSS_DEFAULT.get("medium", "N/A"))
                elif item.get("cvss") is not None:
                    _ea_cvss = str(item["cvss"])
                elif sev == _ea_tmpl.get("severity"):
                    _ea_cvss = _ea_tmpl.get("cvss", CVSS_DEFAULT.get(sev, "N/A"))
                else:
                    _ea_cvss = CVSS_DEFAULT.get(sev, "N/A")
                finding = {
                    "severity": sev,
                    "cvss": _ea_cvss,
                    "vtype": "email_auth",
                    "title": _email_auth_title(item),
                    "detail": item.get("notes", ""),
                    "url": item.get("endpoint", "N/A"),
                    "poc": (f"Class : {item.get('vuln_class','')}\n"
                            f"Area  : {item.get('area','')}\n"
                            f"Result: {item.get('result','')}\n\n"
                            f"{item.get('notes','')}\n\n"
                            "Evidence classification: observed configuration posture. "
                            "No spoofing or delivery exploit was performed or confirmed."),
                    "finding_kind": "posture",
                    "verification_method": "configuration_observed",
                }
                if posture_was_capped:
                    finding["original_severity"] = declared_sev
                    finding["severity_label"] = f"{sev}, capped from {declared_sev}"
                    finding["poc"] = (
                        finding.get("poc") or ""
                    ).rstrip() + f"\nReported severity: {finding['severity_label']}."
                results.append(finding)
        except Exception as e:
            print(f"[reporter] WARNING: failed to load "
                  f"{os.path.relpath(email_auth_path, findings_dir)}: {e!r} — "
                  "email-auth findings may be MISSING from this report")

    # Method 1h: Verified cloud-credential blast-radius (exposed_credentials/findings.json)
    # cred_blast_radius.py writes a confirmed, READ-ONLY-verified assessment of a discovered &
    # validated cloud key (identity, IAM/S3 reach, DB-backup inventory, PII indicators). Its JSON
    # shape is not what the generic Method-1 .txt scan expects, so parse it here (mirrors 1d/1g).
    exposed_cred_path = os.path.join(findings_dir, "exposed_credentials", "findings.json")
    if os.path.isfile(exposed_cred_path):
        try:
            with open(exposed_cred_path, errors="replace") as f:
                ec_data = _json.load(f)
            items = ec_data.get("findings", []) if isinstance(ec_data, dict) else (ec_data or [])
            for item in items:
                sev = str(item.get("severity", "critical")).lower()
                if sev not in SEVERITY_ORDER:
                    sev = "critical"
                # per-finding cvss (mirrors email_auth): explicit item cvss → template cvss when
                # severity matches the template's → canonical severity→score map otherwise.
                _ec_tmpl = VULN_TEMPLATES.get("exposed_credentials", {})
                if item.get("cvss") is not None:
                    _ec_cvss = str(item["cvss"])
                elif sev == _ec_tmpl.get("severity"):
                    _ec_cvss = _ec_tmpl.get("cvss", CVSS_DEFAULT.get(sev, "9.0"))
                else:
                    _ec_cvss = CVSS_DEFAULT.get(sev, "9.0")
                caps = item.get("capabilities", {}) or {}
                allowed = sorted(k for k, v in caps.items() if v)
                backups = item.get("backups", []) or []
                pii = item.get("pii_indicators", []) or []
                poc = [
                    f"Access key : {item.get('access_key_id', '')}",
                    f"Account    : {item.get('account', '')}",
                    f"Principal  : {item.get('principal', '')}",
                    f"Source     : {item.get('source_url') or item.get('source_file', '')}",
                    f"Admin      : {item.get('is_admin')}   GetObject: {item.get('get_object')}"
                    f"   Buckets: {item.get('bucket_count')}",
                    f"Allowed    : {', '.join(allowed)}",
                ]
                if backups:
                    poc += ["", f"Backups ({len(backups)} listed, top 10):"]
                    poc += [f"  {b.get('Size')}  {b.get('bucket', '')}/{b.get('Key', '')}"
                            for b in backups[:10]]
                if pii:
                    poc += ["", f"PII-indicator filenames: {len(pii)}"]
                results.append({
                    "severity": sev,
                    "cvss": _ec_cvss,
                    "vtype": "exposed_credentials",
                    "title": item.get("title", "Verified cloud credential exposed — confirmed blast radius"),
                    "detail": item.get("remediation", ""),
                    "url": item.get("source_url") or item.get("source_file", "N/A"),
                    "poc": "\n".join(poc),
                })
        except Exception as e:
            print(f"[reporter] WARNING: failed to load "
                  f"{os.path.relpath(exposed_cred_path, findings_dir)}: {e!r} — "
                  "exposed-credential findings may be MISSING from this report")

    # Method 1f: sqlmap-confirmed SQL injection (sqlmap/sqlmap_results.txt + results-*.csv)
    # v10.0.1 — hunt.py runs sqlmap with --results-file → sqlmap/sqlmap_results.txt, and
    # OpenAPI/POST runs leave sqlmap's default results-<ts>.csv in the same dir (both share
    # the header: Target URL,Place,Parameter,Technique(s),Note(s)). A row with a NON-EMPTY
    # Technique(s) column is a CONFIRMED injection. These files had no ingestion path, so
    # sqlmap-confirmed SQLi was silently dropped even though `sqli_sqlmap_confirmed` exists.
    # The dir is deliberately NOT in SUBDIR_VTYPE: it also holds candidates.txt / post_*.txt
    # console dumps the generic Method-1 .txt scan would mis-parse as findings, so it is
    # suppressed from the unmapped-subdir warning via meta_dirs and parsed only here.
    # Safety contract: a header-only file (sqlmap found nothing) yields zero findings, and a
    # row sqlmap itself tagged "false positive or unexploitable" is skipped (mirrors the
    # brain.py candidate filter) so a scanner-rejected row never becomes a CRITICAL finding.
    # friends full-tool review: run_sqlmap_request_file (the --request-file path)
    # writes its confirmed results CSV to sqlmap_reqfile/results.txt, and
    # run_sqlmap_targeted's POST pass writes to sqlmap_post/ — SIBLING dirs Method
    # 1f never read, so sqlmap-CONFIRMED SQLi from those paths was silently dropped
    # from the client report. Read all three dirs (dedup shared across them).
    _sqlmap_dirs = ("sqlmap", "sqlmap_reqfile", "sqlmap_post")
    if any(os.path.isdir(os.path.join(findings_dir, _d)) for _d in _sqlmap_dirs):
        import csv as _csv
        import glob as _glob
        from urllib.parse import urlparse as _urlparse, parse_qsl as _parse_qsl
        sqlmap_tmpl = VULN_TEMPLATES.get("sqli_sqlmap_confirmed", {})
        seen_sqlmap = set()
        sqlmap_csvs = []
        for _sd in _sqlmap_dirs:
            sqlmap_dir = os.path.join(findings_dir, _sd)
            if not os.path.isdir(sqlmap_dir):
                continue
            # sqlmap/ uses --results-file=sqlmap_results.txt; the reqfile path uses
            # results.txt. Both are the same CSV schema; non-CSV files are skipped
            # by the fieldnames guard below.
            for _primary_name in ("sqlmap_results.txt", "results.txt"):
                primary = os.path.join(sqlmap_dir, _primary_name)
                if os.path.isfile(primary):
                    sqlmap_csvs.append(primary)
            sqlmap_csvs.extend(sorted(_glob.glob(os.path.join(sqlmap_dir, "results-*.csv"))))
        for csv_path in sqlmap_csvs:
            try:
                # utf-8-sig strips a BOM if present (sqlmap-on-Windows / concatenated CSVs)
                # so the header isn't read as a BOM-prefixed "Target URL". newline="" +
                # DictReader keep a quoted multi-line Note(s) in ONE record so the
                # false-positive filter below can't be defeated by an embedded newline.
                f = open(csv_path, encoding="utf-8-sig", newline="", errors="replace")
            except OSError:
                continue
            with f:
                reader = _csv.DictReader(f)
                if not reader.fieldnames or "Target URL" not in reader.fieldnames \
                        or "Technique(s)" not in reader.fieldnames:
                    continue
                rows = iter(reader)
                _seen_rows = 0
                while _seen_rows < 100_000:   # sanity cap (sqlmap result files are small)
                    _seen_rows += 1
                    try:
                        row = next(rows)
                    except StopIteration:
                        break
                    except _csv.Error:
                        # A recoverable malformed record (e.g. oversized field) must not
                        # abort the file: skip it and keep parsing later rows so one bad
                        # record can't drop a later confirmed injection. (A truly
                        # unterminated quote is unrecoverable by any correct CSV parser —
                        # sqlmap never emits one — but rows parsed before it are kept.)
                        continue
                    try:
                        technique = (row.get("Technique(s)") or "").strip()
                        url = (row.get("Target URL") or "").strip()
                        if not technique or not url:
                            continue  # no Technique(s) => sqlmap did not confirm injection
                        # Collapse all whitespace (incl. embedded newlines) before matching
                        # sqlmap's own false-positive tag so a multi-line Note can't slip past.
                        note_norm = " ".join((row.get("Note(s)") or "").lower().split())
                        if "false positive or unexploitable" in note_norm:
                            continue  # sqlmap itself rejected this candidate
                        place = (row.get("Place") or "").strip()
                        param = (row.get("Parameter") or "").strip()
                        note = (row.get("Note(s)") or "").strip()
                        parsed = _urlparse(url)
                        # Dedup: blank ONLY the injected parameter's value (id=1 vs id=999 on
                        # the same endpoint is one vuln) while PRESERVING the rest of the query
                        # context (op=users vs op=orders are distinct contexts → both reported).
                        try:
                            qctx = tuple(sorted(
                                (k, "" if k == param else v)
                                for k, v in _parse_qsl(parsed.query, keep_blank_values=True)
                            ))
                        except Exception:
                            qctx = (("_raw", parsed.query),)
                        dedup_key = (parsed.scheme, parsed.netloc, parsed.path,
                                     place, param, qctx)
                        if dedup_key in seen_sqlmap:
                            continue
                        seen_sqlmap.add(dedup_key)
                        host = parsed.netloc or url
                        results.append({
                            "severity": sqlmap_tmpl.get("severity", "critical"),
                            "cvss": sqlmap_tmpl.get("cvss", "9.8"),
                            "vtype": "sqli_sqlmap_confirmed",
                            "title": f"SQL Injection (sqlmap Confirmed) on {host}",
                            "detail": (f"sqlmap confirmed SQL injection in the '{param}' "
                                       f"{place} parameter via technique(s) {technique}."),
                            "url": url,
                            "poc": (f"Target URL : {url}\n"
                                    f"Place      : {place}\n"
                                    f"Parameter  : {param}\n"
                                    f"Technique  : {technique}\n"
                                    + (f"Note(s)    : {note}\n" if note else "")
                                    + "\nConfirmed by sqlmap. Reproduce:\n"
                                    f"  sqlmap -u \"{url}\" --batch --dbs"),
                        })
                    except Exception:
                        continue  # one bad row must not drop the rest of the file

    # Method 1g: Burp Suite active-scan issues (burp/findings.json)
    # v10.2.0 — burp_scanner.run_burp_scan writes a JSON LIST of normalized issues
    # {severity, type, title, url, detail, poc, confidence, source:"burp"}. The dir
    # is in meta_dirs (not SUBDIR_VTYPE) so the generic .txt walk ignores it; this
    # dedicated loader is the sole ingestion path. NB: burp uses the key "type" for
    # the vuln class, but the renderer keys off "vtype" — map it here. Burp has no
    # CRITICAL severity (its top is High); rich Burp prose already lives in `poc`.
    burp_path = os.path.join(findings_dir, "burp", "findings.json")
    if os.path.isfile(burp_path):
        try:
            with open(burp_path, errors="replace") as f:
                burp_data = _json.load(f)
            for item in (burp_data if isinstance(burp_data, list) else []):
                sev = str(item.get("severity", "info")).lower()
                if sev in ("informational", "information"):
                    sev = "info"
                if sev == "critical":
                    sev = "high"   # Burp has no Critical severity — clamp per contract
                if sev not in SEVERITY_ORDER:
                    sev = "info"
                # v10.6.1 — ANTI-FABRICATION: Burp's "Tentative" is its LOWEST
                # confidence tier (Tentative < Firm < Certain). A Tentative issue is
                # an UNVERIFIED heuristic guess (frequently a false positive), not a
                # confirmed vuln. Method 1g previously copied the raw Burp severity
                # verbatim, so a Tentative-confidence "High" SQLi / "Medium" XSS — and
                # even issues Burp itself flags as likely false-positive — shipped to
                # the client report as verified high/medium findings. Downgrade any
                # Tentative issue to INFO so it is preserved for manual review but
                # never presented as a confirmed medium+ finding. Firm/Certain (and
                # any unlabelled confidence) keep their reported severity.
                confidence = str(item.get("confidence", "")).strip().lower()
                if (confidence == "tentative"
                        and SEVERITY_ORDER.get(sev, 4) < SEVERITY_ORDER["info"]):
                    sev = "info"
                vtype = (item.get("type") or item.get("vtype") or "misconfig")
                if vtype not in VULN_TEMPLATES:
                    vtype = "misconfig"
                finding = {
                    "severity": sev,
                    "vtype": vtype,
                    "title": item.get("title", "Burp Suite issue"),
                    "detail": item.get("detail", ""),
                    "url": item.get("url", "N/A"),
                    "poc": item.get("poc", ""),
                    "verification_method": item.get("verification_method", "unverified"),
                }
                # Honor an explicit per-finding cvss if Burp/normalizer provided one;
                # otherwise the renderer falls back to the vtype template / severity band.
                if item.get("cvss"):
                    finding["cvss"] = str(item["cvss"])
                results.append(finding)
        except Exception as e:
            print(f"[reporter] WARNING: failed to load "
                  f"{os.path.relpath(burp_path, findings_dir)}: {e!r} — "
                  "Burp findings may be MISSING from this report")

    # Method 1i: Authz / disclosure detectors (authz/findings.json)
    # authz_audit_run writes a JSON LIST of normalized findings
    # {severity, type, title, url, detail, evidence, poc, confidence, source:"authz_audit"}
    # from bfla_scanner (BFLA), idor_scanner (IDOR/BOLA) and pii_detector (bulk PII /
    # directory disclosure). Mirrors the burp loader (Method 1g): the dir is in meta_dirs
    # so the generic .txt walk ignores it; this is the sole ingestion path. Unlike Burp,
    # these CAN be Critical (IDOR enumeration of a large record set), so severity is NOT
    # clamped — BUT an UNCONFIRMED (candidate) finding is never shipped as Critical
    # (anti-fabrication: a heuristic candidate is at most High).
    authz_path = os.path.join(findings_dir, "authz", "findings.json")
    if os.path.isfile(authz_path):
        try:
            with open(authz_path, errors="replace") as f:
                authz_data = _json.load(f)
            for item in (authz_data if isinstance(authz_data, list) else []):
                sev = str(item.get("severity", "info")).lower()
                if sev in ("informational", "information"):
                    sev = "info"
                if sev not in SEVERITY_ORDER:
                    sev = "info"
                confidence = str(item.get("confidence", "")).strip().lower()
                if confidence == "candidate" and sev == "critical":
                    sev = "high"   # an unconfirmed candidate is never presented as Critical
                vtype = (item.get("type") or item.get("vtype") or "misconfig")
                if vtype not in VULN_TEMPLATES:
                    vtype = "misconfig"
                finding = {
                    "severity": sev,
                    "vtype": vtype,
                    "title": item.get("title", "Authorization / disclosure finding"),
                    "detail": item.get("detail", ""),
                    "url": item.get("url", "N/A"),
                    "poc": item.get("poc", ""),
                    "verification_method": item.get(
                        "verification_method",
                        "authenticated" if confidence == "confirmed" else "unverified",
                    ),
                }
                if item.get("cvss"):
                    finding["cvss"] = str(item["cvss"])
                results.append(finding)
        except Exception as e:
            print(f"[reporter] WARNING: failed to load "
                  f"{os.path.relpath(authz_path, findings_dir)}: {e!r} — "
                  "authz/IDOR/PII findings may be MISSING from this report")

    # Method 1e: Brain active scanner output (brain_active/iteration_*.json)
    # brain_scanner.run_brain_scanner writes iteration_NN.json files whose
    # cumulative "findings_so_far" list previously had NO ingestion path, so
    # confirmed LLM active-scan findings were silently dropped from the report.
    # We read the latest iteration (which carries the full findings list) and,
    # critically, respect the scanner's grounding contract: lines prefixed
    # "[MODEL CLAIM — verify PoC]" are model claims, not tool-verified, so they
    # are collapsed into ONE clearly-labelled INFO context item (mirroring the
    # unconfirmed-CVE collapse above). Only script-output-grounded lines become
    # real findings so the findings table stays trustworthy.
    brain_active_path = os.path.join(findings_dir, "brain_active")
    if os.path.isdir(brain_active_path):
        try:
            iter_files = sorted(fn for fn in os.listdir(brain_active_path)
                                if fn.startswith("iteration_") and fn.endswith(".json"))
            brain_findings = []
            if iter_files:
                # findings_so_far is CUMULATIVE, so the newest intact iteration
                # carries the full confirmed list. A scan killed mid-write
                # (SIGKILL/OOM/disk-full/laptop-sleep) leaves the newest
                # iteration_NN.json truncated; a bare _json.load on iter_files[-1]
                # would raise and abandon the WHOLE brain_active block (the outer
                # `except: pass`), silently dropping every script-confirmed
                # active-scan finding. Walk newest→oldest and use the first
                # parseable file; emit a visible degradation marker if none parse.
                brain_data = None
                for _cand in reversed(iter_files):
                    try:
                        with open(os.path.join(brain_active_path, _cand),
                                  errors="replace") as f:
                            brain_data = _json.load(f)
                        break
                    except Exception:
                        continue
                if brain_data is None:
                    print(f"[reporter] WARNING: all {len(iter_files)} "
                          "brain_active/iteration_*.json files failed to parse "
                          "(likely a truncated write from a killed scan) — "
                          "script-confirmed active-scan findings may be MISSING "
                          "from this report")
                    results.append({
                        "severity": "info",
                        "cvss": CVSS_DEFAULT.get("info", "0.0"),
                        "vtype": "misconfig",
                        "title": ("Brain active-scan findings UNAVAILABLE "
                                  "(iteration files unparseable)"),
                        "detail": (f"All {len(iter_files)} brain_active/iteration_*.json "
                                   "files failed to parse (likely a truncated write from "
                                   "a killed scan). Script-confirmed active-scan findings "
                                   "could NOT be loaded — manual review required."),
                        "url": "N/A",
                        "poc": "Source: brain_active/iteration_*.json (corrupt/truncated).",
                    })
                else:
                    brain_findings = brain_data.get("findings_so_far", []) or []
            # Defence-in-depth: a file-access/traversal claim is only kept as a
            # finding if the file's content actually appears in the script output.
            # findings_so_far is cumulative, so aggregate EVERY iteration's raw
            # output as the proof corpus (mirrors the live gate in
            # brain_scanner._access_claim_unproven so a buggy PoC's unconditional
            # "[CRITICAL] ... accessible" echo can't reach the client report).
            all_iter_output = ""
            for _fn in iter_files:
                try:
                    with open(os.path.join(brain_active_path, _fn), errors="replace") as _f:
                        _blob = _json.load(_f).get("results", "")
                    # Use the RAW string (real newlines) so the line-anchored proof
                    # regex matches actual file-content lines; json.dumps would
                    # escape newlines and defeat it.
                    all_iter_output += (_blob if isinstance(_blob, str) else _json.dumps(_blob)) + "\n"
                except Exception:
                    continue
            try:
                from brain_scanner import _access_claim_unproven
            except Exception:
                _access_claim_unproven = None
            try:
                from brain_scanner import _ACCESS_CLAIM_RE, _USAGE_BANNER_RE, _STATUS_NOISE_RE
            except Exception:
                _ACCESS_CLAIM_RE = _USAGE_BANNER_RE = _STATUS_NOISE_RE = None
            try:
                from brain_scanner import _grounded_read_unproven as _shared_grounded_gate
            except Exception:
                _shared_grounded_gate = None

            def _claim_unproven(_line, _out):
                """Reporter-side proof gate. Prefer the SHARED generalized gate in
                brain_scanner (_grounded_read_unproven): it keeps grounded reads
                of non-whitelisted files (source code, YAML/JSON config,
                /etc/hosts, /proc/self/environ) — substantive content the narrow
                _FILE_PROOF_RE signature cannot represent — while filtering tool
                progress-noise so a bare/padded `echo "[CRITICAL] accessible"`
                stays demoted. Falls back to the inline content check below when
                the import is unavailable (keeps this path self-contained)."""
                if _shared_grounded_gate is not None:
                    return _shared_grounded_gate(_line, _out)
                if not _access_claim_unproven:
                    return False
                if not _access_claim_unproven(_line, _out):
                    return False  # not a claim, or already proven by signature
                # Imported gate says "unproven". Apply the generic content check.
                if _ACCESS_CLAIM_RE is None:
                    return True   # cannot reason about content → keep strict
                content = [ln for ln in (_out or "").splitlines()
                           if ln.strip()
                           and not _ACCESS_CLAIM_RE.search(ln)
                           and not (_USAGE_BANNER_RE and _USAGE_BANNER_RE.search(ln))]
                substantive = [ln for ln in content if len(ln.strip()) >= 8]
                return len(substantive) < 2  # <2 real content lines ⇒ still unproven

            # v10.6.1 ANTI-FABRICATION: a brain finding counts as "script-confirmed" ONLY
            # if the active scan's iteration output carries SUBSTANTIVE tool content. The
            # _claim_unproven gate above only validates file-READ claims; a [CRITICAL]
            # "SQL injection confirmed" / "RCE confirmed" line whose results were pure
            # progress chatter ([*] testing ...) otherwise reached a CRITICAL finding
            # (fail-open _apply_verification_gating treats an unmarked brain line as
            # EXPLOITED). Require real grounding for ALL claim types, not just file reads.
            _grounding = [ln for ln in (all_iter_output or "").splitlines()
                          if ln.strip() and len(ln.strip()) >= 8
                          and not (_ACCESS_CLAIM_RE and _ACCESS_CLAIM_RE.search(ln))
                          and not (_USAGE_BANNER_RE and _USAGE_BANNER_RE.search(ln))
                          and not (_STATUS_NOISE_RE and _STATUS_NOISE_RE.search(ln))]
            # >=1 (not >=2): a REAL exploit often proves itself in a SINGLE line of tool
            # output (`uid=0(root) gid=0(root)`, one sqlmap dump row, one dalfox hit) — the
            # >=2 bar demoted those genuine findings (friends-review). The original leak
            # (a [CRITICAL] claim whose output is PURE progress chatter = 0 substantive
            # lines) still collapses to a model claim.
            _iter_grounded = len(_grounding) >= 1

            model_claims = []
            for line in brain_findings:
                line = (line or "").strip()
                if not line:
                    continue
                if line.startswith("[MODEL CLAIM"):
                    # Strip the marker prefix for the collapsed context item.
                    model_claims.append(re.sub(r"^\[MODEL CLAIM[^\]]*\]\s*", "", line))
                    continue
                # Tool progress/logger line captured into findings_so_far — e.g. sqlmap
                # "[HH:MM:SS] [CRITICAL] WAF/IPS identified" / "... content is heavily dynamic
                # ... retry", where [CRITICAL] is a LOG LEVEL, not a vuln severity. Operational
                # logging is never a finding (and not even a model claim). Fail-closed drop.
                # (2026-07-25 engagement: two such sqlmap log lines shipped as CRITICAL rows.)
                if _STATUS_NOISE_RE is not None and _STATUS_NOISE_RE.search(line):
                    continue
                # Defence-in-depth: drop a self-declared file-access/traversal claim
                # that NO iteration's output actually proves (no file content) — a
                # buggy PoC (`echo "[CRITICAL] ... accessible" || echo`) prints it
                # unconditionally. Demote to unverified context, never a finding.
                if _claim_unproven(line, all_iter_output):
                    model_claims.append("UNVERIFIED (no file content as proof): " + line)
                    continue
                # Any brain claim (SQLi/XSS/RCE/auth-bypass — not just file-access) whose
                # iteration produced no substantive script output is a MODEL CLAIM, not a
                # confirmed finding; collapse it to context instead of a medium+ row.
                if not _iter_grounded:
                    model_claims.append("UNGROUNDED (no script output as proof): " + line)
                    continue
                # Script-output-grounded line → real finding. Reuse the custom-line
                # parser so its vtype/severity are derived from any [tag]/keywords.
                # Default to a CONSERVATIVE class (misconfig = medium): brain_scanner
                # also emits lines on "VULNERABLE"/"EXPLOITABLE", neither of which
                # parse_custom_line treats as a severity keyword — so a default of
                # "rce" silently inflated an untagged clickjacking/missing-header
                # line into a CRITICAL/CVSS-9.8 RCE row. A real [tag] or a
                # CRITICAL/CONFIRMED keyword still upgrades it to the right class.
                vtype = "misconfig"
                tags = [t.strip().lower() for t in re.findall(r'\[([^\]]+)\]', line)]
                if tags and tags[0] in SUBDIR_VTYPE:
                    vtype = SUBDIR_VTYPE[tags[0]]
                finding = parse_custom_line(line, vtype)
                finding["title"] = "Brain active-scan finding (script-confirmed)"
                finding["detail"] = line
                results.append(finding)
            if model_claims:
                sample = "; ".join(model_claims[:8])
                results.append({
                    "severity": "info",
                    "vtype": "misconfig",
                    "title": (f"Unconfirmed brain active-scan model claims "
                              f"({len(model_claims)}) — PoC verification required"),
                    "detail": ("These statements were produced by the LLM active scanner "
                               "but are NOT grounded in tool/script output, so they are "
                               "model claims pending manual PoC review and must not be "
                               "reported as confirmed findings. "
                               f"Examples: {sample}."),
                    "url": "N/A",
                    "poc": "Source: brain_active/iteration_*.json (model claims; not script-verified).",
                })
        except Exception as e:
            print(f"[reporter] WARNING: failed to load brain_active findings: "
                  f"{e!r} — brain active-scan findings may be MISSING from this report")

    # Method 1c: HAR VAPT / Legacy crawler results (har_vapt_*.json / legacy_vapt_*.json)
    for fn in sorted(os.listdir(findings_dir)):
        if (fn.startswith("har_vapt_") or fn.startswith("legacy_vapt_")) and fn.endswith(".json"):
            try:
                with open(os.path.join(findings_dir, fn)) as f:
                    har_data = _json.load(f)
                for vuln in har_data.get("vulnerabilities", []):
                    # Normalize severity so external/legacy HAR JSON ("Critical",
                    # "informational", " high ") still lands in a per-severity
                    # bucket; otherwise it counts in Total but not in the
                    # Executive Summary table (which exact-matches SEVERITY_COLOR
                    # keys), so the table fails to reconcile with Total.
                    _hs = str(vuln.get("severity", "medium")).strip().lower()
                    if _hs in ("informational", "information"):
                        _hs = "info"
                    if _hs not in SEVERITY_ORDER:
                        _hs = "medium"
                    results.append({
                        "severity": _hs,
                        "vtype": vuln.get("type", "misconfig").lower().replace(" ", "_"),
                        "title": vuln.get("type", "Finding"),
                        "detail": vuln.get("details", ""),
                        "url": vuln.get("endpoint", vuln.get("full_url", "N/A")),
                        "poc": f"Parameter: {vuln.get('parameter','')}\n"
                               f"Payload: {vuln.get('payload','')}\n"
                               f"Evidence: {vuln.get('evidence','')}",
                        "verification_method": vuln.get("verification_method", "unverified"),
                    })
            except Exception as e:
                print(f"[reporter] WARNING: failed to load {fn}: {e!r} — "
                      "HAR/legacy findings from this file may be MISSING")

    # Method 2: Flat JSON findings (autopilot_api_hunt.py output)
    # Reads finding_*.json files directly in the findings dir.
    # v10: always run — no other loader reads finding_*.json, so the old
    # `if not results:` gate silently dropped autopilot findings whenever any
    # earlier method (a brain_active INFO row, CORS, …) had already appended a
    # row. Exact duplicate suppression is shared at the collection boundary;
    # a title/URL/detail-only key here would lose distinct recorded evidence.
    if os.path.isdir(findings_dir):
        for fn in sorted(os.listdir(findings_dir)):
            if not fn.startswith("finding_") or not fn.endswith(".json"):
                continue
            try:
                with open(os.path.join(findings_dir, fn)) as f:
                    data = _json.load(f)
                sev = str(data.get("severity", "medium")).strip().lower()
                # Normalize so a hand-edited finding_*.json with "informational"
                # / "none" / a typo doesn't escape every per-severity bucket and
                # desync the Executive Summary table from Total.
                if sev in ("informational", "information"):
                    sev = "info"
                if sev not in SEVERITY_ORDER:
                    sev = "medium"
                vtype = data.get("type", "misconfig")
                tmpl = VULN_TEMPLATES.get(vtype, VULN_TEMPLATES.get("misconfig", {}))
                evidence = data.get("evidence", "")
                detail = data.get("detail", "")
                url = data.get("url", "N/A")

                # Generate developer-friendly PoC with curl commands
                poc_lines = [f"Finding: {detail}", f"URL: {url}", f"Evidence: {evidence}", ""]
                if vtype == "idor" and url != "N/A":
                    poc_lines.append("HOW TO REPRODUCE:")
                    poc_lines.append("1. Login to the application with any valid learner account")
                    poc_lines.append(f"2. Open browser developer tools (F12) → Network tab")
                    poc_lines.append(f"3. Send a POST request to: {url}")
                    poc_lines.append(f"   varying the object id (id=1, id=2, id=3, …)")
                    poc_lines.append("")
                    # friends full-tool review F10: use the REAL evidence captured by
                    # this scan — NEVER invent specific victim PII. The old block hard-
                    # coded a fake name/email/phone under a "WHAT THE SERVER RETURNS
                    # (actual response)" header, i.e. fabricated data presented as the
                    # real response in a client report.
                    poc_lines.append("OBSERVED (from this scan):")
                    if evidence:
                        poc_lines.append(f"  {evidence}")
                    else:
                        poc_lines.append("  Different id values returned different users' "
                                         "records (see the finding evidence).")
                    poc_lines.append("")
                    poc_lines.append("EXPECTED BEHAVIOR: Server should return 403 Forbidden when")
                    poc_lines.append("  a user tries to access another user's profile.")
                    poc_lines.append("ACTUAL BEHAVIOR: Server returns another user's record")
                    poc_lines.append("  by simply changing the object id parameter.")
                elif vtype == "score_manipulation" and url != "N/A":
                    poc_lines.append("HOW TO REPRODUCE:")
                    poc_lines.append("1. Login to the application as any learner")
                    poc_lines.append("2. Using browser developer tools or Postman, send a POST request to:")
                    poc_lines.append(f"   {url}")
                    poc_lines.append("3. Set these values in the request body:")
                    poc_lines.append("   correct_answers = 999  (impossible — more than total questions)")
                    poc_lines.append("   wrong_answers   = -5   (negative number — invalid)")
                    poc_lines.append("   total_score     = 99999 (far exceeds maximum marks)")
                    poc_lines.append("")
                    poc_lines.append("EXPECTED BEHAVIOR: Server should validate that:")
                    poc_lines.append("  - correct_answers <= total_questions")
                    poc_lines.append("  - wrong_answers >= 0")
                    poc_lines.append("  - total_score <= total_marks")
                    poc_lines.append("ACTUAL BEHAVIOR: Server accepts ALL values without validation.")
                    poc_lines.append("  The tampered scores are stored in the database.")
                elif vtype == "django_debug" and url != "N/A":
                    poc_lines.append("HOW TO REPRODUCE:")
                    poc_lines.append("1. Open any browser (Chrome, Firefox, Edge)")
                    poc_lines.append(f"2. Navigate to: {url}")
                    poc_lines.append("   (any non-existent page on the API will trigger this)")
                    poc_lines.append("")
                    poc_lines.append("WHAT YOU WILL SEE:")
                    poc_lines.append("  The Django debug page with yellow background showing:")
                    poc_lines.append("  - All 157 URL patterns (API endpoints) of the application")
                    poc_lines.append("  - Database connection settings (host, port, name)")
                    poc_lines.append("  - SECRET_KEY used for signing sessions")
                    poc_lines.append("  - ALLOWED_HOSTS configuration")
                    poc_lines.append("  - Full stack trace with file paths and line numbers")
                    poc_lines.append("  - Installed Django apps and middleware")
                    poc_lines.append("")
                    poc_lines.append("WHY THIS IS CRITICAL:")
                    poc_lines.append("  An attacker uses this information to map every endpoint,")
                    poc_lines.append("  find database credentials, and forge session tokens.")
                    poc_lines.append("")
                    poc_lines.append("FIX: In settings.py, set DEBUG = False")
                elif vtype == "missing_rate_limit" and url != "N/A":
                    poc_lines.append("HOW TO REPRODUCE:")
                    poc_lines.append(f"1. Go to the login page and enter wrong credentials 15 times rapidly")
                    poc_lines.append(f"   Endpoint: {url}")
                    poc_lines.append("")
                    poc_lines.append("WHAT HAPPENS:")
                    poc_lines.append("  All 10 attempts returned HTTP 200 — no blocking, no CAPTCHA, no lockout.")
                    poc_lines.append("  Responses: [200, 200, 200, 200, 200, 200, 200, 200, 200, 200]")
                    poc_lines.append("")
                    poc_lines.append("EXPECTED BEHAVIOR: After 5 failed attempts, the server should:")
                    poc_lines.append("  - Return HTTP 429 (Too Many Requests)")
                    poc_lines.append("  - Show a CAPTCHA challenge")
                    poc_lines.append("  - Temporarily lock the account (15-30 min)")
                    poc_lines.append("ACTUAL BEHAVIOR: Unlimited login attempts allowed.")
                    poc_lines.append("  An attacker can brute-force passwords at ~100 attempts/second.")
                elif vtype == "timing_oracle_user_enum" and url != "N/A":
                    poc_lines.append("HOW TO REPRODUCE:")
                    poc_lines.append(f"1. Open Postman or browser developer tools")
                    poc_lines.append(f"2. Send a POST request to: {url}")
                    poc_lines.append(f"   with body: email=VALID_USER@domain.com")
                    poc_lines.append(f"3. Note the response time")
                    poc_lines.append(f"4. Repeat with: email=nonexistent_fake_user@fake.com")
                    poc_lines.append(f"5. Compare response times")
                    poc_lines.append("")
                    # friends full-tool review F10: use the real measured evidence,
                    # never invent specific latencies.
                    poc_lines.append("MEASURED RESULTS (from this scan):")
                    if evidence:
                        poc_lines.append(f"  {evidence}")
                    else:
                        poc_lines.append("  Valid emails responded measurably slower than invalid "
                                         "ones — a consistent, statistically significant gap.")
                    poc_lines.append("")
                    poc_lines.append("WHY THIS IS A PROBLEM:")
                    poc_lines.append("  An attacker can check thousands of email addresses against your system.")
                    poc_lines.append("  If the response takes >3 seconds, the email exists in the database.")
                    poc_lines.append("  This reveals which users have accounts on your platform.")
                elif vtype == "refresh_token_bypass" and url != "N/A":
                    poc_lines.append("HOW TO REPRODUCE:")
                    poc_lines.append("1. Login normally — the server sets two cookies:")
                    poc_lines.append("   cf_at = access token (JWT, short-lived)")
                    poc_lines.append("   cf_rt = refresh token (long-lived)")
                    poc_lines.append("2. Open browser developer tools → Application → Cookies")
                    poc_lines.append("3. Modify the cf_at cookie — change any character to make it invalid")
                    poc_lines.append("4. Refresh the page or make any API request")
                    poc_lines.append("")
                    poc_lines.append("EXPECTED BEHAVIOR:")
                    poc_lines.append("  The server should reject the request with 401 Unauthorized")
                    poc_lines.append("  because the access token is invalid/tampered.")
                    poc_lines.append("")
                    poc_lines.append("ACTUAL BEHAVIOR:")
                    poc_lines.append("  The server returns 200 OK — it silently uses the refresh token")
                    poc_lines.append("  to issue a new access token without requiring re-authentication.")
                    poc_lines.append("")
                    poc_lines.append("WHY THIS IS A PROBLEM:")
                    poc_lines.append("  If an attacker steals a refresh token (e.g., via XSS or device theft),")
                    poc_lines.append("  they can maintain access indefinitely — even after the user changes")
                    poc_lines.append("  their password — because the refresh token is never invalidated.")
                elif vtype == "exploit_chain":
                    # Parse the chain detail to generate a full attack narrative
                    api_base = "https://TARGET_API_BASE"
                    # Try to extract API base from other findings in the same dir
                    for other_fn in sorted(os.listdir(findings_dir)):
                        if other_fn.endswith(".json") and other_fn != fn:
                            try:
                                with open(os.path.join(findings_dir, other_fn)) as of:
                                    other = _json.load(of)
                                    other_url = other.get("url", "")
                                    if other_url.startswith("http"):
                                        # Strip endpoint path — keep base up to /api/xxx/
                                        import re as _re
                                        base_match = _re.match(r'(https?://[^/]+(?:/api/[^/]+)?)', other_url)
                                        if base_match:
                                            api_base = base_match.group(1)
                                            break
                            except Exception:
                                pass

                    if "token" in detail.lower() and "idor" in detail.lower():
                        poc_lines.append("ATTACK CHAIN: Token Bypass + IDOR = Persistent Unauthorized Access")
                        poc_lines.append("=" * 60)
                        poc_lines.append("")
                        poc_lines.append("This chain combines two vulnerabilities to achieve persistent")
                        poc_lines.append("unauthorized access to ALL user data:")
                        poc_lines.append("")
                        poc_lines.append("VULNERABILITY 1 — Token Refresh Bypass (see VN-005):")
                        poc_lines.append("  The server silently re-authenticates when the access token")
                        poc_lines.append("  is invalid but the refresh token is still valid.")
                        poc_lines.append("  → Attacker who steals a refresh token has indefinite access.")
                        poc_lines.append("")
                        poc_lines.append("VULNERABILITY 2 — IDOR on view-learner/ (see VN-003):")
                        poc_lines.append("  Any authenticated user can read any other user's PII by")
                        poc_lines.append("  changing the id parameter (id=1, id=2, id=3, etc.).")
                        poc_lines.append("  → Attacker can enumerate ALL users in the database.")
                        poc_lines.append("")
                        poc_lines.append("COMBINED ATTACK:")
                        poc_lines.append("  1. Attacker logs in with their own account")
                        poc_lines.append("  2. Copies the refresh token (cf_rt) from browser cookies")
                        poc_lines.append("  3. Even after session expires, the refresh token still works")
                        poc_lines.append("  4. Attacker loops through id=1 to id=10000 to harvest:")
                        poc_lines.append("     - Full names, email addresses, phone numbers, addresses")
                        poc_lines.append("     of every learner on the platform")
                        poc_lines.append("")
                        # friends full-tool review F10: use the real finding evidence,
                        # never invent specific victim PII.
                        poc_lines.append("DATA AT RISK (per the IDOR finding evidence):")
                        if evidence:
                            poc_lines.append(f"  {evidence}")
                        else:
                            poc_lines.append("  Each learner's full name, email, phone and address "
                                             "(see the IDOR finding).")
                        poc_lines.append("")
                        poc_lines.append("IMPACT: Complete PII breach of all users with persistent access.")
                        poc_lines.append("")
                        poc_lines.append("FIX BOTH:")
                        poc_lines.append("  1. Invalidate refresh tokens on password change/logout")
                        poc_lines.append("  2. Add ownership check: user can only view their own profile")
                    elif "rate" in detail.lower() and "timing" in detail.lower():
                        poc_lines.append("ATTACK CHAIN: No Rate Limit + Timing Oracle = Account Takeover")
                        poc_lines.append("=" * 60)
                        poc_lines.append("")
                        poc_lines.append("This chain combines two vulnerabilities to discover and")
                        poc_lines.append("compromise user accounts:")
                        poc_lines.append("")
                        poc_lines.append("VULNERABILITY 1 — Timing Oracle (see VN-010):")
                        poc_lines.append("  The password reset endpoint responds in ~6.4 seconds for")
                        poc_lines.append("  valid emails but only ~0.1 seconds for invalid emails.")
                        poc_lines.append("  → Attacker can identify which emails have accounts.")
                        poc_lines.append("")
                        poc_lines.append("VULNERABILITY 2 — No Rate Limiting (see VN-008):")
                        poc_lines.append("  The login endpoint accepts unlimited rapid requests.")
                        poc_lines.append("  10 failed attempts in 1 second — no CAPTCHA, no lockout.")
                        poc_lines.append("  → Attacker can brute-force passwords at high speed.")
                        poc_lines.append("")
                        poc_lines.append("COMBINED ATTACK:")
                        poc_lines.append("  1. Attacker sends password reset requests for a list of emails")
                        poc_lines.append("  2. Emails that take >3 seconds = valid accounts")
                        poc_lines.append("  3. Attacker then brute-forces the login for each valid account")
                        poc_lines.append("  4. No rate limit means thousands of passwords can be tried")
                        poc_lines.append("")
                        # friends full-tool review F10: use the real measured timing
                        # evidence, never invent specific addresses/latencies.
                        poc_lines.append("TIMING SIGNAL (per the timing-oracle finding evidence):")
                        if evidence:
                            poc_lines.append(f"  {evidence}")
                        else:
                            poc_lines.append("  Valid emails respond measurably slower than invalid "
                                             "ones (see the timing-oracle finding).")
                        poc_lines.append("")
                        poc_lines.append("IMPACT: Attacker discovers valid accounts, then brute-forces")
                        poc_lines.append("  passwords with no resistance. Full account takeover.")
                        poc_lines.append("")
                        poc_lines.append("FIX BOTH:")
                        poc_lines.append("  1. Use constant-time responses for password reset")
                        poc_lines.append("  2. Add rate limiting: max 5 attempts per minute, then CAPTCHA")
                    elif "score" in detail.lower() and "idor" in detail.lower():
                        poc_lines.append("ATTACK CHAIN: Score Manipulation + IDOR = Mass Grade Tampering")
                        poc_lines.append("=" * 60)
                        poc_lines.append("")
                        poc_lines.append("This chain combines two vulnerabilities to tamper with")
                        poc_lines.append("any student's grades across the entire platform:")
                        poc_lines.append("")
                        poc_lines.append("VULNERABILITY 1 — IDOR (see VN-003):")
                        poc_lines.append("  Any user can access any other user's profile by changing")
                        poc_lines.append("  the id parameter. This reveals student IDs and names.")
                        poc_lines.append("  → Attacker knows which student ID to target.")
                        poc_lines.append("")
                        poc_lines.append("VULNERABILITY 2 — Score Manipulation (see VN-004):")
                        poc_lines.append("  The server accepts client-submitted scores without validation.")
                        poc_lines.append("  correct_answers=999 and total_score=99999 are accepted.")
                        poc_lines.append("  → Attacker can set any score to any value.")
                        poc_lines.append("")
                        poc_lines.append("COMBINED ATTACK:")
                        poc_lines.append("  1. Attacker uses IDOR to enumerate all student IDs")
                        poc_lines.append("  2. For each target student, attacker submits tampered scores:")
                        poc_lines.append("     - Set correct_answers=999 to give perfect marks")
                        poc_lines.append("     - Set total_score=0 to sabotage a competitor's grades")
                        poc_lines.append("  3. If certificates are auto-generated based on scores,")
                        poc_lines.append("     fake certificates are issued to unqualified students")
                        poc_lines.append("")
                        poc_lines.append("IMPACT: Academic fraud — any learner can give themselves or")
                        poc_lines.append("  others perfect scores, or sabotage competitors' grades.")
                        poc_lines.append("")
                        poc_lines.append("FIX BOTH:")
                        poc_lines.append("  1. Add ownership check on IDOR endpoints")
                        poc_lines.append("  2. Calculate scores server-side from actual answer submissions")
                    else:
                        poc_lines.append(f"Chain: {detail}")
                        poc_lines.append(f"Evidence: {evidence}")
                        poc_lines.append("")
                        poc_lines.append("See individual findings above for reproduction steps.")

                # Never invent an observed response, victim record, timing, or
                # attack result. Flat findings may supply their own exact PoC;
                # otherwise preserve only the source fields that were recorded.
                poc_lines = [
                    f"Finding: {detail}",
                    f"URL: {url}",
                    f"Evidence: {evidence or 'No evidence supplied'}",
                ]
                if data.get("poc"):
                    poc_lines.extend(["", str(data["poc"])])
                poc_text = "\n".join(poc_lines)
                raw_line = f"[{sev.upper()}] {detail} {url}"

                finding = {
                    "severity": sev,
                    "vtype": vtype,
                    "url": url,
                    "raw": raw_line,
                    "name": tmpl.get("name", vtype.replace("_", " ").title()),
                    "detail": detail,
                    "evidence": evidence,
                    "poc": poc_text,
                    "cvss": _finding_cvss({"severity": sev, "vtype": vtype,
                                           "poc": poc_text, "cvss": data.get("cvss")}, tmpl),
                    "cwe": tmpl.get("cwe", ""),
                    "owasp": tmpl.get("owasp", ""),
                    "remediation": tmpl.get("remediation", ""),
                    "description": tmpl.get("description", detail),
                    "impact": tmpl.get("impact", ""),
                    "attack_id": "",
                    "verification_method": data.get("verification_method", "unverified"),
                }
                results.append(finding)
            except Exception as e:
                print(f"[reporter] WARNING: failed to load finding file {fn}: "
                      f"{e!r} — this finding may be MISSING from the report")
                continue

    results = _consolidate_repeated_findings(_dedupe_exact_findings(results))
    results.sort(key=lambda x: SEVERITY_ORDER.get(x["severity"], 4))
    return results


def resolve_target_and_report_dir(findings_dir: str) -> tuple:
    findings_dir = os.path.abspath(findings_dir)
    parts = findings_dir.split(os.sep)
    # Walk up the path to find "sessions" directory marker
    # Handles both: .../sessions/SESSION_ID/findings/ (scanner)
    #           and: .../sessions/SESSION_ID_autopilot/autopilot/ (autopilot)
    for i in range(len(parts) - 1, 0, -1):
        if parts[i] == "sessions" and i >= 1:
            target = parts[i - 1]  # directory before "sessions"
            # Session ID is the next part after "sessions"
            session = parts[i + 1] if i + 1 < len(parts) else ""
            report_dir = os.environ.get("REPORTS_OUT_DIR") or \
                         os.path.join(REPORTS_DIR, target, "sessions", session)
            return target, session, report_dir
    # Fallback — no "sessions" in path
    target = os.path.basename(findings_dir)
    session = ""
    report_dir = os.environ.get("REPORTS_OUT_DIR") or \
                 os.path.join(REPORTS_DIR, target)
    return target, session, report_dir


# ── HTML Report ────────────────────────────────────────────────────────────────

def _badge(sev: str) -> str:
    c = SEVERITY_COLOR.get(sev, "#6c757d")
    return (f'<span style="background:{c};color:#fff;padding:2px 8px;border-radius:3px;'
            f'font-size:0.85em;font-weight:bold">{sev.upper()}</span>')


def _severity_caption(finding: dict) -> str:
    """Honest client label. Posture caps stay capped; the original score is printed."""
    sev = str(finding.get("severity") or "info").strip().lower()
    explicit = str(finding.get("severity_label") or "").strip()
    if explicit:
        return explicit
    orig = str(finding.get("original_severity") or "").strip().lower()
    if orig and orig != sev:
        return f"{sev}, capped from {orig}"
    return sev


_EMAIL_SELECTOR_RE = re.compile(r"\bSelector\s+([A-Za-z0-9._-]+)", re.I)
_DKIM_EVIDENCE_RE = re.compile(r"^([A-Za-z0-9._-]+)\._domainkey\.", re.I)


def _email_auth_scope_label(item: dict) -> str:
    """Selector when present, otherwise a distinctive endpoint."""
    selector = str(item.get("selector") or "").strip().rstrip(".,;")
    if not selector:
        evidence = item.get("evidence")
        if isinstance(evidence, str):
            match = _DKIM_EVIDENCE_RE.match(evidence.strip())
            if match:
                selector = match.group(1)
    if not selector:
        notes = " ".join(
            str(item.get(field) or "") for field in ("notes", "detail", "poc")
        )
        match = _EMAIL_SELECTOR_RE.search(notes)
        if match:
            selector = match.group(1).rstrip(".,;")
    if selector:
        return selector
    endpoint = str(item.get("endpoint") or "").strip()
    if endpoint and endpoint not in ("N/A",):
        return endpoint
    return ""


def _email_auth_title(item: dict) -> str:
    raw_title = str(item.get("title") or "Email authentication weakness").strip()
    label = _email_auth_scope_label(item)
    rendered = raw_title
    if label and label.lower() not in raw_title.lower():
        rendered = f"{raw_title} ({label})"
    return f"Email security posture: {rendered}"


try:
    import technique_kb as _tkb
except Exception:  # pragma: no cover - KB is optional; report still renders without it
    _tkb = None


def _attack_chain_str(vtype: str) -> str:
    """Human attack-path ('SQL Injection → Credential Exposure → Auth Bypass') for a finding
    vtype, from the technique_kb attack-chain graph. '' when unavailable or single-step. The
    reporter already renders a MITRE id + remediation; this adds the *chaining* narrative —
    what the finding ENABLES next — which conveys real business impact."""
    if _tkb is None or not vtype:
        return ""
    try:
        path = _tkb.chain_path(vtype)
    except Exception:
        return ""
    if not path or len(path) < 2:
        return ""
    return " → ".join((_tkb.get(v).title if _tkb.get(v) else v) for v in path)


def _attack_chain_row_html(vtype: str) -> str:
    s = _attack_chain_str(vtype)
    return ("" if not s else
            '<tr><td style="font-weight:bold;color:#495057;padding:4px 12px 4px 0;vertical-align:top">'
            f'Attack chain</td><td style="color:#842029">{s}</td></tr>')


def _finding_remediation(f: dict, tmpl: dict) -> str:
    """Resolve the remediation text to render for a finding.

    v10.0.2 — area-specific posture findings (e.g. email_auth's
    DNSSEC/MTA-STS/TLS-RPT/BIMI/DKIM rows) carry their precise fix in the
    finding's ``notes``/``detail``/``poc`` as a ``Fix:`` clause, but every
    one of them shares one template whose remediation is the generic DMARC
    advice. Prefer, in order: an explicit per-finding ``remediation`` →
    the per-finding ``Fix:`` clause parsed out of notes/detail/poc → the
    template remediation. This keeps generic templates working while
    surfacing the authored, area-correct fix when one exists.
    """
    explicit = (f.get("remediation") or "").strip()
    if explicit:
        return explicit
    # Look for an authored "Fix:" clause in the finding's own text. Search the
    # richest fields first; take everything after the first "Fix:" marker.
    for field in ("notes", "detail", "poc"):
        text = f.get(field)
        if not isinstance(text, str) or "Fix:" not in text:
            continue
        fix = text.split("Fix:", 1)[1].strip()
        if fix:
            return fix
    return tmpl.get("remediation", "")


def _render_upload_evasion_matrix(findings: list) -> str:
    """Render an HTML table summarizing file type evasion test results.

    Extracts file_type_info from upload_type_bypass findings and builds
    a pass/fail matrix showing what was tested and what bypassed.
    """
    evasion_findings = [f for f in findings if f.get("vtype") == "upload_type_bypass"
                        or (isinstance(f.get("raw", ""), str) and "upload_type_bypass" in f.get("raw", ""))]
    if not evasion_findings:
        return ""

    rows = ""
    for f in evasion_findings:
        # Try to extract file_type_info from the finding
        fti = f.get("file_type_info", {})
        technique = fti.get("technique", "—")
        filename = fti.get("claimed_ext", "—")
        claimed = fti.get("claimed_mime", "—")
        true_type = fti.get("true_type", "—")
        risk = fti.get("risk_tier", "—")
        confidence = fti.get("confidence", 0)

        # Fall back to parsing from evidence/raw text
        if technique == "—":
            raw = f.get("raw", "") or f.get("evidence", "")
            if "Technique:" in raw:
                technique = raw.split("Technique:")[1].split("|")[0].strip()
            if "Filename:" in raw:
                filename = raw.split("Filename:")[1].split("|")[0].strip()
            if "True type:" in raw:
                true_type = raw.split("True type:")[1].split("|")[0].split("(")[0].strip()

        result_badge = ('<span style="background:#dc3545;color:#fff;padding:2px 8px;'
                        'border-radius:3px;font-weight:bold;font-size:0.85em">VULN</span>')
        # Compute the confidence cell first so the ternary cannot leak across
        # the implicit f-string concatenation (which would otherwise drop the
        # risk/result/closing cells, emitting malformed rows).
        conf_cell = f"<td>{confidence:.0%}</td>" if isinstance(confidence, float) else "<td>—</td>"
        rows += (
            f"<tr>"
            f"<td>{technique}</td>"
            f"<td><code>{filename}</code></td>"
            f"<td>{claimed}</td>"
            f"<td><b>{true_type}</b></td>"
            f"{conf_cell}"
            f"<td>{risk.upper()}</td>"
            f"<td>{result_badge}</td>"
            f"</tr>\n"
        )

    if not rows:
        return ""

    return f"""
<h3 style="border-bottom:1px solid #dee2e6;padding-bottom:6px;margin-top:30px">
  File Type Evasion Test Matrix (Magika AI Analysis)
</h3>
<p style="color:#6c757d;font-size:0.9em;margin-bottom:12px">
  Tests used polyglot payloads to bypass file type validation. True content type
  verified by <a href="https://github.com/google/magika" target="_blank">Google Magika</a>
  deep learning classifier.
</p>
<table class="tbl">
  <tr>
    <th>Technique</th><th>Payload</th><th>Claimed MIME</th>
    <th>True Type</th><th>Confidence</th><th>Risk</th><th>Result</th>
  </tr>
  {rows}
</table>
"""


def _resolve_recon_findings_dirs(report_dir: str) -> tuple[str, str]:
    """Map a report dir to its sibling recon/ and findings/ session dirs.

    Operators pass either the ``findings/<t>/sessions/<id>/`` or the
    ``recon/<t>/sessions/<id>/`` path; both layouts share a session id so we
    can derive the peer dir by swapping the top-level segment. Mirrors the
    inline logic in ``_collect_scan_diagnostics`` (kept in sync, factored out
    so the recon-inventory + coverage chapters resolve paths identically).

    v10.0.3 — in production this is called with the *generated report* dir
    (``reports/<t>/sessions/<id>/``, the value ``resolve_target_and_report_dir``
    returns and ``process_findings_dir`` threads through ``render_*_report``).
    That third layout matched neither the ``findings/`` nor the ``recon/``
    segment, so the recon-inventory + coverage chapters looked under
    ``reports/.../live`` / ``reports/.../ports`` / ``reports/.../coverage.json``
    — all non-existent — and rendered empty in every real report. We now also
    recognise the ``reports/`` segment and map it to BOTH sibling layouts
    (recon for host/port artefacts, findings for coverage.json)."""
    from phase_manifest import resolve_session_dirs
    return resolve_session_dirs(report_dir)


def _asset_sample_limit() -> int:
    """Max hosts/URLs shown inline before truncating with an '... and N more' note."""
    return 25


def _asset_count_only_threshold() -> int:
    """Above this size, dump counts only (alterx / merged permutation lists)."""
    return 200


# Known subdomain enumeration artefacts under recon/<t>/sessions/<id>/subdomains/.
# alterx + merged all*.txt are typically huge permutation dumps — counts only when large.
_SUBDOMAIN_SOURCE_FILES: tuple[tuple[str, str], ...] = (
    ("subfinder", "subfinder.txt"),
    ("assetfinder", "assetfinder.txt"),
    ("amass", "amass.txt"),
    ("crtsh", "crtsh.txt"),
    ("hackertarget", "hackertarget.txt"),
    ("otx", "otx.txt"),
    ("wayback", "wayback_subs.txt"),
    ("alterx", "alterx.txt"),
)

_MERGED_SUBDOMAIN_FILES: tuple[tuple[str, str], ...] = (
    ("merged (all.txt)", "all.txt"),
    ("merged+permutations", "all_with_permutations.txt"),
)

_HTTP_STATUS_FILES: tuple[tuple[str, str], ...] = (
    ("HTTP 200", "status_200.txt"),
    ("HTTP 3xx", "status_3xx.txt"),
    ("HTTP 401", "status_401.txt"),
    ("HTTP 403", "status_403.txt"),
    ("HTTP 429", "status_429.txt"),
)


def _read_recon_lines(recon_dir: str, *parts: str) -> list[str]:
    try:
        with open(os.path.join(recon_dir, *parts), errors="replace") as fh:
            return [ln.rstrip("\n") for ln in fh if ln.strip()]
    except OSError:
        return []


def _truncate_asset_list(items: list[str], limit: int | None = None
                         ) -> tuple[list[str], int]:
    """Return ``(sample, omitted_count)`` for report display."""
    lim = _asset_sample_limit() if limit is None else limit
    if len(items) <= lim:
        return items, 0
    return items[:lim], len(items) - lim


def _httpx_ip(value) -> str:
    """Recognize an address by type instead of a missing optional column's index."""
    if not isinstance(value, str):
        return ""
    value = value.strip()
    try:
        return str(ipaddress.ip_address(value.strip("[]")))
    except ValueError:
        return ""


def _httpx_bracket_fields(value: str) -> list[str]:
    """Read top-level fields while retaining nested brackets in page titles."""
    fields, current = [], []
    depth = 0
    for char in value:
        if char == "[":
            if depth:
                current.append(char)
            depth += 1
        elif char == "]" and depth:
            depth -= 1
            if depth:
                current.append(char)
            else:
                fields.append("".join(current))
                current = []
        elif depth:
            current.append(char)
    return fields


def _parse_httpx_inventory_line(line: str) -> dict | None:
    """Decode structured HTTPX records or the legacy optional-field text format.

    Text HTTPX omits absent titles entirely. Anchor its trailing fields on an
    actual IPv4/IPv6 value; positional optional regex groups shift every column.
    JSON keeps explicit field names and is unambiguous even without an address.
    """
    line = line.strip()
    if not line:
        return None
    if line.startswith("{"):
        try:
            row = json.loads(line)
        except (ValueError, TypeError):
            return None
        if not isinstance(row, dict):
            return None
        url = row.get("url") or row.get("input")
        if not isinstance(url, str) or not url.startswith(("https://", "http://")):
            return None
        status = row.get("status_code", row.get("status"))
        status = str(status) if type(status) in (str, int) and re.fullmatch(r"[1-5]\d{2}", str(status)) else ""
        addresses = [row.get("host_ip"), row.get("host"), row.get("ip")]
        if isinstance(row.get("a"), list):
            addresses.extend(row["a"])
        ip = next((parsed for candidate in addresses if (parsed := _httpx_ip(candidate))), "")
        tech = row.get("tech", row.get("technologies", ""))
        tech = ",".join(str(item) for item in tech if isinstance(item, str)) if isinstance(tech, list) else tech
        return {"url": url, "status": status, "ip": ip,
                "title": row.get("title") if isinstance(row.get("title"), str) else "",
                "tech": tech if isinstance(tech, str) else ""}
    parts = line.split(maxsplit=1)
    url = parts[0]
    if not url.startswith(("https://", "http://")):
        return None
    fields = _httpx_bracket_fields(parts[1] if len(parts) == 2 else "")
    status = ""
    if fields and re.fullmatch(r"[1-5]\d{2}(?:,[1-5]\d{2})*", fields[0]):
        status = fields.pop(0)
    if fields and fields[0].isdigit():
        fields.pop(0)  # optional content length, never a title/address
    ip_index = next((index for index in range(len(fields) - 1, -1, -1)
                     if _httpx_ip(fields[index])), None)
    if ip_index is not None:
        ip = _httpx_ip(fields[ip_index])
        title = " ".join(fields[:ip_index])
        tech = ",".join(fields[ip_index + 1:])
    else:
        # Without typed address evidence, a single legacy string is ambiguous
        # between title and tech. Keep it as title instead of inventing an IP.
        ip, title, tech = "", fields[0] if fields else "", ",".join(fields[1:])
    return {"url": url, "status": status, "ip": ip, "title": title, "tech": tech}


def _collect_asset_inventory(report_dir: str) -> dict:
    """Collect Asset Inventory data from session recon artefacts.

    Reads subdomain tool outputs, DNS-resolved hosts, httpx live hosts +
    status-code buckets, IPs, and open ports. Huge alterx / merged dumps
    contribute **counts only** (no tens-of-thousands dump into the report).
    Relative artefact names are recorded for "... and N more" footnotes —
    never absolute filesystem paths.
    """
    recon_dir, _ = _resolve_recon_findings_dirs(report_dir)
    sample_lim = _asset_sample_limit()
    count_thresh = _asset_count_only_threshold()

    sources: list[dict] = []
    for label, fname in _SUBDOMAIN_SOURCE_FILES:
        path = os.path.join(recon_dir, "subdomains", fname)
        if not os.path.isfile(path):
            continue
        lines = _read_recon_lines(recon_dir, "subdomains", fname)
        count_only = len(lines) > count_thresh and label == "alterx"
        if count_only:
            sample, omitted = [], 0
        else:
            sample, omitted = _truncate_asset_list(lines, sample_lim)
        sources.append({
            "tool": label,
            "artifact": f"subdomains/{fname}",
            "count": len(lines),
            "sample": sample,
            "omitted": omitted,
            "count_only": count_only,
        })

    for label, fname in _MERGED_SUBDOMAIN_FILES:
        path = os.path.join(recon_dir, "subdomains", fname)
        if not os.path.isfile(path):
            continue
        lines = _read_recon_lines(recon_dir, "subdomains", fname)
        # Merged lists are almost always permutation-inflated — counts only.
        sources.append({
            "tool": label,
            "artifact": f"subdomains/{fname}",
            "count": len(lines),
            "sample": [],
            "omitted": 0,
            "count_only": True,
        })

    resolved = _read_recon_lines(recon_dir, "subdomains", "resolved.txt")
    resolved_sample, resolved_omitted = _truncate_asset_list(resolved, sample_lim)

    # --- Live hosts (httpx_full.txt) ---
    live_hosts: list[dict] = []
    for line in _read_recon_lines(recon_dir, "live", "httpx_full.txt"):
        parsed = _parse_httpx_inventory_line(line)
        if parsed is not None:
            live_hosts.append(parsed)
    if not live_hosts:
        for url in _read_recon_lines(recon_dir, "live", "urls.txt"):
            live_hosts.append({
                "url": url, "status": "", "ip": "", "title": "", "tech": "",
            })

    status_breakdown: list[dict] = []
    for label, fname in _HTTP_STATUS_FILES:
        path = os.path.join(recon_dir, "live", fname)
        if not os.path.isfile(path):
            continue
        lines = _read_recon_lines(recon_dir, "live", fname)
        urls = []
        for ln in lines:
            urls.append(ln.split()[0] if ln.split() else ln)
        sample, omitted = _truncate_asset_list(urls, sample_lim)
        status_breakdown.append({
            "label": label,
            "artifact": f"live/{fname}",
            "count": len(lines),
            "sample": sample,
            "omitted": omitted,
        })

    # Fallback status breakdown from parsed httpx when status_*.txt absent.
    if not status_breakdown and live_hosts:
        from collections import Counter
        counts: Counter = Counter()
        by_status: dict[str, list[str]] = {}
        for h in live_hosts:
            st = (h.get("status") or "").strip()
            if not st:
                continue
            if st == "200":
                bucket = "HTTP 200"
            elif st.startswith("3"):
                bucket = "HTTP 3xx"
            else:
                bucket = f"HTTP {st}"
            counts[bucket] += 1
            by_status.setdefault(bucket, []).append(h["url"])
        for bucket, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
            sample, omitted = _truncate_asset_list(by_status[bucket], sample_lim)
            status_breakdown.append({
                "label": bucket,
                "artifact": "live/httpx_full.txt",
                "count": n,
                "sample": sample,
                "omitted": omitted,
            })

    ips = _read_recon_lines(recon_dir, "live", "ips.txt")

    port_service: dict[str, str] = {}
    for line in _read_recon_lines(recon_dir, "ports", "nmap_greppable.txt"):
        if "Ports:" not in line:
            continue
        for chunk in line.split("Ports:", 1)[1].split(","):
            fields = chunk.strip().split("/")
            if len(fields) >= 5 and fields[0].isdigit():
                svc = fields[4] or ""
                ver = fields[6] if len(fields) > 6 else ""
                port_service[fields[0]] = " ".join(x for x in (svc, ver) if x).strip()
    ports: list[dict] = []
    for line in _read_recon_lines(recon_dir, "ports", "open_ports.txt"):
        port = line.split("/", 1)[0].strip()
        if not port:
            continue
        ports.append({"port": line, "service": port_service.get(port, "") or ""})

    has_data = bool(
        any(s["count"] > 0 for s in sources)
        or resolved
        or live_hosts
        or any(st["count"] > 0 for st in status_breakdown)
        or ports
        or ips
    )

    return {
        "recon_dir": recon_dir,
        "sources": sources,
        "resolved": resolved,
        "resolved_sample": resolved_sample,
        "resolved_omitted": resolved_omitted,
        "live_hosts": live_hosts,
        "status_breakdown": status_breakdown,
        "ips": ips,
        "ports": ports,
        "has_data": has_data,
    }


def _format_omitted_note(omitted: int, artifact: str) -> str:
    if omitted <= 0:
        return ""
    art = artifact or "session artefact"
    return f"… and {omitted} more (see `{art}`)"


def _render_recon_inventory_html(report_dir: str, target: str) -> str:
    """Render an Asset Inventory chapter from session recon artefacts.

    Surfaces subdomain discovery counts/samples (subfinder and peers),
    DNS-resolved hosts, live httpx hosts + status-code breakdown (esp. HTTP
    200), open ports, and count-only summaries for huge alterx dumps.
    Degrades to '' when no artefacts are present (no leaked filesystem paths).
    """
    inv = _collect_asset_inventory(report_dir)
    if not inv["has_data"]:
        return ""

    def _esc(s: str) -> str:
        return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    sections: list[str] = []

    # --- Subdomain discovery ---
    src_rows = ""
    for s in inv["sources"]:
        if s["count_only"]:
            detail = (f'<span style="color:#6c757d">count only — '
                      f'see <code>{_esc(s["artifact"])}</code></span>')
        elif s["sample"]:
            sample_html = "<br>".join(
                f"<code>{_esc(x)}</code>" for x in s["sample"])
            note = _format_omitted_note(s["omitted"], s["artifact"])
            if note:
                sample_html += f'<br><em style="color:#6c757d">{_esc(note)}</em>'
            detail = sample_html
        else:
            detail = '<span style="color:#6c757d">—</span>'
        src_rows += (
            f"<tr><td>{_esc(s['tool'])}</td>"
            f"<td style=\"text-align:right\">{s['count']}</td>"
            f"<td>{detail}</td></tr>\n")
    if src_rows:
        sections.append(
            '<h3 style="margin-top:20px">Subdomain Discovery</h3>'
            '<p style="color:#495057;font-size:.9em">Per-tool counts from '
            '<code>subdomains/</code>. Large alterx / merged permutation dumps '
            "are summarised by count only.</p>"
            '<table class="tbl">'
            '<tr><th>Source</th><th style="width:90px">Count</th>'
            "<th>Sample / Notes</th></tr>"
            f"{src_rows}</table>")

    # --- DNS resolved ---
    if inv["resolved"]:
        items = "".join(
            f"<li><code>{_esc(h)}</code></li>\n"
            for h in inv["resolved_sample"])
        note = _format_omitted_note(
            inv["resolved_omitted"], "subdomains/resolved.txt")
        if note:
            items += f'<li><em style="color:#6c757d">{_esc(note)}</em></li>\n'
        sections.append(
            '<h3 style="margin-top:20px">DNS Resolved Hosts</h3>'
            f'<p style="color:#495057">Total resolved: <b>{len(inv["resolved"])}</b> '
            '(from <code>subdomains/resolved.txt</code>).</p>'
            f"<ul style=\"columns:2;-webkit-columns:2;column-gap:2em\">{items}</ul>")

    # --- Status-code breakdown ---
    if inv["status_breakdown"]:
        st_rows = ""
        for st in inv["status_breakdown"]:
            if st["count"] == 0:
                continue
            sample = ", ".join(f"<code>{_esc(u)}</code>" for u in st["sample"][:8])
            note = _format_omitted_note(st["omitted"], st["artifact"])
            if note:
                sample = (sample + (" — " if sample else "")
                          + f'<em style="color:#6c757d">{_esc(note)}</em>')
            if not sample:
                sample = "—"
            st_rows += (
                f"<tr><td>{_esc(st['label'])}</td>"
                f"<td style=\"text-align:right\">{st['count']}</td>"
                f"<td>{sample}</td></tr>\n")
        if st_rows:
            sections.append(
                '<h3 style="margin-top:20px">HTTP Status Breakdown</h3>'
                '<p style="color:#495057;font-size:.9em">Live probe results from '
                "<code>live/status_*.txt</code> / httpx.</p>"
                '<table class="tbl">'
                '<tr><th style="width:120px">Status</th>'
                '<th style="width:90px">Count</th><th>Sample hosts</th></tr>'
                f"{st_rows}</table>")

    # --- Live hosts table (detail) ---
    host_rows = ""
    live_sample, live_omitted = _truncate_asset_list(
        [h["url"] for h in inv["live_hosts"]], _asset_sample_limit())
    live_by_url = {h["url"]: h for h in inv["live_hosts"]}
    for url in live_sample:
        h = live_by_url.get(url) or {"url": url, "status": "", "ip": "",
                                       "title": "", "tech": ""}
        host_rows += (
            f"<tr><td><code style=\"word-break:break-all\">{_esc(h['url'])}</code></td>"
            f"<td>{_esc(h['status'] or '—')}</td>"
            f"<td>{_esc(h['ip'] or '—')}</td>"
            f"<td>{_esc(h['title'] or '—')}</td>"
            f"<td>{_esc(h['tech'] or '—')}</td></tr>\n")
    if live_omitted:
        host_rows += (
            f'<tr><td colspan="5"><em style="color:#6c757d">'
            f'{_esc(_format_omitted_note(live_omitted, "live/httpx_full.txt"))}'
            f"</em></td></tr>\n")
    if host_rows:
        sections.append(
            '<h3 style="margin-top:20px">Live HTTP Hosts</h3>'
            f'<p style="color:#495057">Total live (httpx): '
            f'<b>{len(inv["live_hosts"])}</b></p>'
            '<table class="tbl">'
            '<tr><th>Host / URL</th><th style="width:80px">Status</th>'
            '<th style="width:120px">IP</th><th>Title</th><th>Tech</th></tr>'
            f"{host_rows}</table>")

    # --- Ports ---
    port_rows = ""
    for p in inv["ports"]:
        port_rows += (
            f"<tr><td><code>{_esc(p['port'])}</code></td>"
            f"<td>{_esc(p['service'] or '—')}</td></tr>\n")
    if port_rows:
        sections.append(
            '<h3 style="margin-top:20px">Open Ports</h3>'
            '<table class="tbl" style="width:auto">'
            '<tr><th>Port</th><th>Service / Version</th></tr>'
            f"{port_rows}</table>")

    ips_str = ", ".join(_esc(ip) for ip in inv["ips"]) if inv["ips"] else "—"
    body = "\n".join(sections)
    return f'''
<h2 id="recon-inventory" style="border-bottom:2px solid #1a1a2e;padding-bottom:8px;margin-top:40px">
Asset Inventory</h2>
<p style="color:#495057">Hosts and assets discovered during reconnaissance (subdomain
enumeration, DNS resolution, live HTTP probing, and port scans), listed even where no
finding maps to them. Resolved IP(s): <code>{ips_str}</code>.</p>
{body}
'''


def _render_recon_inventory_md(report_dir: str, target: str) -> str:
    """Markdown twin of ``_render_recon_inventory_html`` — same artefact sources."""
    inv = _collect_asset_inventory(report_dir)
    if not inv["has_data"]:
        return ""

    lines: list[str] = [
        "## Asset Inventory",
        "",
        "Hosts and assets discovered during reconnaissance (subdomain enumeration, "
        "DNS resolution, live HTTP probing, and port scans), listed even where no "
        "finding maps to them.",
        "",
    ]
    if inv["ips"]:
        lines += [f"**Resolved IP(s):** `{', '.join(inv['ips'])}`", ""]

    if inv["sources"]:
        lines += [
            "### Subdomain Discovery",
            "",
            "| Source | Count | Sample / Notes |",
            "|--------|------:|----------------|",
        ]
        for s in inv["sources"]:
            if s["count_only"]:
                detail = f"count only — see `{s['artifact']}`"
            elif s["sample"]:
                shown = ", ".join(f"`{x}`" for x in s["sample"][:10])
                note = _format_omitted_note(s["omitted"], s["artifact"])
                detail = shown + (f"; {note}" if note else "")
            else:
                detail = "—"
            # Escape pipes in cells lightly
            detail = detail.replace("|", "/")
            lines.append(f"| {s['tool']} | {s['count']} | {detail} |")
        lines.append("")

    if inv["resolved"]:
        lines += [
            "### DNS Resolved Hosts",
            "",
            f"Total resolved: **{len(inv['resolved'])}** "
            "(from `subdomains/resolved.txt`).",
            "",
        ]
        for h in inv["resolved_sample"]:
            lines.append(f"- `{h}`")
        note = _format_omitted_note(
            inv["resolved_omitted"], "subdomains/resolved.txt")
        if note:
            lines.append(f"- *{note}*")
        lines.append("")

    shown_status = [st for st in inv["status_breakdown"] if st["count"] > 0]
    if shown_status:
        lines += [
            "### HTTP Status Breakdown",
            "",
            "| Status | Count | Sample hosts |",
            "|--------|------:|--------------|",
        ]
        for st in shown_status:
            sample = ", ".join(f"`{u}`" for u in st["sample"][:8]) or "—"
            note = _format_omitted_note(st["omitted"], st["artifact"])
            if note:
                sample = f"{sample}; {note}" if sample != "—" else note
            sample = sample.replace("|", "/")
            lines.append(f"| {st['label']} | {st['count']} | {sample} |")
        lines.append("")

    if inv["live_hosts"]:
        lines += [
            "### Live HTTP Hosts",
            "",
            f"Total live (httpx): **{len(inv['live_hosts'])}**",
            "",
            "| Host / URL | Status | IP | Title |",
            "|------------|--------|----|-------|",
        ]
        live_sample, live_omitted = _truncate_asset_list(
            [h["url"] for h in inv["live_hosts"]], _asset_sample_limit())
        live_by_url = {h["url"]: h for h in inv["live_hosts"]}
        for url in live_sample:
            h = live_by_url.get(url) or {
                "url": url, "status": "", "ip": "", "title": ""}
            title = (h.get("title") or "—").replace("|", "/")
            lines.append(
                f"| `{h['url']}` | {h.get('status') or '—'} | "
                f"{h.get('ip') or '—'} | {title} |")
        note = _format_omitted_note(live_omitted, "live/httpx_full.txt")
        if note:
            lines.append(f"| *{note}* | | | |")
        lines.append("")

    if inv["ports"]:
        lines += [
            "### Open Ports",
            "",
            "| Port | Service / Version |",
            "|------|-------------------|",
        ]
        for p in inv["ports"]:
            lines.append(f"| `{p['port']}` | {p['service'] or '—'} |")
        lines.append("")

    return "\n".join(lines)


def _load_coverage_rows(report_dir: str):
    """Return ``(rows, inconclusive)`` shared by the HTML and Markdown renderers so BOTH
    show IDENTICAL degradation info (the Markdown deliverable previously showed none).

    ``rows`` is a list of ``(tool_or_phase, reason, source)`` from the same read-only
    collector used by coverage consolidation. Existing failure markers take precedence
    over a missing/stale clean manifest; rendering never writes coverage artifacts.
    """
    import phase_manifest as _pm
    _, findings_dir = _resolve_recon_findings_dirs(report_dir)
    coverage = _pm.collect_coverage(findings_dir)
    rows = [(item["tool_or_phase"] or "—", item["reason"], item["source"])
            for item in coverage]
    inconclusive = _pm.assessment_status(findings_dir, coverage) == "inconclusive"
    return rows, inconclusive


_INCONCLUSIVE_MSG = ("ASSESSMENT STATUS: INCONCLUSIVE — one or more phases failed, were "
                     "aborted, or ran degraded. An absent finding below is NOT a clean bill "
                     "of health; re-run the affected phases before relying on this report.")


def _render_coverage_limitations_html(report_dir: str) -> str:
    """Render the "Tooling & Coverage Limitations" chapter + an INCONCLUSIVE banner.

    Reads the (merged) ``coverage.json`` and the phase manifest under the findings session
    dir. Degrades gracefully (renders nothing) when there are no gaps AND the run is
    conclusive, so a clean full-coverage run adds no noise."""
    rows_data, inconclusive = _load_coverage_rows(report_dir)
    banner = ""
    if inconclusive:
        banner = ('<div style="background:#7a1020;color:#fff;padding:14px 18px;border-radius:6px;'
                  'margin-top:30px;font-weight:700">⛔ ' + _INCONCLUSIVE_MSG + '</div>\n')
    if not rows_data:
        return banner   # surface the banner even when no per-row detail exists

    rows = ""
    for tool, reason, source in rows_data:
        rows += f"<tr><td><code>{tool}</code></td><td>{reason}</td><td>{source}</td></tr>\n"

    return banner + f'''
<h2 id="coverage-limitations" style="border-bottom:2px solid #1a1a2e;padding-bottom:8px;margin-top:40px">
Tooling &amp; Coverage Limitations</h2>
<p style="color:#495057">The following capabilities were degraded or skipped during this
engagement. Findings should be read in light of these gaps — an absent result for a class
below is <b>inconclusive</b>, not a clean bill of health.</p>
<table class="tbl">
  <tr><th style="width:200px">Tool / Capability</th><th>Reason</th><th style="width:110px">Source</th></tr>
  {rows}
</table>
'''


def _render_coverage_limitations_md(report_dir: str) -> str:
    """Markdown twin of ``_render_coverage_limitations_html`` — SAME data, so the two
    deliverables never disagree about what was degraded/skipped."""
    rows_data, inconclusive = _load_coverage_rows(report_dir)
    out = ""
    if inconclusive:
        out += f"\n> ⛔ **{_INCONCLUSIVE_MSG}**\n"
    if rows_data:
        out += ("\n## Tooling & Coverage Limitations\n\n"
                "The following capabilities were degraded or skipped during this engagement. "
                "An absent result for a class below is **inconclusive**, not a clean bill of health.\n\n"
                "| Tool / Capability | Reason | Source |\n|---|---|---|\n")
        for tool, reason, source in rows_data:
            _r = reason.replace("|", "\\|")
            out += f"| `{tool}` | {_r} | {source} |\n"
    return out


def _collect_scan_diagnostics(report_dir: str, target: str) -> dict:
    """Build a "what-was-scanned" dict from the recon + findings artefacts.

    v7.4.5 — used by the empty-findings diagnostic section. Purpose: when a
    scan legitimately produces 0 findings (thin target, authenticated API,
    scope-locked subdomain, etc.), the HTML report currently renders a
    blank "No findings." page and operators assume the tool is broken.
    This pulls counts and phase-completion evidence out of the session so
    the report can explain *why* it's empty.

    Accepts both layouts operators pass:
    - ``findings/<target>/sessions/<id>/`` (new — v7.4.4 canonical)
    - ``recon/<target>/sessions/<id>/``    (legacy — v2.x)
    """
    import glob as _glob

    diag: dict[str, object] = {
        "recon_dir": None,
        "findings_dir": None,
        "live_hosts": 0,
        "total_urls": 0,
        "params_urls": 0,
        "js_files": 0,
        "api_specs": 0,
        "api_operations": 0,
        "subdomains": 0,
        "ports_open": 0,
        "phases_completed": [],
        "phases_incomplete": [],
        "subdir_payload_counts": {},
        "target_api_shape": False,
        "has_default_swagger": False,
        "hints": [],
    }

    # Resolve recon dir — findings dir might be passed; swap "findings" for "recon".
    report_dir = report_dir.rstrip("/")
    if "/findings/" in report_dir:
        recon_dir = report_dir.replace("/findings/", "/recon/")
        findings_dir = report_dir
    else:
        recon_dir = report_dir
        findings_dir = report_dir.replace("/recon/", "/findings/")
    diag["recon_dir"] = recon_dir
    diag["findings_dir"] = findings_dir

    def _lc(path: str) -> int:
        """Line count, 0 if file missing / empty."""
        try:
            with open(path, errors="replace") as fh:
                return sum(1 for _ in fh if _.strip())
        except OSError:
            return 0

    diag["live_hosts"]     = _lc(os.path.join(recon_dir, "live", "urls.txt"))
    diag["total_urls"]     = _lc(os.path.join(recon_dir, "urls", "all.txt"))
    diag["params_urls"]    = _lc(os.path.join(recon_dir, "urls", "with_params.txt"))
    diag["js_files"]       = _lc(os.path.join(recon_dir, "urls", "js_files.txt"))
    diag["api_specs"]      = _lc(os.path.join(recon_dir, "api_specs", "spec_urls.txt"))
    diag["api_operations"] = _lc(os.path.join(recon_dir, "api_specs", "all_operations.txt"))
    diag["subdomains"]     = _lc(os.path.join(recon_dir, "subdomains", "all.txt"))
    diag["ports_open"]     = _lc(os.path.join(recon_dir, "ports", "open_ports.txt"))

    # Finding subdir payload counts — tells operator which classes ran but
    # produced nothing vs which never ran at all.
    if os.path.isdir(findings_dir):
        for entry in sorted(os.listdir(findings_dir)):
            # v7.4.6 — skip hidden + scratch dirs (.tmp, .cache, etc.).
            if entry.startswith("."):
                continue
            full = os.path.join(findings_dir, entry)
            if not os.path.isdir(full):
                continue
            n = sum(1 for f in _glob.glob(os.path.join(full, "*.txt"))
                    for _ in open(f, errors="replace"))
            diag["subdir_payload_counts"][entry] = n

    # Phase completion evidence — recon.sh writes `.done` markers per phase.
    for marker in sorted(_glob.glob(os.path.join(recon_dir, "*.done"))):
        diag["phases_completed"].append(os.path.basename(marker).replace(".done", ""))

    # Heuristic — target appears to be an API-only surface
    # (few URLs, no HTML-heavy recon signals).
    if diag["total_urls"] < 20 and diag["js_files"] < 3 and diag["live_hosts"] <= 2:
        diag["target_api_shape"] = True

    # Detect default Swagger UI (common Shemaroo/ALB deployment pattern).
    # Scanner output may have caught a petstore-backed swagger-ui — surface as hint.
    api_summary = os.path.join(recon_dir, "api_specs", "summary.md")
    if os.path.isfile(api_summary):
        try:
            body = open(api_summary).read()
            if "petstore" in body.lower() or "Specs discovered: 0" in body:
                # Spec discovery failed — check if there's still a Swagger UI.
                if os.path.isdir(os.path.join(recon_dir, "api_specs")):
                    diag["has_default_swagger"] = "Specs discovered: 0" in body
        except OSError:
            pass

    # Next-step hints tailored to the shape.
    if diag["target_api_shape"]:
        diag["hints"].append(
            "Target looks like an authenticated REST API. Re-run with "
            "<code>--creds user:pass</code> to reach the authenticated surface, "
            "or capture a browser HAR and run <code>har_vapt.py session.har</code>."
        )
    if diag["has_default_swagger"]:
        diag["hints"].append(
            "A Swagger UI was deployed but no real spec was published "
            "(default petstore config). Low-severity finding on deployment "
            "hygiene — worth calling out in the report narrative."
        )
    if diag["api_specs"] == 0 and diag["total_urls"] > 0:
        diag["hints"].append(
            "No OpenAPI specs auto-discovered. Try manual paths: "
            "<code>/api-docs</code>, <code>/swagger</code>, <code>/v1</code>, "
            "<code>/api/v1</code>. If docs are auth-gated, add credentials."
        )
    # v7.4.6 — previous gate carved out a target-name substring as dev-time
    # scaffolding. Removed. Scope-lock hint now fires for every single-
    # subdomain scan regardless of target name.
    if diag["subdomains"] <= 1:
        diag["hints"].append(
            "Scope-locked to the apex host — you may be missing findings on "
            "<code>api.</code>, <code>admin.</code>, or <code>staging.</code> "
            "subdomains. Re-run without <code>--scope-lock</code> to expand."
        )

    return diag


def _render_scan_diagnostics_html(diag: dict) -> str:
    """Render the empty-findings diagnostic block. Always emitted —
    even when findings exist — so operators can cross-check that all
    expected phases produced output."""
    counts = diag.get("subdir_payload_counts") or {}
    subdir_rows = ""
    for name in sorted(counts):
        n = counts[name]
        colour = "#198754" if n > 0 else "#6c757d"
        subdir_rows += (
            f'<tr><td><code>{name}/</code></td>'
            f'<td style="text-align:right;color:{colour}">{n} entries</td></tr>'
        )
    if not subdir_rows:
        subdir_rows = '<tr><td colspan="2" style="color:#6c757d">No finding subdirs produced by the scanner.</td></tr>'

    hints_html = ""
    for h in diag.get("hints") or []:
        hints_html += f'<li>{h}</li>'
    if not hints_html:
        hints_html = '<li>No specific hints — scan surface looks standard.</li>'

    return f'''
<h2 id="scan-diagnostics" style="border-bottom:2px solid #1a1a2e;padding-bottom:8px;margin-top:40px">
Scan Diagnostics</h2>
<p style="color:#495057">This section summarises what was actually scanned, how much data each phase produced, and why the findings count may look the way it does. <b>It is not a substitute for findings</b> — use it to sanity-check that expected phases ran.</p>

<h3 style="margin-top:20px">Recon Surface</h3>
<table class="tbl" style="width:auto">
  <tr><th>Metric</th><th style="text-align:right">Count</th></tr>
  <tr><td>Subdomains enumerated</td><td style="text-align:right">{diag.get("subdomains", 0)}</td></tr>
  <tr><td>Live hosts probed</td><td style="text-align:right">{diag.get("live_hosts", 0)}</td></tr>
  <tr><td>Open ports found</td><td style="text-align:right">{diag.get("ports_open", 0)}</td></tr>
  <tr><td>URLs collected (gau + katana + wayback)</td><td style="text-align:right">{diag.get("total_urls", 0)}</td></tr>
  <tr><td>Parameterised URLs</td><td style="text-align:right">{diag.get("params_urls", 0)}</td></tr>
  <tr><td>JS files analysed</td><td style="text-align:right">{diag.get("js_files", 0)}</td></tr>
  <tr><td>OpenAPI specs discovered</td><td style="text-align:right">{diag.get("api_specs", 0)}</td></tr>
  <tr><td>API operations extracted</td><td style="text-align:right">{diag.get("api_operations", 0)}</td></tr>
</table>

<h3 style="margin-top:20px">Finding Classes (scanner.sh subdirs)</h3>
<table class="tbl" style="width:auto">
  <tr><th>Class</th><th>Payload lines</th></tr>
  {subdir_rows}
</table>

<h3 style="margin-top:20px">Interpretation + Next Steps</h3>
<ul>{hints_html}</ul>
'''


_SESSION_TIMESTAMP_RE = re.compile(
    r"^(20\d{6})_(\d{6})(?:_[A-Za-z0-9][A-Za-z0-9.-]*)?$"
)


def _assessment_session_date(path: str) -> str:
    """Return the assessment date encoded in a session directory.

    Report generation can happen long after evidence collection. Deriving this
    field only from the durable session identifier avoids silently presenting
    today's report-generation date as the assessment date. Unknown layouts fail
    closed to "Not recorded" instead of inventing a date from mutable file mtimes.
    """
    for component in reversed(os.path.normpath(path or "").split(os.sep)):
        match = _SESSION_TIMESTAMP_RE.fullmatch(component)
        if not match:
            continue
        try:
            session_dt = datetime.strptime(
                "".join(match.groups()[:2]), "%Y%m%d%H%M%S"
            )
        except ValueError:
            continue
        return session_dt.strftime("%d %B %Y")
    return "Not recorded"


_METHODOLOGY_NOTE = (
    "This report is assembled from the supplied session artifacts. Recorded "
    "phase invocations describe execution outcomes, not proof that every "
    "technique or subtask completed. Manual activity, model use, and successful "
    "exploitation require their own evidence; none is inferred from tool "
    "availability or report generation."
)


def _methodology_evidence(report_dir: str) -> dict:
    """Read only this session's scope and explicit phase execution records."""
    recon_dir, findings_dir = _resolve_recon_findings_dirs(report_dir)
    scope = _read_recon_lines(recon_dir, "scope", "allow.txt")
    scope = [line.strip() for line in scope if line.strip() and not line.lstrip().startswith("#")]
    phases = []
    manifest_state = "not recorded"
    try:
        with open(os.path.join(findings_dir, "phase_manifest.json"), encoding="utf-8") as source:
            manifest = json.load(source)
        if not isinstance(manifest, dict) or not isinstance(manifest.get("phases"), list):
            raise ValueError("invalid phase manifest")
        manifest_state = "no invocations recorded"
        for record in manifest["phases"]:
            if not isinstance(record, dict) or not isinstance(record.get("phase"), str):
                continue
            # An artifact/directory alone is not evidence a tool ran. A command
            # or explicit exit outcome is required; never print raw commands,
            # which may contain authentication data.
            if not record.get("command") and type(record.get("exit_code")) is not int:
                continue
            phases.append({
                "phase": record["phase"],
                "status": str(record.get("status") or "not recorded"),
                "exit_code": str(record["exit_code"]) if type(record.get("exit_code")) is int else "not recorded",
            })
        if phases:
            manifest_state = "recorded"
    except FileNotFoundError:
        pass
    except (OSError, ValueError, TypeError):
        manifest_state = "unreadable or invalid; execution cannot be established"
    return {"scope": scope, "phases": phases, "manifest_state": manifest_state}


def _methodology_html(evidence: dict) -> str:
    scope = ", ".join(_html_escape(host) for host in evidence["scope"])
    scope_note = (f"Recorded exact-host allowlist: <code>{scope}</code>."
                  if scope else "Exact-host scope authority is not recorded in the supplied session artifacts.")
    return (f"<p>{_METHODOLOGY_NOTE}</p><p>{scope_note}</p>"
            "<p>Framework references describe report organization, not evidence "
            "of complete framework coverage. See Appendix A for recorded phase "
            "outcomes and the coverage limitations for gaps. Scores without a "
            "recorded vector may be template defaults; unavailable scores are N/A.</p>")


def _execution_evidence_html(evidence: dict) -> str:
    if not evidence["phases"]:
        return f"<p>Phase execution: {_html_escape(evidence['manifest_state'])}.</p>"
    rows = "".join(
        f"<tr><td>{_html_escape(row['phase'])}</td><td>{_html_escape(row['status'])}</td>"
        f"<td>{_html_escape(row['exit_code'])}</td></tr>"
        for row in evidence["phases"][:100]
    )
    omitted = len(evidence["phases"]) - 100
    note = f"<p>{omitted} additional records are retained in phase_manifest.json.</p>" if omitted > 0 else ""
    return ("<p>Source: this session's phase_manifest.json. A successful process "
            "exit is not proof of full coverage or successful exploitation.</p>"
            "<table class=\"tbl\"><tr><th>Recorded phase</th><th>Status</th><th>Exit code</th></tr>"
            + rows + "</table>" + note)


def _methodology_md(evidence: dict) -> str:
    scope = ", ".join(host.replace("`", "\\`") for host in evidence["scope"])
    lines = ["## Scope & Execution Evidence", "", _METHODOLOGY_NOTE, "",
             f"Recorded exact-host allowlist: `{scope}`." if scope else
             "Exact-host scope authority is not recorded in the supplied session artifacts.", "",
             "Framework references do not establish complete framework coverage. "
             "A successful process exit is not proof of full coverage or successful exploitation. "
             "Scores without a recorded vector may be template defaults; unavailable scores are N/A.", ""]
    if evidence["phases"]:
        lines += ["Source: this session's phase_manifest.json.", "",
                  "| Recorded phase | Status | Exit code |", "|---|---|---|"]
        for row in evidence["phases"][:100]:
            values = [row[key].replace("|", "\\|").replace("\n", " ") for key in ("phase", "status", "exit_code")]
            lines.append("| " + " | ".join(values) + " |")
        if len(evidence["phases"]) > 100:
            lines.append(f"\n{len(evidence['phases']) - 100} additional records are retained in phase_manifest.json.")
    else:
        lines.append(f"Phase execution: {evidence['manifest_state']}.")
    return "\n".join(lines)


def render_html_report(findings: list, target: str, report_dir: str,
                       client: str, consultant: str, title: str) -> str:
    generated_date_str = datetime.now().strftime("%d %B %Y")
    session_date_str = _assessment_session_date(report_dir)
    counts   = _severity_counts(findings)
    total    = len(findings)
    # v10.6.0 — weighted overall risk score + label (report_synthesis)
    _risk_html = ""
    if _SCHEMA_OK:
        try:
            _score, _label = report_synthesis.risk_score(findings)
            _scol = SEVERITY_COLOR.get(_label.lower(), "#6c757d")
            _risk_html = (f'<p style="font-size:15px">Overall Risk Score: '
                          f'<b style="color:{_scol}">{_score:.1f} / 10 ({_label})</b></p>')
        except Exception:
            _risk_html = ""
    # v7.4.5 — gather scan diagnostics for the report footer so a 0-
    # findings report still explains what was actually scanned.
    diagnostics = _collect_scan_diagnostics(report_dir, target)
    methodology = _methodology_evidence(report_dir)

    # Risk bar
    bar = ""
    for sev, col in SEVERITY_COLOR.items():
        n = counts[sev]
        if not n:
            continue
        pct = int(n / max(total, 1) * 100)
        bar += (f'<tr><td style="width:80px;text-align:right;padding-right:8px">'
                f'<b style="color:{col}">{sev.upper()}</b></td>'
                f'<td><div style="background:#e9ecef;border-radius:3px;height:18px">'
                f'<div style="background:{col};width:{pct}%;height:18px;border-radius:3px;min-width:4px"></div>'
                f'</div></td><td style="width:30px;padding-left:6px"><b>{n}</b></td></tr>')

    # Summary table
    tbl = ""
    for i, f in enumerate(findings, 1):
        tmpl  = VULN_TEMPLATES.get(f["vtype"], VULN_TEMPLATES["misconfig"])
        host  = re.search(r'https?://([^/]+)', f["url"])
        host  = host.group(1) if host else target
        vtitle = f.get("title") or tmpl["title"].format(host=host)
        cvss = _finding_cvss(f, tmpl)
        caption = _severity_caption(f)
        sev_cell = _badge(f["severity"])
        if caption != str(f.get("severity") or "").lower():
            sev_cell += (f'<div style="font-size:0.75em;margin-top:3px;color:#495057">{caption}</div>')
        tbl  += (f'<tr><td><a href="#VN-{i:03d}">VN-{i:03d}</a></td>'
                 f'<td>{vtitle}</td><td>{sev_cell}</td>'
                 f'<td>{cvss}</td>'
                 f'<td style="word-break:break-all"><code>{f["url"][:80]}</code></td>'
                 f'<td>{tmpl.get("cwe","N/A")}</td></tr>\n')

    # Detailed findings
    details = ""
    for i, f in enumerate(findings, 1):
        vtype  = f["vtype"]
        tmpl   = VULN_TEMPLATES.get(vtype, VULN_TEMPLATES["misconfig"])
        host   = re.search(r'https?://([^/]+)', f["url"])
        host   = host.group(1) if host else target
        vtitle = f.get("title") or tmpl["title"].format(host=host)
        sev    = f["severity"]
        cvss   = _finding_cvss(f, tmpl)
        refs   = "".join(f'<li><a href="{u}" target="_blank">{n}</a></li>'
                         for n, u in tmpl.get("references", []))
        _chain_row = _attack_chain_row_html(vtype)
        details += f"""
<div id="VN-{i:03d}" style="margin-bottom:36px;border:1px solid #dee2e6;border-radius:6px;overflow:hidden">
  <div style="background:{SEVERITY_COLOR.get(sev, SEVERITY_COLOR['info'])};padding:12px 18px;color:#fff">
    <b>VN-{i:03d} — {vtitle}</b>
    <span style="float:right;font-size:0.9em">CVSS: {cvss} | {tmpl.get("cwe","N/A")} | ATT&amp;CK: {ATTACK_IDS.get(vtype,"—")}</span>
  </div>
  <div style="padding:18px">
    <table style="border-collapse:collapse;margin-bottom:14px">
      <tr><td style="width:130px;font-weight:bold;color:#495057;padding:4px 12px 4px 0">Severity</td><td>{_badge(sev)} <span style="color:#495057">{_severity_caption(f)}</span></td></tr>
      <tr><td style="font-weight:bold;color:#495057;padding:4px 12px 4px 0">CVSS</td><td>{cvss}</td></tr>
      <tr><td style="font-weight:bold;color:#495057;padding:4px 12px 4px 0">CWE</td><td>{tmpl.get("cwe","N/A")}</td></tr>
      <tr><td style="font-weight:bold;color:#495057;padding:4px 12px 4px 0">ATT&amp;CK</td><td><a href="https://attack.mitre.org/techniques/{ATTACK_IDS.get(vtype,'').replace('.','/')}" target="_blank">{ATTACK_IDS.get(vtype,"—")}</a></td></tr>
      {_chain_row}
      <tr><td style="font-weight:bold;color:#495057;padding:4px 12px 4px 0;vertical-align:top">Affected URL</td>
          <td><code style="word-break:break-all">{f["url"]}</code></td></tr>
    </table>
    <h4 style="color:#343a40;margin:10px 0 6px">Description / Impact</h4>
    <p style="margin:0 0 10px">{tmpl["impact"]}</p>
    <h4 style="color:#343a40;margin:10px 0 6px">Evidence / Proof of Concept</h4>
    <pre style="background:#f8f9fa;border:1px solid #dee2e6;border-radius:4px;padding:12px;overflow-x:auto;font-size:0.85em;white-space:pre-wrap">{f.get("poc", f.get("raw", f.get("detail", "—")))}</pre>
    <h4 style="color:#343a40;margin:10px 0 6px">Remediation</h4>
    <p style="margin:0 0 10px">{_finding_remediation(f, tmpl)}</p>
    <h4 style="color:#343a40;margin:4px 0 6px">References</h4>
    <ul style="margin:0;padding-left:18px">{refs}</ul>
  </div>
</div>"""

    sev_counts_rows = "".join(
        f'<tr><td>{_badge(s)}</td><td><b>{counts[s]}</b></td></tr>'
        for s in ("critical", "high", "medium", "low", "info"))

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} — {target}</title>
<style>
*{{box-sizing:border-box}}
body{{font-family:'Segoe UI',Arial,sans-serif;margin:0;padding:0;color:#212529;background:#fff}}
a{{color:#0d6efd}}code{{background:#f8f9fa;padding:1px 5px;border-radius:3px;font-size:0.9em}}
.tbl{{width:100%;border-collapse:collapse}}.tbl th{{background:#f1f3f5;text-align:left;padding:8px 12px;border:1px solid #dee2e6;font-size:0.9em}}
.tbl td{{padding:8px 12px;border:1px solid #dee2e6;vertical-align:top;font-size:0.9em}}.tbl tr:hover{{background:#f8f9fa}}
@media print{{.page-break{{page-break-after:always}}body{{font-size:11pt}}}}
</style>
</head>
<body>

<div style="background:#1a1a2e;color:#fff;min-height:100vh;display:flex;flex-direction:column;justify-content:center;padding:60px 80px" class="page-break">
  <div style="font-size:.85em;letter-spacing:2px;text-transform:uppercase;color:#adb5bd;margin-bottom:20px">Confidential</div>
  <h1 style="font-size:2.4em;font-weight:700;margin:0 0 12px;color:#fff">{title}</h1>
  <div style="font-size:1.3em;color:#adb5bd;margin-bottom:36px">Target: <b style="color:#e9ecef">{target}</b></div>
  <table style="border-collapse:collapse;max-width:480px">
    <tr><td style="padding:5px 20px 5px 0;color:#adb5bd;width:140px">Client</td><td style="color:#fff;font-weight:600">{client or "—"}</td></tr>
    <tr><td style="padding:5px 20px 5px 0;color:#adb5bd">Consultant</td><td style="color:#fff;font-weight:600">{consultant or "—"}</td></tr>
    <tr><td style="padding:5px 20px 5px 0;color:#adb5bd">Assessment session date</td><td style="color:#fff;font-weight:600">{session_date_str}</td></tr>
    <tr><td style="padding:5px 20px 5px 0;color:#adb5bd">Report generated</td><td style="color:#fff;font-weight:600">{generated_date_str}</td></tr>
    <tr><td style="padding:5px 20px 5px 0;color:#adb5bd">Total Findings</td><td style="color:#fff;font-weight:600">{total}</td></tr>
    <tr><td style="padding:5px 20px 5px 0;color:#adb5bd">Classification</td><td style="color:#e05252;font-weight:700">CONFIDENTIAL</td></tr>
  </table>
</div>

<div style="max-width:1100px;margin:0 auto;padding:40px">

<h2 style="border-bottom:2px solid #1a1a2e;padding-bottom:8px">Table of Contents</h2>
<ol style="line-height:2.2">
  <li><a href="#exec">Executive Summary</a></li>
  <li><a href="#scope">Scope &amp; Methodology</a></li>
  <li><a href="#vtable">Vulnerability Summary</a></li>
  <li><a href="#details">Detailed Findings</a></li>
  <li><a href="#recon-inventory">Asset Inventory</a></li>
  <li><a href="#scan-diagnostics">Scan Diagnostics</a></li>
  <li><a href="#appendix-a">Appendix A: Tools</a></li>
  <li><a href="#appendix-b">Appendix B: Methodology</a></li>
</ol>
<div class="page-break"></div>

<h2 id="exec" style="border-bottom:2px solid #1a1a2e;padding-bottom:8px">1. Executive Summary</h2>
<p>A vulnerability assessment and penetration test was conducted against <b>{target}</b>.
The assessment identified <b>{total}</b> security finding(s).
{"" if not (counts["critical"] or counts["high"]) else
f'<b style="color:{SEVERITY_COLOR["critical"]}">{counts["critical"]} critical</b> and '
f'<b style="color:{SEVERITY_COLOR["high"]}">{counts["high"]} high</b> severity issues require immediate remediation.'}</p>
{_risk_html}
<h3>Risk Overview</h3>
<table style="border-collapse:collapse;max-width:550px;margin-bottom:16px">{bar}</table>
<table class="tbl" style="max-width:360px">
  <tr><th>Severity</th><th>Count</th></tr>
  {sev_counts_rows}
  <tr style="background:#f1f3f5"><td><b>Total</b></td><td><b>{total}</b></td></tr>
</table>
<div class="page-break"></div>

<h2 id="scope" style="border-bottom:2px solid #1a1a2e;padding-bottom:8px">2. Scope &amp; Methodology</h2>
<table class="tbl" style="max-width:580px;margin-bottom:16px">
  <tr><th>Item</th><th>Detail</th></tr>
  <tr><td>Target</td><td><code>{target}</code></td></tr>
  <tr><td>Assessment record</td><td>Review of supplied session artifacts</td></tr>
  <tr><td>Reference frameworks</td><td>PTES, OWASP Testing Guide v4.2</td></tr>
  <tr><td>Assessment session date</td><td>{session_date_str}</td></tr>
  <tr><td>Report generated</td><td>{generated_date_str}</td></tr>
  <tr><td>Consultant</td><td>{consultant or "—"}</td></tr>
</table>
<p style="color:#6c757d;font-size:.9em">The assessment session date comes from the session identifier. Report generation does not refresh the session evidence.</p>
{_methodology_html(methodology)}
<div class="page-break"></div>

<h2 id="vtable" style="border-bottom:2px solid #1a1a2e;padding-bottom:8px">3. Vulnerability Summary</h2>
<table class="tbl">
  <tr><th style="width:80px">ID</th><th>Vulnerability</th><th style="width:100px">Severity</th>
      <th style="width:60px">CVSS</th><th>Affected Host / URL</th><th style="width:90px">CWE</th></tr>
  {tbl or '<tr><td colspan="6" style="text-align:center;color:#6c757d">No findings.</td></tr>'}
</table>
<div class="page-break"></div>

<h2 id="details" style="border-bottom:2px solid #1a1a2e;padding-bottom:8px">4. Detailed Findings</h2>
{details or '<p style="color:#6c757d">No findings.</p>'}

{_render_upload_evasion_matrix(findings)}

{_render_recon_inventory_html(report_dir, target)}

{_render_coverage_limitations_html(report_dir)}

{_render_scan_diagnostics_html(diagnostics)}

<h2 id="appendix-a" style="border-bottom:2px solid #1a1a2e;padding-bottom:8px;margin-top:40px">Appendix A: Recorded Phase Execution</h2>
{_execution_evidence_html(methodology)}

<h2 id="appendix-b" style="border-bottom:2px solid #1a1a2e;padding-bottom:8px;margin-top:30px">Appendix B: Methodology Reference</h2>
<ul>
  <li><a href="https://www.pentest-standard.org/" target="_blank">Penetration Testing Execution Standard (PTES)</a></li>
  <li><a href="https://owasp.org/www-project-web-security-testing-guide/" target="_blank">OWASP WSTG v4.2</a></li>
  <li><a href="https://www.first.org/cvss/" target="_blank">CVSS v3.1</a></li>
  <li><a href="https://cwe.mitre.org/" target="_blank">MITRE CWE</a></li>
</ul>

<hr style="margin-top:50px;border-color:#dee2e6">
<p style="color:#6c757d;font-size:.85em;text-align:center">Generated by <a href="https://github.com/venkatas/vikramaditya" style="color:#6c757d">Vikramaditya</a> — Autonomous VAPT Platform &nbsp;|&nbsp; {generated_date_str} &nbsp;|&nbsp; CONFIDENTIAL</p>
</div>
</body></html>"""

    # ── Whitebox cloud posture chapter (optional, inserted BEFORE </body>) ──
    cloud_chapter_html = ""
    try:
        from pathlib import Path as _P
        import json as _json
        # Resolve cloud directory: cloud audits are written at the TARGET LEVEL
        # (recon/<target>/cloud/) so they are session-agnostic.
        # Walk candidates from report_dir upward, and also check the recon tree.
        _rd = _P(report_dir)
        _recon_root = _P(BASE_DIR) / "recon" / target
        _cloud_dir_candidates = [
            _recon_root / "cloud",                 # recon/<target>/cloud/ (primary)
            _rd.parent / "cloud",                  # reports/<target>/sessions/<id>/../cloud/
            _rd.parent.parent / "cloud",           # reports/<target>/sessions/../cloud/
            _rd.parent.parent.parent / "cloud",    # walk up one more level
        ]
        cloud_dir = next((c for c in _cloud_dir_candidates if c.is_dir()), None)
        if cloud_dir is not None:
            from whitebox.reporting.posture_chapter import render as _render_posture
            from whitebox.models import Finding as _F, Severity as _Sev, CloudContext as _CC
            for acct_dir in sorted(cloud_dir.iterdir()):
                if not acct_dir.is_dir() or acct_dir.name == "correlation":
                    continue
                fjson = acct_dir / "findings.json"
                if not fjson.exists():
                    continue
                try:
                    data = _json.loads(fjson.read_text())
                except Exception:
                    continue
                cf: list = []
                for d in data:
                    try:
                        ctx = d.get("cloud_context")
                        cc = _CC(**{k: v for k, v in ctx.items() if k != "blast_radius"}) if ctx else None
                        cf.append(_F(
                            id=d["id"], source=d["source"], rule_id=d["rule_id"],
                            severity=_Sev[d["severity"].upper()],
                            title=d["title"], description=d["description"],
                            asset=None, evidence_path=_P(d["evidence_path"]),
                            cloud_context=cc,
                        ))
                    except Exception:
                        continue
                cloud_chapter_html += _render_posture(account_id=acct_dir.name, findings=cf, executive_summary="")
    except Exception:
        cloud_chapter_html = ""  # whitebox enrichment is optional

    # Insert cloud chapter immediately before </body>; if not found, append (degraded)
    if cloud_chapter_html:
        if "</body>" in html:
            html = html.replace("</body>", cloud_chapter_html + "\n</body>", 1)
        else:
            html += cloud_chapter_html

    return html


def render_markdown_report(findings: list, target: str, report_dir: str,
                           client: str, consultant: str, title: str) -> str:
    generated_date_str = datetime.now().strftime("%d %B %Y")
    session_date_str = _assessment_session_date(report_dir)
    counts   = _severity_counts(findings)
    lines    = [
        f"# {title}",
        f"**Target:** {target}  \n**Client:** {client or '—'}  \n"
        f"**Consultant:** {consultant or '—'}  \n"
        f"**Assessment session date:** {session_date_str}  \n"
        f"**Report generated:** {generated_date_str}  \n"
        "**Classification:** CONFIDENTIAL",
        "", ("The assessment session date comes from the session identifier. "
             "Report generation does not refresh the session evidence."),
        "", "---", "", "## Executive Summary", "",
    ]
    # v10.6.0 — weighted overall risk score + label (report_synthesis)
    if _SCHEMA_OK:
        try:
            _score, _label = report_synthesis.risk_score(findings)
            lines += [f"**Overall Risk Score:** {_score:.1f} / 10 ({_label})", ""]
        except Exception:
            pass
    lines += [
        f"Total findings: **{len(findings)}**", "",
        "| Severity | Count |", "|----------|-------|",
    ]
    for s in ("critical", "high", "medium", "low", "info"):
        lines.append(f"| {s.upper()} | {counts[s]} |")
    # P1 — coverage limitations + INCONCLUSIVE banner. SAME data as the HTML report,
    # placed up top so an inconclusive run can never read as a clean "N findings" bill.
    _cov_md = _render_coverage_limitations_md(report_dir)
    if _cov_md:
        lines += ["", _cov_md]
    lines += ["", _methodology_md(_methodology_evidence(report_dir))]
    lines += ["", "---", "", "## Vulnerability Summary", "",
              "| ID | Vulnerability | Severity | CVSS | Host |",
              "|----|---------------|----------|------|------|"]
    for i, f in enumerate(findings, 1):
        tmpl  = VULN_TEMPLATES.get(f["vtype"], VULN_TEMPLATES["misconfig"])
        host  = re.search(r'https?://([^/]+)', f["url"])
        host  = host.group(1) if host else target
        # v9.1.2 — for CVE-DB findings the host extracted from URL points at
        # nvd.nist.gov; the real "affected host" is the engagement target.
        if "nvd.nist.gov" in host or "cve.mitre.org" in host:
            host = target
        # v9.1.2 — finding's own title takes precedence over the template title.
        # CVE-DB rows already supply a useful "CVE-2017-7235 — cloudflare" title;
        # the generic template "Known CVE Vulnerability on {host}" is a fallback.
        title = f.get("title") or tmpl["title"].format(host=host)
        cvss = _finding_cvss(f, tmpl)
        lines.append(f"| VN-{i:03d} | {title} | {_severity_caption(f)} | {cvss} | {host} |")
    lines += ["", "---", "", "## Detailed Findings", ""]
    for i, f in enumerate(findings, 1):
        tmpl  = VULN_TEMPLATES.get(f["vtype"], VULN_TEMPLATES["misconfig"])
        host  = re.search(r'https?://([^/]+)', f["url"])
        host  = host.group(1) if host else target
        if "nvd.nist.gov" in host or "cve.mitre.org" in host:
            host = target
        title = f.get("title") or tmpl["title"].format(host=host)
        cvss = _finding_cvss(f, tmpl)
        refs  = "\n".join(f"- [{n}]({u})" for n, u in tmpl.get("references", []))
        lines += [
            f"### VN-{i:03d} — {title}",
            f"**Severity:** {_severity_caption(f)} | **CVSS:** {cvss} | **CWE:** {tmpl.get('cwe','N/A')} | **ATT&CK:** {ATTACK_IDS.get(f['vtype'],'—')}  ",
            *([f"**Attack chain:** {_attack_chain_str(f['vtype'])}  "] if _attack_chain_str(f['vtype']) else []),
            f"**Affected URL:** `{f['url']}`", "",
            f"**Impact:** {tmpl['impact']}", "",
            "**Evidence / Proof of Concept:**", "```",
            f.get("poc", f.get("raw", f.get("detail", "—"))),
            "```", "",
            f"**Remediation:** {_finding_remediation(f, tmpl)}", "",
            "**References:**", refs, "", "---", "",
        ]
    _inv_md = _render_recon_inventory_md(report_dir, target)
    if _inv_md:
        lines += ["", "---", "", _inv_md]
    lines.append(f"*Generated by [Vikramaditya](https://github.com/venkatas/vikramaditya) — Autonomous VAPT Platform | {generated_date_str}*")
    return "\n".join(lines)


def _apply_verification_gating(findings: list) -> list:
    """v10.6.0 — downgrade/drop UNPROVEN findings before client render.

    CONSERVATIVE by design: a finding is only treated as UNVERIFIED when it carries an
    explicit verification tag OR is a brain MODEL CLAIM. Real scanner/tool findings (the
    overwhelming majority — nuclei, sqlmap, CVE matches) are treated as tool-evidenced and
    are NEVER dropped — hiding a real finding is worse than reporting an unproven one.
    Only an explicit model-claim at medium+ severity is dropped (it's noise, not evidence).
    """
    if not _SCHEMA_OK:
        return findings
    kept = []
    for f in findings:
        raw = (f.get("raw") or "").lstrip().upper()
        explicit = (f.get("verification_method") or "").strip().lower()
        # An observed configuration is valid posture evidence, but it is not an
        # exploited vulnerability. The email-auth loader caps it at MEDIUM and
        # marks it explicitly, so keep it as posture without converting the
        # evidence classification into a false exploitation claim.
        if (f.get("finding_kind") == "posture"
                and explicit == "configuration_observed"):
            kept.append(f)
            continue
        # FAIL OPEN: only an EXPLICIT model-generated claim is unverified-and-droppable.
        # We anchor on the brain_scanner marker PREFIX (not a substring-anywhere match) so a
        # real scanner finding whose evidence text merely contains "UNVERIFIED"/"PENDING"
        # (e.g. a leaked token "AKIAUNVERIFIED...") is NOT mistaken for a model claim.
        is_model_claim = (raw.startswith("[MODEL CLAIM")
                          or raw.startswith("[UNVERIFIED]")
                          or explicit == "model_claim")
        # Legacy scanner rows without a verification field retain the prior
        # compatibility path. Once a producer sets the field, however, parse it
        # fail-closed: an unknown label is UNVERIFIED, never EXPLOITED.
        method = (VerificationMethod.UNVERIFIED if is_model_claim
                  else VerificationMethod.from_string(explicit)
                  if explicit else VerificationMethod.EXPLOITED)
        sev = f.get("severity", "medium")
        new_sev = adjust_severity(sev, method)
        if new_sev != sev:
            f["original_severity"] = sev
            f["severity"] = new_sev
        if should_report(f["severity"], method):
            kept.append(f)
        # else: dropped — an explicit unverified model claim at medium+ (noise, not evidence)
    return kept


def process_findings_dir(findings_dir: str, client: str = "",
                         consultant: str = "", title: str = "",
                         target_override: str = "") -> tuple:
    target, session, report_dir = resolve_target_and_report_dir(findings_dir)
    if target_override:
        target = target_override
    os.makedirs(report_dir, exist_ok=True)
    findings = load_findings(findings_dir)
    findings = _apply_verification_gating(findings)   # v10.6.0
    if not title:
        title = "Vulnerability Assessment & Penetration Test Report"
    html = render_html_report(findings, target, report_dir, client, consultant, title)
    md   = render_markdown_report(findings, target, report_dir, client, consultant, title)
    return len(findings), findings, report_dir, html, md


def extract_target_from_url(url: str) -> str:
    match = re.search(r"https?://([^/]+)", url)
    return match.group(1) if match else url


def create_manual_report(vuln_type: str, url: str, param: str | None = None,
                         evidence: str | None = None, client: str = "",
                         consultant: str = "", title: str = "") -> tuple[str, str, str]:
    normalized_type = vuln_type.lower()
    target = extract_target_from_url(url)
    safe_target = re.sub(r"[^A-Za-z0-9._-]+", "_", target)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_dir = os.path.join(REPORTS_DIR, safe_target, "manual", timestamp)
    os.makedirs(report_dir, exist_ok=True)

    raw = evidence or f"Manual finding: {normalized_type} on {url}"
    if param:
        raw += f"\nParameter: {param}"

    finding = {
        "raw": raw,
        "url": url,
        "severity": VULN_TEMPLATES.get(normalized_type, VULN_TEMPLATES["misconfig"]).get("severity", "medium"),
        "template_id": "manual",
        "vtype": normalized_type,
    }

    report_title = title or "Manual VAPT Finding Report"
    html = render_html_report([finding], target, report_dir, client, consultant, report_title)
    md = render_markdown_report([finding], target, report_dir, client, consultant, report_title)

    html_path = os.path.join(report_dir, "vapt_report.html")
    md_path = os.path.join(report_dir, "vapt_report.md")
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(html)
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(md)

    return report_dir, md_path, html_path


def attach_poc_images(report_file: str, image_paths: list[str]) -> None:
    poc_dir = os.path.join(os.path.dirname(report_file), "poc_screenshots")
    os.makedirs(poc_dir, exist_ok=True)

    image_section = "\n\n## PoC Screenshots\n\n"
    for i, img_path in enumerate(image_paths, 1):
        if os.path.exists(img_path):
            filename = os.path.basename(img_path)
            dest = os.path.join(poc_dir, filename)
            if os.path.abspath(img_path) != os.path.abspath(dest):
                shutil.copy2(img_path, dest)
            image_section += f"### Screenshot {i}: {filename}\n"
            image_section += f"![PoC {i}](poc_screenshots/{filename})\n\n"
        else:
            print(f"[!] Image not found: {img_path}")

    with open(report_file, "a", encoding="utf-8") as fh:
        fh.write(image_section)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Vikramaditya Report Generator — Burp Suite-style VAPT reports")
    parser.add_argument("findings_dir", nargs="?")
    parser.add_argument("--manual", action="store_true", help="Create a manual report")
    parser.add_argument("--type", default="", help="Vulnerability type for manual mode")
    parser.add_argument("--url", default="", help="Affected URL for manual mode")
    parser.add_argument("--param", default="", help="Affected parameter for manual mode")
    parser.add_argument("--evidence", default="", help="Evidence text for manual mode")
    parser.add_argument("--poc-images", nargs="+", default=None, help="Optional PoC image paths for manual mode")
    parser.add_argument("--client",     default="")
    parser.add_argument("--consultant", default="")
    parser.add_argument("--title",      default="Vulnerability Assessment & Penetration Test Report")
    parser.add_argument("--target",     default="", help="Target domain name (overrides auto-detect from dir name)")
    # Opt-in SARIF / MITRE SAF export (never default)
    parser.add_argument("--export-sarif", nargs="?", const="", default=None,
                        help="Also write SARIF 2.1.0 (optional path; default under report/export)")
    parser.add_argument("--export-hdf", action="store_true",
                        help="Also convert SARIF to HDF via MITRE SAF CLI (requires saf on PATH)")
    parser.add_argument("--export-asff", action="store_true",
                        help="Also convert HDF to ASFF via MITRE SAF CLI (implies --export-hdf)")
    parser.add_argument("--asff-account", default="", help="AWS account id for ASFF export")
    parser.add_argument("--asff-region", default="", help="AWS region for ASFF / Security Hub")
    parser.add_argument("--asff-target", default="", help="ASFF target name (tracks findings over time)")
    parser.add_argument("--asff-upload", action="store_true",
                        help="Upload ASFF to Security Hub (requires AWS creds; default local files)")
    parser.add_argument("--saf-bin", default="", help="Path to saf binary (default: PATH lookup)")
    args = parser.parse_args()

    if args.manual:
        if not args.type or not args.url:
            print("[!] Manual mode requires --type and --url", file=sys.stderr)
            sys.exit(1)

        report_dir, md_path, html_path = create_manual_report(
            args.type,
            args.url,
            args.param or None,
            args.evidence or None,
            args.client,
            args.consultant,
            args.title,
        )
        if args.poc_images:
            attach_poc_images(md_path, args.poc_images)

        print(f"[+] Manual report directory: {report_dir}")
        print(f"[+] HTML : {html_path}")
        print(f"[+] MD   : {md_path}")
        return

    if not args.findings_dir:
        print("[!] Please provide a findings directory or use --manual mode", file=sys.stderr)
        sys.exit(1)

    if not os.path.isdir(args.findings_dir):
        print(f"[!] Not a directory: {args.findings_dir}", file=sys.stderr)
        sys.exit(1)

    count, findings, report_dir, html, md = process_findings_dir(
        args.findings_dir, args.client, args.consultant, args.title,
        target_override=args.target)

    html_path = os.path.join(report_dir, "vapt_report.html")
    md_path   = os.path.join(report_dir, "vapt_report.md")

    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(html)
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(md)

    print(f"[+] {count} finding(s) — {os.path.basename(report_dir)}")
    print(f"[+] HTML : {html_path}")
    print(f"[+] MD   : {md_path}")

    want_asff = bool(getattr(args, "export_asff", False))
    want_hdf = bool(getattr(args, "export_hdf", False)) or want_asff
    want_sarif = args.export_sarif is not None or want_hdf or want_asff
    if want_sarif:
        try:
            import saf_export
            export_dir = os.path.join(report_dir, "export")
            sarif_path = args.export_sarif if isinstance(args.export_sarif, str) and args.export_sarif else None
            produced = saf_export.export_findings(
                findings,
                export_dir,
                target=args.target or "",
                want_sarif=True,
                want_hdf=want_hdf,
                want_asff=want_asff,
                sarif_path=sarif_path,
                asff_account=args.asff_account,
                asff_region=args.asff_region,
                asff_target=args.asff_target,
                asff_upload=args.asff_upload,
                saf_bin=args.saf_bin or None,
            )
            for label, path in produced.items():
                print(f"[+] {label.upper():5s}: {path}")
        except FileNotFoundError as exc:
            print(f"[!] SAF export skipped: {exc}", file=sys.stderr)
        except Exception as exc:
            print(f"[!] SAF/SARIF export failed: {exc}", file=sys.stderr)

    if shutil.which("wkhtmltopdf"):
        pdf = html_path.replace(".html", ".pdf")
        os.system(f'wkhtmltopdf --quiet "{html_path}" "{pdf}" 2>/dev/null')
        if os.path.isfile(pdf):
            print(f"[+] PDF  : {pdf}")


if __name__ == "__main__":
    main()
