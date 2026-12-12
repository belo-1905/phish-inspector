#!/usr/bin/env python3
"""phish-inspector: read an email file and list the signals that separate a
phishing attempt from a real message, with a plain-language risk score.

For educational and defensive use only. Inspect mail you received or are
authorised to review. It only reads the .eml you give it: it does not open
links, download attachments or reply.

Usage:
    python3 phish_inspector.py suspicious.eml
    python3 phish_inspector.py suspicious.eml --json
    python3 phish_inspector.py suspicious.eml --html report.html
    python3 phish_inspector.py --serve
"""

from __future__ import annotations

import argparse
import email
import json
import re
import sys
import unicodedata
from email import policy
from email.utils import getaddresses, parseaddr
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

MAX_BODY = 4 * 1024 * 1024

BRANDS = {
    "paypal": "paypal.com", "apple": "apple.com", "icloud": "icloud.com",
    "microsoft": "microsoft.com", "office365": "office.com", "outlook": "outlook.com",
    "google": "google.com", "gmail": "gmail.com", "amazon": "amazon.com",
    "netflix": "netflix.com", "facebook": "facebook.com", "instagram": "instagram.com",
    "whatsapp": "whatsapp.com", "linkedin": "linkedin.com", "dropbox": "dropbox.com",
    "dhl": "dhl.com", "fedex": "fedex.com", "ups": "ups.com", "aramex": "aramex.com",
    "hsbc": "hsbc.com", "citibank": "citibank.com", "bankofamerica": "bankofamerica.com",
    "steam": "steampowered.com", "binance": "binance.com", "coinbase": "coinbase.com",
    "vodafone": "vodafone.com", "etisalat": "etisalat.ae", "stripe": "stripe.com",
    "github": "github.com", "docusign": "docusign.com", "adobe": "adobe.com",
}
BRAND_LABELS = {"paypal": "PayPal", "icloud": "iCloud", "office365": "Microsoft 365",
                "hsbc": "HSBC", "dhl": "DHL", "ups": "UPS", "github": "GitHub",
                "docusign": "DocuSign", "bankofamerica": "Bank of America",
                "steampowered": "Steam", "vodafone": "Vodafone", "etisalat": "Etisalat"}
FREE_MAIL = ("gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com",
             "aol.com", "proton.me", "protonmail.com", "mail.ru", "yandex.com",
             "gmx.com", "zoho.com", "icloud.com")
SUSPICIOUS_TLDS = ("zip", "mov", "top", "xyz", "click", "link", "work", "gq", "tk",
                   "ml", "cf", "ga", "rest", "buzz", "country", "kim", "loan", "support")
URGENCY_PHRASES = (
    "verify your account", "confirm your identity", "account has been suspended",
    "account will be closed", "unusual sign-in", "unusual activity", "within 24 hours",
    "within 48 hours", "immediately", "urgent action", "final notice", "your password expires",
    "update your payment", "payment failed", "refund is pending", "gift card",
    "wire transfer", "click the link below", "click here to confirm", "re-activate",
    "reactivate your account", "validate your account", "security alert",
)
CREDENTIAL_PHRASES = ("password", "username", "one-time", "otp", "verification code",
                      "card number", "cvv", "pin code", "login", "sign in")
EXECUTABLE_EXT = (".exe", ".scr", ".js", ".vbs", ".jar", ".bat", ".cmd", ".ps1",
                  ".msi", ".hta", ".iso", ".img", ".lnk", ".docm", ".xlsm")

WEIGHTS = {"auth_fail": 30, "lookalike_domain": 25, "reply_to_mismatch": 10,
           "return_path_mismatch": 10, "free_mail_brand": 15, "ip_literal_url": 20,
           "punycode_url": 20, "userinfo_url": 20, "suspicious_tld": 15,
           "anchor_mismatch": 20, "urgency": 10, "credentials_requested": 10,
           "dangerous_attachment": 25, "double_extension": 20, "http_login_link": 10,
           "display_name_spoof": 20, "many_subdomains": 10, "no_auth_results": 5}


def _domain(address):
    address = (address or "").strip().lower()
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip(">. ")


def _registrable(domain):
    parts = [p for p in domain.split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain


def _normalise(text):
    """Lowercase, strip accents and leet, drop everything but letters."""
    text = unicodedata.normalize("NFKD", text.lower())
    text = "".join(c for c in text if not unicodedata.combining(c))
    text = text.translate(str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a",
                                         "5": "s", "7": "t", "8": "b", "9": "g"}))
    return re.sub(r"[^a-z]", "", text)


def _brand_label(brand):
    return BRAND_LABELS.get(brand, brand.title())


def _brand_in(domain):
    """Return the brand this domain imitates, if any."""
    flat = _normalise(domain)
    for brand in BRANDS:
        if brand in flat and not domain.endswith(BRANDS[brand]):
            return brand
    return None


def _looks_like_lookalike(domain, brand):
    real = BRANDS[brand]
    if domain == real or domain.endswith("." + real):
        return False
    return brand in _normalise(domain)


def _extract_urls(text, html_text):
    urls = re.findall(r"https?://[^\s\"'<>)\]]+", text or "")
    anchors = []
    if html_text:
        for href, label in re.findall(
                r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', html_text,
                flags=re.I | re.S):
            label = re.sub(r"<[^>]+>", "", label).strip()
            anchors.append((href, label))
            urls.append(href)
    seen, unique = set(), []
    for url in urls:
        key = url.strip().rstrip(".,;)")
        if key.lower().startswith("http") and key not in seen:
            seen.add(key)
            unique.append(key)
    return unique, anchors


def analyse_message(raw):
    msg = email.message_from_string(raw, policy=policy.default)

    from_name, from_addr = parseaddr(msg.get("From", ""))
    reply_to = parseaddr(msg.get("Reply-To", ""))[1]
    return_path = parseaddr(msg.get("Return-Path", ""))[1]
    subject = str(msg.get("Subject", "") or "")
    auth = str(msg.get("Authentication-Results", "") or "")
    received = msg.get_all("Received") or []

    text_body, html_body, attachments = "", "", []
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            filename = part.get_filename()
            if filename:
                attachments.append(filename)
                continue
            if part.get_content_disposition() == "attachment":
                continue
            try:
                if ctype == "text/plain":
                    text_body += part.get_content()
                elif ctype == "text/html":
                    html_body += part.get_content()
            except (LookupError, ValueError):
                continue
    else:
        try:
            content = msg.get_content()
            if msg.get_content_type() == "text/html":
                html_body = content
            else:
                text_body = content
        except (LookupError, ValueError):
            pass

    body = f"{text_body}\n{re.sub(r'<[^>]+>', ' ', html_body)}".lower()
    urls, anchors = _extract_urls(text_body, html_body)

    findings = []

    def add(rule, title, detail, severity="medium", evidence=None):
        findings.append({"rule": rule, "title": title, "detail": detail,
                         "severity": severity, "weight": WEIGHTS.get(rule, 5),
                         "evidence": (evidence or [])[:4]})

    # 1. authentication results
    lowered = auth.lower()
    failed = [p for p in ("spf=fail", "spf=softfail", "dkim=fail", "dmarc=fail") if p in lowered]
    if failed:
        add("auth_fail", "Sender authentication failed",
            f"The receiving server reported {', '.join(failed)} for this message, "
            "so the sending domain could not be verified.", "high", [auth.strip()[:300]])
    elif not auth:
        add("no_auth_results", "No authentication results",
            "There is no Authentication-Results header, so SPF, DKIM and DMARC "
            "cannot be checked from this file.", "low")

    # 2. lookalike sending domain
    from_domain = _domain(from_addr)
    brand = _brand_in(from_domain)
    if brand and _looks_like_lookalike(from_domain, brand):
        add("lookalike_domain", f"Sending domain imitates {_brand_label(brand)}",
            f"The mail comes from {from_domain}, which resembles {BRANDS[brand]} "
            "without being it.", "high", [from_addr])

    # 3. display name spoofing
    if from_name and brand and from_domain and not from_domain.endswith(BRANDS[brand]):
        add("display_name_spoof", "Display name claims a brand the domain does not own",
            f'The sender name says "{from_name}" but the address is {from_addr}.',
            "high", [f"From: {msg.get('From', '')}"])

    # 4. reply-to and return-path mismatches
    reply_domain, from_reg = _domain(reply_to), _registrable(from_domain)
    if reply_domain and from_reg and _registrable(reply_domain) != from_reg:
        severity = "high" if _registrable(reply_domain) in FREE_MAIL else "medium"
        add("reply_to_mismatch", "Replies would go to a different domain",
            f"From is {from_domain} but Reply-To is {reply_to}: a common way to "
            "collect answers away from the real domain.", severity, [f"Reply-To: {reply_to}"])
    if return_path and from_reg and _registrable(_domain(return_path)) != from_reg:
        add("return_path_mismatch", "Return-Path does not match the From domain",
            f"Bounces would go to {_domain(return_path)}, not {from_domain}.",
            "medium", [f"Return-Path: {return_path}"])

    # 5. a brand on a free mailbox
    if from_reg in FREE_MAIL and brand:
        add("free_mail_brand", "Brand name sent from a free mailbox",
            f"A message that claims to be from {_brand_label(brand)} was sent from "
            f"{from_domain}, a free mail provider.", "high", [from_addr])

    # 6. link analysis
    flagged_urls = []
    for url in urls:
        parsed = urlparse(url if "://" in url else "http://" + url)
        host = (parsed.hostname or "").lower()
        if not host:
            continue
        if re.fullmatch(r"[\d.]+", host):
            add("ip_literal_url", "Link points at a bare IP address",
                f"{url} uses an IP address instead of a domain name.", "high", [url])
            flagged_urls.append(url)
            continue
        if "xn--" in host:
            add("punycode_url", "Link uses a punycode domain",
                f"{host} is an internationalised domain: a classic homograph trick.",
                "high", [url])
            flagged_urls.append(url)
        if "@" in parsed.netloc:
            add("userinfo_url", "Link hides its real host after an @",
                f"{url} shows one address before the @ and goes to another.",
                "high", [url])
            flagged_urls.append(url)
        if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
            add("suspicious_tld", "Link uses a high-abuse top-level domain",
                f"{host} ends in .{host.rsplit('.', 1)[-1]}, which is heavily used "
                "for throwaway phishing domains.", "medium", [url])
            flagged_urls.append(url)
        if host.count(".") >= 4:
            add("many_subdomains", "Link stacks subdomains",
                f"{host} buries the real domain at the end of a long name.",
                "medium", [url])
            flagged_urls.append(url)
        link_brand = _brand_in(host)
        if link_brand and not host.endswith(BRANDS[link_brand]):
            add("lookalike_domain", f"Link domain imitates {_brand_label(link_brand)}",
                f"{host} resembles {BRANDS[link_brand]} without being it.",
                "high", [url])
            flagged_urls.append(url)
        if parsed.scheme == "http" and any(w in url.lower() for w in CREDENTIAL_PHRASES):
            add("http_login_link", "Sign-in link without HTTPS",
                f"{url} asks for a login over plain http.", "medium", [url])
            flagged_urls.append(url)

    for href, label in anchors:
        href_host = (urlparse(href).hostname or "").lower()
        label_url = re.search(r"https?://\S+", label or "")
        if label_url:
            shown = (urlparse(label_url.group(0)).hostname or "").lower()
            if shown and href_host and _registrable(shown) != _registrable(href_host):
                add("anchor_mismatch", "Link text hides the real destination",
                    f'The message shows {shown} but the link goes to {href_host}.',
                    "high", [f"{label} -> {href}"])

    # 7. language
    urgency = [p for p in URGENCY_PHRASES if p in body]
    if urgency:
        add("urgency", "Pressure to act now",
            "The message uses urgency language: " + ", ".join(f'"{p}"' for p in urgency[:4]),
            "medium", urgency[:3])
    credentials = [p for p in CREDENTIAL_PHRASES if p in body]
    if len(credentials) >= 2:
        add("credentials_requested", "Asks for account credentials",
            "The body mentions " + ", ".join(credentials[:4]) + ".",
            "medium", credentials[:3])

    # 8. attachments
    for name in attachments:
        lowered_name = name.lower()
        if lowered_name.endswith(EXECUTABLE_EXT):
            add("dangerous_attachment", "Attachment can run code",
                f"{name} is an executable or macro-enabled file type.", "high", [name])
        elif re.search(r"\.(pdf|docx?|xlsx?|jpg|png|txt|zip)\.(exe|js|scr|html?)$", lowered_name):
            add("double_extension", "Attachment has a double extension",
                f"{name} pretends to be a document but ends in an executable.",
                "high", [name])

    # 9. header chain
    if len(received) < 2:
        findings.append({"rule": "short_received_chain", "title": "Short delivery chain",
                         "detail": f"Only {len(received)} Received header(s): the message may "
                                   "have been composed locally rather than delivered.",
                         "severity": "low", "weight": 5, "evidence": []})

    score = min(sum(f["weight"] for f in findings), 100)
    if score >= 55:
        verdict, tone = "high risk: treat as phishing", "high"
    elif score >= 25:
        verdict, tone = "suspicious: verify before acting", "medium"
    else:
        verdict, tone = "few phishing indicators", "low"

    order = {"high": 3, "medium": 2, "low": 1}
    findings.sort(key=lambda f: (-order[f["severity"]], -f["weight"]))

    return {
        "verdict": verdict, "tone": tone, "score": score,
        "headers": {
            "from": msg.get("From", ""), "from_address": from_addr,
            "reply_to": msg.get("Reply-To", ""), "return_path": msg.get("Return-Path", ""),
            "to": msg.get("To", ""), "subject": subject,
            "date": msg.get("Date", ""), "message_id": msg.get("Message-ID", ""),
            "authentication_results": auth.strip(),
            "received_count": len(received),
        },
        "urls": {"total": len(urls), "flagged": sorted(set(flagged_urls))[:10],
                 "sample": urls[:8]},
        "attachments": attachments,
        "findings": findings,
    }


def analyse(text):
    return analyse_message(text)


def render_text(result):
    head = result["headers"]
    out = [f"  verdict    {result['verdict'].upper()}  (score {result['score']}/100)",
           f"  subject    {head['subject'][:90]}",
           f"  from       {head['from'][:90]}",
           f"  links      {result['urls']['total']} found, {len(result['urls']['flagged'])} flagged"]
    if not result["findings"]:
        out.append("\n  no phishing indicators matched")
    for f in result["findings"]:
        out.append(f"\n  [{f['severity'].upper()}] {f['title']}")
        out.append(f"    {f['detail']}")
        for line in f["evidence"]:
            out.append(f"    | {str(line)[:150]}")
    return "\n".join(out)


def _escape(text):
    return (str(text).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def render_html(result):
    head = result["headers"]
    cards = []
    for f in result["findings"]:
        evidence = "".join(f"<li>{_escape(e)}</li>" for e in f["evidence"])
        cards.append(
            f'<article class="finding {f["severity"]}"><header>'
            f'<span class="chip {f["severity"]}">{f["severity"]}</span>'
            f'<h3>{_escape(f["title"])}</h3></header>'
            f'<p>{_escape(f["detail"])}</p>'
            f'{f"<ul>{evidence}</ul>" if evidence else ""}</article>')
    body = "".join(cards) or '<p class="empty">No phishing indicators matched.</p>'
    meta = "".join(f'<div class="stat"><dt>{k.replace("_", " ")}</dt><dd>{_escape(v)}</dd></div>'
                   for k, v in (("from", head["from"]), ("reply to", head["reply_to"] or "none"),
                                ("subject", head["subject"]), ("received", head["received_count"])))
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>phish-inspector report</title><style>{REPORT_CSS}</style></head><body><div class="wrap">
<h1>phish<span>inspector</span></h1>
<p class="verdict {result['tone']}">{_escape(result['verdict'])} &middot; score {result['score']}/100</p>
<div class="grid">{meta}</div>
<h2>Findings</h2>{body}
<footer><strong>For educational and defensive use only.</strong> Inspect mail you received or are
authorised to review. Signals are heuristics for a human to confirm.</footer>
</div></body></html>"""


REPORT_CSS = """
:root{--bg:#0a0e13;--panel:#111823;--panel2:#16202d;--line:#22303f;--text:#e7eef6;
--muted:#93a4b8;--accent:#3ddc97;--warn:#f5b642;--bad:#f2545b}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:16px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
padding:clamp(16px,4vw,40px) clamp(14px,4vw,40px) 56px}
.wrap{max-width:900px;margin:0 auto}
h1{font-size:clamp(22px,5vw,28px);letter-spacing:-.02em;margin:0 0 4px}h1 span{color:var(--accent)}
.verdict{color:var(--muted);margin:0 0 20px;text-transform:capitalize}
.verdict.high{color:var(--bad)}.verdict.medium{color:var(--warn)}.verdict.low{color:var(--accent)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px}
.stat{background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:12px 14px}
.stat dt{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;margin-bottom:4px}
.stat dd{margin:0;font:500 14px/1.4 ui-monospace,Menlo,monospace;overflow-wrap:anywhere}
h2{font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:26px 0 12px}
.finding{background:var(--panel);border:1px solid var(--line);border-left:3px solid var(--line);
border-radius:12px;padding:14px 16px;margin-bottom:10px}
.finding.high{border-left-color:var(--bad)}.finding.medium{border-left-color:var(--warn)}
.finding.low{border-left-color:var(--accent)}
.finding header{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.finding h3{font-size:16px;margin:0;font-weight:600}
.chip{font-size:11px;text-transform:uppercase;letter-spacing:.06em;padding:2px 8px;border-radius:99px;border:1px solid}
.chip.high{color:var(--bad);border-color:rgba(242,84,91,.5)}
.chip.medium{color:var(--warn);border-color:rgba(245,182,66,.5)}
.chip.low{color:var(--accent);border-color:rgba(61,220,151,.5)}
.finding p{margin:8px 0 6px;color:var(--muted);font-size:15px}
.finding ul{margin:0;padding:0;list-style:none}
.finding li{font:12.5px/1.5 ui-monospace,Menlo,monospace;color:#b9c7d6;background:var(--bg);
border:1px solid var(--line);border-radius:8px;padding:8px 10px;margin-bottom:6px;overflow-wrap:anywhere}
footer{margin-top:30px;border-top:1px solid var(--line);padding-top:16px;color:var(--muted);font-size:13px}
footer strong{color:var(--text)}
.empty{color:var(--muted)}
"""


SAMPLE_EMAIL = r"""Return-Path: <bounce@mail-blast.top>
Received: from mail-blast.top (mail-blast.top [185.234.72.19])
	by mx.example.com (Postfix) with ESMTPS id 4F1C2A0B1
	for <you@example.com>; Tue, 06 Jan 2026 03:14:22 +0000 (UTC)
Received: from localhost (localhost [127.0.0.1])
	by mail-blast.top (Postfix) with ESMTP id 9A2C77E1
	for <you@example.com>; Tue, 06 Jan 2026 03:14:19 +0000 (UTC)
Authentication-Results: mx.example.com; spf=fail (sender IP is 185.234.72.19)
	smtp.mailfrom=mail-blast.top; dkim=fail (no key for paypal-secure-verify.top)
	header.d=paypal-secure-verify.top; dmarc=fail action=none
	header.from=paypal-secure-verify.top
From: "PayPal Service" <service@paypal-secure-verify.top>
Reply-To: paypal.helpdesk2026@gmail.com
To: you@example.com
Subject: Urgent: your PayPal account has been suspended
Date: Tue, 06 Jan 2026 03:14:19 +0000
Message-ID: <20260106031419.9A2C77E1@mail-blast.top>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="b1"

--b1
Content-Type: text/plain; charset="utf-8"

Dear customer,

We detected unusual activity on your PayPal account and it has been suspended
temporarily. To restore access you must confirm your identity within 24 hours.

Verify your account here: http://185.234.72.19/paypal/login.php

If you do not confirm your identity, your account will be closed and the funds
held for 180 days.

Thank you,
PayPal Security Team

--b1
Content-Type: text/html; charset="utf-8"

<html><body>
<p>Dear customer,</p>
<p>We detected <b>unusual activity</b> on your PayPal account and it has been
suspended temporarily. To restore access you must confirm your identity
<strong>within 24 hours</strong>.</p>
<p><a href="http://185.234.72.19/paypal/login.php">https://www.paypal.com/signin</a></p>
<p>If you do not confirm your identity, your account will be closed.</p>
</body></html>

--b1--
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "phish-inspector"

    def _send(self, status, body, content_type="text/html; charset=utf-8"):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        import ui
        if self.path in ("/", "/index.html"):
            self._send(200, ui.PAGE)
        elif self.path == "/api/sample":
            self._send(200, SAMPLE_EMAIL, "text/plain; charset=utf-8")
        else:
            self._send(404, "not found", "text/plain; charset=utf-8")

    def do_POST(self):
        if self.path != "/api/analyse":
            self._send(404, "not found", "text/plain; charset=utf-8")
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY:
            self._send(413, json.dumps({"error": "message too large"}), "application/json")
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            raw = payload.get("email", "")
            if not isinstance(raw, str):
                raise ValueError
        except (ValueError, UnicodeDecodeError):
            self._send(400, json.dumps({"error": "bad request"}), "application/json")
            return
        try:
            result = analyse_message(raw)
        except Exception as exc:  # a malformed message must not take the server down
            self._send(400, json.dumps({"error": f"could not parse message: {exc}"}),
                       "application/json")
            return
        self._send(200, json.dumps(result), "application/json")

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))


def serve(host, port):
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"phish-inspector web interface: http://{host}:{port}  (Ctrl+C to stop)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        httpd.server_close()


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Inspect an .eml file for phishing indicators. "
                    "Educational and defensive use only.")
    parser.add_argument("emlfile", nargs="?", help=".eml file to inspect ('-' for stdin)")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--html", metavar="PATH", help="write a standalone HTML report")
    parser.add_argument("--serve", action="store_true", help="start the local web interface")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8767)
    args = parser.parse_args(argv)

    if args.serve:
        serve(args.host, args.port)
        return 0
    if not args.emlfile:
        parser.error("give an .eml file, '-' for stdin, or --serve")

    if args.emlfile == "-":
        raw = sys.stdin.read()
    else:
        with open(args.emlfile, encoding="utf-8", errors="replace") as handle:
            raw = handle.read()

    result = analyse_message(raw)
    if args.html:
        with open(args.html, "w", encoding="utf-8") as handle:
            handle.write(render_html(result))
        print(f"report written to {args.html}")
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    elif not args.html:
        print(render_text(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
