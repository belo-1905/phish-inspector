# phish-inspector

**For educational and defensive use only.** Inspect mail you received or are authorised to review. The tool only reads the `.eml` you give it: it does not open links, download attachments or reply to anything.

Read a raw email and get the signals that separate a phishing attempt from a real message, with a plain-language risk score.

![phish-inspector running](screenshot.png)

## What it checks

| Signal | Why it matters |
| --- | --- |
| Sender authentication | `spf=fail`, `dkim=fail`, `dmarc=fail` in `Authentication-Results` means the domain was not verified |
| Lookalike sending domain | `paypal-secure-verify.top` is not `paypal.com`, however much it looks like it |
| Display-name spoofing | The name says "PayPal" while the address belongs to someone else |
| Reply-To / Return-Path mismatch | Answers or bounces routed away from the domain the mail claims to come from |
| Brand on a free mailbox | "Microsoft support" writing from a Gmail address |
| Bare-IP links | A link to `http://185.234.72.19/login.php` is not a company login page |
| Punycode links | `xn--` domains hide lookalike characters |
| `@` in the link host | `http://paypal.com@evil.top` sends you to `evil.top` |
| High-abuse TLDs | `.top`, `.xyz`, `.click`, `.zip` and friends |
| Link text vs destination | The message shows `paypal.com` but the link goes somewhere else |
| Urgency and credential wording | "suspended", "within 24 hours", "confirm your identity" |
| Dangerous attachments | Executables, macro documents, `.pdf.exe` double extensions |

## Quick start

Python 3.8 or newer, standard library only.

```bash
git clone https://github.com/belo-1905/phish-inspector.git
cd phish-inspector

python3 phish_inspector.py sample-phishing.eml
python3 phish_inspector.py sample-phishing.eml --json
python3 phish_inspector.py sample-phishing.eml --html report.html
cat message.eml | python3 phish_inspector.py -

# local web interface on http://127.0.0.1:8767
python3 phish_inspector.py --serve
```

Example output:

```
  verdict    HIGH RISK: TREAT AS PHISHING  (score 100/100)
  subject    Urgent: your PayPal account has been suspended
  from       PayPal Service <service@paypal-secure-verify.top>
  links      1 found, 1 flagged

  [HIGH] Sender authentication failed
    The receiving server reported spf=fail, dkim=fail, dmarc=fail for this message,
    so the sending domain could not be verified.

  [HIGH] Link text hides the real destination
    The message shows www.paypal.com but the link goes to 185.234.72.19.
```

## How the score works

Each finding carries a weight: failed authentication and lookalike domains weigh most, wording weighs least. The weights are summed and capped at 100.

- **55 and above**: high risk, treat as phishing
- **25 to 54**: suspicious, verify through another channel before acting
- **below 25**: few indicators. Not a clean bill of health

The weights live in the `WEIGHTS` dictionary at the top of the file if you want to tune them for your own mail.

## Privacy

- Reads the message text you give it. No network calls: links are parsed, never fetched.
- Attachments are listed by filename, never opened or written to disk.
- The web interface binds to `127.0.0.1` by default and stores nothing.

## Tests

```bash
python3 -m unittest -v
```

16 tests covering header checks, link tricks, attachment names, both sample messages and HTML escaping.

## Limits

- A message can pass every check and still be phishing: a compromised real account sends real-looking mail.
- Header checks depend on the receiving server having written `Authentication-Results`. Without it, that signal is simply unavailable.
- Body analysis is English-only phrase matching.

## Licence

MIT. See [LICENSE](LICENSE).
