# Robinhood — Authentication & Perimeter Testing Notes
> **Program:** Robinhood Markets (HackerOne — momosala)
> **Testing period:** 2026-04-06 to 2026-06-04
> **Accounts used:** mosalam365@gmail.com / mora.mosala@gmail.com
> **Tools:** Burp Suite Community, Kali WSL, curl, nmap, testssl.sh, crt.sh

---

## Table of Contents

1. [Environment Setup](#1-environment-setup)
2. [Recon Phase](#2-recon-phase)
3. [Authentication Testing](#3-authentication-testing)
4. [Session & Token Analysis](#4-session--token-analysis)
5. [Authorization Testing](#5-authorization-testing)
6. [Telemetry Endpoint Testing](#6-telemetry-endpoint-testing)
7. [Infrastructure Recon](#7-infrastructure-recon)
8. [Confirmed Finding — CWE-521](#8-confirmed-finding--cwe-521)
9. [Chaining Opportunities](#9-chaining-opportunities)
10. [Outstanding Tests](#10-outstanding-tests)
11. [Key Takeaways](#11-key-takeaways)

---

## 1. Environment Setup

```
Proxy:         Burp Suite Community Edition
               Intercept: OFF during capture, ON for specific tests
               Embedded browser used for reCAPTCHA bypass
               Match/Replace: X-Bug-Bounty: momosala injected globally

OS:            Kali Linux via WSL (Windows host)
Browser:       Chrome 146 (Burp embedded browser for login)

Test accounts:
  Account 1:   mosalam365@gmail.com  (primary — UK origin)
  Account 2:   mora.mosala@gmail.com (secondary — login blocked by OTP)
  Account 3:   mosala.masoetsa@cbs.co.ls (registration test only)

Scope ref:     https://hackerone.com/robinhood
IP during testing: 197.254.181.82 / 197.189.178.73
```

---

## 2. Recon Phase

### 2.1 Server Fingerprint (WSTG-INFO-02)

**Why tested:** Identify infrastructure stack, CDN, WAF, and security header posture. Every subsequent test is informed by what sits in front of the application.

**How tested:**
```bash
curl -sI https://robinhood.com/login \
  -H "User-Agent: Mozilla/5.0" --http1.1 | \
  grep -iE "server:|x-powered-by:|via:|cf-ray:|x-amz|x-cache|\
  content-security-policy|strict-transport|x-frame|x-content-type"
```

**Results:**
```
server: envoy
Via: 1.1 cloudfront.net (CloudFront)
X-Cache: Miss from cloudfront
X-Amz-Cf-Pop: JNB51-P1
strict-transport-security: max-age=31536000 (appears 3 times)
x-frame-options: SAMEORIGIN
x-content-type-options: nosniff
```

**Analysis:**
- Two-layer stack: CloudFront CDN → Envoy proxy → application
- No `X-Powered-By` — framework not exposed
- HSTS present but duplicated three times (minor misconfiguration, not reportable)
- No `X-Cache-Hit` variance useful for cache poisoning

**Expected result:** Clean stack — confirmed. No standalone finding.

**Possible chaining:** Envoy version disclosure in error responses could chain to known CVEs if version leaked under error conditions. Tested — not disclosed.

---

### 2.2 HTTP Method Probing

**Why tested:** TRACE enabled = Cross-Site Tracing (XST) attack possible. Unexpected method acceptance = potential request smuggling surface.

**How tested:**
```bash
for method in GET POST PUT PATCH DELETE OPTIONS TRACE HEAD; do
  echo -n "$method: "
  curl -s -o /dev/null -w "%{http_code}" \
    -X $method https://robinhood.com/login \
    -H "Content-Type: application/json"
  echo
done
```

**Results:**
```
GET:     200
POST:    405
PUT:     405
PATCH:   405
DELETE:  405
OPTIONS: 200
TRACE:   405
HEAD:    200
```

**Analysis:** TRACE disabled — XST not possible. OPTIONS returns 200 for CORS preflight as expected. All destructive methods correctly return 405.

**Expected result:** Clean — confirmed. No finding.

**Possible chaining:** If TRACE had been enabled, it could chain with XSS to steal HttpOnly cookies via cross-site tracing. Not applicable here.

---

### 2.3 TLS Analysis

**Why tested:** TLS 1.0/1.1 or weak cipher suites are low-severity reportable findings on financial platforms. Also establishes baseline for JA3 fingerprinting analysis.

**How tested:**
```bash
nmap --script ssl-enum-ciphers -p 443 robinhood.com
testssl.sh --fast --quiet robinhood.com
```

**Results:**
```
TLSv1.3 only
Cipher preference: server
Least strength: A
testssl: no warnings returned
```

**Analysis:** Best-practice TLS configuration. No weak ciphers, no deprecated protocol versions, no BEAST/CRIME/POODLE vulnerabilities.

**Expected result:** Clean — confirmed. No finding.

**JA3 relevance:** During Burp proxy testing, login failures observed. Hypothesis: Burp's Java TLS stack presents a different JA3 fingerprint than Chrome, triggering Cloudflare bot detection. Confirmed by comparing JA3 hash at `tls.browserleaks.com`. Resolution: use Burp's embedded Chromium browser which maintains browser-native TLS fingerprint.

---

### 2.4 CSP Evaluation

**Why tested:** CSP misconfigurations can enable XSS by allowing attacker-controlled script sources. `unsafe-inline` removes the protection that nonces provide.

**How tested:**
```bash
curl -sI https://robinhood.com/login | grep -i content-security-policy
# Pasted into https://csp-evaluator.withgoogle.com
```

**Results:**

| Directive | Finding | Severity |
|-----------|---------|----------|
| `style-src 'unsafe-inline'` | Allows CSS injection | Low |
| `script-src` host allowlist | Bypassable without `strict-dynamic` | Low |
| `staging-cdn.robinhood.com` in `script-src` | Staging CDN whitelisted in prod | Investigated |
| `require-trusted-types-for` absent | DOM XSS sinks unlocked | Info |
| `base-uri` parsing ambiguity | Evaluator flagged semicolon issue | Info |

**Why not reported:**

`unsafe-inline` in `style-src` — no injection point found to demonstrate impact. Standalone CSP weakness without exploit is out of scope.

`staging-cdn.robinhood.com` — investigated via curl. Returns HTTP 403, S3 bucket access-denied, not publicly writable. Theoretical bypass has no practical exploitation path.

**Possible chaining:** If a stored XSS injection point found elsewhere, `unsafe-inline` style-src makes CSS-based data exfiltration easier. CSS attribute selector timing attacks (`input[value^="a"]`) could exfiltrate sensitive field values. Park for future XSS testing.

---

### 2.5 Cookie Flag Analysis

**Why tested:** Missing `HttpOnly` allows JavaScript to read cookies (XSS amplification). Missing `Secure` allows transmission over HTTP. Missing `SameSite` enables CSRF.

**How tested:** Captured Set-Cookie headers from login response in Burp. Inspected cookie attributes in browser DevTools.

**Cookies observed:**
```
device_id      — Secure ✓, SameSite absent
session_id     — Secure ✓, HttpOnly ✓, ~30min expiry
__stripe_mid   — Secure ✓ (Stripe analytics)
logged_in      — plain string, no flags noted
```

**Why not reported:** Missing cookie flags are explicitly out of scope on most programs. Low standalone impact — exploiting missing SameSite requires CSRF elsewhere, exploiting missing HttpOnly requires XSS. Neither found.

**Expected result if chained:** Stored XSS + missing `HttpOnly` on `session_id` = session token theft. Missing `SameSite` on `device_id` = CSRF-based device fingerprint manipulation.

---

### 2.6 Security Headers

**Why tested:** Missing headers like `X-Frame-Options` and `X-Content-Type-Options` indicate defence-in-depth gaps.

**Results:**
```
X-Frame-Options:        SAMEORIGIN ✓
X-Content-Type-Options: nosniff ✓ (duplicated — appears twice)
Strict-Transport-Security: max-age=31536000 ✓ (appears 3 times)
Permissions-Policy:     not present
```

**Why not reported:** Present headers correctly configured. Duplicate headers are minor misconfiguration, not a security vulnerability. Missing `Permissions-Policy` is informational with no exploitability.

---

### 2.7 Robots.txt and Endpoint Discovery

**How tested:**
```bash
curl -s https://staging-cdn.robinhood.com/robots.txt
```

**Discovered internal paths:**
```
/natedogg/
/nexus/
/say-brokers/
/referral/
/subscriptions/
/reset_password/
```

**Why interesting:** `/natedogg/` and `/nexus/` are non-standard paths suggesting internal tooling. `/say-brokers/` implies an internal broker-facing interface. Added to enumeration list for future authenticated testing.

---

## 3. Authentication Testing

### 3.1 Login Flow Architecture

**Captured from Burp during successful login:**

```
Step 1: GET /login
        → Sets device_id cookie, session_id cookie

Step 2: reCAPTCHA Enterprise solve
        POST google.com/recaptcha/enterprise/reload
        POST google.com/recaptcha/enterprise/bcn
        → Returns gr_token (single-use, ~2KB protobuf)

Step 3: POST /oauth2/token/ (api.robinhood.com)
        Body: {
          device_token, client_id, username, password,
          grant_type: "password", scope: "internal",
          long_session: true, create_read_only_secondary_token: true,
          gr_key, gr_token, request_id, expires_in: 86400
        }
        → 201 Created (success) or 400 (failure)

Step 4: MFA challenge (if enabled)
        OTP via SMS or authenticator app

Step 5: Authenticated session established
        Bearer JWT issued, secondary cookie token issued
```

**Key observation:** The `gr_token` is single-use and consumed by the server on first submission. Replaying a captured `gr_token` in Burp Repeater returns 400 regardless of correct credentials. This is the primary anti-automation mechanism.

---

### 3.2 Error Message Enumeration (WSTG-ATHN-04 / CWE-204)

**Why tested:** Different error messages for valid vs invalid usernames allow attackers to enumerate which email addresses have accounts. On a financial platform, account existence is sensitive.

**How tested:** Submitted known valid username and random invalid usernames with identical wrong passwords. Compared response body text, HTTP status code, and response time.

**Results:**
```
Valid username + wrong password:   400 {"detail":"Unable to log in with provided credentials."}
Invalid username + wrong password: 400 {"detail":"Unable to log in with provided credentials."}
```

**Analysis:** Identical response for both cases. No user enumeration via error message.

**Expected result if vulnerable:** Different messages like "password incorrect" vs "account not found" = CWE-204, reportable as low-medium severity.

**Not reported:** Identical responses confirmed — not vulnerable.

---

### 3.3 Username Timing Attack (WSTG-ATHN-04 / CWE-208)

**Why tested:** Even with identical error messages, the server may take measurably longer for valid usernames (password hash comparison only occurs if account exists).

**How tested:**
```
Burp Intruder — Pitchfork attack
Payload position: username field
Payload list: 18 invalid usernames + 2 real accounts mixed in
Fixed wrong password for all
X-Forwarded-For: 0 header added
gr_token: any value (measuring timing only, not expecting success)
```

**Results:**

| Username | Response time |
|----------|--------------|
| mosalam365@gmail.com (valid) | 486ms |
| mora.mosala@gmail.com (valid) | 452ms |
| abaca (invalid) | 474ms |
| abaddon (invalid) | 958ms |
| abamp (invalid) | 949ms |

**Analysis:** Valid accounts (452ms, 486ms) fall within the noise range of invalid accounts (318ms–958ms). High variance is network jitter from Johannesburg → US routing. No consistent timing differential observed.

**Expected result if vulnerable:** Valid usernames consistently 50ms+ slower than invalid = CWE-208, reportable as low severity.

**Not reported:** No consistent differential — not vulnerable.

---

### 3.4 Rate Limiting and Brute Force Protection (WSTG-ATHN-03 / CWE-307)

**Why tested:** No rate limiting = unlimited password attempts = brute force possible. Test establishes what protection exists and whether it can be bypassed.

**Test 1 — Baseline:**
```
Burp Intruder — Sniper
20 requests with different wrong passwords
Fixed username, X-Forwarded-For: 0 header injected
```

**Results:**
```
Requests 0–13:  HTTP 400 ("Unable to log in with provided credentials.")
Requests 14–17: HTTP 429 ("Your login couldn't be completed at this time.")
Requests 18–19: Connection timeout (dropped)
```

Rate limit triggers at approximately 14 attempts. Temporary — account accessible again after a few minutes. Not permanent lockout.

**Test 2 — device_token rotation bypass:**

Generated 20 fresh UUIDs:
```bash
python3 -c "import uuid; [print(uuid.uuid4()) for _ in range(20)]"
```

Sniper attack — each request used a different `device_token` value.

**Results:**
```
Requests 0–13:  HTTP 400 (different device_tokens, same rate limit)
Requests 14–17: HTTP 429 (rate limit still triggered)
```

Rate limit is **IP-based**, not `device_token`-based. Rotating device tokens does not bypass it.

**Test 3 — X-Forwarded-For bypass:**

Injected `X-Forwarded-For: 0`. Rate limit still triggered at same threshold. Server ignores spoofed header for rate limiting decisions.

**Three-layer protection confirmed:**
```
Layer 1: reCAPTCHA Enterprise (single-use token, passive scoring)
Layer 2: IP-based rate limiting (~14 attempts)
Layer 3: X-Forwarded-For and device_token rotation both ignored
```

**Expected result if vulnerable:** Bypass = unlimited attempts = practical brute force = CWE-307, reportable as medium severity.

**Not reported:** No bypass found — protection effective.

**Possible chaining:** If reCAPTCHA bypass capability existed (ML model or CAPTCHA farm), combined with the temporary (not permanent) lockout, an attacker could still attempt ~14 passwords per IP every few minutes. Lack of permanent lockout is a minor weakness but not independently reportable given the reCAPTCHA layer.

---

### 3.5 Password Policy at Registration (WSTG-ATHN-07 / CWE-521)

**Why tested:** Client-side password validation is trivially bypassed with a proxy. If server doesn't independently enforce complexity, users can set weak passwords exposing them to credential stuffing.

**How tested (initial — browser only):**
Registered at `https://robinhood.com/signup/` with password `aaaaaaaaaaa` in Chrome without Burp. Registration proceeded. Confirmation email received.

**How tested (confirmed — Burp capture):**
Repeated with Burp passive capture active. Captured `PUT /user/` request.

```
PUT /user/ HTTP/2
Host: api.robinhood.com
Content-Type: application/json

{
  "email": "mosala.masoetsa@cbs.co.ls",
  "password": "aaaaaaaaaa",
  "first_name": "Mosala",
  "last_name": "Masoetsa",
  "origin": {"locality": "US"},
  ...
}

Response: HTTP/2 201 Created
{"user_id": "3b53d08e-ec22-4c01-bc19-5f0b540dbf0b",
 "created_at": "2026-05-18T00:14:08"}
```

**Analysis:** Server accepted `aaaaaaaaaa` (10 lowercase characters, no complexity) and created the account. No server-side complexity validation beyond minimum length.

**Reported:** Yes — submitted to HackerOne. See Section 8.

**Possible chaining:**
```
CWE-521 + credential stuffing:
  → User sets "password123" at registration
  → Attacker uses breach database with common passwords
  → Successful login → access to investment account + linked bank
  → Financial loss, privacy violation

CWE-521 + rate limiting window:
  → 14 attempts per IP
  → Common passwords: "password", "123456789", "qwerty123"
  → Small wordlist fits within rate limit window
  → Targeted attack on known email = plausible account takeover
```

---

### 3.6 Open Redirect Testing

**Why tested:** Login flows frequently include `next=` or `redirect_uri=` parameters. Open redirect on a financial platform enables phishing — victim sees legitimate Robinhood URL before redirect to attacker infrastructure.

**How tested:**
```bash
curl -sI "https://robinhood.com/login?next=https://evil.com"
curl -sI "https://robinhood.com/login?redirect_uri=https://evil.com"
curl -sI "https://robinhood.com/login?return_to=//evil.com"
```

**Results:** No redirect parameters observed in login flow. OAuth `redirect_uri` validated against registered whitelist. No open redirect found.

**Not reported:** Not applicable.

---

## 4. Session & Token Analysis

### 4.1 JWT Architecture

Two token types issued on login:

**Primary Bearer token** (`Authorization: Bearer eyJ...`):
```
Algorithm:     ES256 (ECDSA — not forgeable without private key)
kid:           2
pos:           p (primary)
scope:         internal
level2_access: false
expires:       ~25 days from issue
Contains:      user_id, device_hash, service_records, sls (signed lease)
Used for:      api.robinhood.com API calls
```

**Secondary cookie token** (`__Host-Web-App-Secondary-Access-Token`):
```
Algorithm:     ES256
pos:           s (secondary)
scope:         read (lower privilege than primary)
level2_access: false
expires:       ~30 minutes
Used for:      Browser-side read operations
```

**Key observations:**

`level2_access: false` on all captured tokens — even after successful MFA login. This claim never observed as `true`. Either MFA completion does not flip this field, or the field is unused in the web flow. Sensitive endpoint testing with `level2_access: false` token returned 200 on `/accounts/`, `/portfolios/`, `/positions/` — all with empty results (unfunded test account). Unable to determine if funded account data would be gated.

`long_session: true` is client-controlled — sent in login POST body by frontend. Not yet tested: whether server enforces shorter session when `long_session: false` sent. Not yet tested: whether `long_session: true` without MFA issues a 90-day token. Outstanding for next session.

`sls` (signed lease string) — base64 blob present in both token types. Likely server-side session binding. Different value across token refreshes. Binary format — not decoded.

`device_hash` — deterministic hash of `device_id` cookie UUID. Identical across both token types. Not yet tested: whether setting different `device_id` cookie causes server to reject token.

---

### 4.2 Session Invalidation After Logout (WSTG-SESS-06 / CWE-613)

**Why tested:** If server doesn't invalidate tokens on logout, a stolen Bearer token remains valid even after victim logs out. On a financial platform this is high severity.

**Note:** Session invalidation after password change is explicitly out of scope on Stripe. On Robinhood this test is within scope.

**Status:** Partially tested. Token expiry confirmed at ~25 days. Full logout-then-replay test not completed due to token expiry during session. Outstanding for next session with fresh token.

**Expected result if vulnerable:** Bearer token returns 200 to `/user/` after logout = server-side token not invalidated = CWE-613, reportable as medium severity.

---

### 4.3 Token Scope Confusion

**Why tested:** If the read-scoped secondary cookie token can be used as a Bearer header to access `internal`-scoped endpoints, the scope separation is meaningless.

**Status:** Not yet tested. Outstanding.

**Test to run:**
```
Take __Host-Web-App-Secondary-Access-Token value
Send as Authorization: Bearer {secondary_token}
to GET /user/, GET /accounts/
Compare response to primary Bearer token result
```

**Expected result if vulnerable:** Secondary (read) token accesses internal-scoped endpoints = scope confusion = reportable as medium severity.

---

### 4.4 Financial Endpoint Authorization

**Why tested:** Determine whether `level2_access: false` tokens are sufficient to access financial data, or whether step-up auth is enforced server-side.

**How tested:** Valid Bearer token (`level2_access: false`) sent in Burp Repeater to financial endpoints.

**Results:**

| Endpoint | Response | Notes |
|----------|----------|-------|
| `GET /user/` | 200 | Profile data returned |
| `GET /accounts/` | 200 | `{"results":[]}` — no brokerage account |
| `GET /portfolios/` | 200 | `{"results":[]}` — empty |
| `GET /positions/` | 200 | `{"results":[]}` — empty |
| `GET /ach/relationships/` | 403 | US-only endpoint, UK account |
| `GET /ach/transfers/` | 403 | US-only endpoint |
| `GET /wire/transfers/` | 404 | Path does not exist |
| `GET /payments/withdrawal/` | 404 | Path does not exist |

**Analysis:** Empty results due to unfunded test account, not auth gating. Cannot confirm whether funded account data would be protected. UK endpoints (ACH) return 403 due to regional restriction, not `level2_access` enforcement.

**Outstanding:** Test with funded US account. Test write endpoints (POST /ach/transfers/) to determine if financial operations require step-up auth.

---

## 5. Authorization Testing

### 5.1 IDOR on Notification Badge Endpoint (WSTG-ATHZ / CWE-639)

**Why tested:** Endpoint accepts `userUuid` as a URL parameter rather than deriving it from the Bearer token. Classic IDOR pattern — if server uses the parameter rather than token identity, any authenticated user can query any other user's data.

**Endpoint:**
```
GET /inbox/notifications/badge?userUuid=a1b3eb1c-b698-4653-b96e-c71c84dd75cd
Response: {"shouldBadge":true,"shouldCriticalBadge":true}
```

**How tested:**

| Test | UUID used | Response |
|------|-----------|----------|
| Own UUID | a1b3eb1c-...75cd | 200 `{"shouldBadge":true}` |
| Modified last char | a1b3eb1c-...75ce | 200 `{"shouldBadge":true}` |
| Nil UUID | 00000000-...0001 | 200 `{"shouldBadge":true}` |
| Empty parameter | `?userUuid` | 200 `{"shouldBadge":true}` |

**Analysis:** All responses identical including nil UUID. Two interpretations:

1. Server ignores parameter and returns data from Bearer token identity (correct behaviour — not IDOR)
2. Endpoint returns static default value regardless of UUID

**Status:** Inconclusive. Requires second account with different notification state (all notifications read = `shouldBadge: false`) to distinguish server-derives-from-token vs IDOR.

**Expected result if confirmed:** 200 with different `shouldBadge` value for second account's UUID while authenticated as first account = IDOR confirmed = CWE-639, reportable as medium severity (CVSS ~5.3).

**Outstanding:** Retest with two active accounts where badge states differ.

---

## 6. Telemetry Endpoint Testing

### 6.1 Unauthenticated POST to /crumbs

**Why tested:** Endpoint accepted POST requests with no Authorization header during brute force testing. Unauthenticated write access to analytics ingestion could allow data poisoning or log flooding.

**Endpoint:** `POST /crumbs/live_frontend_log_events`

**Observations:**
- Accepts POST with no Authorization header → 201 Created
- No rate limiting during 20-request pitchfork attack (all 201)
- Accepts arbitrary payload structure
- Normal payload contains device_id, user_id, event data, experiment assignments

**Tests outstanding:**
```json
// Test 1 — fabricated user_id
[{"event": {"category": "log_event", "event": "login_success"},
  "user": {"user_id": "00000000-0000-0000-0000-000000000000"},
  "timestamp": "2026-05-14 09:00:00.000"}]

// Test 2 — experiment flag manipulation
[{"jsserviceExperiments": {"some-feature-flag": "treatment"}}]

// Test 3 — 50 rapid requests, check for 429
```

**Status:** Pending. If fabricated data influences analytics or A/B test assignment, reportable as low severity data integrity issue.

---

## 7. Infrastructure Recon

### 7.1 Subdomain Discovery

**Tools:** theHarvester, subfinder, crt.sh, DNS resolution, ping, dig

**Key findings:**

| Subdomain | Status | Notes |
|-----------|--------|-------|
| `admin.robinhood.com` | mTLS required | Dead end without client cert |
| `ai-realtime.robinhood.com` | TLS alert 40 | Possibly disabled distribution |
| `phabricator.robinhood.com` | Internal only (10.55.52.192) | CNAME → build.rhinternal.net |
| `superset-staging.corp.robinhood.com` | NXDOMAIN (decommissioned) | Was Cloudflare Access protected |
| `vault.it.robinhood.com` | Untested | AWS ELB — high priority |
| `staging-cdn.robinhood.com` | 403 S3 | Not publicly writable |

**Internal infrastructure confirmed:**
```
rhinternal.net                    → Robinhood internal domain
build.rhinternal.net              → CI/CD infrastructure
phabricator.build.rhinternal.net  → 10.55.52.192 (internal only)
rh-zt-prod.cloudflareaccess.com  → Zero Trust tenant
```

**Shared CloudFront IP pool:**
```
3.174.129.94, 3.174.129.95, 3.174.129.14, 3.174.129.105
Pop: JNB51-P3 (Johannesburg)
```

### 7.2 Cloudflare Zero Trust Analysis

All `*.corp.robinhood.com` subdomains protected by `rh-zt-prod.cloudflareaccess.com`. Authentication via WARP client + enterprise IdP (Okta/Google inferred).

**OIDC discovery:**
```
https://rh-zt-prod.cloudflareaccess.com/.well-known/openid-configuration
issuer: https://rh-zt-prod.cloudflareaccess.com
jwks_uri: https://rh-zt-prod.cloudflareaccess.com/cdn-cgi/access/certs
```

**JWKS keys:**
```
Two RSA public keys (key rotation in progress)
RS256, valid 2026-05-22 to 2027-06-05
Public keys only — cannot forge JWTs, signing requires private key
```

**Origin bypass methodology (pending — no live corp target):**

If direct origin IP is found, test whether app validates `Cf-Access-Jwt-Assertion` header independently:

```bash
# Step 1 — Find origin IP via historical DNS or Shodan
# Step 2 — Hit origin directly with no JWT
curl -H "Host: target.corp.robinhood.com" https://ORIGIN-IP/ --insecure

# Step 3 — Hit with empty JWT
curl -H "Host: target.corp.robinhood.com" \
  -H "Cf-Access-Jwt-Assertion: " https://ORIGIN-IP/ --insecure
```

If origin returns 200 without valid JWT = auth bypass = High severity.

**Staging endpoint lesson:** `superset-staging.corp.robinhood.com` appeared 2026-04-14, NXDOMAIN by 2026-06-04. Staging environments are ephemeral — probe immediately on discovery. Do not defer.

### 7.3 Weekly Recon Script

```bash
#!/bin/bash
TARGET="robinhood.com"
DATE=$(date +%Y-%m-%d)
LAST_WEEK=$(date -d "7 days ago" +%Y-%m-%d)
OUTPUT="recon-$DATE"
mkdir -p $OUTPUT

subfinder -d $TARGET -all -silent -o $OUTPUT/subdomains.txt
assetfinder $TARGET >> $OUTPUT/subdomains.txt
sort -u $OUTPUT/subdomains.txt -o $OUTPUT/subdomains.txt
cat $OUTPUT/subdomains.txt | dnsx -silent -o $OUTPUT/resolved.txt
cat $OUTPUT/resolved.txt | httpx -silent \
  -status-code -title -tech-detect -o $OUTPUT/live-hosts.txt

if [ -f "recon-$LAST_WEEK/live-hosts.txt" ]; then
  diff recon-$LAST_WEEK/live-hosts.txt $OUTPUT/live-hosts.txt \
    > $OUTPUT/changes.txt
  grep "^>" $OUTPUT/changes.txt
fi
```

---

## 8. Confirmed Finding — CWE-521

### Report Submitted to HackerOne

```
Title:    Insufficient password complexity enforcement at registration
Endpoint: PUT /user/ (api.robinhood.com)
CVSS:     CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N
Score:    4.3 (Medium)
CWE:      CWE-521

Summary:
The registration endpoint accepts passwords consisting entirely of
lowercase letters with no complexity requirements beyond minimum length.
A password of "aaaaaaaaaa" (10 lowercase characters) was accepted
server-side, confirmed via HTTP 201 Created on PUT /user/.

Evidence:
  Request:  PUT /user/ with "password":"aaaaaaaaaa"
  Response: HTTP 201 Created
  user_id:  3b53d08e-ec22-4c01-bc19-5f0b540dbf0b
  created:  2026-05-18T00:14:08

Test account: mosala.masoetsa@cbs.co.ls
IP: 197.189.178.73
X-Bug-Bounty: momosala
X-Test-Account-Email: mosala.masoetsa@cbs.co.ls
```

---

## 9. Chaining Opportunities

| Base finding | Chain component | Combined impact |
|-------------|-----------------|-----------------|
| CWE-521 weak password | Credential stuffing with common list | Account takeover on financial platform |
| CWE-521 weak password | 14-attempt rate limit window | Small wordlist fits within window |
| `level2_access: false` everywhere | Funded account financial data | Step-up auth gap if data exposed |
| IDOR on badge endpoint (inconclusive) | User UUID from JWT claims | Cross-user notification state access |
| `staging-cdn` in prod CSP | Upload capability (not found) | CSP bypass → XSS on robinhood.com |
| Unauthenticated /crumbs POST | Experiment flag manipulation | A/B test assignment spoofing |
| Cloudflare Access bypass (pending) | Origin IP discovery | Auth bypass to internal analytics |

---

## 10. Outstanding Tests

| Test | Endpoint | Priority | Blocker |
|------|----------|----------|---------|
| Session invalidation after logout | `/user/` with old token post-logout | High | Token expired during session |
| `long_session: false` vs `true` | `/oauth2/token/` | High | None |
| Token scope confusion | Internal endpoints with secondary token | High | None |
| IDOR badge confirmation | `/inbox/notifications/badge` | Medium | Need second active account |
| `level2_access` on funded account | `/accounts/`, transfers | High | Need funded account |
| /crumbs fabricated data test | `/crumbs/live_frontend_log_events` | Medium | None |
| /crumbs experiment manipulation | `/crumbs/live_frontend_log_events` | Medium | None |
| MFA step skip | Authenticated endpoints pre-OTP | High | OTP delivery issues |
| WebSocket upgrade | `ai-realtime.robinhood.com` | Medium | None |
| vault.it.robinhood.com | AWS ELB target | High | None |
| JS bundle analysis | `cdn.robinhood.com` | High | None |
| GitHub service token search | `CF-Access-Client-Id` dorking | High | None |
| Origin bypass test | Next live corp.robinhood.com target | High | No live target currently |

---

## 11. Key Takeaways

**What Robinhood does well:**
```
✓ IP-based rate limiting resistant to header and token bypass
✓ reCAPTCHA Enterprise with single-use tokens
✓ ES256 JWT signing (not forgeable)
✓ TLS 1.3 only, strength A
✓ TRACE disabled
✓ mTLS on admin surfaces
✓ Cloudflare Zero Trust on internal tools
✓ Generic error messages (no user enumeration)
✓ No timing differential on username validation
```

**Gaps identified:**
```
- Weak password accepted at registration (reported — CWE-521)
- level2_access never observed as true — MFA enforcement unclear
- long_session client-controlled — server trust not confirmed
- /crumbs accepts unauthenticated POSTs — data integrity unclear
- IDOR on badge endpoint — inconclusive, needs second account
- Staging environments ephemeral — missed testing window on superset-staging
```

**Process lessons:**
```
- Staging endpoints ephemeral — probe immediately on discovery
- Burp embedded browser required for reCAPTCHA flows
- OTP delivery unreliable from Lesotho — limits MFA testing
- Two funded accounts needed for IDOR confirmation
- Weekly recon diff essential for corp.robinhood.com subdomains
- gr_token is single-use — cannot replay in Repeater
- IP in Johannesburg CloudFront edge (JNB51) affects timing tests
```

---

*Next session: Stripe bug bounty — authentication and authorization testing*
*Previous session: robinhood-perimeter-recon-cloudflare-analysis.md*
