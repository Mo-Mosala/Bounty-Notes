# Robinhood — Perimeter Recon & Cloudflare Access Analysis
> **Date:** 2026-06-04  
> **Program:** Robinhood (HackerOne)  
> **Tester:** momosala  
> **Session type:** External perimeter recon + Cloudflare Zero Trust analysis  
> **Tools used:** theHarvester, curl, openssl, nmap, wafw00f, ping, dig  
> **Scope reference:** https://hackerone.com/robinhood

---

## Table of Contents

1. [Session Overview](#1-session-overview)
2. [Subdomain Attack Surface Map](#2-subdomain-attack-surface-map)
3. [admin.robinhood.com](#3-adminrobinhoodcom)
4. [ai-realtime.robinhood.com](#4-ai-realtimerobinhoodcom)
5. [phabricator.robinhood.com](#5-phabricatorrobinhoodcom)
6. [superset-staging.corp.robinhood.com](#6-superset-stagingcorprobinhoodcom)
7. [Cloudflare Zero Trust — rh-zt-prod](#7-cloudflare-zero-trust--rh-zt-prod)
8. [OIDC Discovery Document](#8-oidc-discovery-document)
9. [JWKS Public Keys Analysis](#9-jwks-public-keys-analysis)
10. [Attack Surface — Origin JWT Validation Bypass](#10-attack-surface--origin-jwt-validation-bypass)
11. [Infrastructure Intel](#11-infrastructure-intel)
12. [SpyCloud Token — Clarification](#12-spycloud-token--clarification)
13. [Recon Workflow — Weekly Schedule](#13-recon-workflow--weekly-schedule)
14. [Outstanding Tests](#14-outstanding-tests)
15. [Key Takeaways](#15-key-takeaways)

---

## 1. Session Overview

This session focused on external perimeter recon of Robinhood's subdomain infrastructure following an initial theHarvester scan. The primary objectives were:

- Determine what is reachable from the public internet
- Identify the authentication mechanisms protecting each surface
- Map Cloudflare Access (Zero Trust) configuration for `corp.robinhood.com`
- Identify any bypass opportunities against the Zero Trust perimeter

**Overall finding:** Robinhood's external perimeter is well-hardened. CloudFront WAF sits in front of public-facing subdomains. Internal tools are protected by Cloudflare Zero Trust. Admin surfaces require mutual TLS (mTLS). Staging environments are ephemeral — appeared and disappeared within the same week.

**Key lesson confirmed this session:** Recon must be run on a weekly schedule. Endpoints like `superset-staging.corp.robinhood.com` appear and disappear rapidly. The window to probe staging environments is often 24–72 hours.

---

## 2. Subdomain Attack Surface Map

Full status of all subdomains investigated this session:

| Subdomain | Resolves To | HTTP | HTTPS | Status | Priority |
|-----------|------------|------|-------|--------|----------|
| `admin.robinhood.com` | CloudFront (4 IPs) | 403 CF | mTLS failure | Closed — mTLS required | Low |
| `ai-realtime.robinhood.com` | CloudFront (same 4 IPs) | 403 CF | TLS alert 40 | Closed — distribution may be inactive | Medium (revisit weekly) |
| `phabricator.robinhood.com` | `10.55.52.192` (internal) | Timeout | Timeout | Internal only — not internet routable | Low (DNS intel only) |
| `superset-staging.corp.robinhood.com` | NXDOMAIN | — | — | Decommissioned | Low (was Cloudflare Access protected) |
| `vault.it.robinhood.com` | AWS ELB | Not tested | Not tested | Untested | High |
| `phabricator.build.rhinternal.net` | `10.55.52.192` | Timeout | Timeout | Internal CI/CD infrastructure | Medium (DNS intel) |

**Shared CloudFront IP pool** (all public subdomains route through these four IPs):
```
3.174.129.94   → server-3-174-129-94.jnb51.r.cloudfront.net
3.174.129.95
3.174.129.14
3.174.129.105
```
Pop: `JNB51-P3` (Johannesburg) — confirms requests are hitting the African CloudFront edge.

---

## 3. admin.robinhood.com

### DNS Resolution
```
admin.robinhood.com → 3.174.129.94, 3.174.129.105, 3.174.129.14, 3.174.129.95
rDNS: server-3-174-129-94.jnb51.r.cloudfront.net
```

### Port Scan (nmap -Pn)
```
80/tcp   open     http
443/tcp  open     https
8080/tcp filtered http-proxy
8443/tcp filtered https-alt
8888/tcp filtered sun-answerbook
```

Ports 8080, 8443, 8888 are `filtered` — CloudFront only forwards 80 and 443 by default. These ports are silently dropped at the CDN layer, not by the origin.

### HTTP/80 Result
```bash
curl -v http://admin.robinhood.com
```
```
HTTP/1.1 403 Forbidden
Server: CloudFront
X-Cache: Error from cloudfront
X-Amz-Cf-Pop: JNB51-P3
```
**Analysis:** This is a CloudFront-level 403, not an application 403. The error message "We can't connect to the server for this app or website" means CloudFront accepted the TCP connection but either the distribution has HTTP disabled or the origin is unreachable/unconfigured. No application response was received.

Tested with Host header variations — all returned identical 403:
```bash
curl -I http://admin.robinhood.com -H "Host: admin.robinhood.com"  # 403
curl -I http://admin.robinhood.com -H "Host: localhost"             # 403
```

### HTTPS/443 Result
```bash
openssl s_client -connect admin.robinhood.com:443 -servername admin.robinhood.com
```
```
error:0A000410:SSL routines::ssl/tls alert handshake failure
```
**Analysis:** TLS handshake fails with SSL alert 40 (`handshake_failure`). Server sends no peer certificate. This is **mutual TLS (mTLS)** enforcement — the server requires a valid client certificate before presenting its own certificate. Without a Robinhood-issued client cert, the handshake cannot complete.

Tested all four IPs individually — identical mTLS failure on each:
```bash
curl -I https://3.174.129.105 -H "Host: admin.robinhood.com" \
  --resolve admin.robinhood.com:443:3.174.129.105
# TLS connect error: ssl/tls alert handshake failure
```
mTLS is enforced at the CloudFront distribution level, not per-origin. No unguarded IP exists in this pool.

### Conclusion
**Dead end without an internal Robinhood client certificate.** Deprioritise. If a client cert is ever found (leaked in GitHub, S3 bucket, or JS bundle), revisit immediately.

---

## 4. ai-realtime.robinhood.com

### DNS Resolution
```
ai-realtime.robinhood.com → 3.174.129.94, 3.174.129.95, 3.174.129.14, 3.174.129.105
```
**Note:** Identical IP pool to `admin.robinhood.com` — same CloudFront distribution region, possibly same distribution.

### Port Scan
```
80/tcp   open     http
443/tcp  open     https
8080/tcp filtered http-proxy
8443/tcp filtered https-alt
```

### HTTP/80 Result
```
HTTP/1.1 403 Forbidden
Server: CloudFront
X-Cache: Error from cloudfront
Via: 1.1 a80dd8ca57cb38cb7b8f9c611b01d15a.cloudfront.net (CloudFront)
X-Amz-Cf-Pop: JNB51-P3
```
Identical CloudFront infrastructure 403 to admin. Not application-level.

### HTTPS/443 TLS Analysis

```bash
# Default TLS
openssl s_client -connect ai-realtime.robinhood.com:443 -servername ai-realtime.robinhood.com
# Result: SSL alert 40, no peer cert, no CA names sent, Cipher: 0000, Session-ID: empty

# TLS 1.2 explicit
openssl s_client -connect ai-realtime.robinhood.com:443 -tls1_2
# Result: identical — SSL alert 40, 7 bytes read, handshake never completed

# Specific cipher
openssl s_client -connect ai-realtime.robinhood.com:443 \
  -cipher "ECDHE-RSA-AES256-GCM-SHA384"
# Result: identical
```

**Critical observation — different from admin.robinhood.com:**

| Field | admin.robinhood.com | ai-realtime.robinhood.com |
|-------|--------------------|-----------------------------|
| SSL alert | 40 (handshake_failure) | 40 (handshake_failure) |
| Peer certificate | None presented | None presented |
| CA names sent | Not confirmed | Not sent |
| Bytes read | 7 | 7 |
| Cipher negotiated | None | None |
| Session-ID | Empty | Empty |

Both fail at the ClientHello stage before any negotiation. For `ai-realtime`, this suggests either:
1. **No active CloudFront distribution** mapped to this hostname — DNS is live but distribution is disabled or unconfigured
2. **Same mTLS as admin** applied before cert exchange

The hostname `ai-realtime` implies a WebSocket or Server-Sent Events service for real-time data (stock prices, order book updates). CloudFront supports WebSocket proxying. **WebSocket upgrade path not yet tested.**

### SAN Certificate Extraction
```bash
openssl s_client -connect ai-realtime.robinhood.com:443 \
  -servername ai-realtime.robinhood.com 2>&1 | \
  openssl x509 -noout -text 2>/dev/null | grep -A5 "Subject Alternative"
# Result: nothing returned — handshake never completed, no cert presented
```

### Outstanding Tests
```bash
# WebSocket upgrade — not yet run
curl -I https://ai-realtime.robinhood.com \
  -H "Upgrade: websocket" \
  -H "Connection: Upgrade" \
  -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" \
  -H "Sec-WebSocket-Version: 13" --insecure

# Common API paths
curl -sk https://ai-realtime.robinhood.com/health --max-time 10
curl -sk https://ai-realtime.robinhood.com/status --max-time 10
```

### Conclusion
**Partially explored.** WebSocket paths untested. Add to weekly recon diff — if this is a disabled distribution it may reactivate. High interest due to AI/realtime product direction and agent-to-agent auth surface discussed in Critical Thinking podcast episode.

---

## 5. phabricator.robinhood.com

### DNS Resolution — Key Finding
```bash
ping phabricator.robinhood.com
# PING phabricator.build.rhinternal.net (10.55.52.192)
# 100% packet loss
```

**What this reveals:**
- `phabricator.robinhood.com` is a CNAME → `phabricator.build.rhinternal.net`
- `phabricator.build.rhinternal.net` resolves to `10.55.52.192` — a private RFC 1918 address
- DNS is publicly resolvable but the host is not internet-routable
- `build.rhinternal.net` is Robinhood's internal build/CI infrastructure domain

**`rhinternal.net` context:** This is the same internal domain previously identified in JS bundle analysis sessions. This confirms it is actively used for internal infrastructure naming.

**`build.rhinternal.net` significance:** The `build` subdomain strongly implies CI/CD infrastructure — Jenkins, GitLab CI, Buildkite, or similar. Code review tools like Phabricator typically live alongside build systems.

### Connection Attempts
```
curl -IL https://phabricator.robinhood.com  → timeout after 135 seconds
wafw00f https://phabricator.robinhood.com   → timeout, site appears down
openssl s_client ...                         → connection timed out
```

**Timeout vs refusal:** The 135-second timeout (not an immediate RST) indicates a firewall is **silently dropping packets** rather than actively refusing. The host is alive at `10.55.52.192` but firewalled from the public internet. This is consistent with a host that exists on an internal network accessible only via VPN or internal routing.

### Intel Value
Even though unreachable, this finding is valuable:
- Confirms `rhinternal.net` internal domain is active
- Reveals `build.rhinternal.net` subdomain pattern
- Gives a private IP (`10.55.52.192`) for internal network ranging

### Follow-up Recon
```bash
# Enumerate additional rhinternal.net subdomains via cert transparency
curl "https://crt.sh/?q=%.rhinternal.net&output=json" | python3 -m json.tool

# Try adjacent CI/CD subdomains
for sub in jenkins gitlab github jira confluence wiki ci cd deploy; do
  result=$(dig +short $sub.build.rhinternal.net 2>/dev/null)
  [ -n "$result" ] && echo "$sub.build.rhinternal.net → $result"
done
```

### Conclusion
**Internal only — not directly attackable from public internet.** Primary value is infrastructure intelligence. If any path to the internal network is found (VPN credential leak, SSRF via an external service), this becomes a high-value target.

---

## 6. superset-staging.corp.robinhood.com

### Previous Session Findings (2026-04-14)
On initial discovery this endpoint was live and returned:

```
HTTP/2 302 → https://rh-zt-prod.cloudflareaccess.com/cdn-cgi/access/login/...
www-authenticate: Cloudflare-Access
CF_AppSession cookie (Secure; HttpOnly)
cf-access-domain: superset-staging.corp.robinhood.com
```

The `.well-known/cloudflare-access-protected-resource/` endpoint returned:
```json
{
  "resource": "https://superset-staging.corp.robinhood.com",
  "protected": true,
  "team_domain": "rh-zt-prod.cloudflareaccess.com",
  "authorization_servers": ["https://rh-zt-prod.cloudflareaccess.com"],
  "authentication_methods": [{"name": "cloudflared"}]
}
```

### Current Status (2026-06-04)
```bash
curl -I https://superset-staging.corp.robinhood.com
# curl: (6) Could not resolve host: superset-staging.corp.robinhood.com

ping superset-staging.corp.robinhood.com
# ping: Name or service not known
```

**DNS is completely gone — NXDOMAIN.** The staging environment was decommissioned between 2026-04-14 and 2026-06-04. This is a ~7 week window from first discovery to decommission.

### Lesson
Staging environments on `corp.robinhood.com` are ephemeral. The pattern `*-staging.corp.robinhood.com` should be in your weekly subfinder wordlist. When a new staging endpoint appears, probe it immediately — do not defer.

**Persistent intel from this endpoint:**
- `rh-zt-prod.cloudflareaccess.com` is the Zero Trust tenant — this applies to all future `corp.robinhood.com` endpoints
- Authentication method is always `cloudflared` — employees use Cloudflare WARP or cloudflared CLI
- The `CF_Session` cookie used `SameSite=none` — noted as mild interest

---

## 7. Cloudflare Zero Trust — rh-zt-prod

### Tenant Details
```
Team domain:           rh-zt-prod.cloudflareaccess.com
Type:                  Production (not staging)
Auth method:           cloudflared (WARP client or CLI)
IdP (inferred):        Okta or Google Workspace (typical enterprise CF Access setup)
Protected resources:   All *.corp.robinhood.com subdomains (at minimum)
```

### How Cloudflare Access Works (for context when revisiting)

```
Employee → [Authenticates via IdP: Okta/Google] 
        → Cloudflare Access validates identity
        → Issues CF Access JWT (signed by rh-zt-prod private key)
        → JWT added as Cf-Access-Jwt-Assertion header
        → Request forwarded to origin app
        → Origin app should validate JWT using public keys from /cdn-cgi/access/certs
```

**The critical assumption:** The origin app must validate the JWT. If it trusts the header without verification, any request to the origin IP with any `Cf-Access-Jwt-Assertion` value (or none at all) bypasses auth entirely.

### Service Tokens
Cloudflare Access also supports **service tokens** — machine-to-machine authentication using `CF-Access-Client-Id` and `CF-Access-Client-Secret` headers. These are issued per-application and stored by the application operator.

The JWT payload seen on 2026-04-14 contained:
```json
"service_token_status": false
```
This means the current request was not authenticated via a service token. Service tokens for `rh-zt-prod` applications may exist in:
- Robinhood GitHub repositories (search: `CF-Access-Client-Id` or `CF_CLIENT_ID`)
- JavaScript bundles on `cdn.robinhood.com`
- AWS Secrets Manager entries leaked via misconfigured S3 buckets

---

## 8. OIDC Discovery Document

**Endpoint:** `https://rh-zt-prod.cloudflareaccess.com/.well-known/openid-configuration`

```json
{
  "issuer": "https://rh-zt-prod.cloudflareaccess.com",
  "jwks_uri": "https://rh-zt-prod.cloudflareaccess.com/cdn-cgi/access/certs"
}
```

**Analysis:**

This is a **minimal OIDC discovery document** — intentionally published by Cloudflare for client auto-configuration. It is not a misconfiguration or information disclosure finding.

A full OIDC provider would expose `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `registration_endpoint`, and supported scopes/grants. Cloudflare Access returns only `issuer` and `jwks_uri` because it acts as a token issuer/validator only — not a full IdP. The actual identity provider is Robinhood's Okta or Google tenant behind the scenes.

**What `issuer` confirms:**
- All Cloudflare Access JWTs for Robinhood's Zero Trust will have `iss: https://rh-zt-prod.cloudflareaccess.com`
- This is the production tenant — separate from any test/staging Cloudflare configuration
- Any JWT claiming this issuer but signed with a different key should be rejected by a correctly implemented origin

---

## 9. JWKS Public Keys Analysis

**Endpoint:** `https://rh-zt-prod.cloudflareaccess.com/cdn-cgi/access/certs`

### Keys Retrieved

| Field | Key 1 (Active) | Key 2 (Rotation) |
|-------|---------------|-----------------|
| `kid` | `98f3e75c...` | `fff008f1...` |
| `kty` | RSA | RSA |
| `alg` | RS256 | RS256 |
| `use` | sig | sig |
| Issued | 2026-05-22 | 2026-05-22 |
| Expires | 2027-06-05 | 2027-06-05 |
| Issuer CN | cloudflareaccess.com | cloudflareaccess.com |

**Why two keys exist simultaneously:**

Cloudflare performs rolling key rotation. During the transition window, both the outgoing and incoming keys are published so that JWTs signed by either remain valid. Applications pin to the `kid` field in the JWT header to select the correct verification key. This is standard JWKS rotation behaviour — not a misconfiguration.

**What these keys are:**
- RSA **public** keys — used for **signature verification only**
- The corresponding private keys never leave Cloudflare's infrastructure
- You cannot forge a JWT using these keys — signing requires the private key

**What you can do with these keys:**
- Verify that a JWT you legitimately obtained was genuinely signed by Cloudflare (`rh-zt-prod`)
- Confirm the `kid` in a JWT header matches one of these published keys
- Use `jwt.io` — paste the public cert and a JWT to verify the signature visually

**What you cannot do:**
- Sign/forge a new JWT — requires the private key
- Impersonate an authenticated employee
- Bypass Cloudflare Access using only public key knowledge

**Certificate chain:**
```
Subject: CN=cloudflareaccess.com, O=Cloudflare, L=Austin, ST=Texas, C=US
Issuer:  CN=cloudflareaccess.com, O=Cloudflare (self-signed for Access purposes)
Valid:   2026-05-22 → 2027-06-05
```

---

## 10. Attack Surface — Origin JWT Validation Bypass

### Concept

Cloudflare Access protects the **hostname**. If an attacker finds the **direct origin IP** of a protected application, they can bypass Cloudflare entirely and reach the origin server without any authentication challenge.

For this to be exploitable, **two conditions must both be true:**

1. The origin IP is discoverable (via historical DNS, Shodan, JS bundles, etc.)
2. The origin application does not validate the `Cf-Access-Jwt-Assertion` header itself

If condition 2 is true, the origin is trusting Cloudflare to handle auth — but if you reach the origin directly, Cloudflare is not in the path and there is no auth at all.

### Testing Methodology

```bash
# Step 1 — Find the direct origin IP
# Check historical DNS records
curl "https://securitytrails.com/domain/superset-staging.corp.robinhood.com/history/a"

# Check Shodan for Robinhood ASN (AS397273)
# Search: org:"Robinhood Markets" http.title:"Superset"

# Check JS bundles for hardcoded internal URLs
curl -s https://cdn.robinhood.com/assets/robinhood/web/HASH/main.js | \
  grep -oE '[a-zA-Z0-9.-]+\.robinhood\.com' | sort -u

# Step 2 — Test origin directly with no JWT
curl -H "Host: superset-staging.corp.robinhood.com" \
  https://ORIGIN-IP/ --insecure

# Step 3 — Test with empty JWT header
curl -H "Host: superset-staging.corp.robinhood.com" \
  -H "Cf-Access-Jwt-Assertion: " \
  https://ORIGIN-IP/ --insecure

# Step 4 — Test with invalid JWT (header.payload.invalidsig)
curl -H "Host: superset-staging.corp.robinhood.com" \
  -H "Cf-Access-Jwt-Assertion: eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.invalidsig" \
  https://ORIGIN-IP/ --insecure
```

### Expected Responses

| Response | Meaning |
|----------|---------|
| 200 with app content | **Vulnerable** — origin not validating JWT. Auth bypass confirmed. |
| 401/403 with app error | Origin is validating — protected even without Cloudflare |
| TLS error / connection refused | Origin not directly reachable — Cloudflare perimeter intact |

### Severity

If exploitable: **High** — authentication bypass to an internal analytics tool (Superset) with potential access to internal dashboards and database connections.

HackerOne precedent: Multiple reports of this pattern across different Cloudflare Access implementations. Cloudflare's own documentation warns operators to implement origin-side JWT validation.

### Current Blocker

`superset-staging.corp.robinhood.com` is now NXDOMAIN — no live target to test against. This test is queued for the next staging endpoint that appears under `corp.robinhood.com`.

---

## 11. Infrastructure Intel

### Internal Domain Structure Confirmed
```
rhinternal.net              → Robinhood internal domain
build.rhinternal.net        → CI/CD subdomain (Phabricator lives here)
phabricator.build.rhinternal.net → 10.55.52.192 (internal only)
corp.robinhood.com          → Internal tools (Cloudflare Access protected)
nummus.robinhood.com        → Crypto/banking layer (separate subdomain system)
```

### SpyCloud Finding
A DNS TXT record was observed:
```
spycloud-domain-verification=d30c0d7b-ee8b-43b3-a7d0-58870b70e3fa
```

**This is not a key or credential.** This is a domain ownership verification token for SpyCloud — a credential monitoring platform. Robinhood uses SpyCloud to monitor for employee credential leaks in breach databases.

**Implication for testing:** Credentials found during recon are likely already known to Robinhood's security team and may trigger alerts on their side. Do not test with credentials that could be flagged as a real account compromise.

### ASN Map
```
AS397273  → Robinhood Markets (primary)
AS13335   → Cloudflare
AS16509   → Amazon (CloudFront/AWS)
AS15169   → Google
```

---

## 12. SpyCloud Token — Clarification

**Token observed:** `spycloud-domain-verification=d30c0d7b-ee8b-43b3-a7d0-58870b70e3fa`

**What it is:** DNS TXT record for SpyCloud domain verification. Same pattern as Google Search Console or SendGrid domain verification — proves Robinhood controls the domain before SpyCloud activates monitoring.

**What it is NOT:**
- Not an API key
- Not an authentication credential
- Not exploitable
- Does not chain to `admin.robinhood.com` or any other endpoint

**Security tooling intel:** Robinhood actively monitors for credential leaks via SpyCloud. This is relevant context — any credentials discovered during recon are likely already on their radar.

---

## 13. Recon Workflow — Weekly Schedule

This session confirmed that manual one-time recon is insufficient. Implement the following weekly automation:

```bash
#!/bin/bash
# robinhood-weekly-recon.sh

TARGET="robinhood.com"
DATE=$(date +%Y-%m-%d)
LAST_WEEK=$(date -d "7 days ago" +%Y-%m-%d)
OUTPUT="recon-$DATE"
mkdir -p $OUTPUT

echo "[*] Running subfinder..."
subfinder -d $TARGET -all -silent -o $OUTPUT/subdomains.txt

echo "[*] Adding assetfinder results..."
assetfinder $TARGET >> $OUTPUT/subdomains.txt
sort -u $OUTPUT/subdomains.txt -o $OUTPUT/subdomains.txt

echo "[*] DNS resolving..."
cat $OUTPUT/subdomains.txt | dnsx -silent -o $OUTPUT/resolved.txt

echo "[*] HTTP probing..."
cat $OUTPUT/resolved.txt | httpx -silent \
  -status-code -title -tech-detect \
  -o $OUTPUT/live-hosts.txt

echo "[*] Diffing against last week..."
if [ -f "recon-$LAST_WEEK/live-hosts.txt" ]; then
  diff recon-$LAST_WEEK/live-hosts.txt $OUTPUT/live-hosts.txt \
    > $OUTPUT/changes.txt
  echo "[+] New/changed endpoints:"
  grep "^>" $OUTPUT/changes.txt
else
  echo "[!] No previous scan found for $LAST_WEEK"
fi

echo "[*] Done. Results in $OUTPUT/"
```

**Probe new entries immediately** — do not defer. Staging endpoints have a 24–72 hour window.

---

## 14. Outstanding Tests

Items not yet completed — pick up in next session:

| Test | Target | Command | Priority |
|------|--------|---------|----------|
| WebSocket upgrade | `ai-realtime.robinhood.com` | `curl -H "Upgrade: websocket" ...` | Medium |
| Common API paths | `ai-realtime.robinhood.com` | `/health`, `/status`, `/api` | Medium |
| rhinternal subdomain enum | `*.rhinternal.net` | `crt.sh` query | Medium |
| Adjacent CI/CD subdomains | `*.build.rhinternal.net` | DNS bruteforce | Medium |
| JS bundle analysis | `cdn.robinhood.com` | Extract endpoints + internal hosts | High |
| vault.it.robinhood.com | AWS ELB target | `curl -IL`, `nmap` | High |
| GitHub secret hunt | `CF-Access-Client-Id` | GitHub dorking | High |

---

## 15. Key Takeaways

**Technical:**
- Robinhood's external perimeter is hardened — CloudFront WAF + mTLS on admin, Cloudflare Zero Trust on internal tools
- `rh-zt-prod.cloudflareaccess.com` is the production CF Access tenant covering all `corp.robinhood.com`
- JWKS keys are public by design — RS256, two keys during rotation window, not forgeable
- OIDC discovery is minimal by design — Cloudflare acts as issuer/validator, not full IdP
- Phabricator is alive internally at `10.55.52.192` but unreachable from internet
- `ai-realtime.robinhood.com` shares IPs with `admin` — likely same CF distribution or adjacent

**Process:**
- Staging endpoints are ephemeral — probe immediately on discovery, do not defer
- The gap between finding `superset-staging` (2026-04-14) and it disappearing (<7 weeks) confirms this
- Weekly recon diffs are essential — new endpoints appear and disappear constantly
- Perimeter recon is groundwork — actual bugs come from authenticated API testing and JS bundle analysis

**Next session priorities:**
1. JS bundle analysis on `cdn.robinhood.com` — highest ROI
2. `vault.it.robinhood.com` — untested, AWS ELB, potentially interesting
3. GitHub dorking for service tokens and internal URLs
4. Return to authenticated `api.robinhood.com` testing with two test accounts

---

*Next notes file: `robinhood-js-bundle-analysis.md`*  
*Previous notes file: `auth-other-mechanisms-notes.md`*
