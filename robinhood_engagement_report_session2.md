# Robinhood Bug Bounty Engagement — Session 2 Research Notes
**Researcher:** momosala (HackerOne)  
**Engagement Period:** 2026-04-07 to 2026-05-22  
**Accounts Used:**  
- Account A (UK): mosalam365@gmail.com — UUID `a1b3eb1c-b698-4653-b96e-c71c84dd75cd`  
- Account B (US): mora.mosala@gmail.com — UUID `81d8e1b3-43e8-498c-9dbc-20919bd0af5f`  
**IP Address:** 197.254.177.8  
**Testing Environment:** Kali Linux via WSL, Burp Suite Community Edition v2026.4.3, Firefox, Chrome  
**Document Type:** Internal mentor reference — methodology notes, findings, chains, negative results

---

## Table of Contents

1. [Engagement Overview](#1-engagement-overview)
2. [Infrastructure Reconnaissance](#2-infrastructure-reconnaissance)
3. [Confirmed Finding — IDOR on /inbox/notifications/badge](#3-confirmed-finding--idor-on-inboxnotificationsbadge)
4. [Confirmed Finding — Internal Service Name Disclosure and Unhandled Exception on /inbox/threads/read](#4-confirmed-finding--internal-service-name-disclosure-and-unhandled-exception-on-inboxthreadsread)
5. [Confirmed Finding — Account Enumeration via Duplicate Email Registration](#5-confirmed-finding--account-enumeration-via-duplicate-email-registration)
6. [Informational Finding — Missing Identity Profile Record Breaks MFA Enrollment for GB Accounts](#6-informational-finding--missing-identity-profile-record-breaks-mfa-enrollment-for-gb-accounts)
7. [Negative Results — Tests That Did Not Yield Findings](#7-negative-results--tests-that-did-not-yield-findings)
8. [Attack Chains — Attempted and Theoretical](#8-attack-chains--attempted-and-theoretical)
9. [CVE Chaining Opportunities](#9-cve-chaining-opportunities)
10. [Outstanding Tests — Carry Forward](#10-outstanding-tests--carry-forward)
11. [Operational Notes and Lessons Learned](#11-operational-notes-and-lessons-learned)

---

## 1. Engagement Overview

This session continued from the first Robinhood engagement where two findings were submitted: a CWE-521 weak password policy and a CWE-639 IDOR on notification endpoints (closed as duplicate of #3544794). The second session began with a decision to stay on Robinhood rather than pivoting to Stripe, on the basis that significant untested surface remained and context built over the first session would be wasted if abandoned.

The session began with one test account (UK origin, mosalam365@gmail.com) and expanded mid-engagement when a second account (US origin, mora.mosala@gmail.com) became available following an unusual duplicate registration event. The second account unblocked all cross-account IDOR tests.

**Key infrastructure confirmed during this session:**

- CloudFront → Envoy → application microservice stack
- Internal Kubernetes services: `post-office-server.post-office.svc.cluster.local`, `sheriff-server.sheriff.svc.cluster.local`
- Separate microservice domain: `identi.robinhood.com` (identity/profile service)
- Bonfire domain: `bonfire.robinhood.com` (feature flag and content delivery service)
- Token architecture: dual-token issuance (`pos:p` primary with `scope:internal`, `pos:s` secondary with `scope:read`), server-side revocation list confirmed

---

## 2. Infrastructure Reconnaissance

### 2.1 Sentry Error Payload Discovery

**How it was found:** While browsing the Robinhood account settings page authenticated as Account A, a Sentry error was captured in Burp proxy history — a POST to `sentry.io/api/134114/envelope/`. This was not a targeted test but an opportunistic capture during passive browsing.

**Why it matters:** Sentry error payloads contain the full client-side error context including breadcrumbs (a chronological log of every HTTP request made by the browser before the error), feature flag membership, internal user UUID, React component stack traces, and the exact frontend build version. This is a goldmine for recon and requires no active exploitation — it is sent by the application itself.

**What was extracted:**

- Account A's internal UUID: `a1b3eb1c-b698-4653-b96e-c71c84dd75cd`
- Full breadcrumb timeline revealing previously unknown endpoints
- Feature flag membership (experiment groups) for the UK account
- Frontend release version: `webapp@2026.21.415+f9b22604d13c`
- Error origin: `identi.robinhood.com/user_info/profile_info/` returning 404, crashing the MFA enrollment flow
- React component stack confirming the crash path: `EnrollmentFlowWithIAV → MFASelector → MFASettingsPage`

**Newly discovered endpoints from breadcrumbs:**

| Endpoint | Status | Notes |
|---|---|---|
| `identi.robinhood.com/user_info/profile_info/` | 404 | Crashes MFA enrollment for GB accounts |
| `identi.robinhood.com/user_info/opt_out_consent/ccpa_marketing/` | 200 | CCPA opt-out endpoint |
| `bonfire.robinhood.com/rhy/accounts/` | 200 | Account data via bonfire service |
| `bonfire.robinhood.com/settings_page//account_preferences/` | 200 | Double slash in path — normalization candidate |
| `api.robinhood.com/pathfinder/issues/?active_only=True` | 200 | Unknown issues endpoint |
| `api.robinhood.com/pathfinder/concierge/plus/status/` | 200 | Robinhood Gold status |
| `api.robinhood.com/devices/disable_remove_device/` | 200 | Device management |
| `api.robinhood.com/goku/lcm` | 0 (network fail) | Internal service, unreachable from browser |
| `api.robinhood.com/goku/lcmv2` | 0 (network fail) | Internal service, unreachable from browser |

**Lesson for future engagements:** Always filter Burp proxy history for `sentry.io` during passive browsing. Sentry payloads are sent automatically by the application on any frontend error and contain more recon value than most active scanning would produce.

### 2.2 JWT Architecture Analysis

Robinhood issues two tokens simultaneously on login when `create_read_only_secondary_token: true` is included in the login request body (which the frontend does by default):

**Primary token (`pos:p`):**
```
scope: internal
level2_access: false (true only after MFA completion)
service_records: [internal microservice routing]
sls: <signed lease string — rotates per issuance>
slg: 1
srm: {shard routing map}
```

**Secondary token (`pos:s`):**
```
scope: read
level2_access: false
```

The `device_hash` claim is derived from the `device_token` submitted at login and is validated by `sheriff-server`. The `sls` (signed lease string) field rotates on every token issuance — confirmed by comparing two tokens captured 48 hours apart. The `service_records` array leaks internal microservice names and shard routing, which was previously submitted as CWE-200 (closed as duplicate).

**Token revocation:** Confirmed server-side. Logout triggers active revocation — replaying a pre-logout token returns `401 Unauthorized` with `Rh-Auth-Blocked-Reason: token_revoked`. This is a positive security control.

---

## 3. Confirmed Finding — IDOR on /inbox/notifications/badge

### 3.1 Summary

The `/inbox/notifications/badge` endpoint accepts a `userUuid` query parameter and returns the target account's real-time notification badge state without validating whether the authenticated Bearer token belongs to the owner of the requested UUID. Any authenticated Robinhood user can query any other user's notification state by substituting a known UUID.

### 3.2 Why This Was Tested

The `userUuid` parameter was visible in Burp proxy history as a client-supplied query parameter. In the Sentry breadcrumbs, this endpoint appeared firing repeatedly: `GET /inbox/notifications/badge?userUuid=a1b3eb1c-b698-4653-b96e-c71c84dd75cd`. The UUID in the parameter matched Account A's internal UUID — meaning the frontend was explicitly passing the user's own UUID rather than the server deriving it from the token. Any time a server accepts a user-controlled identifier on an endpoint that returns user-specific data, IDOR testing is mandatory.

### 3.3 Technical Detail

**Request (IDOR — Account A Bearer, Account B UUID):**
```
GET /inbox/notifications/badge?userUuid=81d8e1b3-43e8-498c-9dbc-20919bd0af5f HTTP/2
Host: api.robinhood.com
Authorization: Bearer <Account A token>
X-Bug-Bounty: momosala
```

**Response:**
```
HTTP/2 200 OK
{"shouldBadge":true,"shouldCriticalBadge":true}
```

**Real-time confirmation:** Notifications were cleared on Account B via the UI. The IDOR request was re-issued immediately. Response changed to `{"shouldBadge":false,"shouldCriticalBadge":false}` — confirming the endpoint returns live data for whichever UUID is supplied, regardless of who is authenticated.

**Cross-direction confirmation:** Account B Bearer + Account A UUID → 200 with Account A's live badge state.

### 3.4 Why shouldCriticalBadge Matters

During testing, the active notifications included a security login alert:

> "Your Robinhood account was logged in near Maseru, A. Time: 2026-05-19 05:18:18 EDT. IP address: 129.232.17.239"

This means `shouldCriticalBadge: true` is not a generic "you have a message" signal — it specifically fires when security-grade notifications are present. An attacker polling this endpoint against a target UUID can determine in real time whether a security event has occurred on that account and whether the legitimate user has seen or dismissed the alert.

### 3.5 Formal Report Fields

**Title:** IDOR on `/inbox/notifications/badge` — cross-account notification state disclosure via unvalidated `userUuid` parameter  
**CWE:** CWE-639 — Authorization Bypass Through User-Controlled Key  
**CVSS v3.1:** `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` → **5.3 Medium**  
**Endpoint:** `GET https://api.robinhood.com/inbox/notifications/badge?userUuid=<TARGET>`

### 3.6 Recommended Fix

Remove the `userUuid` parameter from the client-facing request entirely. The backend should derive the target user from the authenticated Bearer token's `user_id` claim rather than accepting it as client-controlled input. Any mismatch between the supplied UUID and the token's `user_id` should return HTTP 403.

---

## 4. Confirmed Finding — Internal Service Name Disclosure and Unhandled Exception on /inbox/threads/read

### 4.1 Summary

The `POST /inbox/threads/read/` endpoint leaks the internal Kubernetes service name `post-office-server.post-office.svc.cluster.local:80/*` via the `X-Envoy-Decorator-Operation` response header on every error response. Additionally, submitting a fabricated numeric thread ID (valid format, nonexistent ID) causes a 500 Internal Server Error rather than a clean 400 or 404, indicating the backend passes unvalidated input to the internal service which crashes rather than handling the error gracefully.

### 4.2 Why This Was Tested

The `/inbox/threads/read/` endpoint was discovered during investigation of the badge IDOR. The thread IDs visible in the notification URLs (`https://robinhood.com/messages/3540634428998950067`) suggested this endpoint accepted user-controlled thread identifiers. The test sequence was: fabricated ID → empty ID → null → script tag → cross-account thread ID. This methodical input validation sequence is standard practice when testing any endpoint that accepts object identifiers.

### 4.3 Technical Detail

**Input validation response matrix:**

| Payload | Response | Body | Server Header |
|---|---|---|---|
| `{"ids":["<fabricated_number>"]}` | 500 | `something went wrong` | `post-office-server.post-office.svc.cluster.local:80/*` |
| `{"ids":[""]}` | 400 | `unable to marshal input body error: empty thread id` | `post-office-server.post-office.svc.cluster.local:80/*` |
| `{"ids":[null]}` | 400 | `unable to marshal input body error: empty thread id` | `post-office-server.post-office.svc.cluster.local:80/*` |
| `{"ids":["<script>test</script>"]}` | 400 | slight message variation | `post-office-server.post-office.svc.cluster.local:80/*` |
| Cross-account real thread ID | 500 | `something went wrong` | `post-office-server.post-office.svc.cluster.local:80/*` |

**Key observation:** Empty strings and null values are caught at the marshal layer (400). Numeric-format IDs that pass format validation but do not exist in the database reach `post-office-server` and cause an unhandled crash. The validation gap is specifically in the existence/ownership check, not the format check.

**The `X-Envoy-Decorator-Operation` header** exposes the full internal Kubernetes DNS name on every response regardless of error type. This is a persistent Envoy misconfiguration — the same header also appeared on the `sheriff-server` endpoint during the device_id test:
```
X-Envoy-Decorator-Operation: sheriff-server.sheriff.svc.cluster.local:80/*
```

### 4.4 Cross-Account Write IDOR — Attempted, Inconclusive

The original intent of testing this endpoint was to determine whether Account B's token could mark Account A's thread as read (write IDOR). The cross-account real thread ID test returned 500 — meaning the request passed authentication and format validation but crashed the backend before completing. The result was inconclusive because:

- A 500 does not confirm whether the write operation executed before the crash
- Account A's notification state was checked after the 500 but the token had expired during testing, making it impossible to verify whether the thread state changed

**Methodology note:** This is an important lesson. When testing write IDORs, always verify the target's state *immediately* after the test request — before your token expires. The window between sending a cross-account write and verifying its effect is narrow. In future, have both accounts' UIs open simultaneously and monitor state changes in real time.

### 4.5 Formal Report Fields

**Title:** Internal Kubernetes service name disclosure via `X-Envoy-Decorator-Operation` header and unhandled exception on invalid thread ID input  
**CWE-1:** CWE-209 — Generation of Error Message Containing Sensitive Information  
**CWE-2:** CWE-20 — Improper Input Validation  
**CVSS v3.1:** `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` → **4.3 Low/Medium**  
**Endpoints:** `POST https://api.robinhood.com/inbox/threads/read/`

---

## 5. Confirmed Finding — Account Enumeration via Duplicate Email Registration

### 5.1 Summary

Submitting an already-registered email address through the Robinhood registration flow does not return an explicit rejection. Instead, the system sends a login confirmation email to the submitted address and places the UI in an unresponsive loop. Evidence suggests a new account record was instantiated for the existing email — indicated by a username change from `mosalam4705628659312` (original account, observed 2026-04-07) to `mosalam0749104392655` (post-registration, `created_at: 2026-05-17T23:28:31`). During the inconsistent window, password reset emails were not delivered, indicating the account existed in an ambiguous backend state.

### 5.2 Why This Was Tested

Standard WSTG registration flow testing. Any registration endpoint should be tested with: existing email, disposable email, email with special characters, and email belonging to a registered account in a different region/state. The cross-region angle emerged naturally because Account B (mora.mosala@gmail.com) had been registered previously in a different context.

### 5.3 Evidence

- Screenshot of original account showing username `mosalam4705628659312` (dated 2026-04-07)
- Login confirmation email received 2026-05-18 08:30:18 EDT following duplicate registration
- `GET /user/` response showing `username: mosalam0749104392655`, `email_verified: false`, `created_at: 2026-05-17T23:28:31`
- `device_id` cookie `38075d64-ab50-4756-9f27-d9e672a5ccfc` consistent across both account states

### 5.4 Formal Report Fields

**Title:** Account enumeration and inconsistent state via duplicate email registration  
**CWE:** CWE-204 — Observable Response Discrepancy  
**CVSS v3.1:** `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N` → **3.7 Low**  
**Endpoint:** Registration flow at `https://robinhood.com`

### 5.5 Why Not Higher Severity

The pre-submission automated checker suggested upgrading to High (7.3). This was correctly rejected. The attack requires the attacker to control or monitor the target's inbox to detect the login confirmation email — raising AC to High. No direct account takeover was demonstrated. The practical attack surface is email enumeration only. Triage should assess independently; overclaiming severity damages researcher credibility.

---

## 6. Informational Finding — Missing Identity Profile Record Breaks MFA Enrollment for GB Accounts

### 6.1 Summary

The MFA enrollment flow for UK-origin accounts depends on `GET https://identi.robinhood.com/user_info/profile_info/` returning a valid profile record. For Account A (GB locality), this endpoint returns 404 with an empty body and `X-Cache: Error from cloudfront`. The React component `EnrollmentFlowWithIAV` crashes when this endpoint fails, preventing MFA setup. The UK account security menu displays 2FA as available but the backend cannot complete enrollment.

### 6.2 How It Was Found

The Sentry error payload captured during passive browsing contained the exact error:
```
Error: "Unable to load identiUserProfile"
```
Stack trace pointed to `useProfileInfo` in the App bundle and `EnrollmentFlowWithIAV` in the AccountPage chunk. The breadcrumbs showed the 404 firing immediately before the crash when navigating to `/account/settings/mfa`.

### 6.3 Technical Detail

```
GET /user_info/profile_info/ HTTP/2
Host: identi.robinhood.com
Authorization: Bearer <Account A token>

HTTP/2 404 Not Found
Content-Length: 0
Server: envoy
X-Cache: Error from cloudfront
```

Two tests confirmed: the 404 occurs with both direct host and `Host: api.robinhood.com` header. The `X-Cache: Error from cloudfront` is not a normal resource-not-found 404 — it indicates CloudFront itself failed to reach the origin, suggesting the `identi` microservice may not have a record for GB-locality accounts or the service is not fully deployed for the UK region.

The CCPA endpoint on the same service (`/user_info/opt_out_consent/ccpa_marketing/`) returns 200 for the same account, confirming the service is reachable and the issue is path/record specific.

### 6.4 Impact

GB-origin accounts cannot enable Two-Factor Authentication. The feature is advertised in the UK security settings UI but the backend infrastructure to support it is incomplete. This creates a security disparity between US and GB users — US accounts can enable MFA, GB accounts cannot. Any GB account is therefore limited to password-only authentication regardless of user preference.

### 6.5 Testing Blocker Note

This finding was not just a standalone vulnerability — it blocked the entire MFA-dependent test suite for this engagement:
- `level2_access` flip test (requires completed MFA login)
- MFA step skip test (requires MFA to be enabled to test bypass)
- `long_session` with MFA comparison (requires MFA to complete the tested flow)

These tests remain outstanding and should be run against the US account (mora.mosala@gmail.com) which may not have the same `identi` limitation.

---

## 7. Negative Results — Tests That Did Not Yield Findings

This section is as important as the confirmed findings. Negative results document what was tested, why it was expected to be vulnerable, and what the result means for the application's security posture.

### 7.1 Session Invalidation After Logout (S3)

**Test:** Captured Bearer token before logout. Logged out via UI. Replayed token against `GET /user/`.  
**Result:** `401 Unauthorized` with `Rh-Auth-Blocked-Reason: token_revoked`  
**Conclusion:** Server-side token revocation is implemented and working. Logout actively revokes the token rather than relying solely on JWT expiry. This is the correct secure behaviour and represents a positive control.  
**Implication:** Robinhood maintains a server-side revocation list. Tokens are not purely stateless JWTs. This matters for the `long_session` and `pos:s` tests — even if a token has a long `exp` claim, the server can revoke it independently.

### 7.2 device_id Mismatch Test

**Test:** Modified `device_token` in the login request body to a different UUID. Submitted login credentials.  
**Result:** `400 Bad Request` — `"Unable to log in with provided credentials"` from `sheriff-server.sheriff.svc.cluster.local`  
**Conclusion:** Device binding is enforced at the authentication layer. An unknown or mismatched `device_token` causes login rejection, not issuance of a token with a different `device_hash`. The `sheriff-server` service validates device identity before any token is issued.  
**Note:** The `X-Envoy-Decorator-Operation` header exposed `sheriff-server.sheriff.svc.cluster.local:80/*` — same internal service disclosure pattern as the `post-office-server` finding.

### 7.3 sls Field Rotation Test

**Test:** Decoded two Bearer tokens captured approximately 48 hours apart. Compared `sls` values.  
**Token 1 sls:** `ssQWOU6MbBJvUQd7MINf...` (exp: 1779813897)  
**Token 2 sls:** `yyH6gZrx57HuonStZW6e...` (exp: 1779986748)  
**Conclusion:** `sls` rotates on every token issuance. No session fixation risk from static lease string. Closed as negative control.  
**Note:** The 48-hour expiry gap between tokens is consistent with `long_session:true` behaviour. Normal sessions should be shorter. The `long_session` flag manipulation test remains outstanding.

### 7.4 /inbox/threads/ Cross-Account Read IDOR

**Test:** Substituted Account B's Bearer token on Account A's `GET /inbox/threads/` request.  
**Result:** The response returned Account B's own threads — specifically the welcome notification with thread ID `3540899794056649823`.  
**Initial interpretation:** Appeared to be cross-account data access.  
**Corrected interpretation:** Both accounts had received the same system-broadcast welcome message. The thread IDs were different per account, and the response reflected Account B's own threads (derived from the token), not Account A's threads. The identical message content created a false positive impression.  
**Lesson:** When testing IDOR on list endpoints, the baseline content must be unique and distinguishable between accounts. Generic system messages are useless for IDOR proof because both accounts receive them. Use account-specific data (login alerts, account-specific notifications) as the baseline for comparison.

### 7.5 bonfire.robinhood.com/rhy/accounts/ IDOR

**Test:** Attempted to send authenticated request to `bonfire.robinhood.com/rhy/accounts/`.  
**Result:** `401 Unauthorized` — request was sent as a browser navigation request (missing Bearer token, wrong `Sec-Fetch-Mode`).  
**Status:** Test not completed. The 401 was a methodology error, not a security control result. The request needs to be sent as an API call with Bearer token, `Sec-Fetch-Mode: cors`, and correct headers. This test is still outstanding.  
**Why it matters:** The Sentry breadcrumbs confirmed this endpoint returns 200 with account data during normal authenticated browsing. If the response contains any account-specific identifier that can be substituted, this is an IDOR candidate.

---

## 8. Attack Chains — Attempted and Theoretical

### 8.1 Completed Chain — Badge IDOR + Security Event Monitoring

**Chain:** IDOR on `/inbox/notifications/badge` → real-time security alert visibility

**How it works:**
1. Attacker obtains target's `userUuid` (available via Sentry payloads, analytics parameters, or prior recon)
2. Attacker polls `GET /inbox/notifications/badge?userUuid=<TARGET>` repeatedly
3. When `shouldCriticalBadge` flips to `true`, a security event has occurred on the target account
4. Attacker knows the target has an unread security notification (login alert, suspicious activity, password change confirmation)
5. Attacker times social engineering or follow-up attacks to coincide with the target's security alert state

**Practical scenario:** Attacker attempts a credential stuffing attack against target account. Attack triggers a login alert notification. Attacker polls the badge endpoint — `shouldCriticalBadge: true` confirms the alert fired. Attacker monitors until `shouldCriticalBadge: false` — the target has cleared their notifications, meaning they have seen the alert. Attacker can now assess whether the target is actively investigating or has dismissed the warning.

**Severity of chain:** Medium — no account access but provides intelligence layer on top of other attack vectors.

### 8.2 Attempted Chain — Badge IDOR + Thread Write IDOR (Suppression Attack)

**Intended chain:**
1. Use badge IDOR to monitor target's `shouldCriticalBadge` state
2. Use `/inbox/threads/read/` write IDOR to mark target's security notifications as read
3. Badge state drops to `false` — target account shows no unread critical notifications
4. Target's security alert is silently suppressed without their knowledge

**Status:** Inconclusive. The write IDOR test on `/inbox/threads/read/` returned 500 on cross-account thread IDs. The crash may indicate the ownership check fails at the database layer rather than being enforced by an authorization middleware — which would mean the write did not execute. However the 500 rather than 403 suggests the check is not clean.

**Why this chain would be high severity if confirmed:** Suppressing security notifications removes the user's ability to detect account compromise. Combined with credential theft, an attacker could take over an account and silence the login alert before the user sees it. This would be a meaningful escalation from Medium to High.

**What is needed to confirm or deny:** A clean token for both accounts simultaneously, with Account A's notification state monitored in the browser UI while Account B's token sends the cross-account `threads/read` request. The state change (or lack thereof) on Account A's UI is the definitive proof.

### 8.3 Theoretical Chain — Duplicate Registration + Account State Corruption

**Intended chain:**
1. Submit duplicate registration for target email
2. System instantiates a second record for the existing email
3. Original account enters inconsistent state — `email_verified: false`, password reset broken
4. Target user loses access to their account during the inconsistent window

**Status:** Not pursued. The duplicate registration finding was observed on researcher-owned accounts only. Pushing this chain further would require testing against accounts not owned by the researcher, which violates safe bug bounty methodology. The inconsistent state was transient on researcher-owned accounts — the legitimate account eventually resolved and became accessible. The window of disruption is unclear.

**Why this chain matters theoretically:** If the inconsistent state can be held open (e.g., by repeatedly submitting duplicate registrations before the backend resolves the conflict), it could function as a targeted availability attack against a specific email address — locking the legitimate user out of password recovery. This is speculative and should not be tested.

### 8.4 Theoretical Chain — pos:s Read Token Scope Bypass

**Intended chain:**
1. Capture the secondary `pos:s` token (issued at every login with `scope:read`)
2. Use it to access endpoints that should require `scope:internal`
3. If scope enforcement is absent, the read token provides full access

**Status:** Partially tested. The `pos:s` token was identified and decoded. The scope bypass test (sending the read token to write endpoints) was prepared but not completed before tokens expired. This test is outstanding.

**Why it matters:** If Robinhood's backend validates only that a token is signed and not expired, without checking the `scope` claim, then the secondary read token (which is more likely to be stored in less secure locations, e.g., localStorage alongside the primary token) provides equivalent access to the primary token. An attacker who steals the secondary token gains full access despite it being marked read-only.

---

## 9. CVE Chaining Opportunities

### 9.1 Envoy Header Disclosure — CVE Context

The `X-Envoy-Decorator-Operation` header exposure is a known Envoy proxy misconfiguration. It is not typically assigned a standalone CVE but maps to:

- **CVE-2019-9900 / CVE-2019-9901** — Envoy HTTP/1 and HTTP/2 header handling issues (historical context)
- The current exposure is a configuration issue, not a software vulnerability — Envoy's `decorator.operation` field is enabled by default and must be explicitly disabled in the Envoy config

**Chaining value:** The internal service names disclosed (`post-office-server`, `sheriff-server`) provide an attacker with the Kubernetes namespace structure and service naming convention. Combined with any SSRF vulnerability on the Robinhood platform, these names could be used to construct internal service requests directly. Without a confirmed SSRF this remains informational reconnaissance value only.

### 9.2 JWT None Algorithm / Algorithm Confusion — Not Applicable

Robinhood JWTs use `alg: ES256` (ECDSA P-256). Algorithm confusion attacks (CVE-2015-9235 and variants) target systems that accept `alg: none` or can be confused from RS256 to HS256. ES256 is not vulnerable to the RS256→HS256 confusion attack. The kid claim (`"kid":"2"`) is a simple integer — not a path or URL, so kid injection is not applicable here.

### 9.3 IDOR + OWASP API Security Top 10

The badge IDOR maps directly to **OWASP API Security 2023 — API1: Broken Object Level Authorization (BOLA)**. This is the most common API vulnerability class. When submitting this finding, referencing OWASP API1:2023 alongside CWE-639 strengthens the report framing for triage teams familiar with the API security taxonomy.

### 9.4 CWE-209 + Internal Recon Chaining

The internal service name disclosure (CWE-209) via `X-Envoy-Decorator-Operation` is low severity in isolation. Its value increases when chained with:

- Any open redirect or SSRF on `robinhood.com` or `api.robinhood.com`
- DNS rebinding attacks targeting internal Kubernetes services
- Any endpoint that proxies requests to internal services based on user input

None of these secondary conditions were confirmed in this engagement. Document and submit the header disclosure as a standalone Low finding — its chain value is theoretical without a confirmed secondary vector.

---

## 10. Outstanding Tests — Carry Forward

These tests were not completed in this session and should be the first priority in the next session.

### Priority 1 — pos:s Token as Bearer Substitute

**What to do:**  
1. Log in and capture the full login response body — identify the field name for the secondary token
2. Decode it at jwt.io — confirm `pos:s` and `scope:read`
3. Send `GET /user/` with the `pos:s` token — confirm it works on read endpoints
4. Send `POST /inbox/threads/read/` with the `pos:s` token — does `scope:read` prevent write operations?
5. Send `GET /accounts/` with the `pos:s` token — does it access internal-scope data?

**Why it matters:** If scope is not enforced, the secondary token is an equivalent credential to the primary token. It may be stored in different locations (localStorage vs httpOnly cookie) with different theft surfaces.

### Priority 2 — long_session Flag Manipulation

**What to do:**  
1. Intercept the login `POST /oauth2/token/` request
2. Add `"long_session": false` — note the `exp` timestamp in the returned token
3. Add `"long_session": true` — note the `exp` timestamp
4. Compare: does `long_session:true` without MFA issue a 90-day token?
5. Does `long_session:false` actually shorten the session?

**Why it matters:** If `long_session:true` issues a 90-day token without requiring MFA verification, it bypasses the security intent of MFA-gated extended sessions.

### Priority 3 — MFA Tests on US Account

**What to do:**  
1. Navigate to `https://robinhood.com/account/settings/mfa` while logged in as Account B (US)
2. If enrollment loads without the `identi` error, complete MFA setup
3. Decode the token before and after MFA completion — does `level2_access` flip to `true`?
4. After password auth but before OTP — attempt direct endpoint access (MFA step skip)

### Priority 4 — bonfire.robinhood.com/rhy/accounts/ IDOR

**What to do:**  
1. Browse Robinhood UI as Account A with Burp running passively
2. Find the `bonfire.robinhood.com/rhy/accounts/` entry in proxy history with a 200 response
3. Right-click → Send to Repeater
4. Note any account identifiers in the response
5. Swap the Bearer token to Account B's token — does the response change?
6. If the response contains Account A's data regardless of which token is used — IDOR confirmed

### Priority 5 — /crumbs Unauthenticated POST

Three sub-tests:
1. POST with fabricated `user_id` — does server accept it?
2. POST with modified `jsserviceExperiments` — can client-side experiment flags be manipulated?
3. Rate limiting — 50 rapid requests — does the endpoint rate limit?

### Priority 6 — identi.robinhood.com Full Enumeration

**What to do:**  
1. Test `/user_info/` base path with Account A token
2. Test the same endpoints with Account B (US) token — does US account get 200 where UK gets 404?
3. Test `/user_info/opt_out_consent/` with Account B UUID substituted (Account A token) — IDOR candidate
4. Test unauthenticated — does removing the Bearer token change the error from 404 to 401?

---

## 11. Operational Notes and Lessons Learned

### 11.1 Credential Exposure Incident

During this session, a live login request body containing plaintext credentials for `mora.mosala@gmail.com` was shared in the research chat. The password was immediately identified and the account password was changed. 

**Rule for all future testing:** Before copying any login request from Burp, redact the `password`, `gr_token`, and `gr_key` fields. Replace with `<REDACTED>`. This applies to screenshots, notes, and any external communication. The request body contains more sensitive material than just the password — `gr_token` is a reCAPTCHA token tied to your browser session and `gr_key` is the site key.

### 11.2 Burp Community Edition Token Management

Burp Community Edition does not persist sessions between restarts. When the application is restarted, proxy history is cleared and any Repeater tabs with captured requests lose their context. 

**Workflow improvement:** At the start of each testing session, immediately after logging in, send `GET /user/` to Repeater and label the tab with the account name and date. This gives you a clean authenticated baseline tab that is easy to update when tokens rotate. Do not rely on the Target tab for authenticated requests — always work from proxy history.

**Token rotation:** Robinhood tokens expire within 24-48 hours. When a token expires mid-test and returns `token_revoked`, log in again, copy the new Bearer token from the `POST /oauth2/token/` response, and manually update the Authorization header in existing Repeater tabs. This takes 30 seconds and avoids the confusion of restarting Burp.

### 11.3 X-Bug-Bounty Header Typo

Several requests in this session used `X-Bug_bounty` (underscore) instead of `X-Bug-Bounty` (hyphen). The correct header format is:
```
X-Bug-Bounty: momosala
```
Always verify this header is present and correctly formatted before sending any test request. Triage teams use this header to identify researcher traffic in their logs.

### 11.4 Sentry as a Passive Recon Source

The most valuable recon of this session came from a Sentry error payload that was captured passively — no active testing required. This validates the principle that passive browsing with Burp running generates significant signal before any active testing begins.

**Standard practice going forward:** Before any active testing on a new target, browse the entire authenticated application passively for 15-20 minutes. Filter proxy history for: `sentry.io`, `analytics`, `cdn`, `static`. These third-party calls contain internal application state, experiment flags, component trees, and error context that active scanning would never surface.

### 11.5 False Positive on /inbox/threads/ IDOR

The `/inbox/threads/` test initially appeared to be a cross-account read IDOR. The corrected analysis showed both accounts received the same system-broadcast welcome message with different thread IDs. The response reflected each account's own threads.

**Rule:** When testing IDOR on list endpoints, always ensure the baseline content is unique and account-specific before attempting substitution. System broadcast messages, welcome emails, and generic announcements are received by all accounts and cannot be used as proof of cross-account access. Use security notifications, login alerts, or account-specific transaction records as the baseline.

### 11.6 The 500 vs 403 Distinction

Throughout this session, cross-account requests returned 500 rather than 403. This distinction matters:

- **403** means the authorization check ran and explicitly denied the request — the security control is present
- **500** means the request reached the backend, passed some validation, and the backend crashed — the authorization check either ran and failed ungracefully, or did not run at all

When you see 500 on a cross-account test, you cannot conclude the endpoint is secure. You can only conclude the result is ambiguous. The correct follow-up is to verify the target's state independently (in the browser UI) immediately after the 500 response to determine whether the operation executed before the crash.

---

*Document version: 1.0*  
*Created: 2026-05-22*  
*Author: momosala*  
*For: Personal research reference and HackerOne submission support*  
*Next session priority: pos:s scope bypass test, long_session manipulation, US account MFA setup*
