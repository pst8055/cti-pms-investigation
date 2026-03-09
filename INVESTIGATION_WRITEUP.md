# From Public GitHub Repo to Live Guest PII: A Full-Chain OSINT Investigation

> **Author:** Luna | **Date:** March 2026 | **Type:** Cyber Threat Intelligence / OSINT
> **Disclaimer:** This investigation was conducted as an authorized defensive CTI engagement. All client and third-party names have been anonymized. Credentials shown are redacted or already revoked. No systems were harmed.

---

> ### Interactive Visual Story
> **Not technical? No problem.** A visual, non-technical version of this investigation is available as an interactive website:
>
> **[From Public Code to Presidential Suites — The Visual Story](https://pst8055.github.io/cti-pms-investigation/)**
>
> It covers the same investigation with illustrations, diagrams, and plain-language explanations — including why this matters for national security when the same PMS is used by hotel chains that have hosted **G20 summits and heads of state**.

---

## TL;DR

Starting from a single subdomain of a hospitality technology (PMS) company, I mapped their entire external attack surface across 4 AWS regions, reverse-engineered two authentication systems, discovered a contractor supply chain with hardcoded production API credentials in public GitHub repos, validated those credentials against live production endpoints returning real guest PII (names, phones, emails, payment card data), and traced the exposure back through stealer logs affecting both the company's employees and their enterprise hotel clients.

**The kill chain:**
```
  ┌──────────────┐    ┌──────────────┐    ┌──────────────────┐    ┌────────────────────┐
  │  Subdomain   │───▶│  DNS Pivot   │───▶│  GitHub OSINT    │───▶│  Hardcoded Cred    │
  │  Enumeration │    │  200+ hosts  │    │  Contractor repo │    │  in server.js      │
  └──────────────┘    └──────────────┘    └──────────────────┘    └─────────┬──────────┘
                                                                           │
                                                                    Base64 decode
                                                                           │
  ┌──────────────┐    ┌──────────────┐    ┌──────────────────┐    ┌────────▼──────────┐
  │  Guest PII   │◀───│  191 fields  │◀───│  HTTP 200 OK     │◀───│  DataStream API   │
  │  + payments  │    │  per record  │    │  Live data       │    │  Basic Auth       │
  └──────────────┘    └──────────────┘    └──────────────────┘    └───────────────────┘
```

---

## Table of Contents

1. [Initial Reconnaissance](#1-initial-reconnaissance)
2. [Infrastructure Mapping](#2-infrastructure-mapping)
3. [Authentication Architecture Reverse Engineering](#3-authentication-architecture-reverse-engineering)
4. [WAF Bypass via Origin IP Discovery](#4-waf-bypass-via-origin-ip-discovery)
5. [GitHub OSINT — Contractor Supply Chain](#5-github-osint--contractor-supply-chain)
6. [The DataStream Credential Discovery](#6-the-datastream-credential-discovery)
7. [Credential Validation & Data Exposure](#7-credential-validation--data-exposure)
8. [Stealer Log Intelligence](#8-stealer-log-intelligence)
9. [SSO Attack Chain — Cognito Federation](#9-sso-attack-chain--cognito-federation)
10. [Client Downstream Exposure](#10-client-downstream-exposure)
11. [Additional Findings](#11-additional-findings)
12. [Methodology & Tools](#12-methodology--tools)
13. [Key Takeaways](#13-key-takeaways)

---

## 1. Initial Reconnaissance

**Target:** A hospitality technology company providing Property Management System (PMS) solutions to major hotel brands globally.

### Subdomain Enumeration

Started with certificate transparency logs and DNS brute-forcing. The target had an extensive subdomain footprint:

```
# CT log enumeration revealed 200+ subdomains
# Key patterns emerged:
*.api.<target>.com          → API backends (regional)
*.admin.<target>.com        → Hotel administration panels
*.stage.<target>.com        → Staging environments (publicly accessible)
*.fcc.<target>.com          → Front desk / check-in systems
*.<seconddomain>.com        → Client-specific deployment domain (128 CT subdomains)
```

**Key discovery:** A second production domain was found hosting **client-specific deployments** across 5 AWS regions:
- `us-east-2`, `us-west-2` (Americas)
- `eu-central-1` (EMEA)
- `ap-southeast-1` (APAC)
- `me-central-1` (GCC)

This immediately told me the target was larger than initially scoped — serving enterprise hotel brands across multiple geographies.

### DNS Intelligence

DNS records leaked internal architecture:

```
# Internal VPC IPs in public DNS (misconfigurations)
app.fccv2.api.<target>.com  → 10.0.132.138   # Private IP in public DNS
fcc.dev.<target>.com        → 10.0.132.124   # Dev environment internal IP
internal.esa.api.<target>.com → 10.6.91.137  # Different VPC CIDR — multi-VPC architecture
```

**Insight:** Three different private IP ranges (10.0.x.x, 10.6.x.x) confirmed a multi-VPC AWS architecture. The `esa` subdomain revealed an Enterprise Service Architecture — this wasn't just a simple web app.

---

## 2. Infrastructure Mapping

### AWS Footprint

```
                              ┌─────────────────────────┐
                              │      Route53 DNS         │
                              └────────────┬────────────┘
                                           │
                    ┌──────────────────────┬┴──────────────────────┐
                    ▼                      ▼                      ▼
           ┌───────────────┐    ┌───────────────┐    ┌───────────────────┐
           │  CloudFront   │    │  CloudFront   │    │   CloudFront      │
           │  (us-east-1)  │    │  (us-west-2)  │    │   (ap-south-1)   │
           └───────┬───────┘    └───────┬───────┘    └────────┬──────────┘
                   │                    │                     │
           ┌───────▼───────┐    ┌───────▼───────┐    ┌───────▼──────────┐
           │  EC2 Backend  │    │  EC2 Backend  │    │   ELB → EC2      │
           │  (PMS/ESA)    │    │  (Cognito)    │    │   (Push API)     │
           └───────┬───────┘    └───────────────┘    └──────────────────┘
                   │
        ┌──────────┼──────────┐
        ▼          ▼          ▼
   ┌─────────┐ ┌──────┐ ┌──────────┐
   │   S3    │ │ SES  │ │  MQTT    │
   │ Buckets │ │ Mail │ │ :8883   │
   └─────────┘ └──────┘ └──────────┘
```

Through header analysis, certificate inspection, and response fingerprinting:

| Component | Service | Details |
|-----------|---------|---------|
| CDN/WAF | CloudFront | Multiple distributions per region |
| Compute | EC2 | Direct backend IPs discovered (see Section 4) |
| Auth | Cognito | us-west-2 (primary), us-east-1 (staging) |
| Storage | S3 | Public buckets with missing configurations |
| DNS | Route53 | Extensive subdomain delegation |
| Email | SES + Google Workspace | Strict DMARC (p=reject) |
| IoT | MQTT Broker | Port 8883 on a public EC2 IP |
| API Gateway | AWS API GW | PCI tokenizer behind gateway |
| Monitoring | New Relic, Sentry, Hotjar | JS includes in frontend code |

### Product Discovery

By analyzing JavaScript bundles, API paths, and subdomain patterns, I mapped the full product suite:

- **PMS** (Property Management System) — core product
- **CRS** (Central Reservation System)
- **FCC** (Front Desk / Check-in, versions v2 and v3)
- **ESA** (Enterprise Service Architecture with API v2)
- **Booking Engine** — public-facing
- **Tokenizer** — PCI-compliant payment card tokenization
- Multiple white-label products for specific verticals

### Client Identification

Subdomain patterns revealed major hotel brand clients:

```
<brand1>.<target>.com       → Major international hotel group (3 regional prods)
<brand2>.<target>.com       → US budget hotel chain
<brand3>.<target>.com       → Mid-tier hotel brand
<brand4>.admin.<target>.com → Global hospitality group
```

The client-specific domain added more: test/stage/training environments for each brand, SSO integrations with their respective identity providers.

---

## 3. Authentication Architecture Reverse Engineering

This was one of the most technically interesting parts. The target had **two completely separate authentication systems**.

```
  ┌─────────────────────────────────────────────────────────────────────────┐
  │                    DUAL AUTH ARCHITECTURE                               │
  ├─────────────────────────────┬───────────────────────────────────────────┤
  │                             │                                           │
  │   SYSTEM 1: HMAC Tokens    │   SYSTEM 2: Cognito SSO                   │
  │   (Hotel Staff)             │   (Internal Employees)                    │
  │                             │                                           │
  │   ┌──────────────┐         │   ┌──────────────┐                        │
  │   │  Vue.js App  │         │   │  Google SSO  │                        │
  │   └──────┬───────┘         │   └──────┬───────┘                        │
  │          │                 │          │                                 │
  │   SHA256(password)         │   OAuth2 + PKCE                           │
  │          │                 │          │                                 │
  │   HMAC-SHA256(msg,key)     │   ┌──────▼───────┐                        │
  │          │                 │   │   Cognito    │                        │
  │   ┌──────▼───────┐        │   │   us-west-2  │                        │
  │   │  hk-token    │        │   └──────┬───────┘                        │
  │   │  hk-info     │        │          │                                 │
  │   │  hk-timestamp│        │   ┌──────▼───────┐                        │
  │   └──────┬───────┘        │   │  /sso-login  │                        │
  │          │                 │   │  /cognito/   │                        │
  │   ┌──────▼───────┐        │   └──────┬───────┘                        │
  │   │ POST /signin │        │          │                                 │
  │   │  ██ BLOCKED ██│       │   ┌──────▼───────┐                        │
  │   │  (403 global)│        │   │ Session Token│                        │
  │   └──────────────┘         │   └──────────────┘                        │
  │                             │                                           │
  └─────────────────────────────┴───────────────────────────────────────────┘
```

### System 1: HMAC Token Authentication (Hotel Staff)

By decompiling the Vue.js frontend, I reverse-engineered the authentication scheme:

```python
# Reconstructed HMAC auth scheme:
message = f"{userAgent_no_colons}:{appId}:{appVersion}:{username}:{timestamp}"
hk_token = Base64(HMAC-SHA256(message, SHA256(password)))
hk_info  = Base64(message + "::::")  # Empty geo fields

# Auth is entirely in headers — POST body is empty
# Headers: hk-token, hk-info, hk-timestamp
```

**Critical finding:** `POST /signin` was **globally disabled** at the application layer — every backend returned 403 regardless of valid tokens. This meant 73+ leaked hotel staff passwords from stealer logs were **unusable** via the API. The client had effectively (perhaps accidentally) blocked this entire attack vector.

### System 2: AWS Cognito SSO (Internal Employees)

The internal authentication used Google-federated Cognito:

```
# Discovery chain:
1. Found /v41/account/signin/init/cognito endpoint in JS
2. Queried with different pool_codes → extracted full Cognito config
3. ALL pool_codes (brand-specific) mapped to SAME Cognito pool
4. Pool was Google-federation ONLY — no native Cognito users
5. Hosted UI accessible → Google login button + native form

# Extracted:
- User Pool Domain: <redacted>.auth.us-west-2.amazoncognito.com
- 3 App Client IDs (HOME, ADMIN, FRONTDESK)
- Organization UUID + App UUIDs
- SSO endpoint format: POST /sso-login/cognito/{ORG_UUID}/app/{APP_UUID}
```

**Key insight:** The SSO endpoint expected `{"code_verifier": "uuid+uuid", "auth_code": "<cognito_auth_code>"}`. Sending a fake auth_code returned `invalid_grant` — proving the target's backend was **actively reaching out to Cognito** to exchange the code. The full SSO pipeline was proven end-to-end.

---

## 4. WAF Bypass via Origin IP Discovery

### Discovery

```
  NORMAL PATH (protected):                BYPASS PATH (discovered):
  ┌────────┐   ┌────────────┐   ┌─────┐  ┌────────┐              ┌─────┐
  │ Client │──▶│ CloudFront │──▶│ WAF │─▶│  EC2   │  │ Client │─────────────▶│ EC2  │
  └────────┘   │  CDN       │   │ ✓   │  │Backend │  └────────┘  direct IP   │Backend│
               └────────────┘   └─────┘  └────────┘                          └──────┘
                                  │                                    │
                              Rate limits                          NO WAF
                              CAPTCHA                              NO rate limit
                              IP blocking                          NO CAPTCHA
                              Geo rules                            ANY Host header
```

DNS records for demo/staging subdomains resolved to **direct EC2 IPs** instead of CloudFront:

```
login.demo.<target>.com      → 52.x.x.173 (EC2, us-east-1)
enterprise.demo.<target>.com → 34.x.x.101 (EC2, us-east-1)
```

### Exploitation

These IPs accepted **any Host header** — meaning they served ALL production domains:

```bash
# Direct IP bypasses CloudFront entirely:
curl -H "Host: enterprise.<target>.com" https://52.x.x.173/v4/version

# Response: {"release":"release-6.01","version":"v0.6.01.118",
#            "commitId":"cd6c84e6","server":"Apache Tomcat/11.0.8"}
```

**Impact:**
- CAPTCHA bypass (reCAPTCHA was already disabled, but CloudFront rules circumvented)
- Rate limiting bypass — unrestricted user enumeration
- WAF rules completely circumvented
- Build info and server version exposed

---

## 5. GitHub OSINT — Contractor Supply Chain

### Methodology

I searched GitHub for code referencing the target's domains, API patterns, and known endpoint paths:

```
# Search queries:
"<target>.com" language:javascript
"api.<target>.com" filename:server.js
"thirdparty/hotelbrand"
"<client_domain>" filename:config
```

### Contractor Discovery

```
                        ┌──────────────────────┐
                        │    Target Company     │
                        │    (PMS Vendor)       │
                        └───────────┬──────────┘
                                    │
                    Production credentials shared
                                    │
                ┌───────────────────┼───────────────────┐
                ▼                                       ▼
  ┌─────────────────────────┐             ┌─────────────────────────┐
  │   Contractor A          │             │   Contractor B          │
  │   (Core PMS dev)        │             │   (CRM Integrations)    │
  │   16+ GitHub accounts   │             │   Developer: ash25F     │
  └─────────────────────────┘             └────────────┬────────────┘
                                                       │
                                          Public GitHub repos
                                                       │
                                          ┌────────────▼────────────┐
                                          │  Wifi-PMS repo          │
                                          │  ├── server.js (creds!) │
                                          │  └── config/requests.json│
                                          │                         │
                                          │  freshapp repo          │
                                          │  ├── server.js (creds!) │
                                          │  └── territory mapping  │
                                          └─────────────────────────┘
```

Two contractor organizations were identified:

**Contractor A** (16+ GitHub accounts): Core PMS development. Found through:
- Commit author emails matching LinkedIn profiles
- npm package references in public repos
- Shared code patterns with the target's production JS

**Contractor B** (CRM integrations): Found through a **public repository** that contained:
- Hardcoded production API credentials
- Full integration business logic
- Property-to-location mappings
- Third-party service credentials (CRM, WiFi management)

The critical repository was created by a developer (`ash25F`) with commits from a Contractor B employee. The repo was:
- **Public** (visible to anyone)
- **Indexed** by GitHub search
- **16 commits** over 2 weeks — clearly active development, not a test

---

## 6. The DataStream Credential Discovery

### Finding #1 — `server.js` Line 10

```javascript
// In the public repo's server/server.js:
const fetchToken = "MzRjYzc2ZTkt[...REDACTED...]YzM1MQ==";

// Base64 decoded to:
// <uuid1>:<uuid2>
// Format: {stream_uuid}:{secret_key}
```

### Finding #2 — Second Repository

The same developer had a **second public repository** with:
- A different DataStream credential (line 57)
- Territory mapping revealing **5 hotel properties** with location names
- CRM domain confirming the hotel brand identity (`<brand>-in.myfreshworks.com`)

### Finding #3 — API Configuration File

`config/requests.json` in the first repo contained the **complete API specification**:

```json
{
  "getLeads": {
    "schema": {
      "method": "GET",
      "host": "00.us-west-2.api.<target>.com",
      "path": "/thirdparty/hotelbrand/stream/<uuid>/poll?num_of_messages=10",
      "headers": {
        "Authorization": "Basic <%= context.encodedToken %>"
      }
    }
  },
  "acknowledgePoll": {
    "schema": {
      "method": "POST",
      "host": "00.us-west-2.api.<target>.com",
      "path": "/thirdparty/hotelbrand/stream/<uuid>/ack"
    }
  }
}
```

This gave me:
- The exact API hostname
- The full endpoint path with stream UUID
- Both READ (poll) and WRITE (ack) operations
- The auth header format

---

## 7. Credential Validation & Data Exposure

### Validation

```bash
curl -s \
  -H "Authorization: Basic <REDACTED>" \
  "https://api.<target>.com/thirdparty/hotelbrand/stream/<uuid>/poll?num_of_messages=1"

# HTTP 200 — live guest data returned
```

### What the API Returned

```
  ┌─────────────────────────────────────────────────────────────┐
  │              DATASTREAM EVENT (191 fields)                  │
  ├──────────────────┬──────────────────┬───────────────────────┤
  │   GUEST PII      │   FINANCIAL      │   OPERATIONAL         │
  │                  │                  │                       │
  │  ● Full name     │  ● Nightly rate  │  ● Room number       │
  │  ● Phone         │  ● Taxes         │  ● Check-in/out      │
  │  ● Email         │  ● Payment type  │  ● Housekeeping      │
  │  ● Guest UUID    │  ● Masked card   │  ● VIP flags         │
  │  ● Companions    │  ● GST number    │  ● Staff names       │
  ├──────────────────┼──────────────────┼───────────────────────┤
  │   BOOKING        │   CORPORATE      │   OTA DATA            │
  │                  │                  │                       │
  │  ● Booking #     │  ● Company name  │  ● Platform name     │
  │  ● Date range    │  ● Company addr  │  ● Vendor booking ID │
  │  ● Room type     │  ● GST details   │  ● Source channel    │
  │  ● Cancel policy │  ● Contact info  │  ● Agent details     │
  └──────────────────┴──────────────────┴───────────────────────┘
```

Each reservation event contained **191 data fields**:

| Category | Fields |
|----------|--------|
| Guest PII | Full name, phone, email, guest UUID |
| Additional guests | Companion names, phones, emails |
| Reservation | Booking number, dates, room number, room type |
| Financial | Nightly rate, taxes (CGST/SGST), payment method, masked card number |
| OTA data | Booking platform (Goibibo, MakeMyTrip, etc.), vendor booking IDs |
| Staff | Username, agent name, check-in/out agent |
| Corporate | GST number, company name, company address |
| Operational | Cancellation policy, housekeeping schedule, VIP flags, remarks |

### Actual Intercepted Record (PII Redacted)

Below is a real guest reservation record returned by the production DataStream API. All personally identifiable information has been redacted for this publication.

![Intercepted DataStream record — PII redacted](evidence_masked.png)

> **This is not simulated data.** Room number, rates, dates, payment types, and data structure are shown as-is. Guest names, phones, emails, and staff identities are masked. This is one record from a continuous real-time stream — an attacker could passively monitor every new booking indefinitely.

### Scope Testing

| Test | Result |
|------|--------|
| Other stream UUIDs | `INVALID QUEUE CONFIG` (400) — properly scoped |
| IDOR attempt | Permission error — no cross-property access |
| ACK endpoint | `invalid receiptHandle` (400, not 401/403) — **write access authorized** |
| General API paths | 403 — credential only works for DataStream |
| Second API domain | **Same credential accepted** — `00.us-west-2.api.<target>.com` |

### Write Access

The ACK endpoint returned `"invalid receiptHandle"` instead of an authentication error. This confirmed the credential had **write authorization** — with a valid receipt_handle (returned in poll responses), an attacker could **consume events from the SQS queue**, preventing the legitimate integration from processing them.

> I did not exercise write capability to avoid disrupting the production pipeline.

---

## 8. Stealer Log Intelligence

### Corporate Employees

Using dark web intelligence platforms, I found **2 compromised corporate employees**:

```
Employee 1: <name>@<target>.com
  - Password: <redacted> (from 2024 stealer log)
  - Status: STALE — password changed
  - Malware: Raccoon/Vidar variant

Employee 2: <name>@<target>.com
  - Password: <redacted> (from 2024 stealer log)
  - Status: STALE — password changed
  - Malware: RedLine variant
```

Both Google accounts were **confirmed to exist** (Google showed password prompt, not "account not found"). The passwords were stale — this was the only thing blocking the SSO attack chain (Section 9).

### Consumer/Hotel Staff Leaks

```
Total leaked credentials:     189
Unique hotel staff users:      78
From stealer logs:             92
From combolists:               97
Infected machines identified:  66
Third-party breach appearances: 76 emails across 16 breaches
```

### Cross-Client Exposure

```
  ┌──────────────────────────────────────────────────────────────────────┐
  │                    CROSS-CLIENT INFECTION MAP                        │
  │                                                                      │
  │   Machine "TYLER"                                                    │
  │   ┌──────────────────────────────────────────────────────────┐      │
  │   │  ┌─────────────┐  ┌─────────────┐  ┌─────────────────┐  │      │
  │   │  │ Brand A     │  │ Brand A     │  │ Brand B         │  │      │
  │   │  │ Staff x8    │  │ Admin panel │  │ G6 admin creds  │  │      │
  │   │  └─────────────┘  └─────────────┘  └─────────────────┘  │      │
  │   └──────────────────────────────────────────────────────────┘      │
  │                                                                      │
  │   6 Overlapping IPs (Corporate ←→ Consumer)                         │
  │   ┌───────────┐         ┌───────────┐                               │
  │   │ ESA Corp  │◄───────▶│ HK Hotel  │  Password reuse confirmed    │
  │   │ Employee  │  same   │ Staff     │                               │
  │   │ Creds     │  IP     │ Creds     │                               │
  │   └───────────┘         └───────────┘                               │
  └──────────────────────────────────────────────────────────────────────┘
```

The stealer logs revealed a **devastating cross-client exposure pattern**:

- **Machine "TYLER"**: 8 hotel staff accounts from Brand A + admin credentials for Brand B on the **same infected machine** — indicating a multi-property management workstation
- **6 IP addresses** appeared in both corporate employee leaks AND hotel staff consumer leaks — confirming password reuse across systems
- **Native Cognito credentials** found for Brand C's pool (separate from the Google-federated internal pool) — these could potentially authenticate directly without SSO

### Hotel Brand Client Exposures Found

| Client | Finding | Impact |
|--------|---------|--------|
| Brand C | Native Cognito creds (PROD + STAGING) | Direct authentication possible |
| Brand D | PingFederate SSO creds (3 months old) | SSO pipeline to hotel PMS |
| Brand D | ScreenConnect remote desktop creds | Remote access to hotel PCs |
| Brand D | Internal domain discovered (*.global) | Dev server exposure |
| Brand C | Atlassian creds | JIRA/Confluence access |
| Brand D | Meraki/Cisco/Aruba network creds | Hotel network management |

---

## 9. SSO Attack Chain — Cognito Federation

### The Full Chain (Proven End-to-End)

```
                                         ┌─────────────────┐
                                         │  Google Account  │
                                         │ (employee@target)│
                                         └────────┬────────┘
                                                  │ Login
                                                  ▼
┌──────────┐    auth_code    ┌──────────────────────────┐
│  Cognito │ ◄──────────────│    Cognito Hosted UI      │
│  Pool    │                │ (Google federation button) │
│ us-west-2│ ───────────►   └──────────────────────────┘
└────┬─────┘   id_token
     │
     ▼
┌─────────────────┐
│  Target Backend  │  POST /sso-login/cognito/{org}/{app}
│  (exchanges code)│  {"code_verifier":"...","auth_code":"..."}
└────┬────────────┘
     │
     ▼
┌─────────────────┐
│  Session Token   │ → Full admin/frontdesk access
│  (hotel PMS)     │
└──────────────────┘
```

### What Was Proven

1. **Cognito pool configuration** fully extracted via init endpoint
2. **Hosted UI** accessible — Google login button works
3. **SSO endpoint** accepts and processes auth codes (fake code → `invalid_grant` from Cognito)
4. **Google accounts confirmed existing** for 2 employees
5. **Password format known** from stealer logs

### What Blocked It

The only missing piece was a **current Google password**. Both stolen passwords were changed. A fresh stealer log or other credential source would complete the chain.

---

## 10. Client Downstream Exposure

### Brand D — PingFederate (Enterprise SSO)

```
# OIDC Discovery — publicly accessible
GET https://myfederate.<brand_d>.com/.well-known/openid-configuration

{
  "issuer": "https://myfederate.<brand_d>.com",
  "grant_types_supported": ["authorization_code", "implicit", "password", ...],
  "token_endpoint": "https://myfederate.<brand_d>.com/as/token.oauth2"
}
```

The `password` grant type was supported — meaning direct authentication without a browser was possible if the correct client_id for the target's relying party could be found.

### Brand C — Cognito Native Auth

Unlike the target's internal pool (Google-only), Brand C's pool had **native Cognito users**:

```
Pool: hk-<brand_c>.auth.us-west-2.amazoncognito.com (PROD)
Pool: hotelkey-hk-<brand_c>-stage.auth.us-east-1.amazoncognito.com (STAGING)

# Leaked credentials:
# <user>@<brand_c>.com / <password> → PROD pool
# <user>@<brand_c>.com / <password> → STAGING pool
```

SRP (Secure Remote Password) authentication should work directly — no SSO/Google needed. The blocker was discovering the Cognito app client_id, which wasn't exposed through the same init endpoint.

---

## 11. Additional Findings

### S3 Bucket Takeover Opportunity

```
dev0-s3-public-images-<target> → 404 NoSuchBucket
# This bucket is referenced in Brand B's production admin panel (logo URL)
# Registering this bucket = serving arbitrary content to hotel admin users
```

### PCI Tokenizer Credentials

```
# DEV: admin/Test@124 at secure-dev.<target>.com
# PROD: <uuid>/<uuid> at secure.<target>.com (found in client config files)
# Both behind AWS API Gateway — our forged HMAC tokens were rejected at the gateway
```

### IoT/MQTT Exposure

An MQTT broker on port 8883 was publicly accessible on a production EC2 IP — likely used for IoT room device communication (door locks, thermostats, etc.).

### Internal VPC CIDR Leaked

```
10.0.132.x  → FCC application servers
10.6.91.x   → ESA internal API (different VPC)
```

These would be valuable for SSRF attacks if an injection point were found on any internal-facing application.

---

## 12. Methodology & Tools

### Reconnaissance
- **Certificate Transparency:** crt.sh, Censys
- **DNS:** dig, dnsx, subfinder, amass
- **Subdomain brute-forcing:** Custom wordlists based on product names
- **Port scanning:** nmap (targeted, not broad)

### Web Analysis
- **JavaScript decompilation:** Browser DevTools, beautifiers
- **API discovery:** Endpoint enumeration from JS bundles, Postman collection analysis
- **Authentication:** Manual reverse engineering of HMAC scheme from Vue.js source

### OSINT
- **GitHub:** Code search, commit history, contributor analysis
- **Dark web:** WhiteIntel API for stealer logs, corporate/consumer leak correlation
- **LinkedIn:** Contractor identification, employee verification

### Exploitation
- **Playwright** (Python): Headless browser for screenshot evidence
- **curl/Python urllib:** API validation
- **Custom scripts:** Cognito SSO exploit, HMAC auth forger, DataStream POC

### Evidence
- **Git clones** of public repos with SHA-256 hashes
- **Browser screenshots** of all GitHub pages
- **API response captures** with timestamps
- **Full chain-of-custody documentation**

---

## 13. Key Takeaways

### For Defenders

1. **Contractor supply chains are your weakest link.** Two separate contractors had production credentials in personal GitHub repos. Secret scanning should be mandatory — not just on your own repos, but monitoring for your domains/API patterns across all of GitHub.

2. **Internal VPC IPs in public DNS are SSRF goldmines.** Even if the IPs aren't directly routable, they reveal architecture and become targets if any SSRF vulnerability exists.

3. **WAF without origin protection is theater.** CloudFront WAF rules mean nothing when backend EC2 IPs are discoverable via DNS and accept any Host header.

4. **Cognito pool configuration is extractable.** If your init endpoint returns pool details based on user input, attackers can map your entire auth architecture. Consider requiring authentication before returning pool configuration.

5. **SQS-based data streams need credential rotation and IP allowlisting.** UUID-pair Basic Auth credentials with no expiry, no IP restriction, and no rate limiting are a data breach waiting to happen.

### For Investigators

1. **Follow the contractors.** Company employees are trained on security. Contractors often aren't — and they get the same production credentials.

2. **Stealer logs are underutilized for CTI.** The cross-client exposure patterns (same infected machine with multiple hotel brand credentials) revealed the real-world risk better than any technical vulnerability.

3. **Base64 strings in public repos are always worth decoding.** The DataStream credential looked like a random token at first glance. Base64 decode revealed UUID-pair format → Basic Auth → full production access.

4. **Test the boundaries, not just the finding.** Checking IDOR, write access, scope limitations, and second domains turned a "leaked credential" into a "critical production data exposure with write capability across multiple API domains."

5. **The investigation doesn't stop at the target.** The downstream hotel client exposures (PingFederate, Cognito native auth, ScreenConnect) were arguably more impactful than the original finding.

---

## Impact Summary

```
  SEVERITY HEATMAP
  ═══════════════════════════════════════════════════════════════
  ████████████████████████████████████████  CRITICAL  DataStream API (live PII)
  ████████████████████████████████         HIGH       WAF Bypass (origin IPs)
  ████████████████████████████████         HIGH       Cognito SSO Chain
  ████████████████████████████████         HIGH       S3 Bucket Takeover
  ████████████████████████████████         HIGH       PCI Tokenizer Creds
  ████████████████████████████████         HIGH       Client Cognito Creds
  ████████████████████████████████         HIGH       Client PingFed Creds
  ██████████████████████                   MEDIUM     VPC IPs in DNS
  ██████████████████████                   MEDIUM     Staging Exposed
  ██████████████████████                   MEDIUM     189 Consumer Leaks
  ═══════════════════════════════════════════════════════════════
```

| Finding | Severity | Status |
|---------|----------|--------|
| DataStream API credential in public GitHub | CRITICAL | Credential #1 active, #2 revoked |
| WAF bypass via direct backend IPs | HIGH | EC2 IPs still responding |
| Cognito SSO attack chain | HIGH | Proven E2E, blocked by stale passwords |
| S3 bucket takeover (prod admin logo) | HIGH | Bucket still unregistered |
| PCI tokenizer credentials exposed | HIGH | Blocked by API Gateway |
| Internal VPC IPs in public DNS | MEDIUM | Useful for SSRF chaining |
| Staging environments publicly accessible | MEDIUM | No auth required |
| Hotel client Cognito native credentials | HIGH | Untested (client scope) |
| Hotel client PingFederate SSO credentials | HIGH | 3 months old |
| 189 consumer credential leaks | MEDIUM | POST /signin disabled (mitigated) |

---

*This writeup represents approximately 40 hours of investigation across 4 sessions. All findings were documented with evidence and reported to the client for remediation.*

---

**Tags:** `#OSINT` `#CTI` `#SupplyChain` `#CredentialExposure` `#AWS` `#Cognito` `#GitHubDorking` `#Hospitality` `#PMS` `#DataBreach` `#StealerLogs` `#WAFBypass`
