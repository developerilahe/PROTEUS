# Academic Research & Commercial Evaluation Access Tracking

**Last Updated:** `2026-12-02`  
**Governance Compliance:** Per Task 2 Section 2 (*Account Registration and Academic Requests*), **zero unauthorized personal or institutional credentials were submitted**, **zero academic affiliations were misrepresented**, and **zero paid plans or auto-renewals were activated**.

---

## 1. Compliance Context & Why Institutional Submissions Require Owner Sign-Off

Inspection of the local workspace and Git configuration confirmed:
- Only a GitHub noreply email (`244159252+mmaykhan@users.noreply.github.com`, incapable of receiving inbound verification/provisioning mail) is present in repository configuration.
- No authorized university `.edu` / `.ac.*` email address, faculty advisor endorsement, institutional street address, or human CAPTCHA verification session was authorized for external form submission.
- Several target academic programs explicitly prohibit unverified or AI-submitted applications — notably **Censys Academic Research Access**, whose guidelines state that LLM-generated submissions are automatically rejected, and **DomainTools DNSDB Academic Grants**, which require verified faculty or graduate-researcher institutional email confirmation.

Accordingly:
1. **Four commercial providers (`urlscan.io`, `Mnemonic PassiveDNS`, `SSLMate CertSpotter`, `Shodan InternetDB`) were validated live immediately** via their documented public free research tiers (`$0.00` spent).
2. **Eight academic/research grant and evaluation trial packages have been prepared below** and logged as `PREPARED_AWAITING_OWNER_SUBMISSION` so the repository owner or an authorized university-affiliated team member can submit them legitimately with verified institutional contact details.

---

## 2. Request Status Register

**Summary Counts (`2026-12-02`):**
- **Verified Public Free Access Active (No Request Needed):** `4` (`urlscan.io`, `Mnemonic PassiveDNS`, `SSLMate CertSpotter`, `Shodan InternetDB`)
- **Submitted Externally:** `0` *(withheld pending authorized institutional email/identity)*
- **Pending Provider Response:** `0`
- **Approved Academic Grants:** `0`
- **Rejected Requests:** `0`
- **Prepared & Ready for Authorized Owner Submission:** `8`

| Tracking ID | Provider | Program / Trial Type | Submission Channel | Institutional Info Required | Prepared Date | External Status | Target Capabilities |
|---|---|---|---|---|---|---|---|
| **REQ-001** | **DNSDB** *(DomainTools / Farsight Security)* | Academic Research / Cybercrime Volunteer Grant Program | `https://www.domaintools.com/company/contact/` (DNSDB Academic Grant inquiry) | University `.edu`/institutional email, researcher/advisor name, non-commercial research scope & duration | `2026-12-02` | `PREPARED_AWAITING_OWNER_SUBMISSION` | Historical passive DNS (`/dnsdb/v2/lookup/rrset/`), Reverse IP (`/lookup/rdata/ip/`), Flexible keyword regex/glob search |
| **REQ-002** | **Validin** | Student & Academic Research Access (+ Free Community Account) | `https://www.validin.com/` (Contact / Student & Academic Access) | Institutional/student email, academic research project summary | `2026-12-02` | `PREPARED_AWAITING_OWNER_SUBMISSION` | Multi-year Passive DNS (`/api/domain/dns-history`), IP DNS history, Combined infrastructure connections (`/api/v2/domain/combined-connections`) |
| **REQ-003** | **Spamhaus Passive DNS** *(Spamhaus Technology)* | 30-Day Free Passive DNS API Evaluation Trial (no credit card) | `https://www.spamhaus.com/free-trial/sign-up-for-passive-dns/` | Verified project/organizational email, organization/university name, rep follow-up confirmation | `2026-12-02` | `PREPARED_AWAITING_OWNER_SUBMISSION` | Historical DNS (`HOST`), Reverse IP->domain (`IP`, `HOSTDOM`), Nameserver pivot (`NS`), Newly observed domains (`NEW_DOMAIN`) |
| **REQ-004** | **WhoisXML API** | Academic Research Partnership + 500-Credit Corporate/Institutional Signup | `https://main.whoisxmlapi.com/contact-us` (Research Partnerships) | Institutional/corporate email (consumer webmail receives ~10x fewer credits), research abstract | `2026-12-02` | `PREPARED_AWAITING_OWNER_SUBMISSION` | Reverse WHOIS v2, Domains & Subdomains Keyword Discovery, DNS Chronicle, NRD research snapshot |
| **REQ-005** | **SecurityTrails** *(Recorded Future)* | 50-Query/Month Free Evaluation + Academic/OSINT Researcher Inquiry | `https://securitytrails.com/corp/contact` & self-serve corporate-email signup | Verified institutional/business email, non-commercial research declaration | `2026-12-02` | `PREPARED_AWAITING_OWNER_SUBMISSION` | 10+ yr Historical DNS (`/v1/history/{host}/dns/{type}`), Associated domains (`/associated`), Domain keyword/NRD list (`/v1/domains/list`) |
| **REQ-006** | **WhoisFreaks** | 500-Credit Free Signup + Research Credit Allowance Inquiry | `https://whoisfreaks.com/` signup (human CAPTCHA) + support contact | Human signup + email verification; confirm Reverse WHOIS credit cost in dashboard | `2026-12-02` | `PREPARED_AWAITING_OWNER_SUBMISSION` | Reverse WHOIS (`/v2.0/whois/reverse`), Historical WHOIS (`/v2.0/whois/history`), Historical DNS (`/v2.0/dns/history`) |
| **REQ-007** | **GreyNoise Intelligence** | GreyNoise Academic Partnership Program (+ Community Key) | `https://www.greynoise.io/academic-partnership-program` | Accredited university `.edu` email, course/capstone or faculty affiliation | `2026-12-02` | `PREPARED_AWAITING_OWNER_SUBMISSION` | RIOT benign-CDN classification (false-positive reduction in IP clustering) + Internet scanner context |
| **REQ-008** | **Censys** | Censys Academic Research Access Program | `https://censys.com/` Research Access Portal *(must be personally authored by researcher — LLM text rejected)* | Accredited academic email, personal researcher write-up, target publication/thesis venue, citation commitment | `2026-12-02` | `PREPARED_AWAITING_OWNER_SUBMISSION` | Certificate SHA-256 / SPKI / JARM / HTTP body-hash related-domain pivoting |

*(Note: **DomainTools Core / Iris Investigate API** is logged in [`PROVIDER_COMPARISON_MATRIX.md`](PROVIDER_COMPARISON_MATRIX.md) as `PAID_ONLY_ENTERPRISE` (~$12.6k+/yr); if institutional faculty wish to inquire alongside `REQ-001` DNSDB, the same DomainTools contact channel covers both.)*

---

## 3. Prepared Professional Request Messages (Ready for Authorized Submission)

> **Instructions for Repository Owner / Authorized Researcher:**  
> Replace bracketed placeholders (`[Full Name]`, `[University / Institution Name]`, `[Institutional Email]`, `[Faculty Advisor / Role]`) with verified, accurate institutional details before sending. Never claim institutional approval or publication commitments unless genuinely applicable. For **Censys (`REQ-008`)**, rewrite the project summary in your own words rather than pasting template text.

### Template A — DomainTools Farsight DNSDB Academic Research Grant (`REQ-001`)

**Subject:** Academic Research Grant Inquiry — Passive DNS Evaluation for Brand-Impersonation Detection (`PROTEUS`)

```text
Dear DomainTools / DNSDB Academic Research Team,

My name is [Full Name], a [Graduate Student / Undergraduate Capstone Researcher / Faculty Researcher] in cybersecurity at [University / Institution Name] ([Institutional Email], supervised by [Faculty Advisor Name & Title, if applicable]).

I am writing to inquire about Academic Research Grant access to the Farsight DNSDB API v2 for PROTEUS, a non-commercial academic cybersecurity research and software engineering project investigating defensive detection of lookalike and brand-impersonation domains (repository: https://github.com/developerilahe/PROTEUS).

Research Objective & Intended DNSDB Usage:
- Evaluate how historical passive DNS RRset timelines (/dnsdb/v2/lookup/rrset/name/) and reverse IP RData lookups (/dnsdb/v2/lookup/rdata/ip/) improve infrastructure correlation and false-positive reduction (separating shared CDN/parking infrastructure from dedicated phishing infrastructure) across a fixed benchmark of 30 public brands.
- All queries are strictly read-only, rate-paced, and bounded (estimated < 500 API lookups/month during a [3-to-6-month] evaluation window), with pre-flight checks via /dnsdb/v2/rate_limit.

Data Handling & Compliance Commitments:
- Strictly non-commercial academic research use only; DNSDB keys and raw NDJSON responses will never be committed to version control, redistributed, or exposed to external users.
- Raw responses are purged within 30 days under our project data-retention policy, and DomainTools / Farsight DNSDB will be formally cited and attributed in resulting research documentation.

Please let us know if our project qualifies for an academic grant key or if any additional institutional documentation is required.

Sincerely,
[Full Name]
[Role / Department]
[University / Institution Name]
[Institutional Email]
```

---

### Template B — Validin Student & Academic Research Access (`REQ-002`)

**Subject:** Student / Academic Research API Access Request — `PROTEUS` Lookalike Domain Infrastructure Study

```text
Hello Validin Team,

I am [Full Name] ([Role] at [University / Institution Name], [Institutional Email]). I am conducting non-commercial cybersecurity research on PROTEUS, an experimental defensive engine studying lookalike domain discovery and infrastructure correlation across DNS, TLS certificates, and host responses.

We would like to request Student / Academic Research API access beyond the baseline 50-query/month Community tier so we can evaluate Validin's historical passive DNS (/api/domain/dns-history, /api/ip/dns-history) and combined infrastructure connection pivots (/api/v2/domain/combined-connections) across a controlled 30-brand evaluation benchmark (estimated 300–1,000 read-only queries/month).

All API keys are stored strictly outside version control, usage is paced using /api/profile/usage checks, no raw Validin data will be redistributed or used commercially, and Validin will be credited in our evaluation report.

Thank you for supporting student and academic threat-intelligence research.

Best regards,
[Full Name]
[University / Institution Name]
[Institutional Email]
```

---

### Template C — Spamhaus Passive DNS 30-Day Evaluation Trial (`REQ-003`)

**Portal:** `https://www.spamhaus.com/free-trial/sign-up-for-passive-dns/`  
**Follow-up / Qualification Notes for Spamhaus Representative:**

```text
Hello Spamhaus Technology Team,

Thank you for following up on our Passive DNS 30-day evaluation request. We are evaluating the Spamhaus Passive DNS API (SIA / pdns realm) for PROTEUS, a defensive brand-abuse and lookalike-domain research platform developed at [Institution / Organization Name].

During the 30-day trial, we intend to run controlled, low-volume read-only queries (< 300 total lookups) testing HOST historical resolution timelines, HOSTDOM/IP reverse co-tenancy, NS authority pivots, and NEW_DOMAIN filtering, while monitoring consumption via CHECK_QUOTA. No automated bulk harvesting, redistribution, or commercial resale will take place, and we do not wish to enable paid auto-renewal at trial end without a separate procurement review.

Best regards,
[Full Name]
[Institutional / Project Email]
```

---

### Template D — WhoisXML API & SecurityTrails Research Evaluation (`REQ-004`, `REQ-005`)

**Subject:** Academic / Security Research API Evaluation Inquiry — `PROTEUS` Domain Discovery Study

```text
Hello Research Partnerships Team,

I am [Full Name] at [University / Institution Name] ([Institutional Email]). Our team is developing PROTEUS, a non-commercial cybersecurity research project evaluating hybrid lookalike-domain discovery (combining lexical generation with Newly Registered Domain, Reverse WHOIS, associated-domain, and historical DNS telemetry).

We are requesting research evaluation API credits to run a bounded, reproducible benchmark (< 250 API calls total) measuring incremental candidate discovery and infrastructure correlation quality while strictly redacting all GDPR/registrant personal data and keeping raw responses outside public repositories.

Could you advise on available academic or non-commercial research allowances for our evaluation?

Sincerely,
[Full Name]
[Role / Department]
[University / Institution Name]
[Institutional Email]
```

---

## 4. Maintenance Protocol When Submitting Requests

Whenever an authorized team member submits any `REQ-*` item above:
1. Update the row's **External Status** in Section 2 from `PREPARED_AWAITING_OWNER_SUBMISSION` to `SUBMITTED_PENDING_APPROVAL`, recording the exact UTC submission date and ticket/reference ID (never include passwords or issued API tokens).
2. Upon approval or rejection, update the row to `APPROVED_ACADEMIC` / `APPROVED_EVALUATION_TRIAL` or `REJECTED`, record the granted quota and expiration date, and configure the issued credential solely via local environment variables per [`SECURE_API_CONFIGURATION.md`](SECURE_API_CONFIGURATION.md).
