# 📑 Security Architecture Decisions & Triage Log (`payflow-insecure-api`)

**Author(s):** *Paracelse ITOUA & Martin LAUNES*  
**Target Length:** 1 page maximum — concise, factual, and technical.

---

1. Secret Management — Gitleaks, TruffleHog & Revocation

Secrets purged via git-filter-repo: Removed .env (commit 2a17b1d) and sanitized JWT/Stripe secrets in app/config.py (commit 5ec73e6). Externalized secrets using os.getenv(). Post-purge: 0 findings from both scanners.

TruffleHog active verification proof: Temporary GitHub PAT without scopes tested locally: 1 verified (exit 183), then 0 verified after revocation. Revocation takes priority because history rewriting cannot invalidate credentials.

.gitleaks.toml allowlist rationale: Restricted to the exact dummy credential, stripe-access-token rule and tests/test_api.py using an AND condition, preserving detection elsewhere.

---

## 2. SAST — False Positive Requalification (`app/main.py`)
* **Endpoint & Semgrep Rule ID:** *(e.g. `GET /invoices/{invoice_id}/etag` — exact rule ID)*
* **Source → Sink Analysis & Business Rationale:** *(explain why MD5 is non-cryptographic here, why the ETag contract must be preserved, and how `# nosemgrep` was documented)*

---

## 3. SCA — Direct vs. Transitive Dependencies & Reachability
* **Concrete example from this repository:** *(e.g. `fastapi` → `starlette`, `requests` → `urllib3`)*
* **Reachability assessment methodology:** *(how to verify whether a vulnerable function is actually reachable at runtime)*

---

## 4. Container Hardening — Before vs. After
| Metric | Initial `Dockerfile` (Vulnerable) | Hardened `Dockerfile` (Multi-Stage / Non-Root) |
| :--- | :---: | :---: |
| **Image Size (MB)** | *(fill in)* | *(fill in)* |
| **Runtime User (`UID`)** | `root (0)` | *(fill in)* |
| **Shell / `curl` / `nc` Present** | Yes | *(fill in)* |
| **Trivy `HIGH` / `CRITICAL` CVEs** | *(fill in)* | *(fill in)* |

---

## 5. Automated Risk Triage — Real Trivy Export vs. Enriched Mock Dataset
* **Raw Trivy output vs. P0–P4 Risk Matrix:** *(explain what metadata a raw SCA scanner lacks — asset exposure, CISA KEV status, code reachability — and why a CVSS 9.8/10.0 `UNREACHABLE` CVE drops to `P4` while an actively exploited CVE escalates to `P0`)*
