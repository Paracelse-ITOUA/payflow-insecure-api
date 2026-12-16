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
* **Directe vs transitive — cas `fastapi` → `starlette` :** `fastapi==0.109.0` (directe, déclarée dans `requirements.txt`) tirait `starlette==0.35.1` (transitive, jamais écrite dans le fichier), vulnérable à **CVE-2024-47874** (DoS : les champs `multipart/form-data` sans nom de fichier sont gardés en mémoire sans limite, corrigé en 0.40.0). Le scan initial (`triage/trivy_initial_report.json`, 28 CVE) **ne la voit pas** : Trivy FS ne lit que les paquets listés dans `requirements.txt`, sans résoudre l'arbre de dépendances. Même angle mort pour `h11 0.14.0` et `anyio 4.2.0`. À l'inverse, `urllib3` (transitive de `requests`) était épinglée explicitement, donc visible (10 CVE).
* **Remédiation :** mise à jour des directes (`fastapi 0.168.1` → `starlette 1.10.0`) puis épinglage explicite de **toutes** les transitives (`pip freeze` d'un venv propre Python 3.12) : l'arbre complet devient visible et reproductible. `pytest` 6/6 vert. Aucune CVE HIGH/CRITICAL corrigeable ne persiste → `.trivyignore` non nécessaire (sinon : `CVE-ID exp:AAAA-MM-JJ` + justification).
* **Méthode d'atteignabilité (Reachability) :** (1) lire l'avis pour identifier la **fonction vulnérable** (ici le parseur multipart, appelé par `Request.form()` / `Form` / `UploadFile`) ; (2) chercher dans **notre** code un chemin vers elle (`grep -rnE "Form|File|UploadFile|\.form\(" app/` → aucun ; endpoints = chemin, query et JSON Pydantic) ; (3) vérifier les imports réels : `requests`, `urllib3`, `jinja2` et `python-multipart` ne sont **importés nulle part** dans `app/` ; (4) conclure : CVE présente mais **non atteignable** aujourd'hui → priorité abaissée, mais correction appliquée quand même car le correctif est peu coûteux et un futur endpoint `Form` la rendrait atteignable.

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
