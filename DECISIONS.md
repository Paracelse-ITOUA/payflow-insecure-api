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
* **3 vraies vulnérabilités corrigées (Source → Sanitizer → Sink)** :
  * `GET /transactions/{merchant_id}` — SQLi : f-string → requête paramétrée `?` (la valeur n'est jamais interprétée comme du SQL).
  * `GET /diagnostics/check-host` — Injection de commande : `shell=True` → liste d'arguments sans shell + liste blanche regex `^[A-Za-z0-9.-]{1,253}$` (HTTP 400 sinon).
  * `POST /webhooks/parse-config` — Désérialisation : `yaml.Loader` → `yaml.safe_load` (tags `!!python/object/apply` refusés, HTTP 400).
* **Faux positif — Endpoint & Rule ID :** `GET /invoices/{invoice_id}/etag` — `python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5` (app/main.py, confirmé avec `semgrep --disable-nosem`).
* **Analyse Source → Sink :** la source (`invoice_id`) sert uniquement à une requête déjà paramétrée ; le sink `hashlib.md5()` hache `invoice_id:amount:currency`, des données **non secrètes** renvoyées au client. MD5 n'est cassé que pour les usages **cryptographiques** (collisions → signature, mot de passe, intégrité face à un attaquant). Ici c'est un **ETag** de cache HTTP : une collision provoquerait au pire un cache obsolète, sans impact confidentialité/intégrité.
* **Contrainte métier :** le test de contrat `test_invoice_cache_etag_format` impose un MD5 hex de 32 caractères attendu par le CDN ; passer à SHA-256 casserait ce contrat et `pytest`.
* **Traitement :** `# nosemgrep: <rule-id>` **ciblé** (ne désactive que cette règle, sur cette seule ligne) + commentaire de justification dans le code. Un `# nosemgrep` sans ID masquerait toute future vraie faille sur la ligne.
* **Supply chain CI :** les findings `github-actions-mutable-action-tag` sont corrigés dans nos workflows en épinglant les actions par SHA de commit (un tag `@v4` est déplaçable, un SHA est immuable — cf. compromission `tj-actions/changed-files`, mars 2025). `trufflesecurity/trufflehog` est épinglé sur le SHA du tag `v3.100.1` plutôt que `@main` (écart volontaire à l'énoncé : une branche bouge à chaque commit). Exception : `tests.yml`, fourni par l'énoncé, n'est pas modifié et est exclu du scan (`--exclude`) — risque accepté et tracé.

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
