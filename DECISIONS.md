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
| Metric | Initial Dockerfile | Chainguard Distroless |
| :--- | :---: | :---: |
| Image size (MB) | 1821.34 | 166.51 |
| Runtime UID/GID | 0:0 (root) | 65532:65532 |
| Shell, curl, wget, nc, vim, pip | Present | Absent |
| OS packages | 476 | 31 |
| Trivy HIGH / CRITICAL | 513 / 6 | 0 / 0 |

- **Hardening:** SHA256-pinned multi-stage build, non-root runtime,
  root-owned application files and minimal attack surface.
- **Results:** 90.86% smaller image, 93.49% fewer OS packages
  and 100% reduction in detected HIGH/CRITICAL findings
  (Trivy v0.70.0, 2026-12-16).
- **C2/C4 integration:** 6/6 tests passed on Python 3.15.3
  (166.53 MB), with read-only filesystem, all capabilities dropped,
  no-new-privileges and no external network.

---

## 5. Automated Risk Triage — Real Trivy Export vs. Enriched Mock Dataset
* **Résultat (`triage/prioritize.py` → `triage/report_p0_p4.md`) :** Mock (12) = 2 P0 · 2 P1 · 2 P2 · 3 P3 · 3 P4 ; Trivy réel (28) = 0 P0 · 0 P1 · 12 P2 · 16 P3 · 0 P4.
* **Ce qui manque à un scanner brut :** Trivy fournit CVE, paquet, version et sévérité, mais ni le **contexte d'actif**, ni le statut **CISA KEV**, ni l'**atteignabilité**. Le moteur applique donc des valeurs par défaut (`INTERNET_FACING_CRITICAL` × … × `NO_KNOWN_EXPLOIT` = 1) : le score plafonne à 3 × 2 × 1 = 6 → tout tombe en P2/P3, le moteur ne peut **ni escalader en P0, ni clôturer en P4**.
* **Même CVE, deux priorités :** CVE-2024-24762 (`python-multipart`) = **P0** dans le mock (3 × 3 × 3 = 27, CISA KEV) mais **P2** en Trivy brut (3 × 2 × 1 = 6). Inversement, `requests`/`urllib3`/`jinja2`/`python-multipart` ne sont importés nulle part dans `app/` (cf. §3) : enrichies en `UNREACHABLE`, ces 27 alertes tomberaient en P4.
* **Limites du CVSS brut :** le CVSS mesure la gravité **théorique** d'une faille, pas le **risque** dans notre contexte. `xz-utils` CVSS 10.0 (backdoor `sshd`, jamais lancé dans le conteneur) → 3 × 3 × 0 = **0 → P4** ; `starlette` CVSS 8.7 seulement mais exploitée activement (KEV) sur l'API publique → 3 × 2 × 3 = **18 → P0**. Le facteur multiplicatif `UNREACHABLE = 0` annule le score, `CISA_KEV = 3` le triple. Trier au CVSS brut réveillerait l'astreinte pour xz-utils et laisserait starlette dans la file « HIGH ».
