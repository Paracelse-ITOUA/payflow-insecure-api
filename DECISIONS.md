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
  * `GET /diagnostics/check-host` — Injection de commande : liste blanche regex `^[A-Za-z0-9.-]{1,253}$` (HTTP 400 sinon) + **suppression du sink** : `subprocess`/`echo` remplacés par une simple chaîne Python (aucun processus externe, compatible distroless sans `/bin/echo`).
  * `POST /webhooks/parse-config` — Désérialisation : `yaml.Loader` → `yaml.safe_load` (tags `!!python/object/apply` refusés, HTTP 400).
* **Faux positif — Endpoint & Rule ID :** `GET /invoices/{invoice_id}/etag` — `python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5` (app/main.py, confirmé avec `semgrep --disable-nosem`).
* **Analyse Source → Sink :** la source (`invoice_id`) sert uniquement à une requête déjà paramétrée ; le sink `hashlib.md5()` hache `invoice_id:amount:currency`, des données **non secrètes** renvoyées au client. MD5 n'est cassé que pour les usages **cryptographiques** (collisions → signature, mot de passe, intégrité face à un attaquant). Ici c'est un **ETag** de cache HTTP : une collision provoquerait au pire un cache obsolète, sans impact confidentialité/intégrité.
* **Contrainte métier :** le test de contrat `test_invoice_cache_etag_format` impose un MD5 hex de 32 caractères attendu par le CDN ; passer à SHA-256 casserait ce contrat et `pytest`.
* **Traitement :** `# nosemgrep: <rule-id>` **ciblé** (ne désactive que cette règle, sur cette seule ligne) + commentaire de justification dans le code. Un `# nosemgrep` sans ID masquerait toute future vraie faille sur la ligne.
* **Supply chain CI :** les findings `github-actions-mutable-action-tag` sont corrigés dans nos workflows en épinglant les actions par SHA de commit (un tag `@v4` est déplaçable, un SHA est immuable — cf. compromission `tj-actions/changed-files`, mars 2025). `trufflesecurity/trufflehog` est épinglé sur le SHA du tag `v3.100.1` plutôt que `@main` (écart volontaire à l'énoncé : une branche bouge à chaque commit). Exception : `tests.yml`, fourni par l'énoncé, n'est pas modifié et est exclu du scan (`--exclude`) — risque accepté et tracé.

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
