# Rapport de priorisation P0–P4 — `payflow-insecure-api`

Formule : **Score = Contexte d'actif (1–3) × Sévérité (1–3) × Exploitabilité réelle (0–3)** → P0 (≥ 18, < 24h) · P1 (12–17, 7 j) · P2 (6–11, 30 j) · P3 (2–5, 90 j) · P4 (0–1, clôturé).

Généré par `python3 triage/prioritize.py`.

## 1. Synthèse comparative

| Priorité | SLA | Mock enrichi (`vuln_export.json`) | Trivy réel (`trivy_initial_report.json`) |
|:---:|---|---:|---:|
| P0 | < 24h | 2 | 0 |
| P1 | 7 jours | 2 | 0 |
| P2 | 30 jours | 2 | 12 |
| P3 | 90 jours | 3 | 16 |
| P4 | Clôturé | 3 | 0 |
| **Total** | | **12** | **28** |

## 2. Classement — Mock enrichi (`vuln_export.json`)

| # | CVE | Package@Version | Contexte | Sévérité (CVSS) | Exploitabilité | Calcul | Score | Priorité | SLA |
|---:|---|---|---|---|---|---|---:|:---:|---|
| 1 | CVE-2024-24762 | `python-multipart@0.0.6` | INTERNET_FACING_CRITICAL | CRITICAL (9.1) | CISA_KEV_EXPLOITED | 3×3×3 | **27** | **P0** | < 24h |
| 2 | CVE-2024-47874 | `starlette@0.35.1` | INTERNET_FACING_CRITICAL | HIGH (8.7) | CISA_KEV_EXPLOITED | 3×2×3 | **18** | **P0** | < 24h |
| 3 | CVE-2024-37891 | `urllib3@1.26.16` | INTERNAL_SENSITIVE | CRITICAL (9.0) | PUBLIC_POC | 2×3×2 | **12** | **P1** | 7 jours |
| 4 | CVE-2024-34064 | `jinja2@3.1.2` | INTERNET_FACING_CRITICAL | HIGH (7.5) | PUBLIC_POC | 3×2×2 | **12** | **P1** | 7 jours |
| 5 | CVE-2023-45803 | `urllib3@1.26.16` | INTERNAL_SENSITIVE | HIGH (7.1) | PUBLIC_POC | 2×2×2 | **8** | **P2** | 30 jours |
| 6 | CVE-2024-35195 | `requests@2.31.0` | INTERNET_FACING_CRITICAL | HIGH (7.4) | NO_KNOWN_EXPLOIT | 3×2×1 | **6** | **P2** | 30 jours |
| 7 | CVE-2024-22195 | `jinja2@3.1.2` | INTERNAL_BATCH | HIGH (7.2) | PUBLIC_POC | 1×2×2 | **4** | **P3** | 90 jours |
| 8 | CVE-2024-53981 | `python-multipart@0.0.6` | INTERNAL_SENSITIVE | MEDIUM (5.3) | PUBLIC_POC | 2×1×2 | **4** | **P3** | 90 jours |
| 9 | CVE-2023-43804 | `urllib3@1.26.16` | INTERNAL_BATCH | HIGH (7.5) | NO_KNOWN_EXPLOIT | 1×2×1 | **2** | **P3** | 90 jours |
| 10 | CVE-2024-47081 | `requests@2.31.0` | INTERNAL_BATCH | LOW (3.7) | NO_KNOWN_EXPLOIT | 1×1×1 | **1** | **P4** | Clôturé |
| 11 | CVE-2024-3094 | `xz-utils@5.6.0` | INTERNET_FACING_CRITICAL | CRITICAL (10.0) | UNREACHABLE | 3×3×0 | **0** | **P4** | Clôturé |
| 12 | CVE-2023-35116 | `jackson-databind@2.14.0` | INTERNAL_SENSITIVE | CRITICAL (9.8) | UNREACHABLE | 2×3×0 | **0** | **P4** | Clôturé |

## 3. Classement — Trivy SCA réel (`requirements.txt` initial)

| # | CVE | Package@Version | Contexte | Sévérité (CVSS) | Exploitabilité | Calcul | Score | Priorité | SLA |
|---:|---|---|---|---|---|---|---:|:---:|---|
| 1 | CVE-2023-43804 | `urllib3@1.26.16` | INTERNET_FACING_CRITICAL | HIGH (8.1) | NO_KNOWN_EXPLOIT | 3×2×1 | **6** | **P2** | 30 jours |
| 2 | CVE-2026-97687 | `urllib3@1.26.16` | INTERNET_FACING_CRITICAL | HIGH (8.1) | NO_KNOWN_EXPLOIT | 3×2×1 | **6** | **P2** | 30 jours |
| 3 | CVE-2024-24762 | `python-multipart@0.0.6` | INTERNET_FACING_CRITICAL | HIGH (7.5) | NO_KNOWN_EXPLOIT | 3×2×1 | **6** | **P2** | 30 jours |
| 4 | CVE-2024-53981 | `python-multipart@0.0.6` | INTERNET_FACING_CRITICAL | HIGH (7.5) | NO_KNOWN_EXPLOIT | 3×2×1 | **6** | **P2** | 30 jours |
| 5 | CVE-2026-24486 | `python-multipart@0.0.6` | INTERNET_FACING_CRITICAL | HIGH (7.5) | NO_KNOWN_EXPLOIT | 3×2×1 | **6** | **P2** | 30 jours |
| 6 | CVE-2026-42561 | `python-multipart@0.0.6` | INTERNET_FACING_CRITICAL | HIGH (7.5) | NO_KNOWN_EXPLOIT | 3×2×1 | **6** | **P2** | 30 jours |
| 7 | CVE-2026-53539 | `python-multipart@0.0.6` | INTERNET_FACING_CRITICAL | HIGH (7.5) | NO_KNOWN_EXPLOIT | 3×2×1 | **6** | **P2** | 30 jours |
| 8 | CVE-2025-66418 | `urllib3@1.26.16` | INTERNET_FACING_CRITICAL | HIGH (7.5) | NO_KNOWN_EXPLOIT | 3×2×1 | **6** | **P2** | 30 jours |
| 9 | CVE-2025-66471 | `urllib3@1.26.16` | INTERNET_FACING_CRITICAL | HIGH (7.5) | NO_KNOWN_EXPLOIT | 3×2×1 | **6** | **P2** | 30 jours |
| 10 | CVE-2026-21441 | `urllib3@1.26.16` | INTERNET_FACING_CRITICAL | HIGH (7.5) | NO_KNOWN_EXPLOIT | 3×2×1 | **6** | **P2** | 30 jours |
| 11 | CVE-2026-97689 | `urllib3@1.26.16` | INTERNET_FACING_CRITICAL | HIGH (7.5) | NO_KNOWN_EXPLOIT | 3×2×1 | **6** | **P2** | 30 jours |
| 12 | CVE-2026-44431 | `urllib3@1.26.16` | INTERNET_FACING_CRITICAL | HIGH (5.3) | NO_KNOWN_EXPLOIT | 3×2×1 | **6** | **P2** | 30 jours |
| 13 | CVE-2024-56201 | `jinja2@3.1.2` | INTERNET_FACING_CRITICAL | MEDIUM (8.8) | NO_KNOWN_EXPLOIT | 3×1×1 | **3** | **P3** | 90 jours |
| 14 | CVE-2025-27516 | `jinja2@3.1.2` | INTERNET_FACING_CRITICAL | MEDIUM (8.8) | NO_KNOWN_EXPLOIT | 3×1×1 | **3** | **P3** | 90 jours |
| 15 | CVE-2024-56326 | `jinja2@3.1.2` | INTERNET_FACING_CRITICAL | MEDIUM (7.8) | NO_KNOWN_EXPLOIT | 3×1×1 | **3** | **P3** | 90 jours |
| 16 | CVE-2025-71176 | `pytest@8.0.0` | INTERNET_FACING_CRITICAL | MEDIUM (6.8) | NO_KNOWN_EXPLOIT | 3×1×1 | **3** | **P3** | 90 jours |
| 17 | CVE-2024-37891 | `urllib3@1.26.16` | INTERNET_FACING_CRITICAL | MEDIUM (6.5) | NO_KNOWN_EXPLOIT | 3×1×1 | **3** | **P3** | 90 jours |
| 18 | CVE-2024-22195 | `jinja2@3.1.2` | INTERNET_FACING_CRITICAL | MEDIUM (6.1) | NO_KNOWN_EXPLOIT | 3×1×1 | **3** | **P3** | 90 jours |
| 19 | CVE-2025-50181 | `urllib3@1.26.16` | INTERNET_FACING_CRITICAL | MEDIUM (6.1) | NO_KNOWN_EXPLOIT | 3×1×1 | **3** | **P3** | 90 jours |
| 20 | CVE-2024-35195 | `requests@2.31.0` | INTERNET_FACING_CRITICAL | MEDIUM (5.6) | NO_KNOWN_EXPLOIT | 3×1×1 | **3** | **P3** | 90 jours |
| 21 | CVE-2026-25645 | `requests@2.31.0` | INTERNET_FACING_CRITICAL | MEDIUM (5.5) | NO_KNOWN_EXPLOIT | 3×1×1 | **3** | **P3** | 90 jours |
| 22 | CVE-2024-34064 | `jinja2@3.1.2` | INTERNET_FACING_CRITICAL | MEDIUM (5.4) | NO_KNOWN_EXPLOIT | 3×1×1 | **3** | **P3** | 90 jours |
| 23 | CVE-2026-40347 | `python-multipart@0.0.6` | INTERNET_FACING_CRITICAL | MEDIUM (5.3) | NO_KNOWN_EXPLOIT | 3×1×1 | **3** | **P3** | 90 jours |
| 24 | CVE-2026-53537 | `python-multipart@0.0.6` | INTERNET_FACING_CRITICAL | LOW (5.3) | NO_KNOWN_EXPLOIT | 3×1×1 | **3** | **P3** | 90 jours |
| 25 | CVE-2024-47081 | `requests@2.31.0` | INTERNET_FACING_CRITICAL | MEDIUM (5.3) | NO_KNOWN_EXPLOIT | 3×1×1 | **3** | **P3** | 90 jours |
| 26 | CVE-2023-45803 | `urllib3@1.26.16` | INTERNET_FACING_CRITICAL | MEDIUM (4.2) | NO_KNOWN_EXPLOIT | 3×1×1 | **3** | **P3** | 90 jours |
| 27 | CVE-2026-53538 | `python-multipart@0.0.6` | INTERNET_FACING_CRITICAL | LOW (3.7) | NO_KNOWN_EXPLOIT | 3×1×1 | **3** | **P3** | 90 jours |
| 28 | CVE-2026-53540 | `python-multipart@0.0.6` | INTERNET_FACING_CRITICAL | LOW (3.7) | NO_KNOWN_EXPLOIT | 3×1×1 | **3** | **P3** | 90 jours |

## 4. Métadonnées manquantes dans un scanner brut

| Axe de la formule | Mock enrichi | Trivy brut | Conséquence |
|---|---|---|---|
| Contexte d'actif | Renseigné par actif (3 / 2 / 1) | **Absent** → valeur par défaut `INTERNET_FACING_CRITICAL` pour tous | Impossible de distinguer API publique et batch interne |
| CISA KEV (exploitation active) | Renseigné (`CISA_KEV_EXPLOITED`) | **Absent** → `NO_KNOWN_EXPLOIT` | Aucune alerte ne peut atteindre P0 |
| Reachability (atteignabilité) | Renseignée (`UNREACHABLE` = 0) | **Absente** → jamais 0 | Aucune alerte ne peut tomber en P4, même pour des paquets jamais importés (`requests`, `urllib3`, `jinja2`, `python-multipart`) |
| Sévérité | Libellé + CVSS cohérents | Libellé Trivy (source GHSA), parfois différent du CVSS NVD | Ex. `jinja2` CVE-2024-56201 : libellé MEDIUM pour un CVSS NVD de 8.8 |

**Lecture :** sans enrichissement, le rapport Trivy brut répartit ses 28 alertes uniquement entre P2 et P3 (score max = 3 × sévérité × 1) : il ne sait ni escalader en P0 ni clôturer en P4. Le mock montre l'inverse : un CVSS 10.0 (`xz-utils`) non atteignable tombe en P4, tandis qu'un CVSS 8.7 exploité activement (`starlette`, CISA KEV) monte en P0.
