#!/usr/bin/env python3
"""
PayFlow DevSecOps — Automated SCA Risk Triage Engine (P0 to P4)
Comparison: Enriched Mock Dataset vs. Real Trivy SCA Output

Objectives (Track 6):
1. Load the 12 enriched mock vulnerabilities from `triage/vuln_export.json`.
2. Parse your real Trivy SCA output (`triage/trivy_initial_report.json` generated via
   `trivy fs --format json --output triage/trivy_initial_report.json .`,
   or the SARIF file `triage/trivy_initial_report.sarif`).
3. Compute the risk score for every finding from both sources:
   Score = Asset_Context (1..3) * CVSS_Severity (1..3) * Real_Exploitability (0..3)
4. Classify each finding from P0 to P4 with its target SLA:
   - P0 (Score >= 18)  -> SLA < 24 Hours
   - P1 (Score 12..17) -> SLA 7 Days
   - P2 (Score 6..11)  -> SLA 30 Days
   - P3 (Score 2..5)   -> SLA 90 Days
   - P4 (Score 0..1)   -> Closed (False Positive / Unreachable)
5. Generate the comparative Markdown report `triage/report_p0_p4.md` containing:
   - Priority distribution comparison (Enriched Mock vs. Real Trivy SCA);
   - Ranked table for the Mock dataset (`vuln_export.json`);
   - Ranked table for your real Trivy SCA export.
"""

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

ASSET_CONTEXT_SCORES = {
    "INTERNET_FACING_CRITICAL": 3,
    "INTERNAL_SENSITIVE": 2,
    "INTERNAL_BATCH": 1,
}

SEVERITY_SCORES = {
    "CRITICAL": 3,
    "HIGH": 2,
    "MEDIUM": 1,
    "LOW": 1,
}

EXPLOITABILITY_SCORES = {
    "CISA_KEV_EXPLOITED": 3,
    "PUBLIC_POC": 2,
    "NO_KNOWN_EXPLOIT": 1,
    "UNREACHABLE": 0,
}

BASE_DIR = Path(__file__).parent
MOCK_INPUT_FILE = BASE_DIR / "vuln_export.json"
TRIVY_JSON_FILE = BASE_DIR / "trivy_initial_report.json"
TRIVY_SARIF_FILE = BASE_DIR / "trivy_initial_report.sarif"
OUTPUT_REPORT = BASE_DIR / "report_p0_p4.md"


def load_mock_vulnerabilities(path: Path) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def parse_trivy_report(
    trivy_json_path: Path,
    trivy_sarif_path: Path,
    default_asset: str = "payflow-insecure-api",
    default_context: str = "INTERNET_FACING_CRITICAL",
) -> List[Dict[str, Any]]:
    """
    Normalise le rapport Trivy SCA réel (C3) au même schéma que `vuln_export.json`.

    Priorité au JSON natif (plus riche : PkgName, InstalledVersion, CVSS séparés),
    repli sur le SARIF (format GitHub, moins direct à exploiter).

    Limite volontairement visible : un scanner brut ne connaît NI le contexte de l'actif,
    NI le statut CISA KEV, NI l'atteignabilité. On applique donc des valeurs par défaut
    (contexte = default_context, exploitabilité = NO_KNOWN_EXPLOIT).
    """
    findings: List[Dict[str, Any]] = []

    if trivy_json_path.exists():
        with trivy_json_path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        # Structure Trivy JSON : Results[] (une entrée par fichier scanné) -> Vulnerabilities[]
        for target in data.get("Results", []):
            for v in target.get("Vulnerabilities") or []:  # "or []" : clé absente OU null
                findings.append({
                    "cve_id": v.get("VulnerabilityID", "UNKNOWN"),
                    "package": v.get("PkgName", "unknown"),
                    "installed_version": v.get("InstalledVersion", "?"),
                    "asset_name": default_asset,
                    "asset_context": default_context,
                    "severity": v.get("Severity", "LOW").upper(),
                    "cvss_score": extract_cvss_v3(v.get("CVSS", {})),
                    "exploitability": "NO_KNOWN_EXPLOIT",
                    "notes": f"Trivy brut ({target.get('Target', '?')}) — fix: {v.get('FixedVersion', 'aucun')}",
                })

    elif trivy_sarif_path.exists():
        with trivy_sarif_path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        # Structure SARIF : runs[].tool.driver.rules[] (description des règles = CVE)
        #                   runs[].results[] (occurrences, reliées aux règles par ruleId)
        for run in data.get("runs", []):
            rules = {r.get("id"): r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
            for res in run.get("results", []):
                rule_id = res.get("ruleId", "UNKNOWN")
                props = rules.get(rule_id, {}).get("properties", {})
                tags = props.get("tags", [])
                severity = next((t for t in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if t in tags), "LOW")
                message = res.get("message", {}).get("text", "")
                pkg = re.search(r"Package: (\S+)", message)
                ver = re.search(r"Installed Version: (\S+)", message)
                score = props.get("security-severity")
                findings.append({
                    "cve_id": rule_id,
                    "package": pkg.group(1) if pkg else "unknown",
                    "installed_version": ver.group(1) if ver else "?",
                    "asset_name": default_asset,
                    "asset_context": default_context,
                    "severity": severity,
                    "cvss_score": float(score) if score else None,
                    "exploitability": "NO_KNOWN_EXPLOIT",
                    "notes": "Trivy brut (SARIF)",
                })
    else:
        print(f"[!] Aucun rapport Trivy trouvé ({trivy_json_path.name} / {trivy_sarif_path.name}).")

    return findings


def extract_cvss_v3(cvss: Dict[str, Any]) -> Optional[float]:
    """Retourne le meilleur score CVSS v3 disponible : NVD, puis GHSA, puis Red Hat."""
    for source in ("nvd", "ghsa", "redhat"):
        score = cvss.get(source, {}).get("V3Score")
        if score is not None:
            return float(score)
    return None


# Échelle de priorité : (seuil minimal inclus, priorité, SLA, action), du plus au moins critique.
# La première ligne dont le seuil est atteint l'emporte.
PRIORITY_SCALE = [
    (18, "P0", "< 24h", "Astreinte, blocage CI/CD, WAF virtuel ou patch d'urgence."),
    (12, "P1", "7 jours", "Intégration obligatoire dans le sprint en cours."),
    (6, "P2", "30 jours", "Remédiation planifiée à la prochaine release."),
    (2, "P3", "90 jours", "Sprint d'assainissement de dette technique."),
    (0, "P4", "Clôturé", "Faux positif / non atteignable : ticket archivé avec justification."),
]
PRIORITY_ORDER = [p[1] for p in PRIORITY_SCALE]  # ["P0", ..., "P4"]


def evaluate_vulnerability(vuln: Dict[str, Any]) -> Dict[str, Any]:
    """Applique Score = Contexte x Sévérité x Exploitabilité, puis la matrice P0..P4."""
    # .get(clé, 1) : une valeur inconnue retombe sur le coefficient le plus faible non nul
    ctx_score = ASSET_CONTEXT_SCORES.get(vuln.get("asset_context", ""), 1)
    sev_score = SEVERITY_SCORES.get(str(vuln.get("severity", "")).upper(), 1)
    exp_score = EXPLOITABILITY_SCORES.get(vuln.get("exploitability", ""), 1)

    total_score = ctx_score * sev_score * exp_score  # entier entre 0 et 27

    for threshold, priority, sla, action in PRIORITY_SCALE:
        if total_score >= threshold:
            break

    # On renvoie une COPIE enrichie : le dictionnaire d'entrée n'est pas modifié
    return {
        **vuln,
        "ctx_score": ctx_score,
        "sev_score": sev_score,
        "exp_score": exp_score,
        "score": total_score,
        "priority": priority,
        "sla": sla,
        "action": action,
    }


def count_by_priority(results: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {p: 0 for p in PRIORITY_ORDER}
    for r in results:
        counts[r["priority"]] += 1
    return counts


def ranking_table(results: List[Dict[str, Any]]) -> List[str]:
    lines = [
        "| # | CVE | Package@Version | Contexte | Sévérité (CVSS) | Exploitabilité | Calcul | Score | Priorité | SLA |",
        "|---:|---|---|---|---|---|---|---:|:---:|---|",
    ]
    for i, r in enumerate(results, 1):
        cvss = r.get("cvss_score")
        cvss_txt = f"{cvss}" if cvss is not None else "n/a"
        lines.append(
            f"| {i} | {r['cve_id']} | `{r['package']}@{r['installed_version']}` | {r['asset_context']} "
            f"| {r['severity']} ({cvss_txt}) | {r['exploitability']} "
            f"| {r['ctx_score']}×{r['sev_score']}×{r['exp_score']} | **{r['score']}** | **{r['priority']}** | {r['sla']} |"
        )
    return lines


def generate_markdown_report(
    mock_results: List[Dict[str, Any]],
    trivy_results: List[Dict[str, Any]],
    output_path: Path,
) -> None:
    """Écrit triage/report_p0_p4.md : synthèse comparative, 2 classements, métadonnées manquantes."""
    mock_counts = count_by_priority(mock_results)
    trivy_counts = count_by_priority(trivy_results)
    sla = {p[1]: p[2] for p in PRIORITY_SCALE}

    md: List[str] = [
        "# Rapport de priorisation P0–P4 — `payflow-insecure-api`",
        "",
        "Formule : **Score = Contexte d'actif (1–3) × Sévérité (1–3) × Exploitabilité réelle (0–3)** "
        "→ P0 (≥ 18, < 24h) · P1 (12–17, 7 j) · P2 (6–11, 30 j) · P3 (2–5, 90 j) · P4 (0–1, clôturé).",
        "",
        "Généré par `python3 triage/prioritize.py`.",
        "",
        "## 1. Synthèse comparative",
        "",
        "| Priorité | SLA | Mock enrichi (`vuln_export.json`) | Trivy réel (`trivy_initial_report.json`) |",
        "|:---:|---|---:|---:|",
    ]
    for p in PRIORITY_ORDER:
        md.append(f"| {p} | {sla[p]} | {mock_counts[p]} | {trivy_counts[p]} |")
    md.append(f"| **Total** | | **{len(mock_results)}** | **{len(trivy_results)}** |")

    md += ["", "## 2. Classement — Mock enrichi (`vuln_export.json`)", ""]
    md += ranking_table(mock_results)

    md += ["", "## 3. Classement — Trivy SCA réel (`requirements.txt` initial)", ""]
    md += ranking_table(trivy_results)

    md += [
        "",
        "## 4. Métadonnées manquantes dans un scanner brut",
        "",
        "| Axe de la formule | Mock enrichi | Trivy brut | Conséquence |",
        "|---|---|---|---|",
        "| Contexte d'actif | Renseigné par actif (3 / 2 / 1) | **Absent** → valeur par défaut `INTERNET_FACING_CRITICAL` pour tous | Impossible de distinguer API publique et batch interne |",
        "| CISA KEV (exploitation active) | Renseigné (`CISA_KEV_EXPLOITED`) | **Absent** → `NO_KNOWN_EXPLOIT` | Aucune alerte ne peut atteindre P0 |",
        "| Reachability (atteignabilité) | Renseignée (`UNREACHABLE` = 0) | **Absente** → jamais 0 | Aucune alerte ne peut tomber en P4, même pour des paquets jamais importés (`requests`, `urllib3`, `jinja2`, `python-multipart`) |",
        "| Sévérité | Libellé + CVSS cohérents | Libellé Trivy (source GHSA), parfois différent du CVSS NVD | Ex. `jinja2` CVE-2024-56201 : libellé MEDIUM pour un CVSS NVD de 8.8 |",
        "",
        f"**Lecture :** sans enrichissement, le rapport Trivy brut répartit ses {len(trivy_results)} alertes uniquement "
        "entre P2 et P3 (score max = 3 × sévérité × 1) : il ne sait ni escalader en P0 ni clôturer en P4. "
        "Le mock montre l'inverse : un CVSS 10.0 (`xz-utils`) non atteignable tombe en P4, "
        "tandis qu'un CVSS 8.7 exploité activement (`starlette`, CISA KEV) monte en P0.",
        "",
    ]

    output_path.write_text("\n".join(md), encoding="utf-8")


def print_console_table(title: str, results: List[Dict[str, Any]]) -> None:
    print("\n" + "=" * 100)
    print(f" {title}")
    print("=" * 100)
    print(f"{'CVE':<17} | {'PACKAGE@VERSION':<28} | {'CALCUL':<7} | {'SCORE':>5} | {'PRIO':<4} | SLA")
    print("-" * 100)
    for r in results:
        calc = f"{r['ctx_score']}x{r['sev_score']}x{r['exp_score']}"
        pkg = f"{r['package']}@{r['installed_version']}"
        print(f"{r['cve_id']:<17} | {pkg:<28} | {calc:<7} | {r['score']:>5} | {r['priority']:<4} | {r['sla']}")


def main() -> None:
    mock_raw = load_mock_vulnerabilities(MOCK_INPUT_FILE)
    mock_results = [evaluate_vulnerability(v) for v in mock_raw]
    mock_results.sort(key=lambda r: (r["score"], r.get("cvss_score") or 0), reverse=True)

    trivy_raw = parse_trivy_report(TRIVY_JSON_FILE, TRIVY_SARIF_FILE)
    trivy_results = [evaluate_vulnerability(v) for v in trivy_raw]
    trivy_results.sort(key=lambda r: (r["score"], r.get("cvss_score") or 0), reverse=True)

    print_console_table("MOCK ENRICHI (vuln_export.json)", mock_results)
    print_console_table("TRIVY SCA REEL (trivy_initial_report.json)", trivy_results)

    print(f"\n[Mock]  {len(mock_results)} vulnerabilities triaged.")
    print(f"[Trivy] {len(trivy_results)} real SCA vulnerabilities triaged.")

    generate_markdown_report(mock_results, trivy_results, OUTPUT_REPORT)
    print(f"\nComparative report generated successfully: {OUTPUT_REPORT}")


if __name__ == "__main__":
    main()
