"""Validación automática de las explicaciones generadas por el agente."""
from __future__ import annotations

from .findings import CATALOG, SEVERITY_ORDER, Finding

CVE_FINDINGS = {"TLS_RESUMPTION_OBSERVED": "CVE-2026-34873", "CVE_2025_66442_NOT_ASSESSABLE": "CVE-2025-66442"}
CAVEAT_WORDS = ("no demuestra", "no prueba", "no revela", "no es evaluable", "solo se puede", "solo es una condición")


def check_finding(f: Finding) -> list[str]:
    """Devuelve la lista de problemas encontrados (vacía si es correcto)."""
    errs = []
    c = CATALOG.get(f.finding_id)
    if c is None:
        return ["hallazgo fuera del catálogo"]
    if f.severity not in SEVERITY_ORDER:
        errs.append("severidad inválida")
    if f.severity != c["severity"] or f.cwe != c["cwe"]:
        errs.append("severidad o CWE no coinciden con el catálogo")
    if len(f.evidence.strip()) < 5:
        errs.append("sin evidencia")
    if len(f.explanation) < 40 or len(f.recommendation) < 15:
        errs.append("explicación o recomendación demasiado cortas")
    if f.severity != "INFO" and not f.cwe:
        errs.append("hallazgo accionable sin CWE")
    cve = CVE_FINDINGS.get(f.finding_id)
    if cve:
        if cve not in f.title and cve not in f.explanation:
            errs.append(f"no cita {cve}")
        if not any(w in f.explanation.lower() for w in CAVEAT_WORDS):
            errs.append("hallazgo ligado a CVE sin declarar lo no verificado")
        if f.finding_id == "TLS_RESUMPTION_OBSERVED" and f.status == "observado":
            errs.append("debe quedar 'pendiente de verificar componente'")
    # Una severidad crítica/alta nunca debe afirmar explotación demostrada.
    if f.severity in ("CRITICA", "ALTA") and "explotación confirmada" in f.explanation.lower():
        errs.append("afirma explotación sin evidencia")
    return errs


def validate_findings(findings: list[Finding]) -> dict:
    per_id: dict[str, list[str]] = {}
    for f in findings:
        e = check_finding(f)
        if e:
            per_id.setdefault(f.finding_id, []).extend(e)
    total = len(findings)
    bad = sum(1 for f in findings if check_finding(f))
    return {"findings_checked": total, "findings_with_problems": bad,
            "pass_rate_pct": round(100 * (total - bad) / total, 1) if total else None,
            "problems": per_id, "kinds_covered": sorted({f.finding_id for f in findings})}
