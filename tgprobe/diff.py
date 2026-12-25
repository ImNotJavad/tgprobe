"""Dossier diff engine for tracking regressions and bot updates across runs."""

from __future__ import annotations

from typing import Any

from .analyzer import analyze_dossier
from .models import BotDossier, DossierDiff, to_dict


def _extract_commands(dossier: dict[str, Any]) -> set[str]:
    profile = dossier.get("profile") or {}
    return {
        (c.get("command") or "").strip().lower()
        for c in (profile.get("commands") or [])
        if c.get("command")
    }


def _extract_callbacks(dossier: dict[str, Any]) -> set[str]:
    result: set[str] = set()
    for st in dossier.get("states") or []:
        for btn in (st.get("buttons") or []) + (st.get("secondary_buttons") or []):
            cb = btn.get("callback_data")
            if cb:
                result.add(cb)
    return result


def _extract_state_map(dossier: dict[str, Any]) -> dict[str, str]:
    """Map state fingerprint -> readable label (`title (trigger)`)."""
    mapping: dict[str, str] = {}
    for st in dossier.get("states") or []:
        fp = st.get("fingerprint") or st.get("state_id") or ""
        title = st.get("title") or st.get("trigger") or fp
        mapping[fp] = f"{title} [{st.get('trigger', '')}]"
    return mapping


def diff_dossiers(
    before: BotDossier | dict[str, Any],
    after: BotDossier | dict[str, Any],
) -> DossierDiff:
    """Compare two `BotDossier` snapshots and return structured deltas."""
    d_before = to_dict(before)
    d_after = to_dict(after)
    if "dossier" in d_before and isinstance(d_before["dossier"], dict):
        d_before = d_before["dossier"]
    if "dossier" in d_after and isinstance(d_after["dossier"], dict):
        d_after = d_after["dossier"]

    rep_before = analyze_dossier(d_before)
    rep_after = analyze_dossier(d_after)

    pillar_deltas = {
        k: rep_after.pillar_scores.get(k, 0) - rep_before.pillar_scores.get(k, 0)
        for k in rep_after.pillar_scores
    }

    cmds_before = _extract_commands(d_before)
    cmds_after = _extract_commands(d_after)

    cbs_before = _extract_callbacks(d_before)
    cbs_after = _extract_callbacks(d_after)

    st_before = _extract_state_map(d_before)
    st_after = _extract_state_map(d_after)

    f_before = {f.id: f"{f.id}: {f.title_en}" for f in rep_before.findings}
    f_after = {f.id: f"{f.id}: {f.title_en}" for f in rep_after.findings}

    p50_before = int(rep_before.performance.get("median_ms", 0))
    p50_after = int(rep_after.performance.get("median_ms", 0))

    return DossierDiff(
        target_before=d_before.get("target") or rep_before.target,
        target_after=d_after.get("target") or rep_after.target,
        score_before=rep_before.overall_score,
        score_after=rep_after.overall_score,
        score_delta=rep_after.overall_score - rep_before.overall_score,
        pillar_deltas=pillar_deltas,
        commands_added=sorted(cmds_after - cmds_before),
        commands_removed=sorted(cmds_before - cmds_after),
        callbacks_added=sorted(cbs_after - cbs_before),
        callbacks_removed=sorted(cbs_before - cbs_after),
        states_added=sorted(st_after[k] for k in (set(st_after) - set(st_before))),
        states_removed=sorted(st_before[k] for k in (set(st_before) - set(st_after))),
        findings_added=sorted(f_after[k] for k in (set(f_after) - set(f_before))),
        findings_resolved=sorted(f_before[k] for k in (set(f_before) - set(f_after))),
        latency_median_before_ms=p50_before,
        latency_median_after_ms=p50_after,
        latency_median_delta_ms=p50_after - p50_before,
    )
