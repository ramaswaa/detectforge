"""Audit logging, dual-audience HTML dashboard, and approval-gated SIEM bundle export."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path

from detectforge.corpus import SCENARIOS
from detectforge.env import redact_secrets
from detectforge.guardrails import compute_approval_hash
from detectforge.schemas import AgentRunResult, EvalSuiteReport
from detectforge.signing import (
    SignatureError,
    attest_bundle,
    load_gate_key,
    sign_approval,
    verify_approval,
    verify_gate_attestation,
)


def write_audit_jsonl(runs: list[AgentRunResult], output_path: Path) -> Path:
    """Write secret-redacted JSONL audit records for every run."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    for run in runs:
        payload = run.model_dump(mode="json")
        serialized = redact_secrets(json.dumps(payload))
        lines.append(serialized)
    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return output_path


def write_approval_bundle(
    run: AgentRunResult, output_path: Path, key: bytes | None = None
) -> Path:
    """Write a gate-attested (HMAC) draft SIEM PR bundle requiring human approval."""
    if not run.proposal or not run.gate_verdict.passed:
        raise ValueError(
            f"Cannot export approval bundle for {run.scenario_id}: policy gate did not pass."
        )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    bundle = {
        "scenario_id": run.scenario_id,
        "status": "PENDING_HUMAN_APPROVAL",
        "siem_push_executed": False,
        "approval_hash_sha256": run.gate_verdict.approval_hash,
        "model": run.model,
        "mode": run.mode,
        "rule_id": run.proposal.rule_id,
        "rule_title": run.proposal.rule_title,
        "log_source": run.proposal.log_source,
        "mitre_techniques": run.proposal.mitre_techniques,
        "sigma_yaml": run.proposal.sigma_yaml,
        "ciso_executive_summary": run.proposal.ciso_executive_summary,
        "replay_metrics": {
            "combined_recall": run.replay_report.combined_recall if run.replay_report else 0.0,
            "false_positive_rate": run.replay_report.false_positive_rate if run.replay_report else 0.0,
            "unknown_fields": run.replay_report.unknown_fields if run.replay_report else [],
            "graded_on": "holdout",
            "dev_combined_recall": run.dev_replay_report.combined_recall if run.dev_replay_report else 0.0,
            "dev_false_positive_rate": run.dev_replay_report.false_positive_rate if run.dev_replay_report else 0.0,
        },
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    # Redact before signing so the attested bytes are exactly what is written.
    bundle = json.loads(redact_secrets(json.dumps(bundle)))
    attest_bundle(bundle, key if key is not None else load_gate_key())
    output_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    return output_path


def sign_approval_bundle(
    bundle_path: Path, approver: str, key: bytes | None = None
) -> dict[str, str]:
    """Verify the gate attestation, then record a keyed human approval."""
    key = key if key is not None else load_gate_key(create=False)
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    expected_hash = compute_approval_hash(bundle["scenario_id"], bundle["sigma_yaml"])
    if expected_hash != bundle.get("approval_hash_sha256"):
        raise SignatureError(
            "Integrity check failed: Sigma YAML was modified after policy gate verification!"
        )
    verify_gate_attestation(bundle, key)
    if bundle.get("status") != "PENDING_HUMAN_APPROVAL" or "approval_signature" in bundle:
        raise SignatureError(f"Bundle is not pending approval (status={bundle.get('status')}).")
    if not approver.strip():
        raise SignatureError("Approver must be non-empty.")
    bundle["status"] = "HUMAN_APPROVED_READY_FOR_SIEM_PR"
    bundle["approved_by"] = approver.strip()
    bundle["approved_at_utc"] = datetime.now(timezone.utc).isoformat()
    sign_approval(bundle, key)
    bundle_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    return {
        "scenario_id": bundle["scenario_id"],
        "approved_by": bundle["approved_by"],
        "approval_hash_sha256": expected_hash,
        "key_id": bundle["approval_signature"]["key_id"],
    }


def verify_approved_bundle(bundle_path: Path, key: bytes | None = None) -> dict[str, str]:
    """Deploy-side check: content hash, gate attestation and approval signature all verify."""
    key = key if key is not None else load_gate_key(create=False)
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    if compute_approval_hash(bundle["scenario_id"], bundle["sigma_yaml"]) != bundle.get(
        "approval_hash_sha256"
    ):
        raise SignatureError("Integrity check failed: Sigma YAML does not match its hash.")
    if bundle.get("status") != "HUMAN_APPROVED_READY_FOR_SIEM_PR":
        raise SignatureError(f"Bundle is not approved (status={bundle.get('status')}).")
    verify_approval(bundle, key)
    return {
        "scenario_id": bundle["scenario_id"],
        "approved_by": bundle["approved_by"],
        "approved_at_utc": bundle["approved_at_utc"],
        "key_id": bundle["approval_signature"]["key_id"],
    }


def render_html_report(
    runs: list[AgentRunResult],
    output_path: Path,
    eval_report: EvalSuiteReport | None = None,
) -> Path:
    """Render a standalone CISO + Detection Engineer interactive HTML dashboard."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    total = len(runs)
    passed = sum(1 for r in runs if r.gate_verdict.passed)
    injections = sum(
        sum(1 for a in r.sanitization_alerts if a.code == "PROMPT_INJECTION_QUARANTINED")
        for r in runs
    )
    total_cost = sum(r.estimated_cost_usd for r in runs)
    avg_recall = (
        sum(r.replay_report.combined_recall for r in runs if r.replay_report) / total
        if total
        else 0.0
    )
    avg_fp = (
        sum(r.replay_report.false_positive_rate for r in runs if r.replay_report)
        / total
        if total
        else 0.0
    )

    eval_section = ""
    if eval_report is not None:
        arm_labels = {
            "baseline_single_shot": "Naive single-shot",
            "baseline_with_context": "Single-shot + context",
            "baseline_context_repair": "Single-shot + context + 1 compile-fix retry",
            "agentic_closed_loop": "Closed-loop agent",
        }
        n = eval_report.runs_per_arm
        rows_html = []
        for st in eval_report.arm_stats:
            ok = st.gate_passes == st.runs
            cls = "pass" if ok else ("fail" if st.gate_passes == 0 else "warn")
            rows_html.append(
                f"<tr>"
                f"<td><strong>{html.escape(st.scenario_id)}</strong></td>"
                f"<td>{html.escape(arm_labels.get(st.arm, st.arm))}</td>"
                f'<td><span class="badge {cls}">{st.gate_passes}/{st.runs}</span></td>'
                f'<td>{st.mean_recall:.0%} <span class="muted">(min {st.min_recall:.0%})</span></td>'
                f'<td>{st.mean_fp_rate:.0%} <span class="muted">(max {st.max_fp_rate:.0%})</span></td>'
                f'<td class="muted">{st.mean_dev_recall:.0%} / {st.mean_dev_fp_rate:.0%}</td>'
                f"<td>{st.mean_unknown_fields:.1f}</td>"
                f"<td>{st.mean_iterations:.1f}</td>"
                f"<td>{st.mean_tokens:,.0f}</td>"
                f"<td>${st.total_cost_usd:.4f}</td>"
                f"</tr>"
            )
        totals = " &middot; ".join(
            f"{html.escape(arm_labels.get(arm, arm))}: <strong>{p}/{t}</strong>"
            for arm in eval_report.arms
            for p, t in [eval_report.arm_pass_total(arm)]
        )
        eval_section = f"""
        <section class="card">
          <h2>Benchmark: Naive vs Context-Augmented Single-Shot vs Closed-Loop Agent</h2>
          <p class="muted">Model: <code>{html.escape(eval_report.model)}</code> &middot; Temperature {eval_report.temperature} &middot;
             {n} run(s) per scenario per arm &middot;
             Deterministic Gate Controls: <strong>{eval_report.gate_controls_passed}/{eval_report.gate_controls_total}</strong></p>
          <p>Held-out gate passes &mdash; {totals}</p>
          <p class="muted">Recall and FP are graded on <strong>held-out</strong> events no arm ever saw. "Single-shot + context" receives the same schema,
             engine docs, existing rules and dev benign samples as the agent's tools, but no replay loop. Dev column = recall / FP on the events the agent could iterate against.</p>
          <table>
            <thead>
              <tr>
                <th>Scenario</th><th>Arm</th><th>Gate passes</th><th>Held-out recall</th><th>Held-out FP</th>
                <th>Dev R / FP</th><th>Unknown fields</th><th>Iterations</th><th>Tokens</th><th>Cost</th>
              </tr>
            </thead>
            <tbody>{"".join(rows_html)}</tbody>
          </table>
        </section>
        """

    scenario_cards: list[str] = []
    for run in runs:
        brief, _ = SCENARIOS[run.scenario_id]
        verdict_badge = (
            '<span class="badge pass">APPROVED FOR HITL REVIEW</span>'
            if run.gate_verdict.passed
            else '<span class="badge fail">BLOCKED BY POLICY GATE</span>'
        )
        rep = run.replay_report
        dev_rep = run.dev_replay_report
        replay_rows = ""
        if rep:
            ev_items = []
            tagged = [("held-out", ev) for ev in rep.event_results] + [
                ("dev", ev) for ev in (dev_rep.event_results if dev_rep else [])
            ]
            for split, ev in tagged:
                ok = (ev.kind in {"attack", "evasion"} and ev.matched) or (
                    ev.kind == "benign" and not ev.matched
                )
                pill = '<span class="badge pass">PASS</span>' if ok else '<span class="badge fail">FAIL</span>'
                ev_items.append(
                    f"<tr><td>{html.escape(ev.event_id)}</td>"
                    f"<td>{split}</td>"
                    f"<td>{html.escape(ev.kind)}</td>"
                    f"<td>{'HIT' if ev.matched else 'MISS'}</td>"
                    f"<td>{pill}</td>"
                    f"<td>{html.escape(ev.technique_note)}</td></tr>"
                )
            replay_rows = "".join(ev_items)

        alerts_html = ""
        if run.sanitization_alerts:
            alert_li = "".join(
                f"<li><code>{html.escape(a.code)}</code>: {html.escape(a.message)}</li>"
                for a in run.sanitization_alerts
            )
            alerts_html = f'<div class="alert-box"><strong>Security Guardrails Triggered:</strong><ul>{alert_li}</ul></div>'

        trace_html = ""
        if run.tool_trace:
            trace_li = "".join(
                f"<li><strong>#{t.step_index} {html.escape(t.tool_name)}</strong> &rarr; {html.escape(t.result_summary)}</li>"
                for t in run.tool_trace
            )
            trace_html = f"<details><summary>Tool Call Audit Trace ({len(run.tool_trace)} calls)</summary><ol>{trace_li}</ol></details>"

        sigma_yaml = html.escape(run.proposal.sigma_yaml if run.proposal else "N/A")
        ciso_sum = html.escape(
            run.proposal.ciso_executive_summary
            if run.proposal
            else (run.error or "Blocked")
        )
        mitre = ", ".join(run.proposal.mitre_techniques) if run.proposal else "-"
        hash_display = html.escape(run.gate_verdict.approval_hash or "N/A")
        recall_str = f"{rep.combined_recall:.0%}" if rep else "N/A"
        fp_str = f"{rep.false_positive_rate:.0%}" if rep else "N/A"
        dev_str = (
            f" | dev: recall {dev_rep.combined_recall:.0%}, FP {dev_rep.false_positive_rate:.0%}"
            if dev_rep
            else ""
        )

        scenario_cards.append(
            f"""
            <section class="card">
              <div class="card-head">
                <div>
                  <span class="pill">{html.escape(run.scenario_id)}</span>
                  <span class="pill">{html.escape(brief.log_source)}</span>
                  <span class="pill">{html.escape(mitre)}</span>
                  <h3>{html.escape(brief.title)}</h3>
                </div>
                <div>{verdict_badge}</div>
              </div>
              {alerts_html}
              <div class="grid-2">
                <div>
                  <h4>CISO Executive Brief</h4>
                  <p><strong>Business Risk:</strong> {html.escape(brief.ciso_business_impact)}</p>
                  <p><strong>Outcome:</strong> {ciso_sum}</p>
                  <p class="muted">Mode: <code>{html.escape(run.mode)}</code> &middot; Model: <code>{html.escape(run.model)}</code> &middot;
                     Tokens: {run.total_tokens:,} &middot; Cost: ${run.estimated_cost_usd:.5f} &middot; Latency: {run.latency_seconds}s</p>
                  <p class="muted">HITL Approval SHA-256: <code>{hash_display[:24]}...</code></p>
                </div>
                <div>
                  <h4>Synthesized & Verified Sigma Rule</h4>
                  <pre><code>{sigma_yaml}</code></pre>
                </div>
              </div>
              <details open>
                <summary>Deterministic Attack-Replay Matrix (Recall: {recall_str} | Benign FP: {fp_str} — graded on held-out{dev_str})</summary>
                <table>
                  <thead><tr><th>Event ID</th><th>Split</th><th>Class</th><th>Rule Match</th><th>Outcome</th><th>Technique Note</th></tr></thead>
                  <tbody>{replay_rows}</tbody>
                </table>
              </details>
              {trace_html}
            </section>
            """
        )

    doc = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>DetectForge — Applied AI Detection Engineering Report</title>
  <style>
    :root {{ --bg: #0b1020; --panel: #131a2e; --border: #26314f; --text: #e6ecff; --muted: #9aa7c7; --pass: #19c37d; --fail: #ff5c77; --accent: #5aa9ff; }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); padding: 28px; line-height: 1.5; }}
    .container {{ max-width: 1180px; margin: 0 auto; }}
    h1, h2, h3, h4 {{ margin-top: 0; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 14px; margin-bottom: 22px; }}
    .kpi {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }}
    .kpi .label {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; }}
    .kpi .val {{ font-size: 24px; font-weight: 700; margin-top: 4px; color: var(--accent); }}
    .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 20px; margin-bottom: 20px; }}
    .card-head {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; border-bottom: 1px solid var(--border); padding-bottom: 12px; margin-bottom: 14px; }}
    .grid-2 {{ display: grid; grid-template-columns: 1fr 1.15fr; gap: 18px; }}
    @media (max-width: 900px) {{ .grid-2 {{ grid-template-columns: 1fr; }} }}
    .pill {{ display: inline-block; background: #1c2744; border: 1px solid var(--border); border-radius: 999px; padding: 2px 10px; font-size: 12px; margin-right: 6px; margin-bottom: 6px; color: #b7cbff; }}
    .badge {{ display: inline-block; border-radius: 6px; padding: 3px 9px; font-size: 12px; font-weight: 700; }}
    .badge.pass {{ background: rgba(25,195,125,0.16); color: var(--pass); border: 1px solid rgba(25,195,125,0.4); }}
    .badge.fail {{ background: rgba(255,92,119,0.16); color: var(--fail); border: 1px solid rgba(255,92,119,0.4); }}
    .badge.warn {{ background: rgba(245,180,40,0.16); color: #f5b428; border: 1px solid rgba(245,180,40,0.4); }}
    pre {{ background: #090d1a; border: 1px solid var(--border); border-radius: 8px; padding: 12px; overflow-x: auto; font-size: 12.5px; color: #cfe2ff; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }}
    th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }}
    th {{ color: var(--muted); font-weight: 600; }}
    .alert-box {{ background: rgba(255,92,119,0.10); border: 1px solid rgba(255,92,119,0.45); border-radius: 8px; padding: 10px 14px; margin-bottom: 14px; }}
    .muted {{ color: var(--muted); font-size: 13px; }}
    details {{ margin-top: 12px; }}
    summary {{ cursor: pointer; font-weight: 600; color: #c7d8ff; }}
  </style>
</head>
<body>
  <div class="container">
    <h1>DetectForge — Evidence-First Agentic Detection Engineering</h1>
    <p class="muted">Deterministic SIEM schema validation, attack &amp; evasion replay, prompt-injection defense, and approval-gated deployment readiness.</p>
    <div class="kpis">
      <div class="kpi"><div class="label">Policy Gate Passed</div><div class="val">{passed}/{total}</div></div>
      <div class="kpi"><div class="label">Avg Held-out Recall</div><div class="val">{avg_recall:.0%}</div></div>
      <div class="kpi"><div class="label">Avg Held-out FP Rate</div><div class="val">{avg_fp:.0%}</div></div>
      <div class="kpi"><div class="label">Injections Quarantined</div><div class="val">{injections}</div></div>
      <div class="kpi"><div class="label">Total API Cost</div><div class="val">${total_cost:.4f}</div></div>
    </div>
    {eval_section}
    {"".join(scenario_cards)}
  </div>
</body>
</html>
"""
    output_path.write_text(redact_secrets(doc), encoding="utf-8")
    return output_path
