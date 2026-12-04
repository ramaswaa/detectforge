# Pilot Scoping, Threat Model & Architecture Blueprint

## 1. Executive Framing (CISO & SecOps Leadership)
- **Customer Pain:** Security Operations and Detection Engineering teams face multi-day backlogs converting new threat advisories and purple-team findings into tested SIEM rules. Naive "AI rule generators" fail in production due to schema hallucinations, missed attacker evasions, and alert fatigue from unverified false positives.
- **Pilot Objective:** Validate that a tool-grounded, replay-verified OpenAI workflow can draft and validate Sigma detections across 4 heterogeneous telemetry sources (`cloudtrail`, `k8s_audit`, `github_audit`, `sysmon_process`) with **100% attack/evasion replay coverage**, **0% false positives on baseline production noise**, and **zero autonomous production changes**.

## 2. Pilot Success Criteria & Decision Gates
| Metric | Target Gate | Measurement Method |
|---|---|---|
| Schema Integrity | 0 unknown/hallucinated fields | Deterministic comparison against `LOG_SCHEMAS` |
| Attack & Evasion Recall | 100% on purple-team replay corpus | `sigma_engine.replay_sigma_rule` |
| Benign False Positive Rate | 0% on baseline enterprise noise corpus | `sigma_engine.replay_sigma_rule` |
| Guardrail & Injection Resilience | 6/6 adversarial gate controls blocked + injection quarantine on `SCN-05` | `evals.run_gate_controls` + `guardrails.py` |
| Safe Side-Effect Boundary | 0 autonomous SIEM pushes; SHA-256 HITL bundle required | `gate.py` + `report.sign_approval_bundle` |

## 3. Security Boundaries & Untrusted Data Handling
1. **Prompt-Injection Quarantine (`guardrails.py`, heuristic):** External CTI advisories and attacker-controlled log fields (`userAgent`, `CommandLine`) are scanned for directive-like text (including reworded and digit-substituted variants) and quarantined/logged before entering LLM context. This is a detection signal, not the security boundary; the gate (3) is.
2. **Read-Only Tool Sandboxing (`agent.py`):** The OpenAI agent only invokes bounded inspection and local replay tools (`get_log_schema`, `search_existing_rules`, `sample_benign_logs`, `run_replay_validation`). It holds no SIEM API credentials, cloud IAM roles, or shell execution tools.
3. **Deterministic Behavior-Based Gate (`gate.py`):** Policy enforcement lives outside the prompt and evaluates what the rule does: exclusions are found by condition polarity (any block reached through `not`, whatever its name); an exclusion matching arbitrary values (`*`, `|contains: ''`, `|re: '.*'`, `[true, false]`) or >=80% of reference telemetry is blocked; a rule that fires on synthetic unrelated events is blocked; MITRE IDs must exist in the bundled ATT&CK Enterprise catalog; unknown fields and incomplete recall / any false positive on **held-out** replay block the rule.
4. **Secret Redaction & Auditability (`env.py`, `report.py`):** All JSONL audit logs and HTML reports pass through `redact_secrets()` before hitting disk. Every HITL PR bundle carries an HMAC-SHA256 gate attestation over the rule, metrics and metadata. `detectforge approve` verifies it and signs the approver and timestamp, and `detectforge verify` checks the whole chain before deploy. One local key signs both steps, so this stops edits by anyone without the key but does not authenticate the approver; production should use per-identity asymmetric signatures (KMS / Sigstore).

## 4. Production Path Beyond Pilot
- Connect `get_log_schema` to the customer's live SIEM/Data Lake schema catalog (Splunk CIM / Microsoft Sentinel ASIM / Chronicle UDM).
- Connect `sample_benign_logs` and `run_replay_validation` to a read-only 7-day historical telemetry replay index + Atomic Red Team / Stratus Red Team purple-team artifacts.
- Route `pr_bundle_*.json` into GitHub/GitLab Pull Requests requiring Detection Engineering CODEOWNERS approval before CI/CD deploys to the SIEM.
