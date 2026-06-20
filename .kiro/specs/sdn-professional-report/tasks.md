# Tasks — SDN Professional Verification Report

## Implementation Tasks

- [x] 1. Add `Finding` dataclass to `monitor.py`
  - [x] 1.1 Add `Finding` dataclass with all fields: severity, title, evidence, root_cause, operational_impact, issue_type, affected_hosts
  - [x] 1.2 Add `SEVERITY_BADGE` and `ASSESSMENT_BADGE` dicts as module-level constants
  - [x] 1.3 Add helper functions: `_get_section_checks()`, `_find_check()`

- [x] 2. Implement `CorrelationEngine` class
  - [x] 2.1 Add class skeleton with `__init__` accepting `reports` and `node_configs`
  - [x] 2.2 Implement Rule 1 — Overlay provisioning failure detection
  - [x] 2.3 Implement Rule 2 — OVS configuration mismatch
  - [x] 2.4 Implement Rule 3 — Connectivity failure linked to config root cause
  - [x] 2.5 Implement Rule 4 — Service failure with operational impact mapping
  - [x] 2.6 Implement Rule 5 — Firewall policy violation (forward not drop + empty ruleset with access_list)
  - [x] 2.7 Implement Rule 6 — Controller/Inner node unreachable
  - [x] 2.8 Add exception guard per rule (catch + log to stderr, continue)

- [x] 3. Implement `ProfessionalReportBuilder` class
  - [x] 3.1 Add class skeleton with `__init__` and `build()` method
  - [x] 3.2 Implement `_compute_assessment()` (PASS / CONDITIONAL / FAIL logic)
  - [x] 3.3 Implement `_build_executive_summary()` with summary table
  - [x] 3.4 Implement `_build_underlay_section()` with Evidence/Analysis/Conclusion
  - [x] 3.5 Implement `_build_overlay_section()` — per interface provisioning status
  - [x] 3.6 Implement `_build_connectivity_section()` with impact statements per target
  - [x] 3.7 Implement `_build_ovs_section()` with port/tag/trunk table
  - [x] 3.8 Implement `_build_firewall_section()` with chain analysis and NAT summary
  - [x] 3.9 Implement `_build_routing_section()` with route table
  - [x] 3.10 Implement `_build_dns_section()` with nameserver and resolution status
  - [x] 3.11 Implement `_build_service_section()` with expected vs actual state
  - [x] 3.12 Implement `_build_findings_section()` grouped by severity
  - [x] 3.13 Implement `_build_risks_recommendations()` from CRITICAL/HIGH findings
  - [x] 3.14 Implement `_build_final_assessment()` with per-node verdict table

- [x] 4. Modify `AuditOrchestrator` to wire the new pipeline
  - [x] 4.1 Collect `node_configs` dict during Phase 1 audit loop
  - [x] 4.2 Instantiate `CorrelationEngine` after Phase 1 with all reports + node_configs
  - [x] 4.3 Call `engine.analyze()` to get `findings` list
  - [x] 4.4 Replace `ReportBuilder.build()` with `ProfessionalReportBuilder.build()` for per-host reports
  - [x] 4.5 Keep `ReportBuilder` for DifferentialReporter diff section (backward compat)

- [x] 5. Validation and cleanup
  - [x] 5.1 Verify no existing checker classes are broken (run syntax check)
  - [x] 5.2 Verify markdown output is valid GFM (no broken tables, no unclosed code blocks)
  - [x] 5.3 Verify raw_output is truncated to 500 chars in all section builders
  - [x] 5.4 Add `.gitignore` entry for `audit_report_*.md` if not present
