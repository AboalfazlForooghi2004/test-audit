# Design — SDN Professional Verification Report

## Overview

The existing `monitor.py` collects diagnostic data via SSH checkers and stores results in
`HostReport` / `CheckResult` / `ReportSection` dataclasses. This design adds three new
components **on top of** that existing layer — nothing in the existing checker classes changes.

```
SSH Checkers (unchanged)
        ↓
   HostReport[]  +  NodeConfig{}
        ↓
  CorrelationEngine.analyze()
        ↓
   Finding[]
        ↓
  ProfessionalReportBuilder.build()
        ↓
   Markdown Report (GitLab / file)
```

---

## 1. New Dataclass — `Finding`

```python
@dataclass
class Finding:
    severity: str          # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
    title: str
    evidence: str          # which checks triggered this (bullet list as string)
    root_cause: str        # plain-English root cause statement
    operational_impact: str
    issue_type: str        # "provisioning_failure" | "configuration_mismatch" |
                           # "connectivity_failure" | "service_failure" | "policy_violation"
    affected_hosts: List[str]
```

Severity mapping:
- **CRITICAL** — production-blocking; traffic disruption or security hole
- **HIGH** — significant functional degradation
- **MEDIUM** — operational risk, not immediately blocking
- **LOW** — informational, should be addressed

---

## 2. `CorrelationEngine`

### Constructor

```python
class CorrelationEngine:
    def __init__(
        self,
        reports: List[HostReport],
        node_configs: Dict[str, NodeConfig],   # host_name → NodeConfig
    ): ...

    def analyze(self) -> List[Finding]: ...
```

### Correlation Rules (executed in order)

Each rule is a private method that appends to `self._findings`. Rules are independent —
one exception does not stop others.

#### Rule 1 — Overlay Provisioning Failure
```
FOR each host_name in node_configs:
  IF node_configs[host_name].overlay is not None:
    FOR each ov_iface in node_configs[host_name].overlay.interfaces:
      look up OVSChecker / Network Interfaces section in HostReport[host_name]
      IF check with name containing ov_iface.name has status == "FAIL"
         AND "MISSING" in details:
        → Finding(
            severity="CRITICAL",
            issue_type="provisioning_failure",
            title=f"Overlay interface '{ov_iface.name}' not present in OS",
            evidence=f"Interface {ov_iface.name} (type={ov_iface.type}, tag={ov_iface.tag}) "
                     f"is defined in config.json but absent from the operating system.",
            root_cause="Overlay provisioning did not complete. The overlay agent either "
                       "did not run or failed silently after writing config.json.",
            operational_impact=f"Traffic for VLAN {ov_iface.tag} subnet "
                               f"({', '.join(ov_iface.addresses)}) will be dropped. "
                               f"VMs or containers assigned to this network are unreachable.",
          )
```

#### Rule 2 — OVS Configuration Mismatch
```
FOR each host_report:
  FOR each check in section "OVS Configuration":
    IF check.status == "FAIL" AND ("tag:" in details OR "trunks:" in details):
      → Finding(
          severity="HIGH",
          issue_type="configuration_mismatch",
          title=f"OVS port '{check.name}' has incorrect VLAN configuration",
          evidence=check.details,
          root_cause="The OVS port configuration does not match the node config.json "
                     "definition. This may be caused by a partial reconfiguration or "
                     "a failed tta init run.",
          operational_impact="VLAN segmentation for this port is incorrect. "
                             "Traffic may leak between VLANs or be dropped entirely.",
        )
```

#### Rule 3 — Connectivity Failure Linked to Config Root Cause
```
FOR each host_report:
  connectivity_failures = checks in "Connectivity" section with status FAIL
  config_failures = checks in "OVS Configuration" OR "Underlay Configuration"
                    with status FAIL

  IF connectivity_failures AND config_failures:
    → ONE Finding (not per-failure):
        severity="HIGH",
        issue_type="connectivity_failure",
        title="Connectivity failures likely caused by underlay/OVS misconfiguration",
        evidence=list of failed connectivity targets + failed config checks,
        root_cause="Network connectivity failures are correlated with OVS/underlay "
                   "configuration errors on the same host. Fixing the configuration "
                   "issues should restore connectivity.",
        operational_impact="Affected traffic paths are currently unavailable.",

  ELIF connectivity_failures (no config failures):
    → ONE Finding per failed target:
        severity depends on target:
          gateway → CRITICAL ("all outbound traffic disrupted")
          peer node → HIGH ("SDN overlay cannot be established")
          overlay addr → HIGH ("VM/tenant traffic will be dropped")
          internet → MEDIUM ("outbound internet access unavailable")
```

#### Rule 4 — Service Failure → Operational Impact
```
SERVICE_IMPACT_MAP = {
    "libvirtd":         ("CRITICAL", "VM lifecycle operations (create/start/stop/migrate) are unavailable."),
    "kakado-cgi.service": ("CRITICAL", "Container overlay provisioning is unavailable. New overlay interfaces cannot be created."),
    "openvswitch-switch": ("CRITICAL", "OVS data plane is stopped. All VLAN-tagged traffic forwarding will fail."),
    "ssh":              ("HIGH",     "Remote management access via SSH is unavailable."),
}

FOR each host_report:
  FOR each check in "Services" section with status FAIL:
    severity, impact = SERVICE_IMPACT_MAP.get(check.name, ("MEDIUM", "Service unavailable."))
    → Finding(
        severity=severity,
        issue_type="service_failure",
        title=f"Service '{check.name}' is not in expected state",
        evidence=f"systemctl reports: {check.details}",
        root_cause=f"The {check.name} daemon is not running. "
                   "Check journalctl for crash details.",
        operational_impact=impact,
      )
```

#### Rule 5 — Firewall Policy Violation
```
FOR each host_report:
  FOR each check in "Firewall (nftables)" section:
    IF check.name == "forward policy" AND check.status == "FAIL":
      → Finding(
          severity="CRITICAL",
          issue_type="policy_violation",
          title="nftables forward chain default policy is not 'drop'",
          evidence=check.details,
          root_cause="The nftables forward chain is missing a default-deny policy. "
                     "This may indicate tta init did not complete the firewall phase.",
          operational_impact="Unauthorized traffic forwarding between network segments "
                             "is possible. The node's firewall is not enforcing access control.",
        )

    IF check.name == "nft ruleset empty" AND check.status in ("PASS", ...):
      # Inner node — empty ruleset is expected but access_list not enforced
      IF host has node_config with overlay.access_list not empty:
        → Finding(
            severity="HIGH",
            issue_type="policy_violation",
            title="Firewall access_list defined in config but no nftables rules are loaded",
            evidence="nft list ruleset returned empty. "
                     f"config.json defines access_list: {access_list}",
            root_cause="The firewall package is installed but no active nftables rules "
                       "are loaded. The tta init firewall phase may not have run.",
            operational_impact="Access control policies defined in configuration are not "
                               "currently enforced. All traffic is permitted by default.",
          )
```

#### Rule 6 — Controller Unreachable (Inner Agent)
```
# Special case from the real data provided:
# "Controller cannot reach Inner node — requests timeout"
FOR each host_report WHERE host is "inner":
  FOR each check in "Connectivity" section:
    IF "Controller" in check.name OR "Edge" in check.name:
      IF check.status == "FAIL":
        → Finding(
            severity="CRITICAL",
            issue_type="connectivity_failure",
            title="Communication between Controller and Inner Node is unavailable",
            evidence=check.details,
            root_cause="The Inner Node is not reachable from the Edge/Controller. "
                       "This may be caused by a routing failure, OVS misconfiguration, "
                       "or the Inner node being offline.",
            operational_impact="Operations requiring the Inner Agent cannot be executed "
                               "and requests will timeout. Any validation depending on "
                               "Inner-side execution should be considered incomplete.",
          )
```

---

## 3. `ProfessionalReportBuilder`

### Constructor

```python
class ProfessionalReportBuilder:
    def __init__(self, use_llm: bool = False): ...

    def build(
        self,
        report: HostReport,
        findings: List[Finding],
        node_config: Optional[NodeConfig] = None,
    ) -> str: ...
```

`use_llm` is False by default — the professional report is entirely rule-based and does not
need LLM summaries. LLM can be used optionally for the "Final Assessment narrative" paragraph.

### Private Section Builders

Each returns a `str` of GFM markdown:

```python
def _build_executive_summary(report, findings) -> str
def _build_summary_table(report) -> str
def _build_underlay_section(report, node_config) -> str
def _build_overlay_section(report, node_config) -> str
def _build_connectivity_section(report, findings) -> str
def _build_ovs_section(report) -> str
def _build_firewall_section(report) -> str
def _build_routing_section(report) -> str
def _build_dns_section(report) -> str
def _build_service_section(report) -> str
def _build_findings_section(findings) -> str
def _build_risks_recommendations(findings) -> str
def _build_final_assessment(report, findings) -> str
```

### Overall Assessment Logic

```python
def _compute_assessment(report: HostReport, findings: List[Finding]) -> str:
    critical_checks = any(c.is_critical and c.status == "FAIL"
                          for s in report.sections for c in s.checks)
    critical_findings = any(f.severity == "CRITICAL" for f in findings)
    if critical_checks or critical_findings:
        return "FAIL"
    warn_checks = any(c.status == "WARN"
                      for s in report.sections for c in s.checks)
    medium_findings = any(f.severity in ("HIGH", "MEDIUM") for f in findings)
    if warn_checks or medium_findings:
        return "CONDITIONAL"
    return "PASS"
```

### Evidence / Analysis / Conclusion Pattern

Every section uses this sub-structure:

```markdown
**Evidence:**
- Interface mgmt has IP 192.168.91.35/27
- Default route points to 192.168.91.62 via mgmt

**Analysis:**
The management network is operational. The interface is UP with the correct IP address
and the default route is correctly configured via the management interface.

**Conclusion:**
Management connectivity is functioning as expected. ✅
```

---

## 4. Section-by-Section Output Design

### 4.1 Executive Summary

```markdown
## Audit Report — Edge Node (192.168.91.35)
**Audit Time:** 2025-06-13 14:30:00

### Executive Summary

| Metric            | Value             |
|-------------------|-------------------|
| Overall Health    | ✅ PASS            |
| Critical Findings | 0                 |
| Warnings          | 2                 |
| Total Checks      | 47                |
| Passed            | 45                |
| Failed            | 0                 |

The Edge node is operational. All critical services are running, OVS is correctly
configured, and overlay interfaces are present and reachable. Two non-critical warnings
were identified and are documented in the findings section.
```

### 4.2 Underlay Verification

```markdown
### Underlay Verification Report

| Interface | Type       | VLAN Tag | Expected IP          | Status       |
|-----------|------------|----------|----------------------|--------------|
| mgmt      | management | 911      | 192.168.91.35/27     | ✅ Verified   |
| bond0     | bond       | trunk    | –                    | ✅ Verified   |

**Evidence:**
- Interface mgmt: IP 192.168.91.35/27 confirmed via `ip addr show mgmt`
- OVS port mgmt: tag 911 confirmed via `ovs-vsctl list port mgmt`
- bond0 member enp1s0: present and UP
- bond0 member enp0s8: NOT FOUND in system

**Analysis:**
The management interface is correctly configured with the expected IP address and VLAN tag.
The bond interface has one of its expected physical members missing (enp0s8). This reduces
redundancy but does not prevent connectivity if enp1s0 remains UP.

**Conclusion:**
Underlay configuration is operational with one degraded bond member. ⚠️
```

### 4.3 Overlay Verification

```markdown
### Overlay Verification Report

| Interface | Type   | VLAN Tag | Expected IP       | OS Status                    |
|-----------|--------|----------|-------------------|------------------------------|
| kakado    | kakado | 161      | 172.16.1.254/24   | ✅ Present — IP verified      |
| kvm       | kvm    | 160      | 172.16.0.254/24   | ✅ Present — IP verified      |
```

**When an interface is missing:**
```markdown
| kakado    | kakado | 161      | 172.16.1.254/24   | ❌ Missing — provisioning failed |

**Evidence:**
- config.json defines overlay interface 'kakado' with tag 161 and IP 172.16.1.254/24
- `ip link show kakado` returned no output (interface not found in OS)

**Analysis:**
The overlay interface 'kakado' is defined in the node configuration but is not present
in the operating system. This indicates that overlay provisioning was not completed
successfully or the overlay agent failed to create the required interface.

**Conclusion:**
Overlay provisioning failure detected. Traffic for VLAN 161 (172.16.1.0/24) will be
dropped. Restart the overlay agent and verify interface creation. 🔴
```

### 4.4 Connectivity Validation

```markdown
### Connectivity Validation

| Target              | Address         | Result       | RTT      | Impact                        |
|---------------------|-----------------|--------------|----------|-------------------------------|
| Gateway             | 192.168.91.62   | ✅ Reachable  | 0.5 ms   | –                             |
| Inner Node          | 192.168.91.36   | ✅ Reachable  | 1.2 ms   | –                             |
| Overlay 172.16.1.1  | 172.16.1.1      | ✅ Reachable  | 2.2 ms   | –                             |
| KVM 172.16.0.1      | 172.16.0.1      | ✅ Reachable  | 1.8 ms   | –                             |
| Internet (8.8.8.8)  | 8.8.8.8         | ✅ Reachable  | 10.1 ms  | –                             |
```

**When a target fails:**
```markdown
| Inner Node          | 192.168.91.36   | ❌ Unreachable | –       | SDN overlay cannot be established between Edge and Inner nodes |
```

### 4.5 OVS Configuration Validation

```markdown
### OVS Configuration Validation

**Bridge:** br0 (OVS version 3.1.0)

| Port    | Expected Config      | Observed Config      | Status          |
|---------|----------------------|----------------------|-----------------|
| mgmt    | tag: 911             | tag: 911             | ✅ Verified      |
| bond0   | trunks: [911]        | trunks: [911]        | ✅ Verified      |
| kakado  | tag: 161             | tag: 161             | ✅ Verified      |
| kvm     | tag: 160             | tag: 160             | ✅ Verified      |

**Conclusion:**
The OVS data plane is correctly configured for VLAN segmentation. All required ports
are present with correct VLAN assignments. ✅
```

### 4.6 Firewall Validation

```markdown
### Firewall Validation

**Engine:** nftables

| Chain            | Type   | Hook        | Policy | Rules | Status        |
|------------------|--------|-------------|--------|-------|---------------|
| input            | filter | input       | accept | 3     | ✅ Configured  |
| forward          | filter | forward     | drop   | 5     | ✅ Default deny|
| forward_publish  | –      | (custom)    | –      | 1     | ✅ Present     |
| postrouting      | nat    | postrouting | –      | 1     | ✅ Masquerade  |
| prerouting       | nat    | prerouting  | –      | 1     | ✅ DNAT        |

**NAT / Publish Rules:**
- Masquerade: all traffic egressing via `mgmt` is SNATed to the management IP
- DNAT: incoming traffic on 192.168.91.35:80 → 172.16.1.1:80

**Conclusion:**
The firewall is correctly configured. Default-deny posture is enforced on the forward
chain. NAT and port publishing rules are active. ✅
```

**When Inner node ruleset is empty:**
```markdown
**Engine:** nftables

**Evidence:**
- `nft list ruleset` returned empty output
- /etc/nftables.conf defines chain stubs only (no rules)
- config.json access_list contains 6 IP entries
- iptables: all chains ACCEPT policy, no rules

**Analysis:**
The firewall package is installed but no active nftables rules are loaded. Access control
policies defined in configuration (access_list) are not currently enforced. All traffic
is permitted by default.

**Conclusion:**
The Inner node has no active firewall rules. This is expected if the Inner node is not
responsible for access control in this deployment. However, the access_list defined in
config.json is not enforced. 🔴
```

### 4.7 Routing Validation

```markdown
### Routing Validation

| Destination    | Via (next-hop)  | Interface | Status      |
|----------------|-----------------|-----------|-------------|
| 172.16.0.0/24  | –               | kvm       | ✅ Present   |
| 172.16.1.0/24  | –               | kakado    | ✅ Present   |
```

### 4.8 Operational Findings

```markdown
### Operational Findings

#### 🔴 CRITICAL

**Finding 1: bond0 physical member enp0s8 not found**
- **Evidence:** `ip link show enp0s8` returned error; bond0 operating on single link enp1s0
- **Root Cause:** Physical interface enp0s8 is not present in the VM/system. May be a
  hardware assignment or VM configuration issue.
- **Operational Impact:** bond0 redundancy is reduced to a single link. If enp1s0 fails,
  the node loses all network connectivity.
- **Issue Type:** configuration_mismatch

#### 🟠 HIGH — (none)
#### 🟡 MEDIUM — (none)
#### 🔵 LOW — (none)
```

### 4.9 Risks and Recommendations

```markdown
### Risks and Recommendations

#### Identified Risks
1. **Single-link bond:** If enp1s0 fails, the node loses all network connectivity.

#### Recommendations
1. Assign enp0s8 to the VM and verify it appears in `ip link show`. Re-run `tta init`
   to rebuild the bond configuration.
```

### 4.10 Final Assessment

```markdown
### Final Assessment

| Node       | Assessment    | Justification                                      |
|------------|---------------|----------------------------------------------------|
| Edge Node  | ⚠️ CONDITIONAL | bond0 operating on single physical link            |
| Inner Node | 🔴 FAIL        | No active firewall rules; overlay interfaces absent|

**Edge Node:** The node is operational with one degraded bond member. Production traffic
can be handled but redundancy is reduced. Resolve bond member issue before declaring
full production readiness.

**Inner Node:** The node has critical configuration gaps. Firewall access_list is not
enforced and overlay interfaces are absent from the operating system. Do not route
production traffic through this node until issues are resolved.
```

---

## 5. `AuditOrchestrator` Modifications

Add `node_configs` dict to collect NodeConfig per host, then wire the pipeline:

```python
# در run() بعد از Phase 1:
node_configs = {name: cfg for name, cfg in node_configs.items() if cfg}

engine = CorrelationEngine(all_host_reports, node_configs)
all_findings = engine.analyze()   # Dict[str, List[Finding]] keyed by host_name

# در _audit_host_with_executor بازگشتی:
# node_cfg را برمی‌گردانیم (قبلاً انجام شده)

# ProfessionalReportBuilder جایگزین ReportBuilder می‌شود:
pro_builder = ProfessionalReportBuilder(use_llm=False)
for report in all_host_reports:
    host_findings = all_findings.get(report.host_name, [])
    node_cfg = node_configs.get(report.host_name)
    markdown = pro_builder.build(report, host_findings, node_cfg)
    self._reporter.post_comment(markdown, report.host_name)
```

---

## 6. Helper Utilities

```python
def _get_section_checks(report: HostReport, section_title: str) -> List[CheckResult]:
    """جستجوی checks یک section خاص در HostReport"""
    for section in report.sections:
        if section.title == section_title:
            return section.checks
    return []

def _find_check(checks: List[CheckResult], name_fragment: str) -> Optional[CheckResult]:
    """یافتن اولین check که name_fragment در نامش باشد"""
    for c in checks:
        if name_fragment.lower() in c.name.lower():
            return c
    return None

SEVERITY_BADGE = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🔵",
}

ASSESSMENT_BADGE = {
    "PASS":        "✅",
    "CONDITIONAL": "⚠️",
    "FAIL":        "🔴",
}
```

---

## 7. File Structure Changes

Only `monitor.py` is modified. New classes are added **after** the existing `ReportBuilder`
class and **before** `DifferentialReporter`:

```
... (existing code) ...
class LLMClient: ...          ← unchanged
class ReportBuilder: ...      ← kept for backward compat (used by diff reporter)

# ── NEW ──────────────────────────────────────────
@dataclass
class Finding: ...

class CorrelationEngine: ...

class ProfessionalReportBuilder: ...
# ─────────────────────────────────────────────────

class DifferentialReporter: ... ← unchanged
class GitLabReporter: ...       ← unchanged
class AuditOrchestrator: ...    ← modified to wire new pipeline
```

---

## 8. Backward Compatibility

- `ReportBuilder` is kept and used for the `DifferentialReporter` diff section (which uses
  the old simple format — that's fine)
- All existing `CheckResult`, `ReportSection`, `HostReport`, `NodeConfig` dataclasses
  are untouched
- All checker classes are untouched
- The `LLMClient` is still used optionally inside `ProfessionalReportBuilder` for the
  Final Assessment narrative paragraph only
