# Design Document

## Overview

This design refactors the monolithic `monitor.py` (~6950 lines, the Tartanak SDN Audit
Script) into a cohesive Python package named `audit`. The refactor is structural and
quality-focused: it preserves the externally observable audit behavior (the SSH commands
issued, the report content posted to GitLab, and the JSON result files written) while
making the code testable, removing import-time side effects, unifying the checker
interface, fixing a set of identified defects, and adding a broad automated test suite.

The current module mixes several concerns at module scope:

- It compiles ~25 regex patterns and four status constants at import time.
- It calls `load_dotenv()` and `_require_env(...)` at import time, reading six connection
  variables and constructing a module-level `CONFIG` singleton. Importing the module on a
  machine without a populated `.env` raises `EnvironmentError` before any function runs,
  which makes unit testing impossible.
- It defines 7 data-model dataclasses, 8 node-config dataclasses, 14 checker classes, a
  correlation engine, five report builders, a GitLab reporter, and the orchestrator, all
  in one file.

The redesign groups these responsibilities into a small number of modules (a **lighter**
split, per the design decision) so related code lives together without over-fragmentation.
Configuration construction moves into an explicit `load_config()` function invoked by the
entry point, so importing any module has no side effects. Every checker is given a common
`Checker` protocol with a single `run()` method, eliminating the `hasattr(checker, "check")`
branching in the orchestrator.

Because the audit logic contains pure, input-driven components (JSON config parsing, regex
output parsing, and correlation rules), property-based testing applies to those parts. The
test suite combines property-based tests, example-based unit tests, and checker tests that
run against a `CommandExecutor` test double, so the entire suite runs without live SSH or
GitLab access.

### Design Decisions Incorporated

Three decisions from requirements review shape this design:

1. **Bug fixes are allowed.** The refactor is not a strict byte-for-byte port. Where a
   defect is found, it is corrected and documented in the [Behavior Changes](#behavior-changes-bug-fixes-during-refactor)
   section. (Requirement 2.4)
2. **Lighter module split.** Related responsibilities are grouped; the package favors
   fewer, cohesive modules over deep decomposition, subject to the 1000-line-per-module
   ceiling for checker modules. (Requirement 1.3)
3. **Broader test coverage.** Beyond pure logic, the suite also exercises checkers through
   a `CommandExecutor` test double and the orchestrator's checker-selection and
   error-handling paths, within the practical limit that no live SSH/GitLab is available.
   (Requirement 11)

## Architecture

### Package Layout

The package uses a **lighter split**: responsibilities are grouped so that closely related
code stays together. Checkers are divided across two modules only because grouping all 14
into one file would exceed the 1000-line ceiling (Requirement 1.3).

```
audit/
├── __init__.py            # Public API: exports models, load_config, AuditOrchestrator, main
├── __main__.py            # Enables `python -m audit`
├── constants.py           # Status constants, severity/assessment badges
├── patterns.py            # All compiled regex patterns (single definition site)
├── models.py              # Core + node-config dataclasses (CheckResult ... Finding)
├── config.py              # load_config(): env -> Config (explicit, no import-time work)
├── ssh.py                 # SSHClient, CommandExecutor
├── node_config.py         # NodeConfigLoader (JSON parsing over SSH)
├── checkers/
│   ├── __init__.py        # Checker protocol + re-exports of all checkers
│   ├── base.py            # Checker protocol, shared report helpers
│   ├── infrastructure.py  # Underlay, Transaction, Service, OVSConfig, OVS, Bond
│   ├── network.py         # NFTables, Routing, Connectivity, DNS
│   └── intent.py          # KvmConnectivity, SmartNetwork, IntegrationScenarioRunner
├── correlation.py         # CorrelationEngine, Finding rules
├── reporting/
│   ├── __init__.py        # Re-exports builders
│   ├── helpers.py         # Shared rendering helpers (badges, section/check lookup, truncation)
│   ├── builders.py        # ReportBuilder, CompactReportBuilder, ProfessionalReportBuilder
│   ├── llm.py             # LLMClient
│   ├── differential.py    # DifferentialReporter (JSON persistence + diffing)
│   └── gitlab.py          # GitLabReporter
└── orchestrator.py        # AuditOrchestrator, main() entry point
```

This is 13 modules plus two checker/reporting sub-packages, versus a single 6950-line
file. The split keeps each module focused on one responsibility (Requirement 8) while
avoiding the over-decomposition the user asked to avoid (for example, checkers are grouped
into three thematic modules rather than one file per checker).

### Module Responsibilities

| Module | Responsibility |
|--------|----------------|
| `constants.py` | `STATUS_PASS/FAIL/WARN/SKIP`, `SEVERITY_BADGE`, `ASSESSMENT_BADGE`. |
| `patterns.py` | Every shared compiled regex, defined exactly once (Requirement 12.4). |
| `models.py` | All dataclasses: `CheckResult`, `ReportSection`, `HostReport`, `HostConfig`, `Config`, the node-config dataclasses, and `Finding`. Pure data, no behavior. |
| `config.py` | `load_config()` builds `Config` from environment; `_require_env()` lives here. No work at import. |
| `ssh.py` | `SSHClient` (Paramiko connection lifecycle) and `CommandExecutor` (time-bounded command execution). |
| `node_config.py` | `NodeConfigLoader` — the only component that parses node JSON config (Requirement 8.4). |
| `checkers/` | The `Checker` protocol and all 14 checker classes plus the integration scenario runner. |
| `correlation.py` | `CorrelationEngine` — derives `Finding`s from reports; runs no SSH (Requirement 8.1). |
| `reporting/` | All report builders, shared rendering helpers, the LLM client, differential persistence, and the GitLab reporter. |
| `orchestrator.py` | `AuditOrchestrator` wiring collection → correlation → reporting, plus `main()`. |

### Execution Flow

```mermaid
flowchart TD
    A[main / __main__] --> B[load_config]
    B --> C[AuditOrchestrator.run]
    C --> D{For each host}
    D --> E[SSHClient.connect with retry]
    E --> F[NodeConfigLoader.load]
    F --> G[select checkers by role]
    G --> H[run each Checker via Checker.run]
    H --> I[HostReport]
    I --> D
    D -->|all hosts done| J[CorrelationEngine.analyze]
    J --> K[Report builders -> markdown]
    K --> L[GitLabReporter.post_comment]
    L --> M[IntegrationScenarioRunner]
    M --> N[DifferentialReporter: save + diff]
    C --> O[finally: close every SSHClient]
```

The orchestrator owns the lifecycle. Data collection (checkers), correlation, and reporting
are separate stages wired together only here (Requirement 8.3). SSH cleanup happens in a
`finally` block that always runs, including on error or `KeyboardInterrupt` (Requirement 9).

### Layering and Dependency Direction

```mermaid
flowchart LR
    subgraph foundation
        CO[constants]
        PA[patterns]
        MO[models]
    end
    subgraph io
        CF[config]
        SSH[ssh]
        NC[node_config]
    end
    subgraph logic
        CH[checkers]
        CE[correlation]
    end
    subgraph output
        RB[reporting]
    end
    ORCH[orchestrator]

    io --> foundation
    logic --> io
    logic --> foundation
    output --> foundation
    ORCH --> logic
    ORCH --> output
    ORCH --> io
```

Dependencies flow in one direction: foundation modules (`constants`, `patterns`, `models`)
depend on nothing in the package; `correlation` and `reporting` depend only on `models`,
`constants`, and `patterns`; the orchestrator is the only module that knows about every
layer. This prevents the circular, everything-touches-everything coupling of the current
single file.

## Components and Interfaces

### Config Loader (`config.py`)

The current module reads environment variables and builds `CONFIG` at import time. This
moves into an explicit function:

```python
def load_config() -> Config:
    """Build the application Config from environment variables.

    Reads .env via load_dotenv(), then constructs the two HostConfig entries and
    GitLab/SSH settings. Raises EnvironmentError naming the first missing required
    variable. Invoked only by the entry point or a deliberate caller — never at import.
    """
```

`_require_env(key, default="")` keeps its current semantics: return the value, or raise
`EnvironmentError` naming `key` when the value is empty and no default is supplied
(Requirement 3.5). Optional values (`GITLAB_ISSUE_IID`, `SSH_TIMEOUT`, `COMMAND_TIMEOUT`)
keep their existing defaults.

### SSH Layer (`ssh.py`)

`SSHClient` keeps its current interface: `connect()`, `disconnect()`, `get_transport()`,
and context-manager support. It manages a single Paramiko `SSHClient` with `AutoAddPolicy`
and the existing connection arguments (`allow_agent=False`, `look_for_keys=False`).

`CommandExecutor` keeps `run(command, timeout=None, use_sudo=False)` and
`run_sudo(command, timeout=None)`, returning `(stdout, stderr, exit_code)`. The
output-reading loop is reworked to remove the busy-wait and add a hard timeout (see
[Behavior Changes](#behavior-changes-bug-fixes-during-refactor)). The unified read path is:

```python
def run(self, command, timeout=None, use_sudo=False) -> tuple[str, str, int]:
    effective_timeout = timeout if timeout is not None else self._default_timeout
    transport = self._ssh.get_transport()
    if not transport:
        return "", "SSH transport not active", 1          # Req 5.3
    channel = transport.open_session()
    channel.settimeout(effective_timeout)
    # exec (with `sudo -S -p ''` + password on stdin when use_sudo) ... Req 5.5
    # read loop: select on channel, sleep briefly when not ready, enforce wall-clock
    #            deadline = start + effective_timeout; on deadline -> close, return timeout
    return stdout, stderr, exit_code                       # Req 5.4
```

### Checker Interface (`checkers/base.py`)

All checkers implement one protocol:

```python
@runtime_checkable
class Checker(Protocol):
    def run(self) -> ReportSection: ...
```

Every checker exposes `run()` (Requirement 4.1, 4.3). The two classes that currently use
`check()` as their public method (`UnderlayChecker`, `ServiceChecker`, `OVSConfigChecker`,
`OVSChecker`, `NFTablesChecker`, `RoutingChecker`, `ConnectivityChecker`, `DNSChecker`,
`BondChecker`, `KvmConnectivityChecker`, `SmartNetworkChecker`) are normalized so the
public method is `run()`. `TransactionRunner` already uses `run()`. The orchestrator then
calls `checker.run()` directly with no `hasattr` inspection (Requirement 4.2).

`IntegrationScenarioRunner` keeps its distinct `run_all()` method because it is not a
per-host checker — it is invoked separately by the orchestrator after both hosts are
audited and takes two executors. It is documented as a scenario runner, not a `Checker`.

The checker modules group the 14 checkers thematically:

- `infrastructure.py`: `UnderlayChecker`, `TransactionRunner`, `ServiceChecker`,
  `OVSConfigChecker`, `OVSChecker`, `BondChecker`.
- `network.py`: `NFTablesChecker`, `RoutingChecker`, `ConnectivityChecker`, `DNSChecker`.
- `intent.py`: `KvmConnectivityChecker`, `SmartNetworkChecker`, `IntegrationScenarioRunner`.

Each module is checked to stay under 1000 lines; `NFTablesChecker` is the largest single
checker (~400 lines) and fits comfortably within `network.py`.

### Node Config Loader (`node_config.py`)

`NodeConfigLoader(executor, config_path)` keeps `load()` and its private `_parse*` methods
unchanged in behavior: read `cat {config_path}` over SSH, fall back to a default
`NodeConfig` on read failure, invalid JSON, or parse error (logging at debug level);
normalize `managment` → `management`; and skip individual interfaces that fail to parse
while continuing with the rest (Requirements 10.1–10.4). It remains the sole JSON-config
parser (Requirement 8.4).

### Correlation Engine (`correlation.py`)

`CorrelationEngine(reports, node_configs)` keeps `analyze()` and its six rule methods. Each
rule already runs inside its own `try/except` so one failing rule does not abort the others
(Requirement 8.5). The engine executes no SSH commands and reads only the in-memory reports
and node configs (Requirement 8.1). When every check passes, no rule appends a `Finding`,
so `analyze()` returns an empty list (Requirement 11.4).

### Reporting (`reporting/`)

The current code has five report-producing classes plus an LLM client. The refactor keeps
them but de-duplicates shared rendering and documents each one's role (Requirement 7.1,
7.2):

| Builder | Responsibility | Used by orchestrator for |
|---------|----------------|--------------------------|
| `CompactReportBuilder` | Concise per-host GitLab comment (one summary comment), with optional LLM analysis. | Primary per-host report. |
| `ReportBuilder` | Full English Markdown with command output. | Fallback when `CompactReportBuilder` raises; integration-scenario and diff reports. |
| `ProfessionalReportBuilder` | Senior-engineer-style narrative report. | Available builder; selected explicitly where used. |
| `DifferentialReporter` | Persists results to timestamped JSON and diffs against the previous run. | JSON persistence + "Changes Since Last Run" section. |
| `LLMClient` | Calls the internal LLM for Persian analysis text. | Collaborator of `CompactReportBuilder`. |

Shared helpers — `SEVERITY_BADGE`/`ASSESSMENT_BADGE` lookup, `_get_section_checks`,
`_find_check`, and raw-output truncation — move into `reporting/helpers.py` so builders
import them instead of duplicating logic (Requirement 7.2). Raw command output is truncated
to the existing length limit by a single shared helper (Requirement 6.4).

The orchestrator selects the builder for each report type explicitly (Requirement 7.3) and
falls back to the simpler `ReportBuilder` if the chosen builder raises while rendering a
host report (Requirement 7.4).

### GitLab Reporter (`reporting/gitlab.py`)

`GitLabReporter(config)` keeps `post_comment(report_markdown, host_name)`. It posts via SSH
to the Edge node (which has GitLab DNS access), writing the note payload and token to temp
files and invoking `curl`, with the token passed via a file (never on the command line) and
temp files removed afterward. On any failure or when `issue_iid == 0`, it falls back to
writing the report to a local file. This behavior is preserved; the busy-wait in its curl
read loop is also fixed (see Behavior Changes).

### Orchestrator (`orchestrator.py`)

`AuditOrchestrator(config)` keeps `run()`, `_audit_host_with_executor()`, and
`_get_checkers()`. Responsibilities:

- Per-role checker selection is preserved exactly — Edge and Inner run the same checker
  sets, in the same order, with `UnderlayChecker` inserted at index 2 when the node config
  has underlay interfaces (Requirement 2.5).
- Connection retry uses the existing maximum of 3 attempts with escalating timeout
  (Requirement 9.4).
- Each checker runs through `checker.run()` inside a `try/except`; on exception the
  orchestrator appends a critical `CheckResult` describing the exception and continues with
  the next checker (Requirement 4.4).
- All opened `SSHClient`s are closed in a `finally` block (Requirement 9.1–9.3).

`main()` keeps the interactive GitLab-issue prompt and logging banner, but now calls
`load_config()` to obtain the `Config` instead of reading a module-level `CONFIG`
singleton. Logging is configured inside `main()` (or a small `configure_logging()` helper
it calls) rather than at import (Requirement 12.3).

## Data Models

All dataclasses move to `models.py` unchanged in shape, so importing the package exposes the
same types (Requirement 1.5). They carry no behavior.

### Core Models

```python
@dataclass
class CheckResult:
    name: str
    status: str            # STATUS_PASS | STATUS_FAIL | STATUS_WARN | STATUS_SKIP
    details: str
    is_critical: bool = False
    raw_output: str = ""

@dataclass
class ReportSection:
    title: str
    checks: List[CheckResult] = field(default_factory=list)

@dataclass
class HostReport:
    host_name: str
    host_ip: str
    timestamp: str
    sections: List[ReportSection] = field(default_factory=list)
    connection_error: Optional[str] = None

@dataclass
class HostConfig:
    name: str
    ip: str
    username: str
    password: str
    role: str              # "edge" | "inner"
    node_config_path: Optional[str] = None

@dataclass
class Config:
    hosts: List[HostConfig]
    gitlab_url: str
    gitlab_token: str
    gitlab_project_id: int
    gitlab_issue_iid: int
    ssh_timeout: int = 30
    command_timeout: int = 120
```

### Node Config Models

```python
@dataclass
class ManagementInterfaceOptions:
    tag: int
    addresses: List[str]
    gateway: str = ""

@dataclass
class BondInterfaceOptions:
    interfaces: List[str]
    type: str = "trunks"                 # "trunks" | "access"
    options: Dict[str, Any] = field(default_factory=dict)

@dataclass
class SubifInterfaceOptions:
    tag: int
    addresses: List[str]

@dataclass
class InterfaceConfig:
    name: str
    type: str                            # "management" | "bond" | "subif"
    options: Union[ManagementInterfaceOptions, BondInterfaceOptions,
                   SubifInterfaceOptions, dict]

@dataclass
class OverlayInterface:
    name: str
    type: str                            # "kakado" | "kvm"
    tag: int
    addresses: List[str]

@dataclass
class KvmGuest:
    name: str
    ip: str
    ports: List[int] = field(default_factory=list)
    description: str = ""

@dataclass
class PublishRule:
    private_address: str
    private_port: int
    public_address: str
    public_port: int

@dataclass
class UnderlayConfig:
    bridge: str
    interfaces: List[InterfaceConfig] = field(default_factory=list)
    dns_servers: List[str] = field(default_factory=list)

@dataclass
class OverlayConfig:
    interfaces: List[OverlayInterface] = field(default_factory=list)
    publish_list: List[PublishRule] = field(default_factory=list)
    access_list: List[str] = field(default_factory=list)
    kvm_guests: List[KvmGuest] = field(default_factory=list)

@dataclass
class NodeConfig:
    node_type: str                       # "EDGE" | "INNER"
    port: int = 8000
    underlay: UnderlayConfig = field(default_factory=lambda: UnderlayConfig(bridge="br0"))
    overlay: Optional[OverlayConfig] = None

@dataclass
class Finding:
    severity: str          # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
    title: str
    evidence: str
    root_cause: str
    operational_impact: str
    issue_type: str
    affected_hosts: List[str] = field(default_factory=list)
```

### JSON Result Schema (preserved)

`DifferentialReporter` serializes reports to the same schema the current code writes, so
existing `audit_results_*.json` files remain comparable (Requirement 2.3):

```json
{
  "timestamp": "<ISO-8601>",
  "hosts": {
    "<host_name>": {
      "ip": "<host_ip>",
      "sections": {
        "<section_title>": { "<check_name>": "<status>" }
      }
    }
  }
}
```

## Behavior Changes (Bug Fixes During Refactor)

Per Requirement 2.4, every behavior change made while refactoring is documented here. All
other behavior is preserved.

### BC-1: Remove import-time side effects

**Current:** Importing `monitor.py` calls `load_dotenv()`, reads six required env vars via
`_require_env`, and builds a module-level `CONFIG`. Import fails with `EnvironmentError` on
any machine without a populated `.env`.

**Change:** Environment reading and `Config` construction move into `load_config()`, called
only by `main()`/callers. Importing any module performs no env reads, raises no error, and
opens no connections (Requirements 3.1–3.4).

**Impact:** Behavior for a normal `python -m audit` run is unchanged (the entry point calls
`load_config()` first). The only observable difference is that import no longer fails
without `.env`, which is the intended testability fix.

### BC-2: Hard timeout in `CommandExecutor` read loop (busy-wait fix)

**Current:** `CommandExecutor.run()` spins in a `while True` loop calling `recv_ready()` /
`recv_stderr_ready()` / `exit_status_ready()` with no sleep and no wall-clock deadline. When
a command produces no output and never sets exit status, the loop busy-waits, pinning a CPU
core, and `channel.settimeout()` does not bound this branch because the loop never blocks on
a `recv`.

**Change:** The loop waits for channel readiness without continuous polling (a short blocking
wait / `select` on the channel rather than a tight spin) and enforces a wall-clock deadline
of `start + effective_timeout`. On deadline expiry it closes the channel and returns a result
indicating the timeout with a non-zero exit code (Requirements 5.1, 5.2).

**Impact:** Equivalent inputs that complete normally produce identical `(stdout, stderr,
exit_code)`. Commands that previously hung or burned CPU now return a timeout result. This is
a deliberate reliability fix.

### BC-3: Unified checker interface replaces `hasattr` branching

**Current:** The orchestrator calls `section = checker.check()` if `hasattr(checker, "check")`
else `checker.run()`. Checkers are inconsistent: most expose `check()`, `TransactionRunner`
exposes `run()`.

**Change:** Every checker exposes `run()`. The orchestrator calls `checker.run()` with no
type inspection (Requirements 4.1, 4.2).

**Impact:** The same method body runs for each checker; the produced `ReportSection`s are
unchanged. Only the method name and the dispatch mechanism change.

### BC-4: Guaranteed SSH cleanup for the GitLab reporter path

**Current:** `GitLabReporter._post_via_ssh` opens its own Paramiko connection and closes it
in a `finally`, which is correct. However, its curl read loop has the same busy-wait pattern
as BC-2 (loops with `time.sleep(0.1)` but no deadline beyond `ch2.settimeout(60)` on one
channel).

**Change:** The curl read loop reuses the same bounded read helper as BC-2 so it cannot spin
unbounded. Connection close remains in `finally`.

**Impact:** Successful posts behave identically; a stuck curl now returns rather than
looping.

### BC-5: Orchestrator SSH cleanup covers all exit paths

**Current:** `AuditOrchestrator.run()` already closes SSH clients in a `finally` block, which
is correct. This is preserved and made explicit in the design; no behavior change, listed
here for completeness of Requirement 9 coverage.

**Change:** None functionally; the cleanup is retained verbatim and covered by an
orchestrator test using a fake `SSHClient`.

### BC-6: Single definition site for shared regex and helpers

**Current:** Regex patterns are defined once at module scope (already single-site within the
one file). Report helpers `_get_section_checks` / `_find_check` are module-level functions.

**Change:** Patterns move to `patterns.py` and helpers to `reporting/helpers.py`, each
defined exactly once and imported where needed (Requirements 12.4, 7.2). No pattern or helper
is duplicated.

**Impact:** None observable; this is a code-organization change.

> Note: Items BC-5 and BC-6 are organizational/no-behavior-change entries included so the
> mapping from requirements to code is complete. BC-1 through BC-4 are the substantive
> changes.

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid
executions of a system — essentially, a formal statement about what the system should do.
Properties serve as the bridge between human-readable specifications and machine-verifiable
correctness guarantees.*

The refactor preserves pure, input-driven logic (config parsing, regex output parsing,
correlation, serialization, rendering, command-output assembly). These are well suited to
property-based testing. Infrastructure equivalence (live SSH/GitLab end-to-end runs),
structural constraints (module layout, line counts), and documentation requirements are
covered by smoke/import tests and example tests in the Testing Strategy, not by properties.

### Property 1: Node config parse / re-serialize round-trip

*For any* valid node-configuration dictionary (covering management, bond, and subif
underlay interfaces and an optional overlay), parsing it with `NodeConfigLoader` and then
re-serializing the resulting `NodeConfig` produces configuration data equivalent to the
input for the modeled fields.

**Validates: Requirements 11.3, 11.2, 1.5**

### Property 2: Management type-spelling normalization

*For any* underlay interface declared with type `managment` or `management`, the parsed
`InterfaceConfig.type` equals `management`.

**Validates: Requirements 10.4**

### Property 3: Malformed interface entries are skipped

*For any* underlay `interfaces` mapping containing a mix of valid and malformed entries,
the parsed interface list contains exactly the valid entries and the parse does not abort.

**Validates: Requirements 10.3**

### Property 4: Unusable config source yields the default NodeConfig

*For any* config source that is unusable — either the `cat` command returns a non-zero exit
code or empty output, or the content is not valid JSON — `NodeConfigLoader.load()` returns
the default `NodeConfig`.

**Validates: Requirements 10.1, 10.2**

### Property 5: JSON result schema round-trip

*For any* list of `HostReport`s, `DifferentialReporter` serialization produces the
documented schema, and flattening the serialized data recovers the same
host→section→check→status mapping that the reports contain.

**Validates: Requirements 2.3**

### Property 6: Correlation produces no findings when all checks pass

*For any* set of host reports in which every `CheckResult` has status `PASS`,
`CorrelationEngine.analyze()` returns an empty finding list.

**Validates: Requirements 11.4**

### Property 7: Correlation rule isolation

*For any* single correlation rule that raises during evaluation, `analyze()` still evaluates
the remaining rules and returns the findings they produce.

**Validates: Requirements 8.5**

### Property 8: Regex output parsing format-then-parse

*For any* integer VLAN tag, integer packet-loss percentage, and float RTT value embedded in
the corresponding command-output template, the associated compiled pattern extracts the
original value.

**Validates: Requirements 11.5**

### Property 9: Uniform checker interface

*For any* checker class in the package, it exposes a callable `run()` that returns a
`ReportSection` when executed against a `CommandExecutor` test double.

**Validates: Requirements 4.1, 4.3**

### Property 10: Checker error isolation

*For any* sequence of checkers in which an arbitrary checker raises during `run()`, the
orchestrator records a critical `CheckResult` describing the exception and still runs every
other checker.

**Validates: Requirements 4.4**

### Property 11: Report builder fallback

*For any* host report, if the primary report builder raises while rendering, the orchestrator
falls back to the simpler `ReportBuilder` and still produces report output.

**Validates: Requirements 7.4**

### Property 12: SSH cleanup across all exit modes

*For any* set of SSH clients opened during a run, after the run finishes — whether it
completes normally, raises an error, or is interrupted — every opened client is disconnected.

**Validates: Requirements 9.1, 9.2, 9.3**

### Property 13: Inactive transport returns an error result

*For any* command string, when the SSH transport is not active, `CommandExecutor.run()`
returns a result with a non-zero exit code and a non-empty explanatory message.

**Validates: Requirements 5.3**

### Property 14: Command output assembly

*For any* sequence of stdout and stderr byte chunks and any integer exit code produced by the
channel, `CommandExecutor.run()` returns the full decoded concatenation of stdout, the full
decoded concatenation of stderr, and the exit code unchanged.

**Validates: Requirements 5.4**

### Property 15: Elevated commands keep the password off the command line

*For any* command and password, when a command runs with elevated privileges the executor
issues it via `sudo -S -p ''` and sends the password over the channel, and the password value
never appears in the executed command string.

**Validates: Requirements 5.5**

### Property 16: Credentials absent from rendered reports

*For any* host report and any credential value, the markdown rendered by any report builder
does not contain the credential value.

**Validates: Requirements 6.3**

### Property 17: Raw output truncation bound

*For any* raw command-output string, the raw-output block produced by the shared truncation
helper does not exceed the existing length limit, and inputs already within the limit are
returned unchanged.

**Validates: Requirements 6.4**

### Property 18: Missing environment variable is named on load

*For any* single required environment variable, when that variable is absent (and the others
are present) `load_config()` raises an error whose message contains the missing variable's
name.

**Validates: Requirements 3.5**

## Error Handling

The refactor preserves the script's defensive, degrade-gracefully posture and consolidates
it behind clear boundaries.

| Failure | Handling | Requirement |
|---------|----------|-------------|
| Missing required env var at `load_config()` | Raise `EnvironmentError` naming the variable. | 3.5 |
| SSH connect failure | Retry up to 3 attempts with escalating timeout, then set `HostReport.connection_error`. | 9.4 |
| SSH transport not active during command | Return `("", "SSH transport not active", 1)`. | 5.3 |
| Command exceeds timeout | Close channel at wall-clock deadline; return a timeout result with non-zero exit code. | 5.2 |
| Checker raises during `run()` | Orchestrator appends a critical `CheckResult` with the exception and traceback; continues. | 4.4 |
| Node config unreadable / invalid JSON / parse error | Return default `NodeConfig`; log at debug. | 10.1, 10.2 |
| Single interface entry fails to parse | Skip it; continue with remaining interfaces. | 10.3 |
| Correlation rule raises | Log a warning; continue with remaining rules. | 8.5 |
| Primary report builder raises | Fall back to `ReportBuilder`. | 7.4 |
| GitLab post fails or `issue_iid == 0` | Fall back to writing the report to a local file. | (preserved) |
| Any error / `KeyboardInterrupt` during run | Close all opened SSH clients in `finally`. | 9.1–9.3 |

Credentials are kept out of logs and reports: the executor never embeds the password in a
command line (Property 15), and rendered reports never contain credential values
(Property 16). Raw command output included in reports is truncated to the existing limit
(Property 17).

## Testing Strategy

The suite runs entirely offline — no live SSH or GitLab access (Requirement 11.1). It uses
three complementary layers, reflecting the design decision to test broadly beyond pure logic
within practical limits.

### Test Doubles

- **`FakeCommandExecutor`** — implements the `CommandExecutor` surface (`run`, `run_sudo`)
  and returns canned `(stdout, stderr, exit_code)` tuples keyed by command (or by match
  rule). It records every issued command so checker tests can assert both the produced
  `ReportSection` and the commands sent (Requirement 11.6, 2.1). This is the primary vehicle
  for the "broader" checker coverage.
- **`FakeChannel` / `FakeTransport`** — drive `CommandExecutor` directly to exercise the
  read loop: chunked output (Property 14), never-ready timeout (Requirement 5.2), and
  inactive transport (Property 13).
- **`FakeSSHClient`** — records `connect`/`disconnect` calls so orchestrator tests verify
  retry counts (Requirement 9.4) and cleanup across exit modes (Property 12) without real
  connections.

### Property-Based Tests

- Use the **Hypothesis** library for Python; do not hand-roll generators where Hypothesis
  strategies suffice. Do not implement a property-testing framework from scratch.
- Each property test runs a **minimum of 100 iterations** (`@settings(max_examples=100)` or
  higher).
- Each property test is tagged with a comment referencing its design property in the format:
  **`# Feature: monitor-refactor, Property {number}: {property_text}`**
- Each correctness property (Properties 1–18) is implemented by a **single** property-based
  test.
- Generators of note: a node-config strategy that builds valid `underlay`/`overlay`
  dictionaries spanning management/bond/subif interface types (Properties 1–4); a
  `HostReport` strategy for serialization and rendering properties (Properties 5, 6, 16); a
  byte-chunk strategy for command-output assembly (Property 14); and value+template
  strategies for regex extraction (Property 8).

### Example-Based Unit Tests

- **Checker command sets**: each checker run against `FakeCommandExecutor` asserting the
  captured commands match the expected set for representative edge/inner configs
  (Requirement 2.1).
- **Per-role checker selection**: assert the exact checker type sequence for edge and inner,
  and that `UnderlayChecker` appears iff the node config has underlay interfaces
  (Requirement 2.5).
- **Builder equivalence / golden output**: compare builder markdown against captured
  reference output for representative reports (Requirement 2.2).
- **Orchestration wiring**: with fakes, assert collection → correlation → reporting are all
  invoked and the builder selection is explicit (Requirements 8.3, 7.3, 4.2).
- **Connection retry**: a `FakeSSHClient` that always fails connect → exactly 3 attempts then
  `connection_error` set (Requirement 9.4).
- **Logging configuration**: invoking the logging setup yields the existing level/format
  (Requirement 12.3).
- **Credential exclusion from logs**: capture logs for a representative run with fakes and
  assert the password value is absent (Requirement 6.2).

### Smoke / Import Tests

- Import every module with required env vars **cleared** and network calls patched to raise;
  assert success and that no env read or network call occurs (Requirements 3.1–3.3, 12.5).
- Assert the public API imports: `models` dataclasses, `load_config`, `AuditOrchestrator`,
  `main` (Requirements 1.4, 1.5).
- Assert each checker module file is ≤ 1000 lines (Requirement 1.3).
- Assert each module has a non-empty docstring (Requirement 12.2).
- Assert shared regex patterns are defined only in `patterns.py` and node-config JSON parsing
  occurs only in `node_config.py` (Requirements 12.4, 8.4).
- Assert `requirements.txt` lists `paramiko`, `requests`, `python-dotenv` (Requirement 12.1).

### Out of Scope (Infrastructure)

End-to-end equivalence of a full `python -m audit` run against live nodes and GitLab
(Requirement 1.2) and live GitLab posting cannot be automated without infrastructure. These
are validated by a representative manual run; the offline suite covers the logic, wiring, and
error-handling paths that the refactor touches.
