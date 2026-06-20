# Implementation Plan: monitor-refactor

## Overview

This plan refactors the monolithic `monitor.py` (~6950 lines) into a cohesive `audit`
package, built bottom-up: foundation (constants, patterns, models) → io (config, ssh,
node_config) → logic (checkers, correlation) → output (reporting) → orchestrator, then a
broad offline test suite and final verification.

Each task moves real code out of `monitor.py` into the new modules, implements the
documented behavior changes (BC-1 through BC-6), and preserves observable behavior (SSH
commands per checker, report content, JSON result schema, per-role checker selection). The
test suite uses Hypothesis for the 18 correctness properties, a `FakeCommandExecutor` test
double for checker/example tests, and smoke/import tests for structural requirements.

Property-based test sub-tasks are placed next to the implementation they validate so
errors are caught early. Test sub-tasks are marked optional with `*`. Each property test
must run a minimum of 100 iterations and carry the tag comment
`# Feature: monitor-refactor, Property {number}: {property_text}`.

## Tasks

- [x] 1. Create the `audit` package foundation layer
  - [x] 1.1 Create package skeleton and foundation modules
    - Create `audit/` directory with `__init__.py` (initially empty placeholder exports) and `__main__.py` so `python -m audit` resolves
    - Create `audit/constants.py` with `STATUS_PASS/FAIL/WARN/SKIP`, `SEVERITY_BADGE`, `ASSESSMENT_BADGE` moved from `monitor.py`
    - Create `audit/patterns.py` with every shared compiled regex (the ~25 `_RE_*` patterns) defined exactly once
    - Add a module-level docstring to every new module describing its responsibility
    - _Requirements: 1.1, 12.2, 12.4_

  - [x] 1.2 Create `audit/models.py` with all dataclasses
    - Move all core dataclasses (`CheckResult`, `ReportSection`, `HostReport`, `HostConfig`, `Config`) and node-config dataclasses (`ManagementInterfaceOptions`, `BondInterfaceOptions`, `SubifInterfaceOptions`, `InterfaceConfig`, `OverlayInterface`, `KvmGuest`, `PublishRule`, `UnderlayConfig`, `OverlayConfig`, `NodeConfig`) and `Finding` into `models.py` unchanged in shape
    - Keep the modules pure data with no behavior and no imports that cause side effects
    - _Requirements: 1.5, 8.4_

- [x] 2. Create the IO layer: config, ssh, node_config
  - [x] 2.1 Create `audit/config.py` with explicit `load_config()`
    - Implement `load_config() -> Config` that calls `load_dotenv()`, reads the six required env vars plus optional ones, and builds the two `HostConfig` entries and GitLab/SSH settings — invoked only by callers, never at import (BC-1)
    - Move `_require_env(key, default="")` here, preserving its semantics (raise `EnvironmentError` naming `key` when empty and no default)
    - Ensure no env reads, no `CONFIG` singleton, and no `load_dotenv()` happen at module import time
    - _Requirements: 3.1, 3.2, 3.4, 3.5, 6.1_

  - [x]* 2.2 Write property test for missing env var naming
    - **Property 18: For any single required environment variable, when that variable is absent (and the others are present) `load_config()` raises an error whose message contains the missing variable's name.**
    - **Validates: Requirements 3.5**

  - [x] 2.3 Create `audit/ssh.py` with `SSHClient` and `CommandExecutor`
    - Move `SSHClient` unchanged (connect/disconnect/get_transport/context-manager, `AutoAddPolicy`, `allow_agent=False`, `look_for_keys=False`)
    - Move `CommandExecutor` and rework the read loop to wait for channel readiness without busy-polling and enforce a wall-clock deadline `start + effective_timeout`; on deadline close the channel and return a timeout result with non-zero exit code (BC-2)
    - Preserve inactive-transport handling (`("", "SSH transport not active", 1)`) and the `sudo -S -p ''` + password-on-stdin path
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5, 6.1_

  - [x]* 2.4 Write property tests for command execution
    - **Property 13: For any command string, when the SSH transport is not active, `CommandExecutor.run()` returns a result with a non-zero exit code and a non-empty explanatory message.**
    - **Property 14: For any sequence of stdout/stderr byte chunks and any integer exit code, `CommandExecutor.run()` returns the full decoded concatenation of stdout, the full decoded concatenation of stderr, and the exit code unchanged.**
    - **Property 15: For any command and password, when a command runs with elevated privileges the executor issues it via `sudo -S -p ''` and sends the password over the channel, and the password value never appears in the executed command string.**
    - Use `FakeChannel`/`FakeTransport` doubles to drive the read loop, including the never-ready timeout case (Requirement 5.2)
    - **Validates: Requirements 5.3, 5.4, 5.5, 5.2**

  - [x] 2.5 Create `audit/node_config.py` with `NodeConfigLoader`
    - Move `NodeConfigLoader` (and its `_parse*` methods) unchanged in behavior — the sole JSON-config parser
    - Preserve fallback to default `NodeConfig` on read failure / invalid JSON / parse error (debug log), `managment`→`management` normalization, and per-interface skip-on-failure
    - _Requirements: 8.4, 10.1, 10.2, 10.3, 10.4_

  - [x]* 2.6 Write property tests for node config parsing
    - **Property 1: For any valid node-configuration dictionary (management/bond/subif interfaces and optional overlay), parsing with `NodeConfigLoader` then re-serializing produces equivalent configuration data for the modeled fields.**
    - **Property 2: For any underlay interface declared with type `managment` or `management`, the parsed `InterfaceConfig.type` equals `management`.**
    - **Property 3: For any underlay `interfaces` mapping mixing valid and malformed entries, the parsed interface list contains exactly the valid entries and the parse does not abort.**
    - **Property 4: For any unusable config source (non-zero/empty `cat` or invalid JSON), `NodeConfigLoader.load()` returns the default `NodeConfig`.**
    - Build a Hypothesis node-config strategy spanning management/bond/subif interfaces and optional overlay; use `FakeCommandExecutor` to supply `cat` output
    - **Validates: Requirements 11.3, 11.2, 1.5, 10.4, 10.3, 10.1, 10.2**

- [x] 3. Checkpoint - Ensure foundation and IO tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [x] 4. Create the checkers sub-package with the unified interface
  - [x] 4.1 Create `audit/checkers/base.py` with the `Checker` protocol
    - Define the `@runtime_checkable` `Checker` protocol with a single `run(self) -> ReportSection` method (BC-3)
    - Add any shared checker report helpers needed by the checker modules
    - _Requirements: 4.1, 4.3_

  - [x] 4.2 Create `audit/checkers/infrastructure.py`
    - Move `UnderlayChecker`, `TransactionRunner`, `ServiceChecker`, `OVSConfigChecker`, `OVSChecker`, `BondChecker`, renaming each public method to `run()` (TransactionRunner already uses `run()`)
    - Update internal regex usage to import from `patterns.py`; keep the same SSH commands and `ReportSection` output
    - Verify the module stays under 1000 lines
    - _Requirements: 1.3, 2.1, 4.1, 4.3, 12.4_

  - [x] 4.3 Create `audit/checkers/network.py`
    - Move `NFTablesChecker`, `RoutingChecker`, `ConnectivityChecker`, `DNSChecker`, renaming each public method to `run()`
    - Import regex from `patterns.py`; preserve commands and output
    - Verify the module stays under 1000 lines
    - _Requirements: 1.3, 2.1, 4.1, 4.3, 12.4_

  - [x] 4.4 Create `audit/checkers/intent.py`
    - Move `KvmConnectivityChecker`, `SmartNetworkChecker` (rename public method to `run()`), and `IntegrationScenarioRunner` (keep its distinct `run_all()` — documented as a scenario runner, not a `Checker`); move `ScenarioResult` to `models.py` or keep local as appropriate
    - Import regex from `patterns.py`; preserve commands and output
    - Verify the module stays under 1000 lines
    - _Requirements: 1.3, 2.1, 4.1, 4.3, 12.4_

  - [x] 4.5 Create `audit/checkers/__init__.py`
    - Re-export the `Checker` protocol and all checker classes for a documented import path
    - _Requirements: 1.4, 4.1_

  - [x]* 4.6 Write property test and example tests for the checker interface
    - **Property 9: For any checker class in the package, it exposes a callable `run()` that returns a `ReportSection` when executed against a `CommandExecutor` test double.**
    - Build the `FakeCommandExecutor` test double (`run`, `run_sudo`, command recording, canned `(stdout, stderr, exit_code)` keyed by command/match)
    - Add example tests asserting each checker's captured command set matches the expected set for representative edge/inner configs
    - **Validates: Requirements 4.1, 4.3, 2.1, 11.6**

- [x] 5. Create `audit/correlation.py` with `CorrelationEngine`
  - [x] 5.1 Move `CorrelationEngine` and its rule methods
    - Move `CorrelationEngine(reports, node_configs)` with `analyze()` and the six rule methods unchanged; ensure it executes no SSH and reads only in-memory reports/configs
    - Preserve per-rule `try/except` isolation so one failing rule does not abort the others
    - _Requirements: 8.1, 8.5_

  - [x]* 5.2 Write property tests for correlation
    - **Property 6: For any set of host reports in which every `CheckResult` has status `PASS`, `CorrelationEngine.analyze()` returns an empty finding list.**
    - **Property 7: For any single correlation rule that raises during evaluation, `analyze()` still evaluates the remaining rules and returns the findings they produce.**
    - **Property 8: For any integer VLAN tag, integer packet-loss percentage, and float RTT embedded in the corresponding command-output template, the associated compiled pattern extracts the original value.**
    - **Validates: Requirements 11.4, 8.5, 11.5**

- [x] 6. Checkpoint - Ensure checker and correlation tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [x] 7. Create the reporting sub-package
  - [x] 7.1 Create `audit/reporting/helpers.py` with shared rendering logic
    - Move `_get_section_checks`, `_find_check`, badge lookups, and the raw-output truncation helper here, defined exactly once (BC-6)
    - _Requirements: 6.4, 7.2, 12.4_

  - [x]* 7.2 Write property test for output truncation
    - **Property 17: For any raw command-output string, the raw-output block produced by the shared truncation helper does not exceed the existing length limit, and inputs already within the limit are returned unchanged.**
    - **Validates: Requirements 6.4**

  - [x] 7.3 Create `audit/reporting/builders.py`, `llm.py`, and `differential.py`
    - Move `ReportBuilder`, `CompactReportBuilder`, `ProfessionalReportBuilder` into `builders.py`; `LLMClient` into `llm.py`; `DifferentialReporter` into `differential.py`
    - Update builders to import shared helpers from `helpers.py` instead of duplicating logic
    - Preserve the JSON result schema written by `DifferentialReporter` and the "Changes Since Last Run" diffing
    - _Requirements: 2.2, 2.3, 6.3, 6.4, 7.1, 7.2_

  - [x]* 7.4 Write property tests for reporting
    - **Property 5: For any list of `HostReport`s, `DifferentialReporter` serialization produces the documented schema, and flattening the serialized data recovers the same host→section→check→status mapping.**
    - **Property 16: For any host report and any credential value, the markdown rendered by any report builder does not contain the credential value.**
    - Build a Hypothesis `HostReport` strategy for both properties
    - **Validates: Requirements 2.3, 6.3**

  - [x] 7.5 Create `audit/reporting/gitlab.py` and `audit/reporting/__init__.py`
    - Move `GitLabReporter` with `post_comment(report_markdown, host_name)`; preserve SSH-to-Edge posting via temp files with the token passed via file (never on the command line) and temp files removed afterward; preserve local-file fallback on failure / `issue_iid == 0`
    - Fix the curl read loop to reuse the bounded read helper so it cannot spin unbounded (BC-4)
    - Re-export builders, reporters, and helpers from the sub-package `__init__.py`
    - _Requirements: 6.2, 6.3, 7.1, 7.2_

- [x] 8. Checkpoint - Ensure reporting tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [x] 9. Create the orchestrator and wire the package together
  - [x] 9.1 Create `audit/orchestrator.py` with `AuditOrchestrator` and `main()`
    - Move `AuditOrchestrator` with `run()`, `_audit_host_with_executor()`, and `_get_checkers()`; preserve per-role checker selection exactly (Edge/Inner same sets and order, `UnderlayChecker` inserted at index 2 when underlay interfaces exist)
    - Invoke each checker via `checker.run()` with no `hasattr` inspection; on exception append a critical `CheckResult` describing the exception and continue (BC-3, Req 4.4)
    - Preserve connection retry (max 3 attempts, escalating timeout) and close all opened `SSHClient`s in a `finally` block (BC-5)
    - Select report builders explicitly and fall back to `ReportBuilder` if the chosen builder raises while rendering
    - Move `main()` so it calls `load_config()` and configures logging inside `main()` (or a `configure_logging()` helper) rather than at import; preserve the interactive GitLab-issue prompt and logging banner
    - _Requirements: 2.5, 4.2, 4.4, 7.3, 7.4, 8.3, 9.1, 9.2, 9.3, 9.4, 12.3_

  - [x] 9.2 Finalize `audit/__init__.py` and `audit/__main__.py`
    - Export the public API: `models` dataclasses, `load_config`, `AuditOrchestrator`, and `main` through a documented import path
    - Wire `__main__.py` to call `main()` so `python -m audit` runs the audit equivalently to `python monitor.py`
    - _Requirements: 1.2, 1.4, 1.5_

  - [x]* 9.3 Write property tests and example tests for the orchestrator
    - **Property 10: For any sequence of checkers in which an arbitrary checker raises during `run()`, the orchestrator records a critical `CheckResult` describing the exception and still runs every other checker.**
    - **Property 11: For any host report, if the primary report builder raises while rendering, the orchestrator falls back to the simpler `ReportBuilder` and still produces report output.**
    - **Property 12: For any set of SSH clients opened during a run, after the run finishes (normal, error, or interrupted) every opened client is disconnected.**
    - Build `FakeSSHClient` recording connect/disconnect; add example tests for per-role checker selection (exact checker type sequence; `UnderlayChecker` present iff underlay interfaces) and connection retry (always-fail → exactly 3 attempts then `connection_error` set)
    - **Validates: Requirements 4.4, 7.4, 9.1, 9.2, 9.3, 9.4, 2.5**

- [x] 10. Checkpoint - Ensure orchestrator tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [x] 11. Add smoke/import and structural tests, and finalize dependencies
  - [x]* 11.1 Write smoke/import and structural tests
    - Import every module with required env vars cleared and network calls patched to raise; assert success and that no env read or network call occurs
    - Assert the public API imports (`models` dataclasses, `load_config`, `AuditOrchestrator`, `main`)
    - Assert each checker module file is ≤ 1000 lines and each module has a non-empty docstring
    - Assert shared regex patterns are defined only in `patterns.py` and node-config JSON parsing occurs only in `node_config.py`
    - Add a logging-configuration test (level/format) and a credential-exclusion-from-logs test using fakes
    - _Requirements: 1.3, 1.4, 1.5, 3.1, 3.2, 3.3, 6.2, 12.2, 12.3, 12.4, 12.5, 8.4_

  - [x] 11.2 Declare runtime dependencies and remove the legacy module
    - Ensure `requirements.txt` lists `paramiko`, `requests`, `python-dotenv`
    - Remove `monitor.py` once all code is migrated and tests reference the `audit` package
    - _Requirements: 12.1_

- [x] 12. Final checkpoint - Run the full offline test suite
  - Verify `python -c "import audit"` and `python -m audit --help`-style import resolves without side effects
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- Tasks marked with `*` are optional test sub-tasks and can be skipped for a faster path; core implementation tasks are never optional.
- Each property test (Properties 1–18) is implemented by a single Hypothesis test, runs a minimum of 100 iterations, and carries the tag comment `# Feature: monitor-refactor, Property {number}: {property_text}`.
- The package is built bottom-up (foundation → io → logic → output → orchestrator) so each task builds on the previous and ends with wiring everything together; no orphaned code is left behind.
- Behavior changes BC-1 through BC-6 from the design are implemented in tasks 2.1 (BC-1), 2.3 (BC-2), 4.x/9.1 (BC-3), 7.5 (BC-4), 9.1 (BC-5), and 1.1/7.1 (BC-6).
- Observable behavior (SSH commands per checker, report content, JSON result schema, per-role checker selection) is preserved and protected by example/property tests.
- End-to-end equivalence against live nodes and GitLab is out of scope for automated tests and is validated by a representative manual run.
