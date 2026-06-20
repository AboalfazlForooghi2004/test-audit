# Requirements Document

## Introduction

The `monitor.py` script (the Tartanak SDN Audit Script) is a single Python module of
approximately 6950 lines that performs an SDN network audit over SSH. It loads node
configuration, runs underlay/overlay/connectivity/firewall/routing/DNS checks against
Edge and Inner nodes, correlates findings, builds reports, and posts results to GitLab.

This feature refactors the monolithic module into a maintainable Python package while
preserving existing audit behavior. The refactor decomposes the file into cohesive
modules, removes import-time side effects so the code becomes testable, unifies the
checker interface, fixes identified bugs and code smells, and establishes a test suite
that protects current behavior.

The scope is structural and quality-focused. Observable audit behavior (the checks
performed, the SSH commands issued, the report content posted to GitLab, and the JSON
result files produced) is preserved unless a specific defect is being corrected, and any
behavior change is documented.

## Glossary

- **Audit_System**: The refactored Tartanak SDN audit application as a whole.
- **Package**: The Python package that replaces the single `monitor.py` module.
- **Module**: A single Python source file within the Package.
- **Checker**: A class that performs one category of audit checks and returns a `ReportSection`.
- **Checker_Interface**: The common method contract that every Checker exposes.
- **Config_Loader**: The component that reads environment-based application configuration.
- **Node_Config_Loader**: The component (`NodeConfigLoader`) that reads and parses a node's JSON config over SSH.
- **Command_Executor**: The component (`CommandExecutor`) that runs commands over an SSH channel.
- **SSH_Client**: The component (`SSHClient`) that manages a Paramiko SSH connection.
- **Correlation_Engine**: The component (`CorrelationEngine`) that derives `Finding` objects from reports.
- **Report_Builder**: Any component that renders a `HostReport` into report output.
- **GitLab_Reporter**: The component (`GitLabReporter`) that posts reports to GitLab.
- **Orchestrator**: The component (`AuditOrchestrator`) that coordinates audit execution.
- **Entry_Point**: The `main()` function and CLI invocation path.
- **Test_Suite**: The automated tests added by this feature.
- **Public_Behavior**: The externally observable outputs of the Audit_System: SSH commands issued, report content, GitLab comments posted, and JSON result files written.
- **Maintainer**: A developer who reads or modifies the Audit_System.

## Requirements

### Requirement 1: Package Decomposition

**User Story:** As a maintainer, I want the monolithic script split into a cohesive package, so that I can locate and modify code without navigating one large file.

#### Acceptance Criteria

1. THE Audit_System SHALL be organized as a Package composed of multiple Modules grouped by responsibility, including data models, SSH layer, node config loading, checkers, correlation, reporting, GitLab reporting, and orchestration.
2. THE Audit_System SHALL retain an Entry_Point that runs the audit equivalently to the current `python monitor.py` invocation.
3. WHERE a Module defines Checker classes, THE Audit_System SHALL group related Checkers so that no single Module exceeds 1000 lines.
4. THE Package SHALL expose the Orchestrator and Entry_Point through a documented import path.
5. WHEN the Package is imported, THE Audit_System SHALL expose the same data model types (`CheckResult`, `ReportSection`, `HostReport`, `Config`, `NodeConfig`, `Finding`, and related config dataclasses) that the current module defines.

### Requirement 2: Behavior Preservation

**User Story:** As an operator, I want the refactored audit to behave the same as before, so that existing audit results and GitLab reports remain valid.

#### Acceptance Criteria

1. THE Audit_System SHALL issue the same set of SSH commands per Checker as the current implementation for equivalent node configuration and role.
2. THE Audit_System SHALL produce report content equivalent to the current implementation for equivalent inputs.
3. THE Audit_System SHALL write JSON result files in the same schema as the current implementation.
4. WHERE a defect is corrected as part of this feature, THE Audit_System SHALL document the behavior change in the design document.
5. THE Audit_System SHALL preserve the existing per-role Checker selection so that Edge nodes and Inner nodes run the same Checkers as the current implementation.

### Requirement 3: Testability Through Removal of Import-Time Side Effects

**User Story:** As a maintainer, I want importing the code to have no external side effects, so that I can write unit tests without live infrastructure.

#### Acceptance Criteria

1. WHEN any Module of the Package is imported, THE Audit_System SHALL NOT read environment variables required for runtime connection.
2. WHEN any Module of the Package is imported, THE Audit_System SHALL NOT raise an error due to missing environment variables.
3. WHEN any Module of the Package is imported, THE Audit_System SHALL NOT open SSH connections or perform network requests.
4. THE Config_Loader SHALL construct application configuration only when explicitly invoked by the Entry_Point or a caller.
5. IF a required environment variable is absent when the Config_Loader is invoked, THEN THE Config_Loader SHALL raise an error that names the missing variable.

### Requirement 4: Unified Checker Interface

**User Story:** As a maintainer, I want every Checker to share one interface, so that the Orchestrator invokes them uniformly without type inspection.

#### Acceptance Criteria

1. THE Audit_System SHALL define a single Checker_Interface method name that every Checker implements.
2. WHEN the Orchestrator runs a Checker, THE Orchestrator SHALL invoke the Checker through the Checker_Interface without inspecting for alternate method names.
3. THE Audit_System SHALL ensure every Checker returns a `ReportSection` from the Checker_Interface method.
4. IF a Checker raises an exception during execution, THEN THE Orchestrator SHALL record a critical `CheckResult` describing the exception and continue with the remaining Checkers.

### Requirement 5: Robust Command Execution

**User Story:** As an operator, I want SSH command execution to be reliable and time-bounded, so that the audit does not hang or consume excessive CPU.

#### Acceptance Criteria

1. WHEN the Command_Executor reads command output, THE Command_Executor SHALL wait for channel readiness without continuous busy-polling.
2. IF a command does not complete within its effective timeout, THEN THE Command_Executor SHALL terminate the wait and return a result indicating the timeout.
3. WHEN the SSH transport is not active, THE Command_Executor SHALL return a result with a non-zero exit code and an explanatory message.
4. WHEN a command completes, THE Command_Executor SHALL return the full standard output, the full standard error, and the integer exit code.
5. WHERE a command is executed with elevated privileges, THE Command_Executor SHALL supply the password through standard input without exposing the password on the command line.

### Requirement 6: Credential and Secret Handling

**User Story:** As a security-conscious operator, I want credentials handled safely, so that secrets are not leaked into logs or reports.

#### Acceptance Criteria

1. THE Audit_System SHALL read connection credentials from environment configuration through the Config_Loader.
2. THE Audit_System SHALL exclude credential values from log output.
3. THE Audit_System SHALL exclude credential values from generated report content.
4. WHERE raw command output is included in a report, THE Report_Builder SHALL truncate the raw output to the existing length limit.

### Requirement 7: Consolidated Reporting Components

**User Story:** As a maintainer, I want the reporting components organized and de-duplicated, so that I understand which builder is used for each report type.

#### Acceptance Criteria

1. THE Audit_System SHALL document the responsibility of each Report_Builder retained after the refactor.
2. WHERE multiple Report_Builders share rendering logic, THE Audit_System SHALL place the shared logic in a common location instead of duplicating it.
3. THE Orchestrator SHALL select the Report_Builder for each report type explicitly.
4. IF a Report_Builder raises an exception while rendering a host report, THEN THE Orchestrator SHALL fall back to a simpler Report_Builder and continue.

### Requirement 8: Separation of Concerns

**User Story:** As a maintainer, I want each component to have a single responsibility, so that changes stay localized.

#### Acceptance Criteria

1. THE Correlation_Engine SHALL NOT execute SSH commands.
2. THE Report_Builder SHALL NOT invoke the Correlation_Engine internally.
3. THE Orchestrator SHALL wire the data-collection, correlation, and reporting stages together.
4. THE Node_Config_Loader SHALL be the only component that parses node JSON configuration.
5. IF the Correlation_Engine encounters an error while evaluating one finding rule, THEN THE Correlation_Engine SHALL continue evaluating the remaining rules.

### Requirement 9: Resource Management

**User Story:** As an operator, I want SSH connections always closed, so that the audit does not leak connections on failure or interruption.

#### Acceptance Criteria

1. WHEN the audit run completes, THE Orchestrator SHALL close every SSH_Client that was opened.
2. IF an error occurs during the audit run, THEN THE Orchestrator SHALL close every SSH_Client that was opened.
3. WHEN the audit run is interrupted by the operator, THE Orchestrator SHALL close every SSH_Client that was opened.
4. WHILE connecting to a host, THE Orchestrator SHALL retry up to the existing maximum attempt count before recording a connection error.

### Requirement 10: Node Config Parsing Resilience

**User Story:** As an operator, I want node config parsing to degrade gracefully, so that a malformed config does not abort the audit.

#### Acceptance Criteria

1. IF the node config file cannot be read over SSH, THEN THE Node_Config_Loader SHALL return a default NodeConfig and log the failure at debug level.
2. IF the node config content is not valid JSON, THEN THE Node_Config_Loader SHALL return a default NodeConfig and log the failure at debug level.
3. IF parsing a single interface entry fails, THEN THE Node_Config_Loader SHALL skip that interface and continue parsing the remaining interfaces.
4. THE Node_Config_Loader SHALL normalize the misspelled interface type `managment` to `management`.

### Requirement 11: Test Suite

**User Story:** As a maintainer, I want automated tests for the pure logic, so that the refactor is verified and future changes are protected.

#### Acceptance Criteria

1. THE Test_Suite SHALL run without requiring live SSH connections or GitLab access.
2. THE Test_Suite SHALL cover the Node_Config_Loader parsing of management, bond, and subif interfaces.
3. THE Test_Suite SHALL cover the round-trip property that parsing a serialized node config and re-serializing it produces equivalent configuration data for valid inputs.
4. THE Test_Suite SHALL cover the Correlation_Engine producing an empty finding list when all checks pass.
5. THE Test_Suite SHALL cover regex-based output parsing for VLAN tags, packet loss percentage, and RTT extraction.
6. WHEN the Test_Suite executes, THE Audit_System SHALL provide a Command_Executor test double so that Checkers run against canned command output.

### Requirement 12: Code Quality and Documentation

**User Story:** As a maintainer, I want consistent quality and documentation, so that the package is approachable.

#### Acceptance Criteria

1. THE Package SHALL declare its runtime dependencies in the existing requirements file.
2. THE Package SHALL include a module-level docstring in each Module describing the Module responsibility.
3. THE Audit_System SHALL preserve the existing logging configuration behavior when the Entry_Point runs.
4. WHERE module-level compiled regular expressions are shared across Modules, THE Audit_System SHALL define each pattern once in a single location.
5. THE Package SHALL pass a syntax and import check for every Module without executing runtime side effects.
