"""Audit orchestration and entry point for the Tartanak SDN Audit package.

This module wires the whole audit together. :class:`AuditOrchestrator`
coordinates the run: it audits each configured host in order (Edge first, then
Inner), runs the per-role checkers via the unified ``run()`` interface, builds
and posts per-host reports, runs the cross-host :class:`CorrelationEngine` and
:class:`IntegrationScenarioRunner`, and finally emits a differential report.
SSH connections opened during a run are always closed in a ``finally`` block
(BC-5).

The :func:`main` entry point builds the :class:`~audit.models.Config` via
:func:`~audit.config.load_config`, configures logging via
:func:`configure_logging`, drives the interactive GitLab-issue prompt, and runs
the orchestrator. Logging is configured inside :func:`main` (or
:func:`configure_logging`), never at import time (BC-1, Requirement 12.3).

Importing this module performs no side effects: it reads no environment, opens
no connections, makes no network requests, and does not configure logging.
``logging.getLogger`` is called at module level (no side effect).
"""

from __future__ import annotations

import logging
import time
import traceback
from datetime import datetime
from typing import Dict, List, Optional

from audit.checkers import (
    BondChecker,
    ConnectivityChecker,
    DNSChecker,
    IntegrationScenarioRunner,
    KvmConnectivityChecker,
    NFTablesChecker,
    OVSChecker,
    OVSConfigChecker,
    RoutingChecker,
    ServiceChecker,
    SmartNetworkChecker,
    TransactionRunner,
    UnderlayChecker,
)
from audit.config import load_config
from audit.constants import STATUS_FAIL
from audit.correlation import CorrelationEngine
from audit.models import (
    CheckResult,
    Config,
    Finding,
    HostConfig,
    HostReport,
    NodeConfig,
    ReportSection,
)
from audit.node_config import NodeConfigLoader
from audit.reporting import (
    CompactReportBuilder,
    DifferentialReporter,
    GitLabReporter,
    LLMClient,
    ReportBuilder,
)
from audit.ssh import CommandExecutor, SSHClient

log = logging.getLogger("tartanak.audit")


class AuditOrchestrator:
    """هماهنگ‌کننده اصلی - ترتیب اجرا را مدیریت می‌کند"""

    def __init__(self, config: Config):
        self._config = config
        self._reporter = GitLabReporter(config)
        # CompactReportBuilder برای گزارش‌های per-host (یک کامنت خلاصه)
        self._compact_builder = CompactReportBuilder(use_llm=True)
        # ReportBuilder قدیمی فقط برای DifferentialReporter (backward compat)
        self._report_builder = ReportBuilder(use_llm=False)
        self._diff_reporter = DifferentialReporter(results_dir=".")

    def run(self) -> None:
        """
        ترتیب اجرا: Edge Node اول، سپس Inner Node.
        برای هر هاست: اتصال SSH، اجرای checker‌ها، ساخت گزارش، ارسال به GitLab.
        بعد از همه هاست‌ها: CorrelationEngine، IntegrationScenarioRunner، DifferentialReporter.
        SSH connections تا پایان Phase 2 (Integration Scenarios) باز می‌مانند.
        """
        # بارگذاری نتایج قبلی برای مقایسه تفاضلی
        previous_results = self._diff_reporter.load_previous()

        all_reports: List[HostReport] = []
        executors: dict = {}    # host_name → CommandExecutor
        node_configs: dict = {} # host_name → NodeConfig
        ssh_clients: dict = {}  # host_name → SSHClient (تا پایان سناریوها باز می‌ماند)

        try:
            # ── Phase 1: per-host audit ──────────────────────
            for host_config in self._config.hosts:
                log.info("─" * 50)
                log.info("Auditing: %s (%s)", host_config.name, host_config.ip)
                log.info("─" * 50)

                try:
                    report, executor, node_cfg, ssh = self._audit_host_with_executor(host_config)
                    all_reports.append(report)
                    if executor is not None:
                        executors[host_config.name] = executor
                        node_configs[host_config.name] = node_cfg
                        ssh_clients[host_config.name] = ssh
                except KeyboardInterrupt:
                    log.warning("Interrupted. Skipping remaining hosts.")
                    break
                except Exception as exc:
                    log.error("Unexpected error for %s: %s", host_config.name, exc)
                    continue

            # ── Phase 1.5: Correlation Engine ────────────────
            log.info("─" * 50)
            log.info("Running Correlation Engine...")
            log.info("─" * 50)
            host_findings: Dict[str, List[Finding]] = {}
            try:
                valid_reports = [r for r in all_reports if not r.connection_error]
                engine = CorrelationEngine(valid_reports, node_configs)
                all_findings = engine.analyze()
                for finding in all_findings:
                    for h in finding.affected_hosts:
                        host_findings.setdefault(h, []).append(finding)
                log.info("Correlation complete: %d finding(s) identified.", len(all_findings))
            except Exception as exc:
                log.error("Correlation engine error: %s", exc)

            # ── Phase 1.6: Integration Scenarios (قبل از ساخت گزارش) ──
            # سناریوها باید قبل از ساخت گزارش‌های per-host اجرا شوند تا نتایج
            # آن‌ها در همان دو کامنت Edge/Inner ادغام شود.
            edge_host = next((h for h in self._config.hosts if h.role == "edge"), None)
            inner_host = next((h for h in self._config.hosts if h.role == "inner"), None)

            scenario_section: Optional[ReportSection] = None
            if (edge_host and inner_host
                    and edge_host.name in executors
                    and inner_host.name in executors):
                log.info("─" * 50)
                log.info("Running Integration Scenarios...")
                log.info("─" * 50)
                try:
                    scenario_runner = IntegrationScenarioRunner(
                        edge_executor=executors[edge_host.name],
                        inner_executor=executors[inner_host.name],
                        edge_config=node_configs.get(edge_host.name, NodeConfig(node_type="EDGE")),
                        inner_config=node_configs.get(inner_host.name, NodeConfig(node_type="INNER")),
                        edge_name=edge_host.name,
                        inner_name=inner_host.name,
                    )
                    scenario_section = scenario_runner.run_all()
                    # نتایج سناریوها را به section هر دو گزارش per-host اضافه
                    # می‌کنیم تا در همان دو کامنت Edge/Inner نمایش داده شوند.
                    for report in all_reports:
                        if report.connection_error:
                            continue
                        if report.host_name in (edge_host.name, inner_host.name):
                            report.sections.append(
                                ReportSection(
                                    title=scenario_section.title,
                                    checks=list(scenario_section.checks),
                                )
                            )
                except Exception as exc:
                    log.error("Integration scenarios failed: %s", exc)
            else:
                log.info("[Integration Scenarios] Skipped: need both edge and inner executors.")

            # ── Phase 1.7: Build compact reports ─────────────
            for report in all_reports:
                try:
                    findings = host_findings.get(report.host_name, [])
                    node_cfg = node_configs.get(report.host_name)
                    markdown = self._compact_builder.build(report, findings, node_cfg)
                    self._reporter.post_comment(markdown, report.host_name)
                    log.info("Report posted for: %s", report.host_name)
                except Exception as exc:
                    log.error("Report build error for %s: %s", report.host_name, exc)
                    try:
                        markdown = self._report_builder.build(report)
                        self._reporter.post_comment(markdown, report.host_name)
                    except Exception:
                        pass

        finally:
            # ── Phase 3: بستن SSH connections ────────────────
            # همیشه اجرا می‌شود، حتی در صورت خطا یا Ctrl+C
            for name, ssh in ssh_clients.items():
                try:
                    ssh.disconnect()
                    log.info(f"SSH disconnected from {name}")
                except Exception:
                    pass

        # ── Phase 4: Differential Report ─────────────────────
        # خارج از try/finally چون نیازی به SSH ندارد
        if all_reports:
            # diff همچنان محاسبه می‌شود تا در صورت نیاز در آینده استفاده شود و
            # تغییرات نسبت به اجرای قبلی شناسایی شوند؛ اما تنها دو گزارش per-host
            # (Edge و Inner) به GitLab پست می‌شوند، پس diff به‌عنوان کامنت جداگانه
            # ارسال نمی‌شود. نتایج کامل (شامل Integration Scenarios) در JSON ذخیره
            # می‌شوند.
            self._diff_reporter.generate_diff_section(all_reports, previous_results)
            self._diff_reporter.save_results(all_reports)
            self._diff_reporter.cleanup_old_files()

    def _audit_host_with_executor(
        self, host_config: HostConfig
    ):
        """
        اجرای تمام checker‌ها برای یک هاست.
        برگرداندن (HostReport, executor, node_config, ssh) برای استفاده در سناریوها.
        SSH را باز نگه می‌داریم تا بعد از سناریوها بسته شود.
        """
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        report = HostReport(
            host_name=host_config.name,
            host_ip=host_config.ip,
            timestamp=timestamp,
        )

        max_retries = 3
        last_error = None
        ssh = None

        for attempt in range(1, max_retries + 1):
            timeout = self._config.ssh_timeout * attempt
            ssh = SSHClient(host_config, timeout=timeout)
            try:
                ssh.connect()
                log.info(f"SSH connected to {host_config.ip} (attempt {attempt})")
                last_error = None
                break
            except KeyboardInterrupt:
                log.warning("Interrupted by user. Skipping %s.", host_config.name)
                report.connection_error = "Interrupted by user"
                return report, None, None, None
            except Exception as exc:
                last_error = str(exc)
                log.warning("SSH attempt %d/%d failed: %s", attempt, max_retries, last_error)
                if attempt < max_retries:
                    log.info("Retrying in 5 seconds... (Ctrl+C to skip this host)")
                    try:
                        time.sleep(5)
                    except KeyboardInterrupt:
                        log.warning("Skipping %s.", host_config.name)
                        report.connection_error = "Interrupted by user"
                        return report, None, None, None

        if last_error:
            log.error("SSH connection failed after %d attempts.", max_retries)
            report.connection_error = last_error
            return report, None, None, None

        executor = CommandExecutor(
            ssh_client=ssh,
            password=host_config.password,
            default_timeout=self._config.command_timeout,
        )

        # بارگذاری NodeConfig از هاست
        node_cfg: Optional[NodeConfig] = None
        if host_config.node_config_path:
            log.info(f"Loading node config from {host_config.node_config_path}...")
            loader = NodeConfigLoader(executor, host_config.node_config_path)
            node_cfg = loader.load()
        else:
            node_cfg = NodeConfig(node_type=host_config.role.upper())

        checkers = self._get_checkers(executor, host_config.role, node_cfg)

        for checker in checkers:
            checker_name = type(checker).__name__
            log.info(f"Running {checker_name}...")
            try:
                section = checker.run()
                report.sections.append(section)
            except Exception as exc:
                tb = traceback.format_exc()
                log.info(f"ERROR in {checker_name}: {exc}")
                report.sections.append(ReportSection(
                    title=checker_name,
                    checks=[CheckResult(
                        name=checker_name,
                        status=STATUS_FAIL,
                        details=f"Checker raised exception: {exc}",
                        is_critical=True,
                        raw_output=tb,
                    )],
                ))

        # SSH را باز نگه می‌داریم — در run() بسته می‌شود
        return report, executor, node_cfg, ssh

    def _get_checkers(self, executor: CommandExecutor, role: str, node_cfg: Optional[NodeConfig] = None) -> List:
        """برگرداندن لیست checker‌های مناسب بر اساس role و NodeConfig"""
        # استخراج peer_ip از config برای اینکه checker ها hardcode نداشته باشن
        edge_ip = next((h.ip for h in self._config.hosts if h.role == "edge"), "")
        inner_ip = next((h.ip for h in self._config.hosts if h.role == "inner"), "")
        # یک کلاینت LLM مشترک برای افزودن تشخیص هوشمند به تست‌های شبکه.
        llm = LLMClient()

        if role == "edge":
            peer_ip = inner_ip
            checkers = [
                TransactionRunner(executor),
                ServiceChecker(executor, "edge"),
                OVSConfigChecker(executor, "edge", node_cfg),
                OVSChecker(executor, "edge", node_cfg),
                NFTablesChecker(executor, "edge", node_config=node_cfg),
                RoutingChecker(executor, "edge", node_cfg),
                ConnectivityChecker(executor, "edge", peer_ip=peer_ip),
                DNSChecker(executor, node_cfg),
                KvmConnectivityChecker(executor, node_cfg),
                SmartNetworkChecker(executor, "edge", node_config=node_cfg, peer_ip=peer_ip, llm=llm),
            ]
            # UnderlayChecker فقط اگر NodeConfig داشتیم
            if node_cfg and node_cfg.underlay.interfaces:
                checkers.insert(2, UnderlayChecker(executor, node_cfg))
            return checkers
        else:  # inner
            peer_ip = edge_ip
            checkers = [
                TransactionRunner(executor),
                ServiceChecker(executor, "inner"),
                OVSConfigChecker(executor, "inner", node_cfg),
                OVSChecker(executor, "inner", node_cfg),
                BondChecker(executor, node_cfg),
                RoutingChecker(executor, "inner", node_cfg),
                ConnectivityChecker(executor, "inner", peer_ip=peer_ip),
                DNSChecker(executor, node_cfg),
                SmartNetworkChecker(executor, "inner", node_config=node_cfg, peer_ip=peer_ip, llm=llm),
            ]
            if node_cfg and node_cfg.underlay.interfaces:
                checkers.insert(2, UnderlayChecker(executor, node_cfg))
            return checkers


# ============================================================
# ENTRY POINT
# ============================================================

def configure_logging() -> None:
    """پیکربندی logging برای اجرای ابزار.

    این تابع توسط نقطه ورود (main) صدا زده می‌شود — نه هنگام import — تا
    import این ماژول هیچ side effect نداشته باشد (BC-1, Requirement 12.3).
    """
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def main() -> None:
    """نقطه ورود اصلی اسکریپت"""
    configure_logging()

    config = load_config()

    print("=" * 60)
    print(f"Tartanak SDN Audit - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)

    # دریافت شماره GitLab Issue از کاربر
    print(f"\nGitLab: {config.gitlab_url}")
    print(f"Project ID: {config.gitlab_project_id}")

    while True:
        try:
            issue_input = input("\nEnter GitLab Issue IID (or press Enter to skip GitLab reporting): ").strip()
            if issue_input == "":
                print("GitLab reporting skipped. Reports will be saved to local files.")
                config.gitlab_issue_iid = 0
                break
            issue_iid = int(issue_input)
            if issue_iid > 0:
                config.gitlab_issue_iid = issue_iid
                print(f"Reports will be posted to issue #{issue_iid}")
                break
            else:
                print("Please enter a positive number.")
        except ValueError:
            print("Invalid input. Please enter a number.")

    orchestrator = AuditOrchestrator(config)
    try:
        orchestrator.run()
    except KeyboardInterrupt:
        print("\n\nAudit interrupted by user.")

    print("\nAudit completed.")


if __name__ == "__main__":
    main()
