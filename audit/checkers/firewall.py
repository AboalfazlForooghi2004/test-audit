"""Firewall (nftables/iptables) and NAT checker for the Tartanak SDN Audit package.

This module holds :class:`NFTablesChecker`, which validates the host firewall
ruleset for edge and inner roles. For edge nodes it inspects the
``nftables`` ruleset (chains, the ``forward`` policy, ``forward_publish`` rules,
NAT masquerade, SNAT, and DNAT, including a live functional DNAT reachability
test); for inner nodes it asserts an empty ``nftables`` ruleset and ACCEPT
``iptables`` policies.

:class:`NFTablesChecker` exposes a single public ``run()`` method that returns a
:class:`~audit.models.ReportSection`, satisfying the
:class:`~audit.checkers.base.Checker` protocol (BC-3, Requirements 4.1, 4.3).
The check logic, SSH commands, and ``ReportSection`` output were preserved
verbatim from the original ``monitor.py`` to retain existing behavior. Shared
regular expressions are imported from :mod:`audit.patterns` rather than being
redefined locally.

Importing this module performs no side effects: it reads no environment, opens
no connections, and makes no network requests.
"""

from __future__ import annotations

import re
from typing import List, Optional

from audit.constants import STATUS_FAIL, STATUS_PASS, STATUS_WARN
from audit.models import (
    CheckResult,
    NodeConfig,
    ReportSection,
)
from audit.patterns import (
    _RE_CHAIN_NAMED,
    _RE_CHAIN_POLICY,
    _RE_CHAIN_TYPED,
    _RE_DADDR,
    _RE_DNAT_TO,
    _RE_DPORT,
    _RE_FWD_DROP_POL,
    _RE_IPTABLES_POL,
    _RE_MASQ_IFACE,
    _RE_OIFNAME,
    _RE_POSTROUTING,
    _RE_SADDR,
    _RE_SNAT_TO,
    extract_chain_bodies,
)
from audit.ssh import CommandExecutor


class NFTablesChecker:
    """بررسی nftables و iptables"""

    def __init__(
        self,
        executor: CommandExecutor,
        role: str,
        local_executor: Optional[object] = None,
        node_config: Optional[NodeConfig] = None,
    ):
        self._exec = executor
        self._role = role  # "edge" | "inner"
        # NodeConfig برای بررسی‌های config-driven: اطمینان از اینکه access_list و
        # publish_list تعریف‌شده در config.json واقعاً در ruleset فعال nftables
        # اعمال شده‌اند. اگر None باشد، این بررسی‌ها skip می‌شوند و رفتار قبلی
        # (structure-only) حفظ می‌شود.
        self._node_config = node_config
        # executor محلی برای تست عملکردی DNAT — این تست باید از دیدِ یک کلاینت
        # بیرونی (همان ماشینی که اسکریپت اجرا می‌شود) انجام شود، نه از روی Edge؛
        # چون DNAT در prerouting روی ترافیک محلیِ خود Edge اعمال نمی‌شود. اگر
        # None باشد، یک LocalCommandExecutor ساخته می‌شود.
        if local_executor is None:
            from audit.ssh import LocalCommandExecutor
            local_executor = LocalCommandExecutor()
        self._local = local_executor

    def run(self) -> ReportSection:
        """اجرای تمام بررسی‌های فایروال"""
        stdout, stderr, exit_code = self._exec.run_sudo("nft list ruleset")
        ruleset = stdout

        checks: List[CheckResult] = []

        if self._role == "edge":
            # گزارش chains موجود
            checks.append(self._check_all_chains(ruleset))
            # بررسی forward policy و rules
            checks.append(self._check_forward_accept_rules(ruleset))
            checks.append(self._check_forward_drop_rules(ruleset))
            checks.append(self._check_forward_policy(ruleset))
            checks.append(self._check_forward_publish(ruleset))
            # بررسی NAT
            checks.append(self._check_masquerade(ruleset))
            checks.append(self._check_snat(ruleset))
            checks.append(self._check_dnat(ruleset))
            checks.append(self._check_dnat_functional(ruleset))
            # بررسی‌های config-driven — فقط اگر NodeConfig موجود بود
            if self._node_config and self._node_config.overlay:
                checks.append(self._check_publish_list_applied(ruleset))
                checks.append(self._check_access_list_applied(ruleset))
            # input chain policy اختیاری است — WARN فقط اگر chain وجود داشت ولی policy غلط بود
        else:
            # inner
            checks.append(self._check_ruleset_empty(ruleset))
            checks.append(self._check_iptables_accept())
            # بررسی config-driven access_list برای inner هم (اگر تعریف شده باشد)
            if self._node_config and self._node_config.overlay:
                checks.append(self._check_access_list_applied(ruleset))

        return ReportSection(title="Firewall (nftables)", checks=checks)

    # --- New comprehensive chain checks ---

    def _check_all_chains(self, ruleset: str) -> CheckResult:
        """شناسایی تمام chain‌های موجود در ruleset و گزارش تعداد و نوع آن‌ها"""
        if not ruleset.strip():
            return CheckResult(
                name="nftables chains",
                status=STATUS_FAIL,
                details="EMPTY_RULESET: no output from nft list ruleset",
                is_critical=True,
                raw_output=ruleset,
            )

        chains      = _RE_CHAIN_TYPED.findall(ruleset)
        named_chains = _RE_CHAIN_NAMED.findall(ruleset)

        if not named_chains:
            return CheckResult(
                name="nftables chains",
                status=STATUS_FAIL,
                details="EMPTY_RULESET: no chains found in ruleset",
                is_critical=True,
                raw_output=ruleset[:300],
            )

        chain_summary = []
        for name, ctype, hook in chains:
            rule_count = self._count_chain_rules(ruleset, name)
            chain_summary.append(f"{name}({ctype}/{hook}, {rule_count} rules)")

        typed_names = {c[0] for c in chains}
        for name in named_chains:
            if name not in typed_names:
                rule_count = self._count_chain_rules(ruleset, name)
                chain_summary.append(f"{name}(custom, {rule_count} rules)")

        return CheckResult(
            name="nftables chains",
            status=STATUS_PASS,
            details=f"{len(named_chains)} chains: {', '.join(chain_summary)}",
            raw_output=ruleset[:500],
        )

    def _check_input_policy(self, ruleset: str) -> CheckResult:
        """استخراج و بررسی policy chain input"""
        m = _RE_CHAIN_POLICY.search(ruleset)
        if m:
            policy = m.group(1).lower()
            status = "PASS" if policy == "accept" else "WARN"
            return CheckResult(
                name="input chain policy",
                status=status,
                details=f"policy {policy}",
                raw_output="",
            )
        # chain input ممکن است وجود نداشته باشد
        if "hook input" not in ruleset:
            return CheckResult(
                name="input chain policy",
                status=STATUS_WARN,
                details="chain input (hook input) not found in ruleset",
                raw_output="",
            )
        return CheckResult(
            name="input chain policy",
            status=STATUS_WARN,
            details="chain input found but policy could not be parsed",
            raw_output="",
        )

    def _check_forward_accept_rules(self, ruleset: str) -> CheckResult:
        """استخراج rule‌های accept در chain forward و گزارش مبدأ/مقصد"""
        # پیدا کردن بلوک chain forward (brace-aware تا قوانین با آکولاد تودرتو قطع نشوند)
        fwd_bodies = extract_chain_bodies(ruleset, "forward")
        if not fwd_bodies:
            return CheckResult(
                name="forward accept rules",
                status=STATUS_WARN,
                details="chain forward not found",
                raw_output="",
            )
        content = fwd_bodies[0]
        accept_lines = [l.strip() for l in content.splitlines()
                        if "accept" in l.lower() and l.strip() and not l.strip().startswith("#")]
        if not accept_lines:
            return CheckResult(
                name="forward accept rules",
                status=STATUS_WARN,
                details="no accept rules in chain forward",
                raw_output=content.strip(),
            )
        # استخراج مبدأ/مقصد از هر rule
        summaries = []
        for line in accept_lines[:5]:  # حداکثر 5 rule
            saddr = _RE_SADDR.search(line)
            daddr = _RE_DADDR.search(line)
            src = saddr.group(1) if saddr else "*"
            dst = daddr.group(1) if daddr else "*"
            summaries.append(f"{src}→{dst}")
        return CheckResult(
            name="forward accept rules",
            status=STATUS_PASS,
            details=f"{len(accept_lines)} accept rule(s): {', '.join(summaries)}",
            raw_output="\n".join(accept_lines),
        )

    def _check_forward_drop_rules(self, ruleset: str) -> CheckResult:
        """استخراج rule‌های drop در chain forward و گزارش شرایط"""
        fwd_bodies = extract_chain_bodies(ruleset, "forward")
        if not fwd_bodies:
            return CheckResult(
                name="forward drop rules",
                status=STATUS_WARN,
                details="chain forward not found",
                raw_output="",
            )
        content = fwd_bodies[0]
        drop_lines = [l.strip() for l in content.splitlines()
                      if "drop" in l.lower() and l.strip() and not l.strip().startswith("#")]
        # policy drop در header chain جداست — فقط explicit drop rule‌ها
        explicit_drops = [l for l in drop_lines if not l.startswith("type") and "policy" not in l]
        if not explicit_drops:
            return CheckResult(
                name="forward drop rules",
                status=STATUS_WARN,
                details="no explicit drop rules in chain forward (policy drop handles default)",
                raw_output=content.strip(),
            )
        return CheckResult(
            name="forward drop rules",
            status=STATUS_PASS,
            details=f"{len(explicit_drops)} explicit drop rule(s): {'; '.join(explicit_drops[:3])[:150]}",
            raw_output="\n".join(explicit_drops),
        )

    def _count_chain_rules(self, ruleset: str, chain_name: str) -> int:
        """شمارش تعداد rule‌های یک chain خاص"""
        m = re.search(rf'chain\s+{re.escape(chain_name)}\s*\{{([^}}]*)\}}', ruleset, re.DOTALL)
        if not m:
            return 0
        content = m.group(1)
        # هر خط غیر خالی که با type/hook/policy شروع نمی‌شه یک rule است
        rules = [
            l.strip() for l in content.splitlines()
            if l.strip()
            and not l.strip().startswith("type ")
            and not l.strip().startswith("policy ")
            and not l.strip().startswith("#")
        ]
        return len(rules)

    # --- Edge-specific ---

    def _check_forward_policy(self, ruleset: str) -> CheckResult:
        """بررسی policy chain forward (باید drop باشد)"""
        if _RE_FWD_DROP_POL.search(ruleset):
            return CheckResult(name="forward policy", status=STATUS_PASS,
                               details="drop", raw_output=ruleset)
        if "chain forward" in ruleset:
            return CheckResult(
                name="forward policy", status=STATUS_FAIL,
                details="chain forward exists but policy is not drop",
                is_critical=True, raw_output=ruleset,
            )
        return CheckResult(
            name="forward policy", status=STATUS_FAIL,
            details="chain forward not found in ruleset",
            is_critical=True, raw_output=ruleset,
        )

    def _check_forward_publish(self, ruleset: str) -> CheckResult:
        """
        بررسی chain forward_publish — گزارش همه rules.
        """
        if "chain forward_publish" not in ruleset:
            return CheckResult(
                name="forward_publish chain", status=STATUS_FAIL,
                details="chain forward_publish not found in ruleset",
                is_critical=True, raw_output=ruleset[:300],
            )
        fwd_pub_bodies = extract_chain_bodies(ruleset, "forward_publish")
        if not fwd_pub_bodies:
            return CheckResult(
                name="forward_publish chain", status=STATUS_WARN,
                details="chain forward_publish found but could not parse content",
                raw_output="",
            )
        content = fwd_pub_bodies[0].strip()
        if not content or len(content) <= 5:
            return CheckResult(
                name="forward_publish chain", status=STATUS_WARN,
                details="chain forward_publish exists but has no rules",
                raw_output=content,
            )
        # استخراج همه rules
        rule_lines = [l.strip() for l in content.splitlines()
                      if l.strip() and not l.strip().startswith("#")]
        summaries = []
        for line in rule_lines[:5]:
            dest_ip   = _RE_DADDR.search(line)
            dest_port = _RE_DPORT.search(line)
            if dest_ip and dest_port:
                summaries.append(f"→ {dest_ip.group(1)}:{dest_port.group(1)}")
            elif "accept" in line.lower():
                summaries.append("accept")
        return CheckResult(
            name="forward_publish chain", status=STATUS_PASS,
            details=f"{len(rule_lines)} rule(s): {', '.join(summaries[:5])}",
            raw_output=content.strip()[:300],
        )

    def _check_masquerade(self, ruleset: str) -> CheckResult:
        """
        بررسی masquerade در NAT postrouting — dynamic interface detection.
        هر oifname masquerade در postrouting قبول می‌شود.
        """
        if _RE_POSTROUTING.search(ruleset):
            m = _RE_MASQ_IFACE.search(ruleset)
            iface_name = m.group(1) if m else "management interface"
            return CheckResult(
                name="masquerade (NAT postrouting)", status=STATUS_PASS,
                details=f'masquerade rule present on interface "{iface_name}"',
                raw_output=ruleset[:300],
            )
        return CheckResult(
            name="masquerade (NAT postrouting)", status=STATUS_FAIL,
            details="No masquerade rule found in postrouting chain. "
                    "Outbound NAT is not configured — overlay traffic cannot reach external networks.",
            is_critical=True, raw_output=ruleset[:300],
        )

    def _check_snat(self, ruleset: str) -> CheckResult:
        """بررسی قوانین SNAT در NAT postrouting و حذف تکراری بر اساس
        (saddr, oifname, target). masquerade-only یک WARN خنثی است نه FAIL."""
        postrouting_blocks = extract_chain_bodies(ruleset, "postrouting")
        if not postrouting_blocks:
            return CheckResult(
                name="SNAT rules (NAT postrouting)", status=STATUS_WARN,
                details="chain postrouting not found in any table", raw_output="",
            )
        all_content = "\n".join(postrouting_blocks)
        snat_lines = [l.strip() for l in all_content.splitlines() if "snat to" in l.lower()]
        if not snat_lines:
            # masquerade ممکن است source NAT را مدیریت کند — این FAIL نیست.
            return CheckResult(
                name="SNAT rules (NAT postrouting)", status=STATUS_WARN,
                details="no explicit SNAT rules (masquerade may handle source NAT)",
                raw_output=all_content.strip()[:300],
            )
        seen = set()
        summaries: List[str] = []
        for rule in snat_lines:
            saddr_m = _RE_SADDR.search(rule)
            oif_m   = _RE_OIFNAME.search(rule)
            tgt_m   = _RE_SNAT_TO.search(rule)
            src    = saddr_m.group(1) if saddr_m else "*"
            oif    = oif_m.group(1) if oif_m else "*"
            target = tgt_m.group(1) if tgt_m else "?"
            key = (src, oif, target)
            if key in seen:
                continue
            seen.add(key)
            summaries.append(f"{src} via {oif} → {target}")
        return CheckResult(
            name="SNAT rules (NAT postrouting)", status=STATUS_PASS,
            details=f"{len(summaries)} SNAT rule(s): {'; '.join(summaries[:5])}",
            raw_output=all_content.strip()[:400],
        )

    def _check_dnat(self, ruleset: str) -> CheckResult:
        """
        بررسی DNAT در NAT prerouting — نمایش همه rules.
        پشتیبانی از syntax های مختلف nftables:
          - dnat to IP:PORT
          - meta l4proto { tcp, udp } th dport N dnat to IP:PORT
          - ip daddr X meta l4proto { tcp, udp } th dport N dnat to Y:N
        """
        # جستجو در همه prerouting chains (ممکنه در table nat باشه)
        # brace-aware تا قوانین DNAT داخل بلوک‌های تودرتو مثل
        # «meta l4proto { tcp, udp }» قطع نشوند.
        prerouting_blocks = extract_chain_bodies(ruleset, "prerouting")
        if not prerouting_blocks:
            return CheckResult(
                name="NAT prerouting DNAT", status=STATUS_FAIL,
                details="chain prerouting not found in any table",
                is_critical=True, raw_output="",
            )

        # ترکیب همه prerouting blocks
        all_content = "\n".join(prerouting_blocks)

        # هر خطی که "dnat" داره
        dnat_rules = [l.strip() for l in all_content.splitlines() if "dnat" in l.lower()]

        if not dnat_rules:
            return CheckResult(
                name="NAT prerouting DNAT", status=STATUS_FAIL,
                details="No DNAT rules found in prerouting chain. "
                        "Published services are not accessible from outside.",
                is_critical=True, raw_output=all_content.strip()[:300],
            )

        # حذف تکراری‌ها: nftables ممکن است همان chain منطقی (مثلاً prerouting) را
        # زیر چند table تکرار کند (مثل «table ip nat» و «table inet nat»)، بنابراین
        # همان قانون‌های DNAT چند بار در bodyهای جداگانه ظاهر می‌شوند. هر قانون را
        # به کلید نرمال‌شده (pub_port, priv_ip, priv_port) تجزیه می‌کنیم و فقط
        # ورودی‌های یکتا (با حفظ ترتیب اولین مشاهده) را می‌شماریم.
        unique_summaries = self._dedupe_dnat_rules(dnat_rules)

        return CheckResult(
            name="NAT prerouting DNAT", status=STATUS_PASS,
            details=f"{len(unique_summaries)} DNAT rule(s): {'; '.join(unique_summaries[:5])}",
            raw_output=all_content.strip()[:400],
        )

    @staticmethod
    def _dedupe_dnat_rules(dnat_rules: List[str]) -> List[str]:
        """تجزیه و حذف تکراری قوانین DNAT.

        هر خط DNAT به کلید (pub_port, priv_ip, priv_port) تجزیه می‌شود و فقط
        اولین مشاهده هر کلید نگه داشته می‌شود. خطوطی که parse نمی‌شوند بر اساس
        متن stripped خود dedup می‌شوند. خروجی لیست خلاصه‌های یکتا به ترتیب
        اولین مشاهده است.
        """
        seen = set()
        summaries: List[str] = []
        for rule in dnat_rules:
            # استخراج port مقصد — پشتیبانی از th dport، tcp dport، dport
            dp = re.search(r'th\s+dport\s+(\d+)|tcp\s+dport\s+(\d+)|udp\s+dport\s+(\d+)|\bdport\s+(\d+)', rule)
            da = _RE_DNAT_TO.search(rule)
            if dp and da:
                pub_port = next(g for g in dp.groups() if g)
                target = da.group(1)
                if ":" in target:
                    priv_ip, priv_port = target.split(":", 1)
                else:
                    priv_ip, priv_port = target, pub_port
                key = (pub_port, priv_ip, priv_port)
                summary = f":{pub_port} → {target}"
            elif da:
                key = ("", da.group(1), "")
                summary = f"→ {da.group(1)}"
            else:
                key = ("raw", rule.strip(), "")
                summary = rule[:60]
            if key in seen:
                continue
            seen.add(key)
            summaries.append(summary)
        return summaries

    def _check_dnat_functional(self, ruleset: str) -> CheckResult:
        """بررسی عملکردی DNAT — تأیید دسترسی واقعی به public endpointها با تست
        TCP زنده (شمارنده‌ای در ruleset نیست، پس اتصال واقعی تست می‌شود)."""
        name = "DNAT functional (published services reachable)"
        prerouting_blocks = extract_chain_bodies(ruleset, "prerouting")
        if not prerouting_blocks:
            return CheckResult(name=name, status=STATUS_WARN,
                               details="chain prerouting not found in any table", raw_output="")
        all_content = "\n".join(prerouting_blocks)
        dnat_lines = [l.strip() for l in all_content.splitlines() if "dnat" in l.lower()]
        if not dnat_lines:
            return CheckResult(name=name, status=STATUS_WARN,
                               details="no DNAT rules found in prerouting chain",
                               raw_output=all_content.strip()[:300])
        # استخراج public endpointها (pub_ip, pub_port) با حذف تکراری.
        seen = set()
        endpoints: List[tuple] = []
        for rule in dnat_lines:
            pub_ip_m = _RE_DADDR.search(rule)
            dp = re.search(
                r'th\s+dport\s+(\d+)|tcp\s+dport\s+(\d+)|udp\s+dport\s+(\d+)|\bdport\s+(\d+)', rule)
            if not pub_ip_m or not dp:
                continue
            pub_port = next(g for g in dp.groups() if g)
            key = (pub_ip_m.group(1), pub_port)
            if key in seen:
                continue
            seen.add(key)
            endpoints.append(key)
        if not endpoints:
            return CheckResult(name=name, status=STATUS_PASS,
                               details="DNAT rules present; public endpoint not determinable for functional test",
                               raw_output=all_content.strip()[:300])
        reachable: List[str] = []
        unreachable: List[str] = []
        for pub_ip, pub_port in endpoints:
            # از executor محلی استفاده می‌کنیم نه self._exec: تست باید از دیدِ یک
            # کلاینت بیرونی (ماشین اجراکننده‌ی اسکریپت) انجام شود. اجرای nc از روی
            # خود Edge همیشه شکست می‌خورد چون DNAT در prerouting روی ترافیک محلی
            # اعمال نمی‌شود.
            out, _, nc_code = self._local.run(f"nc -zw3 {pub_ip} {pub_port}", timeout=6)
            label = f"{pub_ip}:{pub_port}"
            (reachable if (nc_code == 0 or "succeeded" in out.lower()) else unreachable).append(label)
        total = len(endpoints)
        if not unreachable:
            return CheckResult(name=name, status=STATUS_PASS,
                               details=f"{len(reachable)}/{total} published endpoint(s) reachable via DNAT: "
                                       f"{', '.join(reachable[:5])}",
                               raw_output=all_content.strip()[:300])
        return CheckResult(name=name, status=STATUS_WARN,
                           details=f"{len(reachable)}/{total} published endpoint(s) reachable; "
                                   f"unreachable: {', '.join(unreachable[:5])}",
                           raw_output=all_content.strip()[:300])

    # --- Config-driven checks (access_list / publish_list vs actual ruleset) ---

    def _check_publish_list_applied(self, ruleset: str) -> CheckResult:
        """تأیید config-driven: هر rule در publish_list کانفیگ باید یک DNAT
        متناظر در ruleset واقعی nftables داشته باشد.

        برای هر PublishRule، بررسی می‌کنیم که private_address و private_port آن
        (مقصد DNAT) در یکی از قوانین prerouting ظاهر شده باشد. اینطوری مطمئن
        می‌شویم آنچه در config تعریف شده واقعاً اعمال شده است.
        """
        name = "publish_list applied (config ↔ nftables)"
        overlay = self._node_config.overlay if self._node_config else None
        publish_list = overlay.publish_list if overlay else []

        if not publish_list:
            return CheckResult(
                name=name, status=STATUS_PASS,
                details="هیچ publish_list در config تعریف نشده — چیزی برای بررسی نیست",
                raw_output="",
            )

        # استخراج همه قوانین DNAT از prerouting
        prerouting_blocks = extract_chain_bodies(ruleset, "prerouting")
        all_content = "\n".join(prerouting_blocks)
        dnat_lines = [l.strip() for l in all_content.splitlines() if "dnat" in l.lower()]

        applied: List[str] = []
        missing: List[str] = []
        for rule in publish_list:
            priv_ip = rule.private_address
            priv_port = str(rule.private_port)
            label = f"{rule.public_address}:{rule.public_port}→{priv_ip}:{priv_port}"
            # یک DNAT متناظر باید مقصدش priv_ip[:priv_port] باشد
            found = False
            for dline in dnat_lines:
                da = _RE_DNAT_TO.search(dline)
                if not da:
                    continue
                target = da.group(1)
                if target == f"{priv_ip}:{priv_port}" or target == priv_ip:
                    found = True
                    break
            if found:
                applied.append(label)
            else:
                missing.append(label)

        total = len(publish_list)
        if not missing:
            return CheckResult(
                name=name, status=STATUS_PASS,
                details=f"هر {total} publish rule در nftables اعمال شده: {', '.join(applied[:5])}",
                raw_output=all_content.strip()[:400],
            )
        return CheckResult(
            name=name, status=STATUS_FAIL,
            details=(
                f"{len(missing)}/{total} publish rule در nftables یافت نشد — "
                f"این سرویس‌ها publish نشده‌اند: {', '.join(missing[:5])}"
            ),
            is_critical=True,
            raw_output=all_content.strip()[:400],
        )

    def _check_access_list_applied(self, ruleset: str) -> CheckResult:
        """تأیید config-driven: هر IP در access_list کانفیگ باید در ruleset واقعی
        nftables ظاهر شده باشد.

        access_list مجموعه IPهایی است که اجازه دسترسی دارند. این بررسی تأیید
        می‌کند که این سیاست‌ها واقعاً در فایروال بارگذاری شده‌اند — نه اینکه فقط
        در config.json تعریف شده باشند.
        """
        name = "access_list applied (config ↔ nftables)"
        overlay = self._node_config.overlay if self._node_config else None
        access_list = overlay.access_list if overlay else []

        if not access_list:
            return CheckResult(
                name=name, status=STATUS_PASS,
                details="هیچ access_list در config تعریف نشده — چیزی برای بررسی نیست",
                raw_output="",
            )

        # اگر ruleset خالی است اما access_list تعریف شده → سیاست‌ها اعمال نشده‌اند
        if not ruleset.strip():
            return CheckResult(
                name=name, status=STATUS_FAIL,
                details=(
                    f"access_list شامل {len(access_list)} IP است اما ruleset nftables "
                    "خالی است — هیچ‌کدام از سیاست‌های دسترسی اعمال نشده‌اند. "
                    "همه ترافیک به‌صورت پیش‌فرض مجاز است."
                ),
                is_critical=True,
                raw_output="",
            )

        present: List[str] = []
        missing: List[str] = []
        for ip in access_list:
            # IP را بدون prefix مقایسه می‌کنیم تا 1.2.3.4 و 1.2.3.4/32 هر دو match شوند
            ip_base = ip.split("/")[0]
            if ip_base in ruleset:
                present.append(ip)
            else:
                missing.append(ip)

        total = len(access_list)
        if not missing:
            return CheckResult(
                name=name, status=STATUS_PASS,
                details=f"هر {total} IP در access_list در ruleset اعمال شده",
                raw_output="",
            )
        # اگر بعضی present و بعضی missing → WARN؛ اگر هیچ‌کدام present نبود → FAIL
        status = STATUS_FAIL if not present else STATUS_WARN
        return CheckResult(
            name=name, status=status,
            details=(
                f"{len(missing)}/{total} IP از access_list در ruleset یافت نشد: "
                f"{', '.join(missing[:6])}"
            ),
            is_critical=(status == STATUS_FAIL),
            raw_output="",
        )

    # --- Inner-specific ---

    def _check_ruleset_empty(self, ruleset: str) -> CheckResult:
        """بررسی خالی بودن ruleset در Inner (نباید هیچ table/chain داشته باشد)"""
        stripped = ruleset.strip()
        if not stripped:
            return CheckResult(
                name="nft ruleset empty",
                status=STATUS_PASS,
                details="ruleset is empty (no rules)",
                raw_output=ruleset,
            )
        else:
            # بررسی اینکه آیا واقعاً table یا chain وجود دارد
            has_rules = bool(re.search(r'\btable\b|\bchain\b', stripped, re.IGNORECASE))
            if has_rules:
                return CheckResult(
                    name="nft ruleset empty",
                    status=STATUS_FAIL,
                    details="ruleset is not empty; unexpected rules found",
                    is_critical=True,
                    raw_output=ruleset,
                )
            else:
                return CheckResult(
                    name="nft ruleset empty",
                    status=STATUS_PASS,
                    details="ruleset is empty (no rules)",
                    raw_output=ruleset,
                )

    def _check_iptables_accept(self) -> CheckResult:
        """بررسی policy ACCEPT در تمام chain‌های iptables با iptables -L -n -v"""
        stdout, stderr, exit_code = self._exec.run_sudo("iptables -L -n -v")

        if exit_code != 0:
            return CheckResult(
                name="iptables policy ACCEPT",
                status=STATUS_FAIL,
                details=f"iptables command failed: {stderr.strip()}",
                is_critical=True,
                raw_output=stderr,
            )

        # پیدا کردن تمام خطوط Chain که policy دارند
        # مثال: Chain INPUT (policy ACCEPT 0 packets, 0 bytes)
        matches = _RE_IPTABLES_POL.findall(stdout)

        if not matches:
            # اگر هیچ chain‌ای پیدا نشد، احتمالاً خروجی خالی است
            return CheckResult(
                name="iptables policy ACCEPT",
                status=STATUS_WARN,
                details="No chains found in iptables output",
                raw_output=stdout,
            )

        non_accept = [p for p in matches if p.upper() != "ACCEPT"]

        if not non_accept:
            return CheckResult(
                name="iptables policy ACCEPT",
                status=STATUS_PASS,
                details=f"All {len(matches)} chains have ACCEPT policy",
                raw_output=stdout,
            )
        else:
            return CheckResult(
                name="iptables policy ACCEPT",
                status=STATUS_FAIL,
                details=f"Non-ACCEPT policies found: {', '.join(non_accept)}",
                is_critical=True,
                raw_output=stdout,
            )
