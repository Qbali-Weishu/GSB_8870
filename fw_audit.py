#!/usr/bin/env python3
import argparse
import sys
import os
from typing import List, Dict, Tuple, Any
from dataclasses import dataclass, field
from enum import Enum
from collections import defaultdict


class FirewallType(Enum):
    IPTABLES = "iptables"
    NFTABLES = "nftables"


class RuleAction(Enum):
    ACCEPT = "ACCEPT"
    DROP = "DROP"
    REJECT = "REJECT"
    LOG = "LOG"
    RETURN = "RETURN"
    DNAT = "DNAT"
    SNAT = "SNAT"
    MASQUERADE = "MASQUERADE"
    REDIRECT = "REDIRECT"
    OTHER = "OTHER"


@dataclass
class FirewallRule:
    id: int
    original_line: str
    table: str = "filter"
    chain: str = "INPUT"
    action: RuleAction = RuleAction.OTHER
    protocol: str = "all"
    source_ip: str = "0.0.0.0/0"
    source_port_range: Tuple[int, int] = (0, 65535)
    dest_ip: str = "0.0.0.0/0"
    dest_port_range: Tuple[int, int] = (0, 65535)
    state: List[str] = field(default_factory=list)
    interface_in: str = ""
    interface_out: str = ""
    extra_params: Dict[str, Any] = field(default_factory=dict)
    is_ipv6: bool = False
    line_number: int = 0

    def get_source_port_list(self) -> List[int]:
        return list(range(self.source_port_range[0], self.source_port_range[1] + 1))

    def get_dest_port_list(self) -> List[int]:
        return list(range(self.dest_port_range[0], self.dest_port_range[1] + 1))


@dataclass
class AuditResult:
    redundant_rules: List[Tuple[FirewallRule, FirewallRule]] = field(default_factory=list)
    conflict_rules: List[Tuple[FirewallRule, FirewallRule, str]] = field(default_factory=list)
    broad_rules: List[Tuple[FirewallRule, str]] = field(default_factory=list)
    statistics: Dict[str, Any] = field(default_factory=dict)


SENSITIVE_PORTS = {
    22: "SSH",
    23: "Telnet",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
    1521: "Oracle",
    1433: "MSSQL",
    3389: "RDP",
    5900: "VNC",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    9090: "Prometheus",
    9200: "Elasticsearch",
    5601: "Kibana",
    21: "FTP",
    25: "SMTP",
    110: "POP3",
    143: "IMAP",
}


class IptablesParser:
    def parse(self, content: str, is_ipv6: bool = False) -> List[FirewallRule]:
        rules = []
        lines = content.splitlines()
        rule_id = 0
        line_number = 0

        current_table = "filter"
        current_chain = None
        chain_line_number = 0

        for line in lines:
            line_number += 1
            line = line.strip()
            if not line or line.startswith('#'):
                continue

            if line.startswith('*'):
                current_table = line[1:].strip()
                continue

            if line.startswith(':'):
                parts = line[1:].split()
                if parts:
                    current_chain = parts[0]
                    chain_line_number = line_number
                continue

            if line.startswith('-A') or line.startswith('-I'):
                rule_id += 1
                rule = self._parse_rule_line(line, rule_id, current_table, current_chain, line_number, is_ipv6)
                if rule:
                    rules.append(rule)

        return rules

    def _parse_rule_line(self, line: str, rule_id: int, table: str, chain: str, line_num: int, is_ipv6: bool) -> FirewallRule:
        parts = self._tokenize_iptables_line(line)
        
        rule = FirewallRule(
            id=rule_id,
            original_line=line,
            table=table,
            chain=chain or "INPUT",
            line_number=line_num,
            is_ipv6=is_ipv6
        )

        i = 0
        while i < len(parts):
            part = parts[i]
            
            if part in ('-A', '--append', '-I', '--insert'):
                if i + 1 < len(parts):
                    rule.chain = parts[i + 1]
                    i += 2
                    continue

            if part in ('-p', '--protocol'):
                if i + 1 < len(parts):
                    rule.protocol = parts[i + 1].lower()
                    i += 2
                    continue

            if part in ('-s', '--source', '--src'):
                if i + 1 < len(parts):
                    src = parts[i + 1]
                    if '/' not in src:
                        src = src + '/32' if not is_ipv6 else src + '/128'
                    rule.source_ip = src
                    i += 2
                    continue

            if part in ('-d', '--destination', '--dst'):
                if i + 1 < len(parts):
                    dst = parts[i + 1]
                    if '/' not in dst:
                        dst = dst + '/32' if not is_ipv6 else dst + '/128'
                    rule.dest_ip = dst
                    i += 2
                    continue

            if part in ('-i', '--in-interface'):
                if i + 1 < len(parts):
                    rule.interface_in = parts[i + 1]
                    i += 2
                    continue

            if part in ('-o', '--out-interface'):
                if i + 1 < len(parts):
                    rule.interface_out = parts[i + 1]
                    i += 2
                    continue

            if part in ('--sport', '--source-port'):
                if i + 1 < len(parts):
                    rule.source_port_range = self._parse_port_range(parts[i + 1])
                    i += 2
                    continue

            if part in ('--dport', '--destination-port'):
                if i + 1 < len(parts):
                    rule.dest_port_range = self._parse_port_range(parts[i + 1])
                    i += 2
                    continue

            if part in ('--state'):
                if i + 1 < len(parts):
                    rule.state = [s.strip().upper() for s in parts[i + 1].split(',')]
                    i += 2
                    continue

            if part in ('-m', '--match'):
                i += 2
                continue

            if part in ('-j', '--jump'):
                if i + 1 < len(parts):
                    action_str = parts[i + 1].upper()
                    try:
                        rule.action = RuleAction(action_str)
                    except ValueError:
                        rule.action = RuleAction.OTHER
                    i += 2
                    continue

            i += 1

        return rule

    def _tokenize_iptables_line(self, line: str) -> List[str]:
        tokens = []
        current = []
        in_quote = False
        quote_char = ''

        for char in line:
            if char in ('"', "'"):
                if not in_quote:
                    in_quote = True
                    quote_char = char
                elif char == quote_char:
                    in_quote = False
                    if current:
                        tokens.append(''.join(current))
                        current = []
            elif char.isspace() and not in_quote:
                if current:
                    tokens.append(''.join(current))
                    current = []
            else:
                current.append(char)

        if current:
            tokens.append(''.join(current))

        return tokens

    def _parse_port_range(self, port_str: str) -> Tuple[int, int]:
        if ':' in port_str:
            parts = port_str.split(':')
            start = int(parts[0]) if parts[0] else 0
            end = int(parts[1]) if parts[1] else 65535
            return (start, end)
        else:
            port = int(port_str)
            return (port, port)


class NftablesParser:
    def parse(self, content: str) -> List[FirewallRule]:
        rules = []
        lines = content.splitlines()
        rule_id = 0
        line_number = 0

        current_table = "inet filter"
        current_chain = None

        for line in lines:
            line_number += 1
            line = line.strip()
            if not line or line.startswith('#'):
                continue

            if 'table' in line and ('{' in line or not line.endswith('}')):
                parts = line.split()
                if len(parts) >= 3 and parts[0] in ('add', 'table', 'flush'):
                    if parts[0] == 'table':
                        if len(parts) >= 2:
                            current_table = parts[1]
                    elif len(parts) >= 4:
                        current_table = ' '.join(parts[2:4]) if len(parts) >= 4 else parts[2]
                continue

            if 'chain' in line:
                parts = line.split()
                for j, part in enumerate(parts):
                    if part == 'chain' and j + 1 < len(parts):
                        current_chain = parts[j + 1].rstrip('{').strip()
                        break
                continue

            if (line.startswith('add rule') or 'tcp dport' in line or 
                'udp dport' in line or 'ip saddr' in line or
                'ip daddr' in line or 'accept' in line.lower() or
                'drop' in line.lower() or 'reject' in line.lower()):
                rule_id += 1
                rule = self._parse_rule_line(line, rule_id, current_table, current_chain, line_number)
                if rule:
                    rules.append(rule)

        return rules

    def _parse_rule_line(self, line: str, rule_id: int, table: str, chain: str, line_num: int) -> FirewallRule:
        rule = FirewallRule(
            id=rule_id,
            original_line=line,
            table=table,
            chain=chain or "INPUT",
            line_number=line_num
        )

        lower_line = line.lower()

        if 'accept' in lower_line:
            rule.action = RuleAction.ACCEPT
        elif 'drop' in lower_line:
            rule.action = RuleAction.DROP
        elif 'reject' in lower_line:
            rule.action = RuleAction.REJECT
        elif 'log' in lower_line:
            rule.action = RuleAction.LOG
        elif 'return' in lower_line:
            rule.action = RuleAction.RETURN
        elif 'dnat' in lower_line:
            rule.action = RuleAction.DNAT
        elif 'snat' in lower_line:
            rule.action = RuleAction.SNAT
        elif 'masquerade' in lower_line:
            rule.action = RuleAction.MASQUERADE
        elif 'redirect' in lower_line:
            rule.action = RuleAction.REDIRECT

        if 'tcp' in lower_line:
            rule.protocol = 'tcp'
        elif 'udp' in lower_line:
            rule.protocol = 'udp'
        elif 'icmp' in lower_line:
            rule.protocol = 'icmp'

        import re

        saddr_match = re.search(r'ip\s+saddr\s+([^\s]+)', line, re.IGNORECASE)
        if saddr_match:
            src = saddr_match.group(1)
            if '/' not in src and not src.startswith('!'):
                src = src + '/32'
            rule.source_ip = src

        daddr_match = re.search(r'ip\s+daddr\s+([^\s]+)', line, re.IGNORECASE)
        if daddr_match:
            dst = daddr_match.group(1)
            if '/' not in dst and not dst.startswith('!'):
                dst = dst + '/32'
            rule.dest_ip = dst

        dport_match = re.search(r'(?:tcp|udp)\s+dport\s+([\d:-]+)', line, re.IGNORECASE)
        if dport_match:
            rule.dest_port_range = self._parse_port_range(dport_match.group(1))

        sport_match = re.search(r'(?:tcp|udp)\s+sport\s+([\d:-]+)', line, re.IGNORECASE)
        if sport_match:
            rule.source_port_range = self._parse_port_range(sport_match.group(1))

        iif_match = re.search(r'iif\s+"?([^"\s]+)"?', line, re.IGNORECASE)
        if iif_match:
            rule.interface_in = iif_match.group(1)

        oif_match = re.search(r'oif\s+"?([^"\s]+)"?', line, re.IGNORECASE)
        if oif_match:
            rule.interface_out = oif_match.group(1)

        state_match = re.search(r'ct state\s+([^"\s]+)', line, re.IGNORECASE)
        if state_match:
            rule.state = [s.strip().upper() for s in state_match.group(1).split(',')]

        return rule

    def _parse_port_range(self, port_str: str) -> Tuple[int, int]:
        port_str = port_str.strip().strip('"').strip("'")
        if '-' in port_str:
            parts = port_str.split('-')
            start = int(parts[0]) if parts[0] else 0
            end = int(parts[1]) if parts[1] else 65535
            return (start, end)
        else:
            port = int(port_str)
            return (port, port)


class RuleAnalyzer:
    def __init__(self, sensitive_ports: Dict[int, str] = None):
        self.sensitive_ports = sensitive_ports or SENSITIVE_PORTS

    def ip_in_cidr(self, ip: str, cidr: str) -> bool:
        if cidr == "0.0.0.0/0" or cidr == "::/0":
            return True
        if ip == cidr:
            return True

        try:
            if ':' in ip or ':' in cidr:
                return self._ipv6_in_cidr(ip, cidr)
            else:
                return self._ipv4_in_cidr(ip, cidr)
        except:
            return False

    def _ipv4_in_cidr(self, ip: str, cidr: str) -> bool:
        ip_parts = ip.split('/')[0].split('.')
        cidr_parts = cidr.split('/')
        cidr_ip = cidr_parts[0]
        prefix = int(cidr_parts[1]) if len(cidr_parts) > 1 else 32

        cidr_ip_parts = cidr_ip.split('.')

        ip_int = (int(ip_parts[0]) << 24) | (int(ip_parts[1]) << 16) | (int(ip_parts[2]) << 8) | int(ip_parts[3])
        cidr_int = (int(cidr_ip_parts[0]) << 24) | (int(cidr_ip_parts[1]) << 16) | (int(cidr_ip_parts[2]) << 8) | int(cidr_ip_parts[3])

        mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
        return (ip_int & mask) == (cidr_int & mask)

    def _ipv6_in_cidr(self, ip: str, cidr: str) -> bool:
        cidr_parts = cidr.split('/')
        prefix = int(cidr_parts[1]) if len(cidr_parts) > 1 else 128
        cidr_ip = cidr_parts[0]

        ip_full = self._expand_ipv6(ip.split('/')[0])
        cidr_full = self._expand_ipv6(cidr_ip)

        ip_hex = ''.join(ip_full.split(':'))
        cidr_hex = ''.join(cidr_full.split(':'))

        mask_bits = prefix
        for i in range(mask_bits // 4):
            if ip_hex[i] != cidr_hex[i]:
                return False

        remaining_bits = mask_bits % 4
        if remaining_bits > 0:
            ip_nibble = int(ip_hex[mask_bits // 4], 16)
            cidr_nibble = int(cidr_hex[mask_bits // 4], 16)
            mask = 0xF << (4 - remaining_bits)
            if (ip_nibble & mask) != (cidr_nibble & mask):
                return False

        return True

    def _expand_ipv6(self, ip: str) -> str:
        if '::' in ip:
            left, right = ip.split('::', 1)
            left_parts = left.split(':') if left else []
            right_parts = right.split(':') if right else []
            
            missing = 8 - len(left_parts) - len(right_parts)
            full_parts = left_parts + ['0000'] * missing + right_parts
        else:
            full_parts = ip.split(':')

        return ':'.join(part.zfill(4) for part in full_parts)

    def cidr_contains(self, cidr1: str, cidr2: str) -> bool:
        if cidr1 == cidr2:
            return True
        if cidr1 == "0.0.0.0/0" or cidr1 == "::/0":
            return True
        if cidr2 == "0.0.0.0/0" or cidr2 == "::/0":
            return False

        try:
            prefix1 = int(cidr1.split('/')[1]) if '/' in cidr1 else 32
            prefix2 = int(cidr2.split('/')[1]) if '/' in cidr2 else 32

            if prefix1 > prefix2:
                return False

            return self.ip_in_cidr(cidr2.split('/')[0], cidr1)
        except:
            return False

    def port_range_contains(self, range1: Tuple[int, int], range2: Tuple[int, int]) -> bool:
        return range1[0] <= range2[0] and range1[1] >= range2[1]

    def protocol_matches(self, proto1: str, proto2: str) -> bool:
        if proto1 == 'all' or proto2 == 'all':
            return True
        return proto1 == proto2

    def is_redundant(self, rule_a: FirewallRule, rule_b: FirewallRule) -> bool:
        if rule_a.table != rule_b.table or rule_a.chain != rule_b.chain:
            return False

        if rule_a.action != rule_b.action:
            return False

        if not self.protocol_matches(rule_a.protocol, rule_b.protocol):
            return False

        if not self.cidr_contains(rule_a.source_ip, rule_b.source_ip):
            return False

        if not self.cidr_contains(rule_a.dest_ip, rule_b.dest_ip):
            return False

        if not self.port_range_contains(rule_a.source_port_range, rule_b.source_port_range):
            return False

        if not self.port_range_contains(rule_a.dest_port_range, rule_b.dest_port_range):
            return False

        if rule_a.interface_in and rule_b.interface_in:
            if rule_a.interface_in != rule_b.interface_in and rule_a.interface_in != '+':
                return False
        elif rule_a.interface_in and not rule_b.interface_in:
            return False

        if rule_a.interface_out and rule_b.interface_out:
            if rule_a.interface_out != rule_b.interface_out and rule_a.interface_out != '+':
                return False
        elif rule_a.interface_out and not rule_b.interface_out:
            return False

        if rule_a.state and rule_b.state:
            if not set(rule_b.state).issubset(set(rule_a.state)):
                return False
        elif rule_a.state and not rule_b.state:
            return False

        return True

    def find_redundant_rules(self, rules: List[FirewallRule]) -> List[Tuple[FirewallRule, FirewallRule]]:
        redundant = []
        seen_pairs = set()

        for i, rule1 in enumerate(rules):
            for j, rule2 in enumerate(rules):
                if i >= j:
                    continue

                pair_key = (min(rule1.id, rule2.id), max(rule1.id, rule2.id))
                if pair_key in seen_pairs:
                    continue

                if self.is_redundant(rule1, rule2):
                    if rule1.id < rule2.id:
                        redundant.append((rule2, rule1))
                    else:
                        redundant.append((rule1, rule2))
                    seen_pairs.add(pair_key)

        return redundant

    def has_conflict(self, rule_a: FirewallRule, rule_b: FirewallRule) -> Tuple[bool, str]:
        if rule_a.table != rule_b.table or rule_a.chain != rule_b.chain:
            return False, ""

        if rule_a.action == rule_b.action:
            return False, ""

        if 'RELATED' in rule_a.state or 'ESTABLISHED' in rule_a.state:
            return False, ""
        if 'RELATED' in rule_b.state or 'ESTABLISHED' in rule_b.state:
            return False, ""

        if rule_a.interface_in == 'lo' or rule_b.interface_in == 'lo':
            return False, ""

        if (rule_a.source_ip == "0.0.0.0/0" and rule_a.dest_ip == "0.0.0.0/0" and 
            rule_a.protocol == 'all' and rule_a.source_port_range == (0, 65535) and 
            rule_a.dest_port_range == (0, 65535)):
            return False, ""
        if (rule_b.source_ip == "0.0.0.0/0" and rule_b.dest_ip == "0.0.0.0/0" and 
            rule_b.protocol == 'all' and rule_b.source_port_range == (0, 65535) and 
            rule_b.dest_port_range == (0, 65535)):
            return False, ""

        if rule_a.interface_in and rule_b.interface_in:
            if rule_a.interface_in != rule_b.interface_in and rule_a.interface_in != '+' and rule_b.interface_in != '+':
                return False, ""

        if not self.protocol_matches(rule_a.protocol, rule_b.protocol):
            return False, ""

        source_overlap = self.cidr_overlaps(rule_a.source_ip, rule_b.source_ip)
        dest_overlap = self.cidr_overlaps(rule_a.dest_ip, rule_b.dest_ip)
        port_overlap = self.port_ranges_overlap(rule_a.dest_port_range, rule_b.dest_port_range)

        if source_overlap and dest_overlap and port_overlap:
            conflict_type = "动作冲突"
            if rule_a.action == RuleAction.ACCEPT and rule_b.action in (RuleAction.DROP, RuleAction.REJECT):
                conflict_type = f"规则{rule_a.id}(ACCEPT)与规则{rule_b.id}({rule_b.action.value})动作冲突"
            elif rule_b.action == RuleAction.ACCEPT and rule_a.action in (RuleAction.DROP, RuleAction.REJECT):
                conflict_type = f"规则{rule_b.id}(ACCEPT)与规则{rule_a.id}({rule_a.action.value})动作冲突"
            else:
                conflict_type = f"规则{rule_a.id}({rule_a.action.value})与规则{rule_b.id}({rule_b.action.value})动作冲突"
            
            return True, conflict_type

        return False, ""

    def cidr_overlaps(self, cidr1: str, cidr2: str) -> bool:
        if cidr1 == "0.0.0.0/0" or cidr1 == "::/0":
            return True
        if cidr2 == "0.0.0.0/0" or cidr2 == "::/0":
            return True

        try:
            return self.ip_in_cidr(cidr1.split('/')[0], cidr2) or self.ip_in_cidr(cidr2.split('/')[0], cidr1)
        except:
            return True

    def port_ranges_overlap(self, range1: Tuple[int, int], range2: Tuple[int, int]) -> bool:
        return not (range1[1] < range2[0] or range2[1] < range1[0])

    def find_conflict_rules(self, rules: List[FirewallRule]) -> List[Tuple[FirewallRule, FirewallRule, str]]:
        conflicts = []
        seen_pairs = set()

        for i, rule1 in enumerate(rules):
            for j, rule2 in enumerate(rules):
                if i >= j:
                    continue

                pair_key = (min(rule1.id, rule2.id), max(rule1.id, rule2.id))
                if pair_key in seen_pairs:
                    continue

                has_conflict, conflict_type = self.has_conflict(rule1, rule2)
                if has_conflict:
                    if rule1.id < rule2.id:
                        conflicts.append((rule1, rule2, conflict_type))
                    else:
                        conflicts.append((rule2, rule1, conflict_type))
                    seen_pairs.add(pair_key)

        return conflicts

    def is_broad_rule(self, rule: FirewallRule) -> Tuple[bool, str]:
        if rule.action != RuleAction.ACCEPT:
            return False, ""

        if 'RELATED' in rule.state or 'ESTABLISHED' in rule.state:
            return False, ""

        if rule.interface_in and rule.interface_in != '+':
            return False, ""

        if rule.source_ip not in ("0.0.0.0/0", "::/0"):
            return False, ""

        if rule.protocol in ('icmp', 'icmpv6', 'gre', 'esp', 'ah'):
            return False, ""

        sensitive_ports_found = []
        for port, service in self.sensitive_ports.items():
            if rule.dest_port_range[0] <= port <= rule.dest_port_range[1]:
                sensitive_ports_found.append(f"{port}({service})")

        if sensitive_ports_found:
            return True, f"允许所有来源访问敏感端口: {', '.join(sensitive_ports_found)}"

        if rule.dest_port_range == (0, 65535) or (rule.dest_port_range[0] <= 1 and rule.dest_port_range[1] >= 1024):
            return True, "允许所有来源访问所有端口或大范围端口"

        return False, ""

    def find_broad_rules(self, rules: List[FirewallRule]) -> List[Tuple[FirewallRule, str]]:
        broad_rules = []
        for rule in rules:
            is_broad, reason = self.is_broad_rule(rule)
            if is_broad:
                broad_rules.append((rule, reason))
        return broad_rules

    def analyze(self, rules: List[FirewallRule]) -> AuditResult:
        result = AuditResult()

        result.redundant_rules = self.find_redundant_rules(rules)
        result.conflict_rules = self.find_conflict_rules(rules)
        result.broad_rules = self.find_broad_rules(rules)

        result.statistics = {
            "total_rules": len(rules),
            "redundant_count": len(result.redundant_rules),
            "conflict_count": len(result.conflict_rules),
            "broad_count": len(result.broad_rules),
            "tables": sorted(set(r.table for r in rules)),
            "chains": sorted(set(r.chain for r in rules)),
        }

        return result


class ReportGenerator:
    def generate_text_report(self, result: AuditResult, rules: List[FirewallRule]) -> str:
        lines = []
        lines.append("=" * 80)
        lines.append("                    防火墙规则审计报告")
        lines.append("=" * 80)
        lines.append("")
        lines.append(f"审计日期: {self._get_current_date()}")
        lines.append("")
        lines.append("-" * 80)
        lines.append("一、统计摘要")
        lines.append("-" * 80)
        lines.append(f"总规则数: {result.statistics['total_rules']}")
        lines.append(f"表: {', '.join(result.statistics['tables'])}")
        lines.append(f"链: {', '.join(result.statistics['chains'])}")
        lines.append("")
        lines.append(f"发现问题:")
        lines.append(f"  - 冗余规则: {result.statistics['redundant_count']} 对")
        lines.append(f"  - 冲突规则: {result.statistics['conflict_count']} 对")
        lines.append(f"  - 宽泛规则: {result.statistics['broad_count']} 条")
        lines.append("")

        if result.redundant_rules:
            lines.append("-" * 80)
            lines.append("二、冗余规则分析")
            lines.append("-" * 80)
            lines.append("以下规则被其他规则完全覆盖，可以考虑删除:")
            lines.append("")
            for i, (redundant, covering) in enumerate(result.redundant_rules, 1):
                lines.append(f"  冗余规则 #{i}:")
                lines.append(f"    被覆盖规则 ID: {redundant.id}")
                lines.append(f"    原始行: {redundant.original_line}")
                lines.append(f"    位置: 表 {redundant.table}, 链 {redundant.chain}")
                lines.append(f"")
                lines.append(f"    覆盖规则 ID: {covering.id}")
                lines.append(f"    原始行: {covering.original_line}")
                lines.append(f"")

        if result.conflict_rules:
            lines.append("-" * 80)
            lines.append("三、冲突规则分析")
            lines.append("-" * 80)
            lines.append("以下规则存在动作冲突，需要检查规则顺序:")
            lines.append("")
            for i, (rule1, rule2, conflict_type) in enumerate(result.conflict_rules, 1):
                lines.append(f"  冲突规则对 #{i}:")
                lines.append(f"    冲突类型: {conflict_type}")
                lines.append(f"")
                lines.append(f"    规则 {rule1.id}:")
                lines.append(f"      原始行: {rule1.original_line}")
                lines.append(f"      表: {rule1.table}, 链: {rule1.chain}")
                lines.append(f"      动作: {rule1.action.value}")
                lines.append(f"")
                lines.append(f"    规则 {rule2.id}:")
                lines.append(f"      原始行: {rule2.original_line}")
                lines.append(f"      表: {rule2.table}, 链: {rule2.chain}")
                lines.append(f"      动作: {rule2.action.value}")
                lines.append("")
                lines.append(f"    建议: 检查规则顺序，确保期望的动作优先级正确")
                lines.append("")

        if result.broad_rules:
            lines.append("-" * 80)
            lines.append("四、宽泛规则分析")
            lines.append("-" * 80)
            lines.append("以下规则过于宽松，允许所有来源访问，存在安全风险:")
            lines.append("")
            for i, (rule, reason) in enumerate(result.broad_rules, 1):
                lines.append(f"  宽泛规则 #{i}:")
                lines.append(f"    规则 ID: {rule.id}")
                lines.append(f"    原始行: {rule.original_line}")
                lines.append(f"    表: {rule.table}, 链: {rule.chain}")
                lines.append(f"    风险: {reason}")
                lines.append("")
                lines.append(f"    建议:")
                lines.append(f"      1. 限制来源IP地址范围，而不是使用 0.0.0.0/0 或 ::/0")
                lines.append(f"      2. 如果必须开放服务，考虑只允许特定IP段访问")
                lines.append(f"      3. 检查是否确实需要开放所有这些端口")
                lines.append("")

        lines.append("-" * 80)
        lines.append("五、优化建议汇总")
        lines.append("-" * 80)

        if not result.redundant_rules and not result.conflict_rules and not result.broad_rules:
            lines.append("")
            lines.append("  ✓ 未发现明显的规则问题，规则集状态良好。")
            lines.append("")
        else:
            lines.append("")
            if result.redundant_rules:
                lines.append("  1. 冗余规则清理:")
                redundant_ids = sorted(set(r[0].id for r in result.redundant_rules))
                lines.append(f"     建议删除以下规则ID: {', '.join(map(str, redundant_ids))}")
                lines.append("     注意: 删除前请备份规则，并验证业务不受影响。")
                lines.append("")

            if result.conflict_rules:
                lines.append("  2. 冲突规则处理:")
                lines.append("     检查iptables/nftables规则顺序，确保:")
                lines.append("     - DROP/REJECT 规则在 ACCEPT 规则之前（如果需要阻止特定流量）")
                lines.append("     - 或者 ACCEPT 规则在 DROP/REJECT 规则之前（如果需要允许特定流量）")
                lines.append("")

            if result.broad_rules:
                lines.append("  3. 宽泛规则收紧:")
                lines.append("     对于允许所有来源的规则，建议:")
                lines.append("     - 限制来源IP为特定网段（如: 192.168.0.0/16, 10.0.0.0/8）")
                lines.append("     - 使用VPN或跳板机访问敏感服务")
                lines.append("     - 配置fail2ban等工具防止暴力破解")
                lines.append("")

        lines.append("=" * 80)
        lines.append("                          报告结束")
        lines.append("=" * 80)

        return "\n".join(lines)

    def _get_current_date(self) -> str:
        from datetime import datetime
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def load_file(filepath: str) -> str:
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            return f.read()
    except UnicodeDecodeError:
        with open(filepath, 'r', encoding='latin-1') as f:
            return f.read()


def main():
    parser = argparse.ArgumentParser(
        description='防火墙规则审计工具 - 检测冗余、冲突和宽泛规则',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
使用示例:
  # 审计iptables规则
  python3 fw_audit.py --type iptables --file iptables_rules.txt

  # 审计nftables规则
  python3 fw_audit.py --type nftables --file nft_rules.txt

  # 审计IPv6规则
  python3 fw_audit.py --type iptables --file ip6tables_rules.txt --ipv6

  # 输出报告到文件
  python3 fw_audit.py --type iptables --file rules.txt --output report.txt
        '''
    )

    parser.add_argument(
        '--type', '-t',
        type=str,
        choices=['iptables', 'nftables'],
        required=True,
        help='防火墙类型: iptables 或 nftables'
    )

    parser.add_argument(
        '--file', '-f',
        type=str,
        required=True,
        help='规则导出文件路径（iptables-save 或 nft list ruleset 输出）'
    )

    parser.add_argument(
        '--output', '-o',
        type=str,
        help='输出报告文件路径（可选，默认输出到标准输出）'
    )

    parser.add_argument(
        '--ipv6', '-6',
        action='store_true',
        default=False,
        help='指定为IPv6规则（仅对iptables有效）'
    )

    parser.add_argument(
        '--verbose', '-v',
        action='store_true',
        default=False,
        help='显示详细的规则解析信息'
    )

    args = parser.parse_args()

    if not os.path.exists(args.file):
        print(f"错误: 文件不存在: {args.file}", file=sys.stderr)
        sys.exit(1)

    content = load_file(args.file)

    rules = []
    if args.type == 'iptables':
        iptables_parser = IptablesParser()
        rules = iptables_parser.parse(content, args.ipv6)
    else:
        nftables_parser = NftablesParser()
        rules = nftables_parser.parse(content)

    if not rules:
        print("警告: 未解析到任何规则", file=sys.stderr)
        sys.exit(0)

    print(f"已解析 {len(rules)} 条规则")

    if args.verbose:
        print("\n规则解析详情:")
        for rule in rules:
            print(f"\n规则 {rule.id}:")
            print(f"  表: {rule.table}, 链: {rule.chain}")
            print(f"  协议: {rule.protocol}")
            print(f"  源IP: {rule.source_ip}")
            print(f"  目的IP: {rule.dest_ip}")
            print(f"  目的端口: {rule.dest_port_range}")
            print(f"  动作: {rule.action.value}")
            print(f"  原始行: {rule.original_line}")

    analyzer = RuleAnalyzer()
    result = analyzer.analyze(rules)

    report_generator = ReportGenerator()
    report = report_generator.generate_text_report(result, rules)

    if args.output:
        try:
            with open(args.output, 'w', encoding='utf-8') as f:
                f.write(report)
            print(f"\n报告已保存到: {args.output}")
        except Exception as e:
            print(f"错误: 无法写入输出文件: {e}", file=sys.stderr)
            print("\n" + report)
    else:
        print("\n" + report)

    if result.redundant_rules or result.conflict_rules or result.broad_rules:
        sys.exit(2)
    else:
        sys.exit(0)


if __name__ == '__main__':
    main()
