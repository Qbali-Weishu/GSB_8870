#!/usr/bin/env python3
import argparse
import sys
import os
from typing import List, Dict, Tuple, Any, Optional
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
    source_ports: List[int] = field(default_factory=list)
    dest_ip: str = "0.0.0.0/0"
    dest_port_range: Tuple[int, int] = (0, 65535)
    dest_ports: List[int] = field(default_factory=list)
    state: List[str] = field(default_factory=list)
    interface_in: str = ""
    interface_out: str = ""
    extra_params: Dict[str, Any] = field(default_factory=dict)
    is_ipv6: bool = False
    line_number: int = 0
    uses_multiport: bool = False

    def get_source_port_list(self) -> List[int]:
        if self.source_ports:
            return self.source_ports
        return list(range(self.source_port_range[0], self.source_port_range[1] + 1))

    def get_dest_port_list(self) -> List[int]:
        if self.dest_ports:
            return self.dest_ports
        return list(range(self.dest_port_range[0], self.dest_port_range[1] + 1))


@dataclass
class RedundantRuleInfo:
    redundant_rule: FirewallRule
    covering_rule: FirewallRule
    table: str
    chain: str


@dataclass
class ConflictRuleInfo:
    earlier_rule: FirewallRule
    later_rule: FirewallRule
    effective_rule: FirewallRule
    table: str
    chain: str
    conflict_type: str
    suggestion: str


@dataclass
class BroadRuleInfo:
    rule: FirewallRule
    table: str
    chain: str
    risk: str
    has_specific_deny: bool
    deny_rules: List[FirewallRule]


@dataclass
class AuditResult:
    redundant_rules: Dict[Tuple[str, str], List[RedundantRuleInfo]] = field(default_factory=lambda: defaultdict(list))
    conflict_rules: Dict[Tuple[str, str], List[ConflictRuleInfo]] = field(default_factory=lambda: defaultdict(list))
    broad_rules: Dict[Tuple[str, str], List[BroadRuleInfo]] = field(default_factory=lambda: defaultdict(list))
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
        in_multiport = False
        multiport_dports = []
        multiport_sports = []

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
                    if in_multiport:
                        multiport_sports.extend(self._parse_multiport_list(parts[i + 1]))
                    else:
                        rule.source_port_range = self._parse_port_range(parts[i + 1])
                    i += 2
                    continue

            if part in ('--dport', '--destination-port'):
                if i + 1 < len(parts):
                    if in_multiport:
                        multiport_dports.extend(self._parse_multiport_list(parts[i + 1]))
                    else:
                        rule.dest_port_range = self._parse_port_range(parts[i + 1])
                    i += 2
                    continue

            if part in ('--state'):
                if i + 1 < len(parts):
                    rule.state = [s.strip().upper() for s in parts[i + 1].split(',')]
                    i += 2
                    continue

            if part in ('-m', '--match'):
                if i + 1 < len(parts):
                    match_type = parts[i + 1].lower()
                    if match_type == 'multiport':
                        in_multiport = True
                        rule.uses_multiport = True
                    rule.extra_params[f'match_{match_type}'] = True
                    i += 2
                    continue

            if part in ('--sports', '--source-ports'):
                if i + 1 < len(parts):
                    multiport_sports.extend(self._parse_multiport_list(parts[i + 1]))
                    rule.uses_multiport = True
                    i += 2
                    continue

            if part in ('--dports', '--destination-ports'):
                if i + 1 < len(parts):
                    multiport_dports.extend(self._parse_multiport_list(parts[i + 1]))
                    rule.uses_multiport = True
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

        if multiport_dports:
            rule.dest_ports = multiport_dports
            if multiport_dports:
                rule.dest_port_range = (min(multiport_dports), max(multiport_dports))

        if multiport_sports:
            rule.source_ports = multiport_sports
            if multiport_sports:
                rule.source_port_range = (min(multiport_sports), max(multiport_sports))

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

    def _parse_multiport_list(self, port_str: str) -> List[int]:
        ports = []
        for part in port_str.split(','):
            part = part.strip()
            if ':' in part or '-' in part:
                sep = ':' if ':' in part else '-'
                p = part.split(sep)
                start = int(p[0].strip()) if p[0].strip() else 0
                end = int(p[1].strip()) if len(p) > 1 and p[1].strip() else 65535
                ports.extend(range(start, end + 1))
            else:
                ports.append(int(part))
        return sorted(set(ports))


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

        dport_match = re.search(r'(?:tcp|udp)\s+dport\s+([^"\s]+)', line, re.IGNORECASE)
        if dport_match:
            dport_val = dport_match.group(1).strip().strip('{').strip('}').strip()
            if '{' in dport_match.group(1) or ',' in dport_val:
                rule.uses_multiport = True
                rule.dest_ports = self._parse_nft_multiport(dport_val)
                if rule.dest_ports:
                    rule.dest_port_range = (min(rule.dest_ports), max(rule.dest_ports))
            else:
                rule.dest_port_range = self._parse_port_range(dport_val)

        sport_match = re.search(r'(?:tcp|udp)\s+sport\s+([^"\s]+)', line, re.IGNORECASE)
        if sport_match:
            sport_val = sport_match.group(1).strip().strip('{').strip('}').strip()
            if '{' in sport_match.group(1) or ',' in sport_val:
                rule.uses_multiport = True
                rule.source_ports = self._parse_nft_multiport(sport_val)
                if rule.source_ports:
                    rule.source_port_range = (min(rule.source_ports), max(rule.source_ports))
            else:
                rule.source_port_range = self._parse_port_range(sport_val)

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

    def _parse_nft_multiport(self, port_str: str) -> List[int]:
        ports = []
        port_str = port_str.strip('{}').strip()
        for part in port_str.split(','):
            part = part.strip()
            if '-' in part:
                p = part.split('-')
                start = int(p[0].strip())
                end = int(p[1].strip()) if len(p) > 1 else start
                ports.extend(range(start, end + 1))
            else:
                ports.append(int(part))
        return sorted(set(ports))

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

    def cidr_overlaps(self, cidr1: str, cidr2: str) -> bool:
        if cidr1 == "0.0.0.0/0" or cidr1 == "::/0":
            return True
        if cidr2 == "0.0.0.0/0" or cidr2 == "::/0":
            return True

        try:
            return self.ip_in_cidr(cidr1.split('/')[0], cidr2) or self.ip_in_cidr(cidr2.split('/')[0], cidr1)
        except:
            return True

    def port_range_contains(self, range1: Tuple[int, int], range2: Tuple[int, int]) -> bool:
        return range1[0] <= range2[0] and range1[1] >= range2[1]

    def port_lists_overlap(self, list1: List[int], list2: List[int]) -> bool:
        set1 = set(list1)
        set2 = set(list2)
        return len(set1 & set2) > 0

    def port_list_contains(self, list1: List[int], list2: List[int]) -> bool:
        set1 = set(list1)
        set2 = set(list2)
        return set2.issubset(set1)

    def protocol_matches(self, proto1: str, proto2: str) -> bool:
        if proto1 == 'all' or proto2 == 'all':
            return True
        return proto1 == proto2

    def is_redundant(self, earlier_rule: FirewallRule, later_rule: FirewallRule) -> bool:
        if earlier_rule.table != later_rule.table or earlier_rule.chain != later_rule.chain:
            return False

        if earlier_rule.action != later_rule.action:
            return False

        if not self.protocol_matches(earlier_rule.protocol, later_rule.protocol):
            return False

        if not self.cidr_contains(earlier_rule.source_ip, later_rule.source_ip):
            return False

        if not self.cidr_contains(earlier_rule.dest_ip, later_rule.dest_ip):
            return False

        if earlier_rule.uses_multiport and later_rule.uses_multiport:
            if not self.port_list_contains(earlier_rule.get_source_port_list(), later_rule.get_source_port_list()):
                return False
            if not self.port_list_contains(earlier_rule.get_dest_port_list(), later_rule.get_dest_port_list()):
                return False
        else:
            if not self.port_range_contains(earlier_rule.source_port_range, later_rule.source_port_range):
                return False
            if not self.port_range_contains(earlier_rule.dest_port_range, later_rule.dest_port_range):
                return False

        if earlier_rule.interface_in and later_rule.interface_in:
            if earlier_rule.interface_in != later_rule.interface_in and earlier_rule.interface_in != '+':
                return False
        elif earlier_rule.interface_in and not later_rule.interface_in:
            return False

        if earlier_rule.interface_out and later_rule.interface_out:
            if earlier_rule.interface_out != later_rule.interface_out and earlier_rule.interface_out != '+':
                return False
        elif earlier_rule.interface_out and not later_rule.interface_out:
            return False

        if earlier_rule.state and later_rule.state:
            if not set(later_rule.state).issubset(set(earlier_rule.state)):
                return False
        elif earlier_rule.state and not later_rule.state:
            return False

        return True

    def find_redundant_rules(self, rules: List[FirewallRule]) -> Dict[Tuple[str, str], List[RedundantRuleInfo]]:
        result = defaultdict(list)
        seen_redundant = set()

        for later_idx in range(len(rules)):
            later_rule = rules[later_idx]
            
            for earlier_idx in range(later_idx):
                earlier_rule = rules[earlier_idx]
                
                if later_rule.id in seen_redundant:
                    continue
                
                if self.is_redundant(earlier_rule, later_rule):
                    key = (later_rule.table, later_rule.chain)
                    info = RedundantRuleInfo(
                        redundant_rule=later_rule,
                        covering_rule=earlier_rule,
                        table=later_rule.table,
                        chain=later_rule.chain
                    )
                    result[key].append(info)
                    seen_redundant.add(later_rule.id)
                    break

        return result

    def has_conflict(self, rule1: FirewallRule, rule2: FirewallRule) -> Tuple[bool, str, str, FirewallRule]:
        if rule1.table != rule2.table or rule1.chain != rule2.chain:
            return False, "", "", None

        if rule1.action == rule2.action:
            return False, "", "", None

        if 'RELATED' in rule1.state or 'ESTABLISHED' in rule1.state:
            return False, "", "", None
        if 'RELATED' in rule2.state or 'ESTABLISHED' in rule2.state:
            return False, "", "", None

        if rule1.interface_in == 'lo' or rule2.interface_in == 'lo':
            return False, "", "", None

        earlier_rule = rule1 if rule1.id < rule2.id else rule2
        later_rule = rule2 if rule1.id < rule2.id else rule1

        if later_rule.action in (RuleAction.DROP, RuleAction.REJECT):
            if (later_rule.source_ip == "0.0.0.0/0" and later_rule.dest_ip == "0.0.0.0/0" and
                later_rule.protocol == 'all' and later_rule.source_port_range == (0, 65535) and
                later_rule.dest_port_range == (0, 65535) and not later_rule.interface_in and
                not later_rule.interface_out and not later_rule.state):
                if earlier_rule.action == RuleAction.ACCEPT:
                    return False, "", "", None

        if not self.protocol_matches(rule1.protocol, rule2.protocol):
            return False, "", "", None

        source_overlap = self.cidr_overlaps(rule1.source_ip, rule2.source_ip)
        dest_overlap = self.cidr_overlaps(rule1.dest_ip, rule2.dest_ip)
        
        if rule1.uses_multiport and rule2.uses_multiport:
            port_overlap = self.port_lists_overlap(rule1.get_dest_port_list(), rule2.get_dest_port_list())
        else:
            port_overlap = self.port_ranges_overlap(rule1.dest_port_range, rule2.dest_port_range)

        if not (source_overlap and dest_overlap and port_overlap):
            return False, "", "", None

        effective_rule = earlier_rule
        shadowed_rule = later_rule

        if effective_rule.action == RuleAction.ACCEPT and shadowed_rule.action in (RuleAction.DROP, RuleAction.REJECT):
            conflict_type = f"规则{effective_rule.id}(ACCEPT)在规则{shadowed_rule.id}({shadowed_rule.action.value})之前，拒绝规则被屏蔽"
            suggestion = f"规则{effective_rule.id}(ACCEPT)先生效，规则{shadowed_rule.id}({shadowed_rule.action.value})被覆盖。建议：如果需要阻止该流量，应将{shadowed_rule.id}移到{effective_rule.id}之前；如果需要允许，则删除{shadowed_rule.id}"
        elif effective_rule.action in (RuleAction.DROP, RuleAction.REJECT) and shadowed_rule.action == RuleAction.ACCEPT:
            conflict_type = f"规则{effective_rule.id}({effective_rule.action.value})在规则{shadowed_rule.id}(ACCEPT)之前，允许规则被屏蔽"
            suggestion = f"规则{effective_rule.id}({effective_rule.action.value})先生效，规则{shadowed_rule.id}(ACCEPT)被覆盖。建议：如果需要允许该流量，应将{shadowed_rule.id}移到{effective_rule.id}之前；如果需要阻止，则删除{shadowed_rule.id}"
        else:
            conflict_type = f"规则{rule1.id}({rule1.action.value})与规则{rule2.id}({rule2.action.value})动作冲突"
            suggestion = f"规则{effective_rule.id}先生效，规则{shadowed_rule.id}被覆盖。请根据实际需求调整规则顺序或删除冗余规则"

        return True, conflict_type, suggestion, effective_rule

    def port_ranges_overlap(self, range1: Tuple[int, int], range2: Tuple[int, int]) -> bool:
        return not (range1[1] < range2[0] or range2[1] < range1[0])

    def find_conflict_rules(self, rules: List[FirewallRule]) -> Dict[Tuple[str, str], List[ConflictRuleInfo]]:
        result = defaultdict(list)
        seen_pairs = set()

        for i in range(len(rules)):
            for j in range(i + 1, len(rules)):
                rule1 = rules[i]
                rule2 = rules[j]

                pair_key = (min(rule1.id, rule2.id), max(rule1.id, rule2.id))
                if pair_key in seen_pairs:
                    continue

                has_conflict, conflict_type, suggestion, effective_rule = self.has_conflict(rule1, rule2)
                if has_conflict:
                    key = (rule1.table, rule1.chain)
                    info = ConflictRuleInfo(
                        earlier_rule=rule1,
                        later_rule=rule2,
                        effective_rule=effective_rule,
                        table=rule1.table,
                        chain=rule1.chain,
                        conflict_type=conflict_type,
                        suggestion=suggestion
                    )
                    result[key].append(info)
                    seen_pairs.add(pair_key)

        return result

    def is_specific_deny_for_broad(self, broad_rule: FirewallRule, deny_rule: FirewallRule) -> bool:
        if broad_rule.table != deny_rule.table or broad_rule.chain != deny_rule.chain:
            return False

        if deny_rule.action not in (RuleAction.DROP, RuleAction.REJECT):
            return False

        if not self.protocol_matches(broad_rule.protocol, deny_rule.protocol):
            return False

        if not self.cidr_contains(broad_rule.source_ip, deny_rule.source_ip):
            return False

        if not self.cidr_contains(broad_rule.dest_ip, deny_rule.dest_ip):
            return False

        if broad_rule.uses_multiport and deny_rule.uses_multiport:
            if not self.port_lists_overlap(broad_rule.get_dest_port_list(), deny_rule.get_dest_port_list()):
                return False
        else:
            if not self.port_ranges_overlap(broad_rule.dest_port_range, deny_rule.dest_port_range):
                return False

        if deny_rule.interface_in and broad_rule.interface_in:
            if deny_rule.interface_in != broad_rule.interface_in and deny_rule.interface_in != '+':
                return False

        if deny_rule.state and broad_rule.state:
            if not set(deny_rule.state).issubset(set(broad_rule.state)):
                return False

        return True

    def find_broad_rules(self, rules: List[FirewallRule]) -> Dict[Tuple[str, str], List[BroadRuleInfo]]:
        result = defaultdict(list)

        for broad_idx, rule in enumerate(rules):
            if rule.action != RuleAction.ACCEPT:
                continue

            if 'RELATED' in rule.state or 'ESTABLISHED' in rule.state:
                continue

            if rule.interface_in and rule.interface_in != '+':
                continue

            if rule.source_ip not in ("0.0.0.0/0", "::/0"):
                continue

            if rule.protocol in ('icmp', 'icmpv6', 'gre', 'esp', 'ah'):
                continue

            sensitive_ports_found = []
            dest_ports = rule.get_dest_port_list()
            for port, service in self.sensitive_ports.items():
                if port in dest_ports or (rule.dest_port_range[0] <= port <= rule.dest_port_range[1]):
                    sensitive_ports_found.append(f"{port}({service})")

            if not sensitive_ports_found:
                if not (rule.dest_port_range == (0, 65535) or 
                       (rule.dest_port_range[0] <= 1 and rule.dest_port_range[1] >= 1024)):
                    continue

            related_deny_rules = []
            for later_idx in range(broad_idx + 1, len(rules)):
                later_rule = rules[later_idx]
                if self.is_specific_deny_for_broad(rule, later_rule):
                    related_deny_rules.append(later_rule)

            has_specific_deny = len(related_deny_rules) > 0

            risk_parts = []
            if sensitive_ports_found:
                risk_parts.append(f"允许所有来源访问敏感端口: {', '.join(sensitive_ports_found)}")
            if rule.dest_port_range == (0, 65535):
                risk_parts.append("允许所有来源访问所有端口")
            elif rule.dest_port_range[0] <= 1 and rule.dest_port_range[1] >= 1024:
                risk_parts.append(f"允许所有来源访问大范围端口 ({rule.dest_port_range[0]}-{rule.dest_port_range[1]})")
            
            if has_specific_deny:
                risk_parts.append(f"注意: 后续有{len(related_deny_rules)}条拒绝规则可能覆盖此规则的部分流量")
            
            risk = "；".join(risk_parts)

            key = (rule.table, rule.chain)
            info = BroadRuleInfo(
                rule=rule,
                table=rule.table,
                chain=rule.chain,
                risk=risk,
                has_specific_deny=has_specific_deny,
                deny_rules=related_deny_rules
            )
            result[key].append(info)

        return result

    def analyze(self, rules: List[FirewallRule]) -> AuditResult:
        result = AuditResult()

        result.redundant_rules = self.find_redundant_rules(rules)
        result.conflict_rules = self.find_conflict_rules(rules)
        result.broad_rules = self.find_broad_rules(rules)

        total_redundant = sum(len(v) for v in result.redundant_rules.values())
        total_conflict = sum(len(v) for v in result.conflict_rules.values())
        total_broad = sum(len(v) for v in result.broad_rules.values())

        result.statistics = {
            "total_rules": len(rules),
            "redundant_count": total_redundant,
            "conflict_count": total_conflict,
            "broad_count": total_broad,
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
        lines.append(f"  - 冗余规则: {result.statistics['redundant_count']} 条")
        lines.append(f"  - 冲突规则: {result.statistics['conflict_count']} 对")
        lines.append(f"  - 宽泛规则: {result.statistics['broad_count']} 条")
        lines.append("")

        if result.redundant_rules:
            lines.append("-" * 80)
            lines.append("二、冗余规则分析")
            lines.append("-" * 80)
            lines.append("")
            lines.append("说明：以下规则被其之前的规则完全覆盖，由于iptables/nftables按顺序匹配，")
            lines.append("      这些后续规则永远不会被触发，可以安全删除。")
            lines.append("")

            for (table, chain), infos in sorted(result.redundant_rules.items()):
                lines.append(f"【表: {table} | 链: {chain}】")
                lines.append("-" * 80)
                
                for i, info in enumerate(infos, 1):
                    lines.append(f"")
                    lines.append(f"  冗余规则 #{i}:")
                    lines.append(f"    规则ID: {info.redundant_rule.id}")
                    lines.append(f"    原始行: {info.redundant_rule.original_line}")
                    lines.append(f"    行号: {info.redundant_rule.line_number}")
                    lines.append(f"")
                    lines.append(f"    覆盖规则 (在第{info.covering_rule.id}条，行号{info.covering_rule.line_number}):")
                    lines.append(f"    原始行: {info.covering_rule.original_line}")
                    lines.append(f"")
                    lines.append(f"    结论: 规则{info.redundant_rule.id}被规则{info.covering_rule.id}完全覆盖，可以删除规则{info.redundant_rule.id}")
                    lines.append("")
                
                lines.append("")

        if result.conflict_rules:
            lines.append("-" * 80)
            lines.append("三、冲突规则分析")
            lines.append("-" * 80)
            lines.append("")
            lines.append("说明：以下规则对存在动作冲突。iptables/nftables按顺序匹配，先匹配的规则生效。")
            lines.append("      报告明确指出哪条规则实际生效，并给出修改建议。")
            lines.append("")

            for (table, chain), infos in sorted(result.conflict_rules.items()):
                lines.append(f"【表: {table} | 链: {chain}】")
                lines.append("-" * 80)
                
                for i, info in enumerate(infos, 1):
                    lines.append(f"")
                    lines.append(f"  冲突规则对 #{i}:")
                    lines.append(f"    冲突描述: {info.conflict_type}")
                    lines.append(f"")
                    lines.append(f"    规则 {info.earlier_rule.id} (先出现，行号{info.earlier_rule.line_number}):")
                    lines.append(f"      原始行: {info.earlier_rule.original_line}")
                    lines.append(f"      动作: {info.earlier_rule.action.value}")
                    lines.append(f"")
                    lines.append(f"    规则 {info.later_rule.id} (后出现，行号{info.later_rule.line_number}):")
                    lines.append(f"      原始行: {info.later_rule.original_line}")
                    lines.append(f"      动作: {info.later_rule.action.value}")
                    lines.append(f"")
                    lines.append(f"    实际生效规则: 规则{info.effective_rule.id} ({info.effective_rule.action.value})")
                    lines.append(f"")
                    lines.append(f"    建议: {info.suggestion}")
                    lines.append("")
                
                lines.append("")

        if result.broad_rules:
            lines.append("-" * 80)
            lines.append("四、宽泛规则分析")
            lines.append("-" * 80)
            lines.append("")
            lines.append("说明：以下规则过于宽松，允许所有来源(0.0.0.0/0)访问敏感端口或大范围端口。")
            lines.append("      同时检查后续是否有更具体的拒绝规则可能覆盖此规则的部分流量。")
            lines.append("")

            for (table, chain), infos in sorted(result.broad_rules.items()):
                lines.append(f"【表: {table} | 链: {chain}】")
                lines.append("-" * 80)
                
                for i, info in enumerate(infos, 1):
                    lines.append(f"")
                    lines.append(f"  宽泛规则 #{i}:")
                    lines.append(f"    规则ID: {info.rule.id}")
                    lines.append(f"    原始行: {info.rule.original_line}")
                    lines.append(f"    行号: {info.rule.line_number}")
                    lines.append(f"")
                    lines.append(f"    风险分析: {info.risk}")
                    lines.append(f"")
                    
                    if info.has_specific_deny:
                        lines.append(f"    相关拒绝规则 (在本规则之后):")
                        for deny_rule in info.deny_rules:
                            lines.append(f"      - 规则{deny_rule.id} (行号{deny_rule.line_number}): {deny_rule.original_line}")
                        lines.append(f"")
                    
                    lines.append(f"    建议:")
                    if info.has_specific_deny:
                        lines.append(f"      注意: 虽然后续有拒绝规则，但iptables先匹配先生效，本ACCEPT规则会先匹配到流量。")
                        lines.append(f"      建议将拒绝规则移到本规则之前，或者收紧本规则的来源IP限制。")
                    lines.append(f"      1. 限制来源IP地址范围，而不是使用 0.0.0.0/0 或 ::/0")
                    lines.append(f"      2. 如果必须开放服务，考虑只允许特定IP段访问（如: 192.168.0.0/16, 10.0.0.0/8）")
                    lines.append(f"      3. 使用VPN或跳板机访问敏感服务，配置fail2ban防止暴力破解")
                    lines.append("")
                
                lines.append("")

        lines.append("-" * 80)
        lines.append("五、优化建议汇总")
        lines.append("-" * 80)
        lines.append("")

        if not result.redundant_rules and not result.conflict_rules and not result.broad_rules:
            lines.append("  ✓ 未发现明显的规则问题，规则集状态良好。")
            lines.append("")
        else:
            if result.redundant_rules:
                lines.append("  1. 冗余规则清理:")
                all_redundant_ids = []
                for infos in result.redundant_rules.values():
                    for info in infos:
                        all_redundant_ids.append(info.redundant_rule.id)
                all_redundant_ids = sorted(set(all_redundant_ids))
                lines.append(f"     以下规则被前面的规则完全覆盖，建议删除:")
                lines.append(f"       规则ID: {', '.join(map(str, all_redundant_ids))}")
                lines.append("     注意: 删除前请备份规则，并验证业务不受影响。")
                lines.append("")

            if result.conflict_rules:
                lines.append("  2. 冲突规则处理:")
                lines.append("     按规则顺序，先出现的规则先生效。请检查以下冲突对:")
                conflict_count = 0
                for (table, chain), infos in sorted(result.conflict_rules.items()):
                    for info in infos:
                        conflict_count += 1
                        lines.append(f"     {conflict_count}. 表{table}链{chain}: 规则{info.earlier_rule.id}({info.earlier_rule.action.value}) vs 规则{info.later_rule.id}({info.later_rule.action.value})")
                        lines.append(f"        生效: 规则{info.effective_rule.id}")
                        lines.append(f"        建议: {info.suggestion[:80]}...")
                lines.append("")

            if result.broad_rules:
                lines.append("  3. 宽泛规则收紧:")
                broad_count = 0
                for (table, chain), infos in sorted(result.broad_rules.items()):
                    for info in infos:
                        broad_count += 1
                        lines.append(f"     {broad_count}. 表{table}链{chain}: 规则{info.rule.id}")
                        lines.append(f"        原始行: {info.rule.original_line}")
                        if info.has_specific_deny:
                            lines.append(f"        注意: 后续有{len(info.deny_rules)}条拒绝规则，但本规则先匹配生效")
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

  # 显示详细的规则解析信息
  python3 fw_audit.py --type iptables --file rules.txt --verbose

功能说明:
  - 冗余规则: 按顺序检测，只有后面的规则被前面的完全覆盖才算冗余
  - 冲突规则: 明确指出哪条规则先匹配生效，并给出具体修改建议
  - 宽泛规则: 检测允许所有来源访问敏感端口的规则，并检查后续是否有拒绝规则
  - 支持multiport等常用匹配模块
  - 按表和链分组显示问题，避免跨表链混淆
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
            print(f"  行号: {rule.line_number}")
            print(f"  协议: {rule.protocol}")
            print(f"  源IP: {rule.source_ip}")
            print(f"  目的IP: {rule.dest_ip}")
            print(f"  目的端口: {rule.dest_port_range}")
            if rule.uses_multiport:
                print(f"  目的端口列表: {rule.dest_ports}")
            print(f"  动作: {rule.action.value}")
            print(f"  入接口: {rule.interface_in or '无'}")
            print(f"  状态: {rule.state or '无'}")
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

    if result.statistics['redundant_count'] > 0 or result.statistics['conflict_count'] > 0 or result.statistics['broad_count'] > 0:
        sys.exit(2)
    else:
        sys.exit(0)


if __name__ == '__main__':
    main()
