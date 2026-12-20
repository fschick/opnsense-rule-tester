#!/usr/bin/env python3
"""Simulate a new connection against the loaded OPNsense (pf) ruleset.

Called by configd: opnsense-rule-tester.py interface source_port source destination service
"""
import copy
import ipaddress
import json
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass, field, replace
from pathlib import Path

PROTO_NAMES = {"1": "icmp", "6": "tcp", "17": "udp", "47": "gre", "50": "esp", "58": "icmp6", "ipv6-icmp": "icmp6"}

# Words that do not influence whether a rule matches a new connection.
IGNORED_WORDS = {"drop", "return", "return-rst", "log", "all", "keep", "modulate", "synproxy",
                 "no", "state", "allow-opts", "rdr", "nat", "binat", "pass"}
IGNORED_WITH_VALUE = {"ridentifier", "tag", "queue", "dnqueue", "dnpipe", "rtable", "set", "prio"}
UNSUPPORTED_WITH_VALUE = {"!", "tagged", "user", "group", "tos", "code", "received-on",
                          "probability", "os"}
PING_TYPES = {None, "echoreq", "8", "128"}
RANDOM_PORT = 50000  # stands for any port a client or source NAT picks
MAX_POOL = 16  # addresses of a NAT pool to try
MAX_NEAR = 5  # near misses to show
MAX_REASONS = 10  # reasons to show for the rule to test
# pf tables that are empty in normal operation.
SYSTEM_TABLES = {"sshlockout", "virusprot"}


class RuleTesterError(Exception):
    pass


class UnreadableOutput(RuleTesterError):
    """A command printed something else than expected, for example after an update."""

    def __init__(self, command):
        super().__init__(f'the output of "{command}" could not be read; '
                         "this version of OPNsense may not be supported")


class Unknown(Exception):
    """The data from the firewall does not allow a decision."""


# -------------------------------------------------- output of export-rules.sh

@dataclass
class Interface:
    name: str
    description: str = ""
    groups: set = field(default_factory=set)
    addresses: list = field(default_factory=list)

    def __str__(self):
        return f"{self.description} [{self.name}]" if self.description else self.name


def parse_ip(text):
    return ipaddress.ip_address(text.split("%")[0])


def parse_network(text):
    address, _, prefix = text.partition("/")
    address = address.split("%")[0]
    return ipaddress.ip_network(f"{address}/{prefix}" if prefix else address, strict=False)


def is_ipv6_link_local(ip):
    return ip.version == 6 and ip.is_link_local


class Firewall:
    def __init__(self, text):
        sections, tables, current = {}, {}, None
        for line in text.splitlines():
            if line.startswith("##TABLE "):
                current = tables.setdefault(line[8:].strip(), [])
            elif line.startswith("##ERROR "):
                raise RuleTesterError(f'"{line[8:]}" failed on the firewall')
            elif line.startswith("##"):
                current = sections.setdefault(line[2:].strip(), [])
            elif current is not None and line.strip():
                current.append(line.rstrip())
        if "END" not in sections:
            raise RuleTesterError("the firewall rules could not be read completely")
        if not sections.get("RULES"):
            raise RuleTesterError("no firewall rules are loaded")

        self._table_lines, self._tables = tables, {}
        # name -> (type, enabled, number of entries) as configured in the web interface
        self.aliases = {}
        for line in sections.get("ALIASES", []):
            name, kind, enabled, count = line.split("|")
            self.aliases[name] = (kind, enabled == "1", int(count))
        self.descriptions = dict(
            line.split("|", 1) for line in sections.get("DESCRIPTIONS", []) if "|" in line)
        self.version = "".join(sections.get("VERSION", []))
        self.tested_version = "".join(sections.get("TESTEDVERSION", []))
        self.interfaces = self._parse("ifconfig", self._parse_interfaces, sections.get("INTERFACES"))
        self.routes = self._parse("netstat -rn", self._parse_routes, sections.get("ROUTES"))
        self.unknown_lines = []  # lines that could decide, but cannot be understood
        self.rules = self._parse_rules(sections["RULES"])
        nat_lines = [line.strip() for line in sections.get("NAT", [])]
        if not nat_lines and sections.get("NATDESCRIPTIONS"):
            raise UnreadableOutput("pfctl -sn")  # the configuration does have NAT rules
        self.nat = self._parse_nat_rules(nat_lines)
        self.nat_descriptions = {}
        for line in sections.get("NATDESCRIPTIONS", []):
            text, _, description = line.partition(" # ")
            self.nat_descriptions.setdefault(text.strip(), description)
        self.anchors = [line for line in [r.text for r in self.rules] + nat_lines
                        if re.match(r"\S*anchor ", line)]

    def table(self, name):
        """Entries of a table as (network, negated); None if it does not exist."""
        if name not in self._tables and name in self._table_lines:
            # Parsed on demand: the bogon tables are large.
            try:
                self._tables[name] = [(parse_network(line.strip().lstrip("! ")), "!" in line)
                                      for line in self._table_lines[name]]
            except ValueError:
                raise UnreadableOutput(f"pfctl -t {name} -T show") from None
        return self._tables.get(name)

    def explain_empty(self, name):
        kind, enabled, count = self.aliases.get(name, ("", True, 0))
        if not enabled:
            return "the alias is disabled"
        if count:
            return (f"but has {count} configured "
                    f"{'entry' if count == 1 else 'entries'}: apply the aliases again")
        return "no entries are configured" if kind else ""

    @staticmethod
    def _parse(command, parser, lines):
        try:
            result = parser(lines or [])
        except (ValueError, IndexError):
            result = None
        if not result:
            raise UnreadableOutput(command)
        return result

    @staticmethod
    def _parse_interfaces(lines):
        interfaces, current = {}, None
        for line in lines:
            head = re.match(r"(\S+): flags=", line)
            if head:
                current = interfaces[head[1]] = Interface(head[1])
                continue
            words = line.split()
            if current is None:
                continue
            if words[0] == "description:":
                current.description = line.split(":", 1)[1].strip()
            elif words[0] == "groups:":
                current.groups = set(words[1:])
            elif words[0] in ("inet", "inet6"):
                address, _, prefix = words[1].partition("/")
                if "netmask" in words:
                    prefix = int(words[words.index("netmask") + 1], 16).bit_count()
                elif "prefixlen" in words:
                    prefix = words[words.index("prefixlen") + 1]
                address = address.split("%")[0]
                current.addresses.append(
                    ipaddress.ip_interface(f"{address}/{prefix}" if prefix else address))
        return interfaces

    @staticmethod
    def _parse_routes(lines):
        routes, default, column = [], "0.0.0.0/0", 3
        for line in lines:
            words = line.split()
            if line.startswith("Internet"):
                default = "::/0" if line.startswith("Internet6") else "0.0.0.0/0"
            elif words[0] == "Destination":
                column = words.index("Netif")
            elif len(words) > column:
                try:
                    target = default if words[0] == "default" else words[0]
                    routes.append((parse_network(target), words[column]))
                except ValueError:
                    continue
        return routes

    def _parse_rules(self, lines):
        # pf numbers filter rules separately from scrub rules; anchors count as filter rules.
        rules, number = [], 0
        for line in map(str.strip, lines):
            if re.match(r"(no )?scrub(-anchor)?\b", line):
                continue
            if not re.match(r"(pass|block|match|anchor)\b", line) \
                    or re.match(r"match .*\b(nat|rdr|binat|af)-to\b", line):
                self.unknown_lines.append(line)
            else:
                self._add(rules, Rule, number, line)
            number += 1
        return rules

    def _parse_nat_rules(self, lines):
        rules, counts = [], {}
        for line in lines:
            kind = re.match(r"(?:no )?(rdr|nat|binat) ", line)
            if kind:  # pf numbers each kind separately
                number = counts[kind[1]] = counts.get(kind[1], -1) + 1
                self._add(rules, NatRule, number, line)
            elif not re.match(r"\S*anchor ", line):
                self.unknown_lines.append(line)
        return rules

    def _add(self, rules, kind, number, line):
        try:
            rules.append(kind(number, line))
        except (ValueError, IndexError):
            self.unknown_lines.append(line)

    def is_local(self, ip):
        return any(a.ip == ip for i in self.interfaces.values() for a in i.addresses)

    def route(self, ip):
        hits = [(net.prefixlen, name) for net, name in self.routes
                if net.version == ip.version and ip in net]
        return max(hits, key=lambda hit: hit[0])[1] if hits else None

    def interface_addresses(self, text, version):
        """Interface addresses for "self", "vlan01", "vlan01:network" or "vlan01:0"."""
        name, *modifiers = text.split(":")
        if set(modifiers) - {"network", "0"}:
            raise Unknown(f"address ({text}) is not supported")
        interfaces = [i for i in self.interfaces.values()
                      if name in ("self", i.name) or name in i.groups]
        if not interfaces:
            raise Unknown(f"interface {name} does not exist")
        result = []
        for interface in interfaces:
            # As in pf, "network" and "0" leave out the link-local addresses of IPv6.
            addresses = [a for a in interface.addresses if a.version == version
                         and not (modifiers and is_ipv6_link_local(a.ip))]
            result += addresses[:1] if "0" in modifiers else addresses
        return result

    def describe(self, rule):
        if isinstance(rule, NatRule):
            return self.nat_descriptions.get(rule.text) or "(no description)"
        if re.fullmatch(r"[0-9a-f-]{32,36}|", rule.label):  # generated ID
            return self.descriptions.get(rule.label) or "(no description)"
        return self.descriptions.get(rule.label) or rule.label

    def interface_name(self, name):
        return str(self.interfaces.get(name, name))


# ---------------------------------------------------------------------- rules

class Rule:
    """One line of `pfctl -sr` or `pfctl -sn`, split into its conditions."""

    def __init__(self, number, text):
        self.number, self.text = number, text
        self.direction = self.interface = self.family = self.proto = None
        self.source = self.source_port = self.target = self.target_port = None
        self.label, self.gateway_interface, self.icmp_type = "", None, None
        self.quick, self.unsupported = False, []
        lexer = shlex.shlex(text.split(" -> ")[0], posix=True)
        lexer.whitespace_split, lexer.commenters = True, ""
        self._words = list(lexer)
        self.action = self._words.pop(0)
        if self.action != "anchor":
            self._parse()

    def _next(self):
        return self._words[0] if self._words else None

    def _take(self):
        if not self._words:
            raise ValueError("the rule ends too early")
        return self._words.pop(0)

    def _take_negatable(self):
        word = self._take()
        return f"!{self._take()}" if word == "!" else word

    def _take_group(self, word=None):
        """Read one value; "(a b)" counts as one."""
        words = [word or self._take()]
        while "(" in words[0] and not words[-1].endswith(")"):
            words.append(self._take())
        return " ".join(words)

    def _take_host(self):
        host = port = None
        if self._next() != "port":
            host = self._take_negatable()
            if self._next() == "-":
                self._take()
                host += f"-{self._take()}"
        if self._next() == "port":
            self._take()
            port = [self._take()]
            if port[0] in ("=", "!=", "<", "<=", ">", ">="):
                port.append(self._take())
            elif self._next() in ("><", "<>"):
                port += [self._take(), self._take()]
        return (None if host == "any" else host), port

    def _parse(self):
        while self._words:
            word = self._take()
            if word in ("in", "out"):
                self.direction = word
            elif word == "quick":
                self.quick = True
            elif word == "on":
                self.interface = self._take_negatable()
            elif word in ("inet", "inet6"):
                self.family = 4 if word == "inet" else 6
            elif word == "proto":
                proto = self._take()
                self.proto = PROTO_NAMES.get(proto, proto)
            elif word == "from":
                self.source, self.source_port = self._take_host()
            elif word == "to":
                self.target, self.target_port = self._take_host()
            elif word == "label":
                self.label = self.label or self._words[0]
                self._take()
            elif word in ("route-to", "dup-to", "reply-to"):
                gateway = self._take_group().strip("()").split()[0]
                if word == "route-to":
                    self.gateway_interface = gateway.split("@")[0]
            elif word == "flags":
                self._parse_flags(self._take())
            elif word in ("icmp-type", "icmp6-type"):
                self.icmp_type = self._take()
            elif word in IGNORED_WITH_VALUE:
                self._take_group()
            elif word in IGNORED_WORDS:
                continue
            elif word.startswith(("(", "return-icmp")):
                self._take_group(word)
            elif word in UNSUPPORTED_WITH_VALUE:
                value = self._take()
                if word == "!":
                    value += f" {self._take()}"
                self.unsupported.append(f"{word} {value}")
            else:
                self.unsupported.append(word)

    def _parse_flags(self, flags):
        # The simulated packet opens a connection: only SYN is set.
        wanted, _, mask = flags.partition("/")
        if flags != "any" and {"S"} & set(mask) != set(wanted):
            self.unsupported.append(f"flags {flags}")


class NatRule(Rule):
    """A translation rule: kind is rdr, nat or binat."""

    def __init__(self, number, text):
        super().__init__(number, text)
        words = text.split()
        self.excluded = words[0] == "no"
        self.kind = words[1] if self.excluded else words[0]
        # "rdr pass": the packet does not go through the filter rules.
        self.skips_filter = not self.excluded and "pass" in words[:words.index("on")
                                                                  if "on" in words else 2]
        pool = re.match(r"(\{.*?\}|\S+)(?: port (\S+))?(.*)", text.partition(" -> ")[2])
        self.pool, self.pool_port, self.options = pool.groups() if pool else ("", None, "")

    def for_incoming(self):
        """A binat rule as it applies to incoming packets: to the external address."""
        rule = copy.copy(self)
        rule.source, rule.source_port = self.target, self.target_port
        rule.target, rule.target_port = self.pool, None
        return rule


@dataclass(frozen=True)
class Packet:
    source: object
    target: object
    proto: str
    source_port: int = None
    target_port: int = None

    def __str__(self):
        return f"{self.source} -> {self.target}, {self.service}"

    @property
    def service(self):
        if self.target_port is None:
            return self.proto.upper()
        return f"{self.proto.upper()} {self.target_port}"


class Matcher:
    def __init__(self, firewall):
        self.firewall = firewall

    def _interface(self, wanted, name):
        interface = self.firewall.interfaces.get(name)
        plain = wanted.lstrip("!")
        hit = plain == name or bool(interface and plain in interface.groups)
        return hit != wanted.startswith("!")

    def _dynamic(self, text, ip):
        whole_network = "network" in text.split(":")
        return any(ip in address.network if whole_network else ip == address.ip
                   for address in self.firewall.interface_addresses(text, ip.version))

    def _table(self, name, ip):
        entries = self.firewall.table(name)
        if entries is None:
            raise Unknown(f"table <{name}> does not exist")
        # As in pf, the most specific entry decides.
        hits = [(net.prefixlen, negated) for net, negated in entries
                if net.version == ip.version and ip in net]
        return bool(hits) and not max(hits, key=lambda hit: hit[0])[1]

    def _host(self, wanted, ip):
        if wanted is None:
            return True
        plain = wanted.lstrip("!")
        if plain.startswith("<"):
            hit = self._table(plain.strip("<>"), ip)
        elif plain.startswith("("):
            hit = self._dynamic(plain.strip("()"), ip)
        else:
            try:
                if "-" in plain:
                    low, high = map(parse_ip, plain.split("-"))
                    hit = low.version == ip.version and low <= ip <= high
                else:
                    network = parse_network(plain)
                    hit = network.version == ip.version and ip in network
            except ValueError:
                raise Unknown(f"address {plain} is not supported") from None
        return hit != wanted.startswith("!")

    def _number(self, text):
        if text.isdigit():
            return int(text)
        raise Unknown(f"port {text} is not supported")

    @staticmethod
    def _port_text(wanted):
        return " ".join(wanted[1:] if wanted[0] == "=" else wanted)

    def _port(self, wanted, port):
        if wanted is None:
            return True
        if port is None:
            return False
        if len(wanted) == 1:
            low, _, high = wanted[0].partition(":")
            return self._number(low) <= port <= self._number(high or low)
        if len(wanted) == 3:
            low, high = self._number(wanted[0]), self._number(wanted[2])
            return low < port < high if wanted[1] == "><" else port < low or port > high
        number = self._number(wanted[1])
        return {"=": port == number, "!=": port != number, "<": port < number,
                "<=": port <= number, ">": port > number, ">=": port >= number}[wanted[0]]

    def check(self, rule, packet, direction, interface):
        """Return (conditions that fail, reasons why the result is uncertain)."""
        checks = {
            "direction": lambda: rule.direction in (None, direction),
            "interface": lambda: not rule.interface or self._interface(rule.interface, interface),
            "IP version": lambda: rule.family in (None, packet.source.version),
            "protocol": lambda: rule.proto in (None, packet.proto),
            "ICMP type": lambda: rule.icmp_type in PING_TYPES,
            "source": lambda: self._host(rule.source, packet.source),
            "source port": lambda: self._port(rule.source_port, packet.source_port),
            "destination": lambda: self._host(rule.target, packet.target),
            "destination port": lambda: self._port(rule.target_port, packet.target_port),
        }
        failed, unknown = [], [f"condition not simulated: {c}" for c in rule.unsupported]
        for name, matches in checks.items():
            try:
                if not matches():
                    failed.append(name)
            except Unknown as error:
                unknown.append(str(error))
        return failed, unknown

    def is_empty(self, host):
        name = (host or "").lstrip("!").strip("<>")
        return (host or "").lstrip("!").startswith("<") and self.firewall.table(name) == []

    def is_swapped(self, rule, packet):
        try:
            return bool(rule.source and rule.target
                        and self._host(rule.source, packet.target)
                        and self._host(rule.target, packet.source))
        except Unknown:
            return False

    def _explain_host(self, wanted, ip):
        plain = wanted.lstrip("!")
        if wanted.startswith("!"):
            return f"rule excludes {plain}, which contains {ip}"
        if not plain.startswith("<"):
            return f"rule wants {plain}, packet has {ip}"
        name = plain.strip("<>")
        entries = self.firewall.table(name)
        if not entries:
            reason = self.firewall.explain_empty(name)
            return f"alias {name} is EMPTY on the firewall" + (f", {reason}" if reason else "")
        text = f"alias {name} ({len(entries)} entries) does not contain {ip}"
        # A neighbour in the same subnet hints at a typing error or an outdated address.
        subnet = ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 64}", strict=False)
        near = [net.network_address for net, negated in entries
                if not negated and net.num_addresses == 1 and net.network_address in subnet]
        if near:
            text += f"; closest entry: {min(near, key=lambda a: abs(int(a) - int(ip)))}"
        return text

    def explain(self, rule, packet, direction, interface, failed):
        """Describe each failed condition in one line."""
        if {"source", "destination"} <= set(failed) and self.is_swapped(rule, packet):
            yield "source and destination are swapped in the rule"
            failed = [name for name in failed if name not in ("source", "destination")]
        for name in failed:
            if name == "direction":
                detail = f"rule is for {rule.direction}, packet goes {direction}"
            elif name == "interface":
                wanted = rule.interface.lstrip("!")
                prefix = "any except " if rule.interface.startswith("!") else ""
                detail = (f"rule is on {prefix}{self.firewall.interface_name(wanted)}, "
                          f"packet is on {self.firewall.interface_name(interface)}")
            elif name == "IP version":
                detail = f"rule is for IPv{rule.family}, packet is IPv{packet.source.version}"
            elif name == "protocol":
                detail = f"rule is for {rule.proto}, packet is {packet.proto}"
            elif name == "ICMP type":
                detail = f"rule is for {rule.icmp_type}, packet is echoreq (ping)"
            elif name == "source":
                detail = self._explain_host(rule.source, packet.source)
            elif name == "destination":
                detail = self._explain_host(rule.target, packet.target)
            elif name == "source port":
                detail = (f"rule wants {self._port_text(rule.source_port)}, but clients use a random "
                          "port; usually this must be any")
            else:
                detail = (f"rule wants {self._port_text(rule.target_port)}, "
                          f"packet has {packet.target_port}")
            yield f"{name}: {detail}"


# ----------------------------------------------------------------- translation

@dataclass
class Translation:
    """Result of the NAT rules for one direction."""
    rule: NatRule = None
    packets: list = field(default_factory=list)  # one per possible address
    uncertain: list = field(default_factory=list)
    near: list = field(default_factory=list)


def map_prefix(ip, network):
    """Keep the host part of ip, replace its network."""
    bits = network.max_prefixlen - network.prefixlen
    host = int(ip) & ((1 << bits) - 1)
    return type(ip)(int(network.network_address) | host)


def pool_addresses(firewall, rule, pool, ip):
    """Addresses that can replace ip; more than one if pf chooses from a pool."""
    result = []
    for entry in pool.strip("{} ").replace(",", " ").split():
        if entry.startswith("("):
            result += [a.ip for a in firewall.interface_addresses(entry.strip("()"), ip.version)]
            continue
        if entry.startswith("<"):
            networks = firewall.table(entry.strip("<>"))
            if networks is None:
                raise Unknown(f"table {entry} does not exist")
            networks = [network for network, negated in networks if not negated]
        else:
            try:
                networks = [parse_network(entry)]
            except ValueError:
                raise Unknown(f"address {entry} is not supported") from None
        for network in networks:
            if network.version != ip.version:
                continue
            if rule.kind == "binat" or "bitmask" in rule.options:
                result.append(map_prefix(ip, network))
            else:
                for number in range(min(network.num_addresses, MAX_POOL)):
                    result.append(network.network_address + number)
    if not result:
        raise Unknown(f"the translation target {pool} has no address")
    return result[:MAX_POOL]


def translated_port(matcher, rule, port):
    if port is None or not rule.pool_port:
        return port
    low, _, high = rule.pool_port.partition(":")
    low = matcher._number(low)
    if not high:
        return low
    first = rule.target_port[0].partition(":")[0] if len(rule.target_port or []) == 1 else None
    offset = port - matcher._number(first) if first else 0
    return low + offset % (matcher._number(high) - low + 1)


def apply_nat(firewall, matcher, rule, packet, direction):
    if rule.kind == "rdr":
        port = translated_port(matcher, rule, packet.target_port)
        return [replace(packet, target=ip, target_port=port)
                for ip in pool_addresses(firewall, rule, rule.pool, packet.target)]
    if rule.kind == "binat" and direction == "in":
        inside = rule.target_inside
        return [replace(packet, target=ip)
                for ip in pool_addresses(firewall, rule, inside, packet.target)]
    port = packet.source_port
    if rule.kind == "nat" and port is not None and "static-port" not in rule.options:
        port = RANDOM_PORT
    return [replace(packet, source=ip, source_port=port)
            for ip in pool_addresses(firewall, rule, rule.pool, packet.source)]


def translate(firewall, packet, direction, interface):
    """As in pf: rdr before binat on the way in, binat before nat on the way out.
    The first matching rule of a kind wins, also if it excludes the packet from NAT."""
    matcher, result = Matcher(firewall), Translation(packets=[packet])
    for kind in ("rdr", "binat") if direction == "in" else ("binat", "nat"):
        for rule in (rule for rule in firewall.nat if rule.kind == kind):
            if kind == "binat" and direction == "in":
                inside = rule.source
                rule = rule.for_incoming()
                rule.target_inside = inside
            failed, unknown = matcher.check(rule, packet, direction, interface)
            if failed:
                # A port forward for this destination that misses by one condition.
                if kind == "rdr" and not rule.excluded and not unknown and rule.target \
                        and len(failed) == 1 and failed[0] != "IP version" \
                        and (failed[0] != "destination" or matcher.is_empty(rule.target)):
                    result.near.append(
                        (rule, list(matcher.explain(rule, packet, direction, interface, failed))))
                continue
            if unknown:
                if not result.rule:
                    result.uncertain.append((rule, unknown))
                continue
            if result.rule:
                continue
            result.rule = rule
            if not rule.excluded:
                try:
                    result.packets = apply_nat(firewall, matcher, rule, packet, direction)
                except Unknown as error:
                    result.uncertain.append((rule, [str(error)]))
        if result.rule:
            break
    if result.rule and not result.rule.excluded:
        result.near = []
    # Another port is the most common and least telling difference.
    result.near.sort(key=lambda item: item[1][0].startswith("destination port"))
    return result


# ----------------------------------------------------------------- simulation

@dataclass
class Phase:
    direction: str
    interface: str
    packet: Packet = None
    nat: Translation = field(default_factory=Translation)
    rule: Rule = None
    uncertain: list = field(default_factory=list)
    near: list = field(default_factory=list)
    shadowed: list = field(default_factory=list)

    @property
    def action(self):
        return self.rule.action if self.rule else "pass"

    @property
    def translated(self):
        """The packet as the filter rules see it."""
        return self.nat.packets[0]

    @property
    def is_uncertain(self):
        return bool(self.uncertain or self.nat.uncertain)


def is_near_miss(matcher, rule, failed, packet):
    """A rule that names one of the hosts and misses by little was probably meant."""
    hosts = {"source": rule.source, "destination": rule.target}
    if rule.action == "block" and (
            (rule.interface or "").startswith("!")  # automatic anti-spoofing rule
            or "direction" in failed  # blocking only on the way in is the normal case
            or {(host or "").strip("<>") for host in hosts.values()} & SYSTEM_TABLES):
        return False
    if all(matcher.is_empty(hosts.get(name)) for name in failed):
        return True
    if {"source", "destination"} <= set(failed) <= {"source", "destination", "interface"}:
        return matcher.is_swapped(rule, packet)
    named = sum(bool(host) and not host.startswith("!") and name not in failed
                for host, name in ((rule.source, "source"), (rule.target, "destination")))
    return named > 0 and len(failed) <= named


def explain_nat(matcher, rule, packet, original, direction, interface):
    """The reason if the rule only matches the packet before NAT, otherwise None."""
    if packet == original or not (rule.source if direction == "out" else rule.target) \
            or matcher.check(rule, original, direction, interface) != ([], []):
        return None
    before, after = ((original.source, packet.source) if direction == "out" else
                     (_endpoint(original), _endpoint(packet)))
    return f"NAT comes first: the rule matches {before}, but filter rules see {after}"


def run_phase(firewall, packet, direction, interface):
    """NAT first, then the filter rules on the translated packet."""
    nat = translate(firewall, packet, direction, interface)
    if nat.rule and nat.rule.skips_filter:
        return Phase(direction, interface, packet, nat)
    phases = [evaluate(firewall, translated, direction, interface, packet)
              for translated in nat.packets]
    phase = phases[0]
    phase.packet, phase.nat = packet, nat
    if len({other.action for other in phases}) > 1:
        nat.uncertain.append((nat.rule, [
            "pf picks one of several addresses, and the filter rules treat them differently"]))
    return phase


def evaluate(firewall, packet, direction, interface, original):
    """Apply pf semantics: the first quick match wins, otherwise the last match."""
    matcher, phase, decided = Matcher(firewall), Phase(direction, interface), False
    for rule in firewall.rules:
        if rule.action not in ("pass", "block"):
            continue
        failed, unknown = matcher.check(rule, packet, direction, interface)
        if failed:
            nat_reason = explain_nat(matcher, rule, packet, original, direction, interface)
            if nat_reason:
                phase.near.append((rule, [nat_reason]))
            elif not unknown and is_near_miss(matcher, rule, failed, packet):
                reasons = list(matcher.explain(rule, packet, direction, interface, failed))
                phase.near.append((rule, reasons))
        elif decided:
            if not unknown:
                phase.shadowed.append(rule)
        elif unknown:
            phase.uncertain.append((rule, unknown))
        else:
            phase.rule, decided = rule, rule.quick
    # Only rules with the opposite action would have changed the result.
    phase.near = [item for item in phase.near if item[0].action != phase.action]
    # Most likely causes first: empty aliases, then rules that are not too late as well.
    phase.near.sort(key=lambda item: (
        not (matcher.is_empty(item[0].source) or matcher.is_empty(item[0].target)),
        bool(phase.rule and phase.rule.quick and item[0].number > phase.rule.number),
        len(item[1])))
    # Keep an uncertain rule only if it could change the result.
    phase.uncertain = [
        (rule, reasons) for rule, reasons in phase.uncertain
        if rule.action != phase.action
        and (rule.quick or not phase.rule
             or (not phase.rule.quick and rule.number > phase.rule.number))]
    return phase


@dataclass
class TestedRule:
    """Why the rule the user asked about does or does not decide."""
    rule: Rule  # OPNsense can create several pf rules from one rule: this is the closest one
    variants: int
    reasons: list
    other_direction: bool
    outcome: str = "no match"  # or "decides", "not used" (matches, but has no effect), "uncertain"


def examine(firewall, phase, label):
    """Explain the rule with this label for one phase, None if it is not loaded."""
    matcher, packet = Matcher(firewall), phase.translated
    variants = [(rule, *matcher.check(rule, packet, phase.direction, phase.interface))
                for rule in firewall.rules if rule.label == label and rule.action in ("pass", "block")]
    if not variants:
        return None
    rule, failed, unknown = min(variants, key=lambda item: (
        item[0] is not phase.rule, len(item[1]), len(item[2]), item[0].number))
    result = TestedRule(rule, len(variants), [], "direction" in failed)
    if phase.nat.rule and phase.nat.rule.skips_filter:
        result.outcome = "not used"
        result.reasons = ["not used: the NAT rule passes the packet, filter rules are skipped"]
        return result
    if rule is phase.rule:
        result.outcome, result.reasons = "decides", ["this rule decides"]
        return result

    if result.other_direction:
        result.reasons = list(matcher.explain(rule, packet, phase.direction, phase.interface,
                                              ["direction"]))
        return result

    nat_reasons = [explain_nat(matcher, item[0], packet, phase.packet, phase.direction, phase.interface)
                   for item in variants]
    if failed and any(nat_reasons):
        position = next(i for i, reason in enumerate(nat_reasons) if reason)
        rule, _, unknown = variants[position]
        result.rule, result.reasons = rule, [nat_reasons[position]]
    elif failed:
        # Variants that fail in the same way differ only in a value, such as the interface.
        reasons = dict.fromkeys(
            reason for other, other_failed, _ in variants if other_failed == failed
            for reason in matcher.explain(other, packet, phase.direction, phase.interface, failed))
        result.reasons = list(reasons)[:MAX_REASONS]
        if len(reasons) > MAX_REASONS:
            result.reasons.append(f"{len(reasons) - MAX_REASONS} more")
    if not failed:
        result.outcome = "uncertain" if unknown else "not used"
    result.reasons += [f"uncertain: {reason}" for reason in unknown]

    decider = phase.rule
    if decider and decider.quick and decider.number < rule.number:
        result.reasons.append(f'order: rule {decider.number} "{firewall.describe(decider)}" '
                              "comes first and decides")
    elif decider and not failed and not unknown:
        result.reasons.append(f'order: the rule matches, but it is not a "quick" rule, so the later '
                              f'rule {decider.number} "{firewall.describe(decider)}" decides')
    return result


def _endpoint(packet):
    if packet.target_port is None:
        return str(packet.target)
    host = f"[{packet.target}]" if packet.target.version == 6 else packet.target
    return f"{host}:{packet.target_port}"


def explain_not_forwarded(packet):
    """The reason if a router never forwards this packet, otherwise None."""
    if packet.target.is_multicast:
        return f"{packet.target} is a multicast address"
    for ip in (packet.source, packet.target):
        if is_ipv6_link_local(ip):
            return f"{ip} is a link-local address, which is only valid in its own network"
    return None


def find_route(firewall, target, source=None):
    """The outgoing interface, None for the firewall itself. Give the source if it is the firewall."""
    if firewall.is_local(target):
        return None
    if target.is_multicast or is_ipv6_link_local(target):
        # These addresses exist on every interface: the route says nothing.
        interfaces = [i.name for i in firewall.interfaces.values()
                      if any(a.ip == source for a in i.addresses)]
        if len(interfaces) != 1:
            raise RuleTesterError(f"{target} exists on every interface, and {source} does not tell "
                                  "which one is used")
        return interfaces[0]
    interface = firewall.route(target)
    if not interface:
        raise RuleTesterError(f"no route to {target}")
    return interface


def simulate(firewall, packet, in_interface):
    phases, notes = [], []
    same_interface = redirected = False
    if in_interface or not firewall.is_local(packet.source):
        if not in_interface and is_ipv6_link_local(packet.source):
            raise RuleTesterError(f"{packet.source} is a link-local address, which exists on every "
                                  "interface; select the incoming interface")
        in_interface = in_interface or firewall.route(packet.source)
        if not in_interface:
            raise RuleTesterError(f"no route to {packet.source}; select the incoming interface")
        phases.append(run_phase(firewall, packet, "in", in_interface))
        incoming = phases[0]
        redirected = incoming.translated != packet
        packet = incoming.translated  # routing uses the translated destination
        not_forwarded = explain_not_forwarded(packet)
        if not_forwarded and not firewall.is_local(packet.target):
            notes.append(f"The firewall does not forward this packet: {not_forwarded}.")
        out_interface = None if not_forwarded else find_route(firewall, packet.target)
        same_interface = in_interface == out_interface
        if same_interface and not redirected:
            notes.append("Source and destination are behind the same interface; hosts in one "
                         "subnet talk directly, without the firewall.")
        if len(incoming.nat.packets) > 1:
            notes.append(f"{incoming.nat.rule.kind} rule {incoming.nat.rule.number} has several targets; "
                         f"the rest was tested with {packet.target} only.")
        if redirected and incoming.action == "block":
            notes.append(f"{incoming.nat.rule.kind} rule {incoming.nat.rule.number} applies, but no filter rule on "
                         f"{firewall.interface_name(in_interface)} passes {_endpoint(packet)}.")
        rule = incoming.rule
        if rule and rule.action == "pass" and rule.gateway_interface and out_interface:
            notes.append(f"Rule {rule.number} sets a gateway: the packet leaves via "
                         f"{firewall.interface_name(rule.gateway_interface)}; the routing table "
                         f"({firewall.interface_name(out_interface)}) is ignored.")
            out_interface = rule.gateway_interface
    else:
        out_interface = find_route(firewall, packet.target, packet.source)
    if out_interface and not (phases and phases[0].action == "block"):
        phases.append(run_phase(firewall, packet, "out", out_interface))
        if same_interface and redirected and phases[-1].translated.source == packet.source:
            notes.append("The translated destination is behind the same interface as the source: "
                         "without source NAT the replies can bypass the firewall, and the "
                         "connection fails.")

    matcher = Matcher(firewall)
    if firewall.anchors:
        names = dict.fromkeys(shlex.split(a)[1] for a in firewall.anchors)
        notes.append(f"Anchors are not evaluated: {', '.join(names)}")
    empty = {}
    for rule in firewall.rules + firewall.nat:
        is_nat = isinstance(rule, NatRule)
        for host in (rule.source, rule.target, rule.pool if is_nat else None):
            name = (host or "").lstrip("!").strip("<>")
            if matcher.is_empty(host) and name not in SYSTEM_TABLES:
                empty.setdefault(name, []).append(f"{rule.kind + ' ' if is_nat else ''}{rule.number}")
    for name, numbers in empty.items():
        reason = firewall.explain_empty(name)
        notes.append(f"Alias {name} is empty on the firewall{', ' + reason if reason else ''} "
                     f"(used by rule {', '.join(dict.fromkeys(numbers))})")
    return phases, notes


def summarize(firewall, packet, phases, notes, rule_to_test=""):
    """Return the result as plain data."""
    def describe(rule, reasons=()):
        return {"number": rule.number, "action": rule.action, "label": rule.label,
                "description": firewall.describe(rule), "text": rule.text,
                "reasons": list(reasons)}

    def describe_nat(phase):
        nat, before, after = phase.nat, phase.packet, phase.translated
        result = {"rule": None, "change": "", "skips_filter": False,
                  "uncertain": [describe_nat_rule(*item) for item in nat.uncertain],
                  "near": [describe_nat_rule(*item) for item in nat.near[:MAX_NEAR]]
                  if phase.action == "block" or firewall.is_local(before.target) else []}
        if nat.rule:
            result["rule"] = describe_nat_rule(nat.rule)
            result["skips_filter"] = nat.rule.skips_filter
            if nat.rule.excluded:
                result["change"] = "excluded from NAT"
            elif phase.direction == "in":
                result["change"] = f"destination {_endpoint(before)} -> {_endpoint(after)}"
            else:
                result["change"] = f"source {before.source} -> {after.source}"
            if len(nat.packets) > 1:
                result["change"] += " (one of several)"
        return result

    def describe_nat_rule(rule, reasons=()):
        return describe(rule, reasons) | {"action": rule.kind}

    warnings = []
    if firewall.tested_version and firewall.version != firewall.tested_version:
        warnings.append(f"This plugin was only tested with OPNsense {firewall.tested_version}, "
                        f"this is {firewall.version or 'an unknown version'}. "
                        "The result can be wrong.")
    if firewall.unknown_lines:
        warnings.append("The result is uncertain: the firewall has loaded rules that this plugin "
                        "does not understand.")
        warnings += firewall.unknown_lines[:MAX_NEAR]
        if len(firewall.unknown_lines) > MAX_NEAR:
            warnings.append(f"{len(firewall.unknown_lines) - MAX_NEAR} more")
    if firewall.unknown_lines or any(phase.is_uncertain for phase in phases):
        result = "UNCERTAIN"
    else:
        result = "BLOCK" if any(phase.action == "block" for phase in phases) else "PASS"
    summary = {"packet": str(packet), "result": result, "phases": [], "notes": notes,
               "warnings": warnings}
    tested = [examine(firewall, phase, rule_to_test) if rule_to_test else None for phase in phases]
    if any(item and not item.other_direction for item in tested):
        # A rule for one direction needs no explanation for the other one.
        tested = [None if item and item.other_direction else item for item in tested]
    for phase, examined in zip(phases, tested):
        decided = phase.rule.number if phase.rule and phase.rule.quick else None
        late = [describe(rule, [f"order: it comes after rule {decided}"])
                for rule in phase.shadowed if rule.action == "pass" and phase.action == "block"]
        near = []
        for rule, reasons in phase.near:
            if decided is not None and rule.number > decided:
                reasons = [*reasons, f"order: it comes after rule {decided}"]
            near.append(describe(rule, reasons))
        uncertain = [describe(rule, reasons) for rule, reasons in phase.uncertain]
        if examined:  # its own row says it all
            late, near, uncertain = ([rule for rule in rules if rule["label"] != rule_to_test]
                                     for rules in (late, near, uncertain))
        summary["phases"].append({
            "direction": phase.direction,
            "interface": firewall.interface_name(phase.interface),
            "packet": str(phase.packet),
            "nat": describe_nat(phase),
            "rule": describe(phase.rule) if phase.rule else None,
            "tested": describe(examined.rule, examined.reasons) | {
                "variants": examined.variants, "outcome": examined.outcome} if examined else None,
            "uncertain": uncertain,
            "late": late[:MAX_NEAR],
            "near": near[:MAX_NEAR],
            "hidden": max(len(late) - MAX_NEAR, 0) + max(len(near) - MAX_NEAR, 0),
        })
    return summary


def read_rules():
    script = Path(__file__).resolve().with_name("export-rules.sh")
    return subprocess.run(["/bin/sh", script], stdout=subprocess.PIPE, check=True, timeout=60,
                          encoding="utf-8", errors="replace").stdout


def parse_packets(source, target, source_port, service):
    """One packet, or two for tcp+udp. The API has already validated the values."""
    source, target = parse_ip(source), parse_ip(target)
    names, _, port = service.partition("/")
    if port:
        return [Packet(source, target, proto, int(source_port), int(port))
                for proto in names.split("+")]
    return [Packet(source, target, "icmp6" if names == "icmp" and source.version == 6 else names)]


def run(rules, interface, source_port, source, target, service, rule_to_test=""):
    """Test a connection; an empty interface means: by route.

    rule_to_test is the label of a rule to explain in any case."""
    firewall = Firewall(rules)
    results = [summarize(firewall, packet, *simulate(firewall, packet, interface), rule_to_test)
               for packet in parse_packets(source, target, source_port, service)]
    loaded = not rule_to_test or any(rule.label == rule_to_test for rule in firewall.rules)
    return {"results": results, "rule_loaded": loaded}


def main():
    try:
        result = run(read_rules(), *sys.argv[1:])
    except (RuleTesterError, OSError, ValueError, subprocess.SubprocessError) as error:
        result = {"error": str(error)}
    print(json.dumps(result))


if __name__ == "__main__":
    main()
