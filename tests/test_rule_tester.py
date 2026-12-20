import importlib.util
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).parent
SCRIPT = HERE.parent / "src/opnsense/scripts/OPNsense/RuleTester/opnsense-rule-tester.py"
SAMPLE = (HERE / "sample.txt").read_text(encoding="utf-8")
PASS, BLOCK, UNCERTAIN = "PASS", "BLOCK", "UNCERTAIN"

sys.dont_write_bytecode = True  # keep __pycache__ out of src/
# The file name has hyphens, so a normal import is not possible.
spec = importlib.util.spec_from_file_location("rule_tester", SCRIPT)
rule_tester = sys.modules["rule_tester"] = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rule_tester)


def run(args, rules=SAMPLE, interface="", source_port="50000", rule=""):
    return rule_tester.run(rules, interface, source_port, *args.split(), rule)["results"]


def as_lines(result):
    """The rows of the result page as text."""
    def row(title, rule):
        yield f"{title}: {rule['action']} rule {rule['number']} \"{rule['description']}\""
        yield from (f"- {reason}" for reason in rule["reasons"])

    yield result["packet"]
    for phase in result["phases"]:
        nat = phase["nat"]
        yield f"{phase['direction']} {phase['interface']}: {phase['packet']}"
        if nat["rule"]:
            yield (f"{nat['change']} by {nat['rule']['action']} rule {nat['rule']['number']} "
                   f"\"{nat['rule']['description']}\"")
        if nat["skips_filter"]:
            yield "filter rules are skipped"
        if phase["rule"]:
            yield from row("Decides", phase["rule"])
        for title, rules in (("Uncertain", nat["uncertain"] + phase["uncertain"]),
                             ("Too late", phase["late"]), ("Near miss", nat["near"] + phase["near"])):
            for rule in rules:
                yield from row(title, rule)
    yield from result["notes"]


class RuleTester(unittest.TestCase):
    def check(self, args, expected, *texts):
        results = run(args)
        output = "\n".join(line for result in results for line in as_lines(result))
        self.assertEqual(" ".join(result["result"] for result in results), expected, output)
        for text in texts:
            self.assertIn(text, output)
        return output

    def test_block_with_near_misses(self):
        self.check("10.1.40.62 10.1.10.30 tcp/443", BLOCK, 'Decides: block rule 11 "nolan"',
                   'pass rule 7 "Proxy -> Web (on IoT)"\n'
                   "- interface: rule is on IOT (opt1) [vlan10], "
                   "packet is on SERVER (opt3) [vlan40]\n",
                   "source port: rule wants 443, but clients use a random port")

    def test_near_miss_reasons(self):
        output = self.check(
            "10.1.10.30 10.1.40.62 tcp/22", BLOCK,
            "destination: alias empty is EMPTY on the firewall, but has 2 configured entries: "
            "apply the aliases again",
            "source and destination are swapped in the rule",
            "IP version: rule is for IPv6, packet is IPv4",
            "does not contain 10.1.10.30; closest entry: 10.1.10.31",
            "destination port: rule wants 80, packet has 22",
            "Alias empty is empty on the firewall, but has 2 configured", "(used by rule 17, rdr 8)")
        self.assertNotIn("sshlockout", output)
        self.assertLess(output.index('"emptydst"'), output.index('"swapped"'))

    def test_near_miss_of_block_rule(self):
        self.check("10.1.20.11 10.1.10.30 tcp/443", PASS,
                   '"blockudp"\n'
                   "- protocol: rule is for udp, packet is tcp\n"
                   "- order: it comes after rule 14")

    def test_shadowed_pass_rule(self):
        self.check("10.1.40.63 10.1.10.30 tcp/443", BLOCK, 'Too late: pass rule 12 "late"')

    def test_pass_both_phases(self):
        self.check("10.1.20.11 10.1.10.30 tcp/443", PASS, 'Decides: pass rule 14 "pc"',
                   "out IOT (opt1) [vlan10]", '"outany"')

    def test_negated_table_entry(self):
        self.check("10.1.40.50 10.1.10.40 tcp/80", PASS, '"internet"')

    def test_interface_group_and_local_target(self):
        output = self.check("10.1.10.30 10.1.10.200 udp/53", PASS, '"dns"')
        self.assertNotIn("out ", output)

    def test_default_deny_without_quick(self):
        self.check("10.1.10.30 10.1.40.62 tcp/22", BLOCK, "Default deny")

    def test_policy_routing(self):
        self.check("10.1.40.71 10.1.10.30 tcp/443", PASS, "sets a gateway",
                   "out WAN (wan) [igb0]")

    def test_missing_table_is_uncertain(self):
        self.check("10.1.40.70 10.1.10.30 tcp/8050", UNCERTAIN, "<missing>")

    def test_unsupported_condition_is_uncertain(self):
        self.check("10.1.10.30 10.1.40.62 icmp", UNCERTAIN, "tagged LIMITED")

    def test_port_forward(self):
        self.check("198.51.100.1 203.0.113.10 tcp/443", PASS,
                   'destination 203.0.113.10:443 -> 10.1.40.10:8443 by rdr rule 1 "Web # server"',
                   'Decides: pass rule 27 "forwarded"',
                   "out SERVER (opt3) [vlan40]: 198.51.100.1 -> 10.1.40.10, TCP 8443")

    def test_filter_rule_with_address_before_nat(self):
        self.check("198.51.100.1 203.0.113.11 tcp/443", BLOCK, '"wanaddress"\n'
                   "- NAT comes first: the rule matches 203.0.113.11:443, "
                   "but filter rules see 10.1.40.11:443",
                   "no filter rule on WAN (wan) [igb0] passes 10.1.40.11:443")

    def test_port_range_that_skips_the_filter(self):
        self.check("198.51.100.1 203.0.113.12 tcp/8003", PASS, "-> 10.1.40.12:9003",
                   "filter rules are skipped")

    def test_no_rdr(self):
        self.check("198.51.100.9 203.0.113.13 tcp/443", BLOCK, "excluded from NAT by rdr rule 4")
        self.check("198.51.100.1 203.0.113.13 tcp/443", PASS, "-> 10.1.40.10:8443 by rdr rule 5")

    def test_pool_with_different_results(self):
        self.check("198.51.100.1 203.0.113.14 tcp/443", UNCERTAIN, "(one of several)",
                   "the filter rules treat them differently")

    def test_empty_target_alias(self):
        self.check("198.51.100.1 203.0.113.16 tcp/443", UNCERTAIN, "target <empty> has no address",
                   "(used by rule 17, rdr 8)")

    def test_one_to_one(self):
        self.check("198.51.100.1 203.0.113.21 tcp/22", PASS,
                   "destination 203.0.113.21:22 -> 10.1.40.21:22", '"onetoone"')
        self.check("10.1.40.21 198.51.100.1 tcp/443", PASS,
                   "source 10.1.40.21 -> 203.0.113.21")
        self.check("198.51.100.1 203.0.114.7 tcp/22", BLOCK, "203.0.114.7:22 -> 10.1.30.7:22")

    def test_source_nat(self):
        output = self.check("10.1.40.77 198.51.100.1 tcp/443", PASS,
                            "source 10.1.40.77 -> 203.0.113.2 by nat rule 1",
                            "the rule matches 10.1.40.77, but filter rules see 203.0.113.2")
        self.assertIn('"outblock"', output)

    def test_reflection_without_source_nat(self):
        self.check("10.1.20.50 203.0.113.15 tcp/443", PASS, "-> 10.1.20.10:443",
                   "replies can bypass the firewall")

    def test_nat_near_miss(self):
        self.check("198.51.100.1 203.0.113.10 tcp/80", BLOCK, "Near miss: rdr rule 1",
                   "destination port: rule wants 443, packet has 80")
        self.check("10.1.40.50 203.0.113.2 tcp/443", PASS,
                   "Near miss: rdr rule 0", "interface: rule is on WAN (wan) [igb0]")

    def test_tcp_and_udp(self):
        self.check("10.1.10.30 10.1.40.53 tcp+udp/53", "PASS BLOCK", "TCP 53", "UDP 53",
                   "protocol: rule is for tcp, packet is udp")

    def test_protocols_without_port(self):
        self.check("10.1.10.30 10.1.40.54 esp", PASS, '"esp"', "10.1.40.54, ESP")
        self.check("10.1.10.30 10.1.40.54 gre", PASS, '"gre"')
        self.check("10.1.10.30 10.1.40.53 gre", BLOCK)

    def test_selected_interface(self):
        result = run("10.1.40.62 10.1.10.30 tcp/443", interface="vlan10")[0]
        self.assertEqual(result["phases"][0]["interface"], "IOT (opt1) [vlan10]")

    def check_changed(self, old, new, expected, *warnings):
        """Replace a part of the sample, as an update of OPNsense could do."""
        self.assertIn(old, SAMPLE)
        result = run("10.1.20.11 10.1.10.30 tcp/443", rules=SAMPLE.replace(old, new))[0]
        self.assertEqual(result["result"], expected)
        for text in warnings:
            self.assertIn(text, "\n".join(result["warnings"]))
        return result

    def test_unknown_filter_rules(self):
        for line in ("reject in quick on vlan20 inet all", "pass in quick from",
                     "pass in quick label", 'pass in quick label "x',
                     "match out on igb0 inet all nat-to 203.0.113.9"):
            result = self.check_changed("##RULES\n", f"##RULES\n{line}\n", UNCERTAIN, line,
                                        "does not understand")
            # Unknown lines count, so that the numbers still match those of pf.
            self.assertEqual(result["phases"][0]["rule"]["number"], 15)

    def test_unknown_nat_rule(self):
        self.check_changed("rdr on igb0", "redirect on igb0", UNCERTAIN, "redirect on igb0", "more")

    def test_known_lines_without_influence(self):
        result = self.check_changed(
            "##RULES\n", '##RULES\nno scrub all\nscrub-anchor "x" all\nmatch in all tag y\n', PASS)
        self.assertEqual(result["warnings"], [])

    def test_unknown_keyword_is_uncertain(self):
        self.check_changed("pass in quick on vlan20 inet", "pass in quick on vlan20 new inet", UNCERTAIN)

    def test_other_version(self):
        versions = "##VERSION\n{}\n##TESTEDVERSION\n26.7\n##RULES\n"
        self.check_changed("##RULES\n", versions.format("27.1"), PASS,
                           "only tested with OPNsense 26.7, this is 27.1")
        result = self.check_changed("##RULES\n", versions.format("26.7"), PASS)
        self.assertEqual(result["warnings"], [])

    def test_unreadable_output(self):
        start, end = SAMPLE.index("##NAT\n"), SAMPLE.index("##NATDESCRIPTIONS")
        for rules, text in (
                (SAMPLE.replace("##NAT\n", "##NAT\n##ERROR pfctl -sn\n"), '"pfctl -sn" failed'),
                (SAMPLE[:start] + SAMPLE[end:], '"pfctl -sn" could not be read'),
                (SAMPLE.replace("Netif", "Iface"), '"netstat -rn" could not be read'),
                (SAMPLE.replace(": flags=", " flags="), '"ifconfig" could not be read'),
                (SAMPLE.replace("inet 10.1.10.200", "inet new"), '"ifconfig" could not be read'),
                (SAMPLE.replace("   10.1.10.30\n", "   new format\n"), '-T show" could not be read')):
            self.assertNotEqual(rules, SAMPLE)
            with self.assertRaisesRegex(rule_tester.RuleTesterError, text):
                run("10.1.10.30 10.1.20.11 tcp/443", rules=rules)

    def test_errors(self):
        with self.assertRaisesRegex(rule_tester.RuleTesterError, "no route to 2001:db8::1"):
            run("2001:db8::1 2001:db8::2 tcp/443", rules=SAMPLE.replace("default            2001", "old 2001"))
        with self.assertRaisesRegex(rule_tester.RuleTesterError, "completely"):
            run("10.1.40.62 10.1.10.30 tcp/443", rules=SAMPLE.replace("##END", ""))

    def test_ipv6(self):
        self.check("2001:db8:20::5 2001:db8:99::1 tcp/443", PASS,
                   'in vlan20: 2001:db8:20::5 -> 2001:db8:99::1, TCP 443\nDecides: pass rule 32 "pc6"',
                   "out WAN (wan) [igb0]")
        self.check("2001:db8:99::1 2001:db8:20::11 tcp/443", PASS, 'rule 34 "web6"')
        self.check("2001:db8:99::1 2001:db8:20::11 tcp/80", BLOCK,
                   "destination port: rule wants 443, packet has 80")
        self.check("2001:db8:99::1 2001:db8:20::22 tcp/22", PASS, 'rule 35 "ssh6"')
        self.check("2001:db8:99::1 2001:db8:20::66 tcp/22", BLOCK)  # excluded in the alias
        self.check("2001:db8:99::1 2001:db8:20::11 icmp", PASS, 'rule 39 "ping6"')

    def test_ipv6_nat(self):
        self.check("2001:db8:99::1 2001:db8:f::2 tcp/443", PASS, 'rule 36 "forwarded6"',
                   "destination [2001:db8:f::2]:443 -> [fd00:40::11]:443")
        # The first address of the interface is link-local, which pf does not use here.
        self.check("fd00:40::5 2001:db8:99::1 tcp/443", PASS, "source fd00:40::5 -> 2001:db8:f::2")
        self.check("fd00:41::5 2001:db8:99::1 tcp/443", PASS, "source fd00:41::5 -> 2001:db8:41::5")
        self.check("2001:db8:99::1 2001:db8:41::5 tcp/443", BLOCK,
                   "destination [2001:db8:41::5]:443 -> [fd00:41::5]:443")

    def test_ipv6_link_local(self):
        with self.assertRaisesRegex(rule_tester.RuleTesterError, "select the incoming interface"):
            run("fe80::5 2001:db8:20::1 tcp/443")
        self.assertEqual(self.phases("fe80::5 2001:db8:20::1 tcp/443", "vlan20"), [("in", "pc6")])
        for target, note in (("2001:db8:99::1", "fe80::5 is a link-local address"),
                             ("fe80::6", "fe80::5 is a link-local address"),
                             ("ff02::1", "ff02::1 is a multicast address")):
            self.assertEqual(self.phases(f"fe80::5 {target} udp/53", "vlan20", note), [("in", "pc6")])
        # Sent by the firewall: its own address tells the interface.
        self.assertEqual(self.phases("fe80::20 ff02::1 udp/53"), [("out", "")])
        self.assertEqual(run("fe80::20 fe80::5 udp/53")[0]["phases"][0]["interface"], "vlan20")
        with self.assertRaisesRegex(rule_tester.RuleTesterError, "exists on every interface"):
            run("fe80::2 fe80::5 udp/53", rules=SAMPLE.replace("fe80::20%", "fe80::2%"))

    def test_ipv4_multicast_is_not_forwarded(self):
        self.phases("10.1.20.11 224.0.0.251 udp/5353", "", "224.0.0.251 is a multicast address")

    def phases(self, args, interface="", note=""):
        """Direction and label of the deciding rule; the last note has to contain the text."""
        result, = run(args, interface=interface)
        self.assertIn(note, " ".join(result["notes"]))
        self.assertEqual(bool(note), "does not forward" in " ".join(result["notes"]))
        return [(phase["direction"], phase["rule"]["label"] if phase["rule"] else "")
                for phase in result["phases"]]

    def check_rule(self, args, rule, *expected, rules=SAMPLE):
        """Compare the explanations for the rule to test in all phases."""
        phases = [phase for result in run(args, rules=rules, rule=rule) for phase in result["phases"]]
        self.assertEqual([phase["tested"] and phase["tested"]["reasons"] for phase in phases],
                         list(expected))
        for phase in phases:  # not listed twice
            if phase["tested"]:
                others = phase["uncertain"] + phase["late"] + phase["near"]
                self.assertNotIn(rule, [other["label"] for other in others])
        return [phase["tested"] for phase in phases if phase["tested"]]

    def test_rule_decides(self):
        self.check_rule("10.1.20.11 198.51.100.1 tcp/443", "pc", ["this rule decides"], None)

    def test_rule_does_not_match(self):
        # Far too different for a near miss: all reasons are listed.
        self.check_rule("10.1.40.62 10.1.10.30 tcp/443", "dnstcp", [
            "interface: rule is on IOT (opt1) [vlan10], packet is on SERVER (opt3) [vlan40]",
            "destination: rule wants 10.1.40.53, packet has 10.1.10.30",
            "destination port: rule wants 53, packet has 443",
            'order: rule 11 "nolan" comes first and decides'])

    def test_rule_is_too_late(self):
        self.check_rule("10.1.40.63 10.1.10.30 tcp/443", "late",
                        ['order: rule 11 "nolan" comes first and decides'])

    def test_rule_is_not_quick(self):
        self.check_rule("10.1.20.11 198.51.100.1 tcp/443", "deny", [
            'order: the rule matches, but it is not a "quick" rule, so the later rule 14 "pc" decides'],
            None)

    def test_rule_and_nat(self):
        self.check_rule("198.51.100.1 203.0.113.11 tcp/443", "wanaddress", [
            "NAT comes first: the rule matches 203.0.113.11:443, but filter rules see 10.1.40.11:443"])
        self.check_rule("198.51.100.1 203.0.113.12 tcp/8000", "deny", [
            "not used: the NAT rule passes the packet, filter rules are skipped"], None)

    def test_rule_is_uncertain(self):
        self.check_rule("10.1.40.70 198.51.100.1 tcp/8000", "unknown",
                        ["uncertain: table <missing> does not exist"], None)

    def test_rule_for_the_other_direction(self):
        self.check_rule("10.1.20.11 198.51.100.1 tcp/443", "outany", None, ["this rule decides"])
        self.check_rule("10.1.40.62 10.1.10.30 tcp/443", "outany",
                        ["direction: rule is for out, packet goes in"])

    def test_rule_with_several_variants(self):
        line = next(text for text in SAMPLE.splitlines() if 'label "dnstcp"' in text)
        variants = [line, line.replace("vlan10", "vlan20"), line.replace("inet ", "inet6 ")
                    .replace("10.1.40.53", "2001:db8::53")]
        rules = SAMPLE.replace(line, "\n".join(variants))
        tested, = self.check_rule("10.1.40.62 10.1.40.53 tcp/53", "dnstcp", [
            "interface: rule is on IOT (opt1) [vlan10], packet is on SERVER (opt3) [vlan40]",
            "interface: rule is on vlan20, packet is on SERVER (opt3) [vlan40]",
            'order: rule 11 "nolan" comes first and decides'], rules=rules)
        self.assertEqual(tested["variants"], 3)

    def test_rule_is_not_loaded(self):
        result = rule_tester.run(SAMPLE, "", "50000", "10.1.20.11", "198.51.100.1", "tcp/443", "gone")
        self.assertFalse(result["rule_loaded"])
        self.assertIsNone(result["results"][0]["phases"][0]["tested"])

    def test_rule_outcome(self):
        for args, rule, outcome in (
                ("10.1.20.11 198.51.100.1 tcp/443", "pc", "decides"),
                ("10.1.40.62 10.1.10.30 tcp/443", "dnstcp", "no match"),
                ("198.51.100.1 203.0.113.11 tcp/443", "wanaddress", "no match"),  # because of NAT
                ("10.1.40.62 10.1.10.30 tcp/443", "outany", "no match"),  # other direction
                ("10.1.40.63 10.1.10.30 tcp/443", "late", "not used"),
                ("10.1.20.11 198.51.100.1 tcp/443", "deny", "not used"),
                ("198.51.100.1 203.0.113.12 tcp/8000", "deny", "not used"),
                ("10.1.40.70 198.51.100.1 tcp/8000", "unknown", "uncertain")):
            with self.subTest(rule=rule, args=args):
                self.assertEqual(run(args, rule=rule)[0]["phases"][0]["tested"]["outcome"], outcome)


if __name__ == "__main__":
    unittest.main()
