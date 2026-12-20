#!/bin/sh
# Print the loaded pf ruleset, tables, interfaces and routes for opnsense-rule-tester.py.
# Read-only.
export LC_ALL=C PATH="$PATH:/usr/local/bin:/usr/local/sbin:/sbin:/usr/sbin"

# Without the output of these commands the result would be wrong: report a failure and stop.
required() {
    "$@" 2>/dev/null || { echo; echo "##ERROR $*"; exit; }
}

echo "##VERSION"
opnsense-version -a
echo "##TESTEDVERSION"
sed -n 's/.*"product_abi": "\([^"]*\)".*/\1/p' /usr/local/opnsense/version/ruletester 2>/dev/null
# -P: ports as numbers, because a name can stand for several ports ("http-alt": 591 and 8080)
echo "##RULES"
required pfctl -P -sr
echo "##NAT"
required pfctl -P -sn
echo "##DESCRIPTIONS"
sed -n 's/.*label "\([^"]*\)".*# *\(.*\)$/\1|\2/p' /tmp/rules.debug 2>/dev/null
echo "##NATDESCRIPTIONS"
# NAT rules have no label. Let pfctl expand each commented rule (-n: parse only, load nothing),
# so that its text can be matched with the loaded rules.
grep -E '^(no )?(nat|rdr|binat) .* # ' /tmp/rules.debug 2>/dev/null |
while read -r line; do
    { grep -E '^[A-Za-z0-9_]+ *= *"' /tmp/rules.debug; echo "$line"; } | pfctl -P -nvf - 2>/dev/null |
        grep -E '^(no )?(nat|rdr|binat) ' | while read -r rule; do echo "$rule # ${line#* # }"; done
done
echo "##ALIASES"
# Only name, type, state and number of entries: the content may hold credentials for URL tables.
python3 -c '
import xml.etree.ElementTree as tree
for alias in tree.parse("/conf/config.xml").findall("OPNsense/Firewall/Alias/aliases/alias"):
    name, kind, enabled, content = (alias.findtext(tag) or ""
                                    for tag in ("name", "type", "enabled", "content"))
    print(name, kind, enabled, len(content.split()), sep="|")
' 2>/dev/null
echo "##INTERFACES"
required ifconfig
echo "##ROUTES"
required netstat -rnW -f inet
required netstat -rnW -f inet6
{ pfctl -sT; pfctl -sr | grep -o '<[^>]*>' | tr -d '<>'; } 2>/dev/null | sort -u |
while read -r table; do
    # A table that cannot be read is left out: that is not the same as an empty one.
    if entries=$(pfctl -t "$table" -T show 2>/dev/null); then
        printf '##TABLE %s\n%s\n' "$table" "$entries"
    fi
done
echo "##END"
