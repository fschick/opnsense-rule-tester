# OPNsense Rule Tester

Why is this connection blocked? Enter source, destination and port, and see which firewall rule decides, and which rules almost matched and why they didn't.

<img src="docs/screenshot.png" width="760" alt="Rule Tester: the default rule blocks a connection to a web server, because the pass rule matches the address before NAT">

## Getting started

1. Open a root shell on your firewall, by SSH or with option 8 of the console menu, and install the plugin:

   ```sh
   pkg add -f https://github.com/fschick/opnsense-rule-tester/releases/latest/download/os-ruletester.pkg
   /usr/local/opnsense/scripts/firmware/register.php install os-ruletester
   ```

   The second command adds the plugin to the plugin list in the OPNsense configuration. Without it the plugin works too, but is listed as "misconfigured".

2. Reload the web interface and open **Firewall > Diagnostics > Rule Tester**.
3. Enter a connection and click **Test**.

That's it. The plugin only reads: it changes no rules or settings and sends no packets, except to resolve host names you enter.

**Update:** run the first command again. You don't have to remove the old version, but the `-f` is needed.

**Remove:**

```sh
pkg delete os-ruletester
/usr/local/opnsense/scripts/firmware/register.php remove os-ruletester
```

## What you get

- **The rule that decides**, with a link to its settings, for the way into the firewall and the way out.
- **Near misses** with the reason: wrong interface, port or protocol, swapped source and destination, an empty alias, a rule that comes too late, and more.
- **Why doesn't my rule work?** Select it as **Rule to test** to see every condition that fails, the rule that comes first, or that it is disabled or not applied yet.
- **Host names and aliases**: enter a name like `example.com` instead of an IP address, or type part of an alias name to pick a host or port. The firewall resolves host names itself; if there are several addresses, one is tested and the others are listed.
- **NAT included**: port forwards, one-to-one and source NAT are applied before the filter rules, as the firewall does it.
- **The rules that are really loaded**, not only those in the settings. This also reveals an alias that is filled in the web interface but empty on the firewall.
- TCP, UDP, ICMP (ping), ESP and GRE, for IPv4 and IPv6.

## Good to know

- **This is an experiment, written by an AI** (Claude), without an independent code review. Use it to find mistakes, not as proof that your network is secure.
- **It is made for OPNsense 26.7** and only tested there (amd64). On other versions it shows a warning. If it finds a rule it does not understand, it says "uncertain" instead of guessing.
- It tests the first packet of a new connection. Existing connections and anchors, such as the captive portal, are not considered.
- Incoming one-to-one NAT, address pools, reflection, ESP, GRE and IPv6 (including NPTv6) were only tested with made-up rules, not compared with real traffic.
- Only single addresses, host names and ports that are entered directly in an alias of type "Host(s)" or "Port(s)" can be picked. Networks, ranges and nested aliases, such as network groups, are not offered: pick the alias of the host itself.
- For a link-local source address (`fe80::`), select the incoming interface, because these addresses exist on every interface.
- **System > Firmware > Plugins** lists the plugin as "orphaned". That is correct and harmless: it doesn't come from an OPNsense repository, so OPNsense offers no updates for it.
- Users other than administrators need the privilege "Diagnostics: Firewall rule tester".

This is an independent project, not affiliated with or supported by the OPNsense project or Deciso B.V.

## See also

[opnsense-packet-tracer](https://github.com/matttmcfarland/opnsense-packet-tracer) answers the same question on the command line, in the style of the Cisco ASA `packet-tracer`. It also looks at existing connections and can check many connections in one run, for example after each rule change.

## Contributing

Pull requests are welcome! So are [reports](https://github.com/fschick/opnsense-rule-tester/issues) about wrong results and other OPNsense versions. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to test and build.

## License

[BSD 2-Clause](LICENSE)
