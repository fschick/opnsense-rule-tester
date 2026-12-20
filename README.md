# OPNsense Rule Tester

Why is this connection blocked? Enter source, destination and port, and see which firewall rule decides, and which rules almost matched and why they didn't.

<img src="docs/screenshot.png" width="760" alt="Rule Tester: the default rule blocks a connection to a web server, because the pass rule matches the address before NAT">

## Getting started

1. Open a root shell on your firewall, by SSH or with option 8 of the console menu, and install the plugin:

   ```sh
   pkg add https://github.com/fschick/opnsense-rule-tester/releases/latest/download/os-ruletester.pkg
   ```

2. Reload the web interface and open **Firewall > Diagnostics > Rule Tester**.
3. Enter a connection and click **Test**.

That's it. The plugin only reads: it sends no packets and changes no rules or settings. If you don't like it, `pkg delete os-ruletester` removes it.

## What you get

- **The rule that decides**, with a link to its settings, for the way into the firewall and the way out.
- **Near misses** with the reason: wrong interface, port or protocol, swapped source and destination, an empty alias, a rule that comes too late, and more.
- **NAT included**: port forwards, one-to-one and source NAT are applied before the filter rules, as the firewall does it.
- **The rules that are really loaded**, not only those in the settings. This also reveals an alias that is filled in the web interface but empty on the firewall.
- TCP, UDP, ICMP (ping), ESP and GRE, for IPv4 and IPv6.

## Good to know

- **This is an experiment, written by an AI** (Claude), without an independent code review. Use it to find mistakes, not as proof that your network is secure.
- **It is made for OPNsense 26.7** and only tested there (amd64). On other versions it shows a warning. If it finds a rule it does not understand, it says "uncertain" instead of guessing.
- It tests the first packet of a new connection. Existing connections and anchors, such as the captive portal, are not considered.
- Incoming one-to-one NAT, address pools, reflection, ESP and GRE were only tested with made-up rules, NPTv6 and most IPv6 cases not at all.
- **OPNsense lists the plugin as "misconfigured"** under **System > Firmware > Plugins**. It works anyway: `pkg add` just doesn't add it to the plugin list in the OPNsense configuration. To add it, run `/usr/local/opnsense/scripts/firmware/register.php install os-ruletester`. It is then listed as "orphaned", which is correct and harmless: the plugin doesn't come from an OPNsense repository. If you did that and later remove the plugin, run the same command with `remove` instead of `install` afterwards, or it is listed as "missing".
- Updates are manual: run `pkg delete os-ruletester`, then the install command again.
- Users other than administrators need the privilege "Diagnostics: Firewall rule tester".

This is an independent project, not affiliated with or supported by the OPNsense project or Deciso B.V.

## Contributing

Pull requests are welcome! So are [reports](https://github.com/fschick/opnsense-rule-tester/issues) about wrong results and other OPNsense versions. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to test and build.

## License

[BSD 2-Clause](LICENSE)
