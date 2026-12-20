# Contributing

Especially helpful are:

- reports from other OPNsense versions, whether it works or not
- wrong results: include the line from `pfctl -sr` or `pfctl -sn` and the result you expect
- reviews by people who know pf and OPNsense well

Replace real addresses, host names and descriptions before you post rules or logs.

## Layout

`src/` is installed to `/usr/local`, as in the [OPNsense plugins](https://github.com/opnsense/plugins).

- `src/opnsense/mvc`: page, API, menu and privilege. The API validates all input.
- `src/opnsense/service`: the `configd` action, which runs the script as root.
- `src/opnsense/scripts/OPNsense/RuleTester`: `export-rules.sh` collects the loaded rules, aliases, interfaces and routes; `opnsense-rule-tester.py` runs it, simulates the connection and prints JSON.

## Test

This needs only Python 3.10 or later. Please add a test for changes to the simulation. `tests/sample.txt` is made-up output of `export-rules.sh`.

```sh
python3 tests/test_rule_tester.py
```

## Build

GitHub tests and builds every pull request and every push to `main`. To build the package yourself from Linux or WSL, you need root access to an OPNsense test host by SSH. This installs nothing there and copies the package to `dist/`:

```sh
sh build.sh root@<firewall>
```

On OPNsense itself, `make package` does the same.

## Publish a version

1. Set `PLUGIN_VERSION` in the `Makefile`, then commit and push.
2. Create a release on GitHub with a new tag for that version, for example `0.1.0`.

GitHub then builds the package and attaches it to the release after a few minutes. A tag alone publishes nothing. The install command in the README always uses the latest release; a pre-release does not count as one.
