<p align="center">
  <a href="https://github.com/lupaxa-security-toolbox">
    <img src="https://raw.githubusercontent.com/the-lupaxa-project/brand-assets/master/logos/organisations/security-toolbox/readme-logo.png" alt="Security Toolbox" />
  </a>
</p>

<h1 align="center">Port Scanner</h1>

Port Scanner tries TCP connections to a set of hosts and ports and reports the state of each one. The library import is `lupaxa.port_scanner`. The command is `port-scanner`.

> **Note:** Scan only hosts you own or have permission to test.

## Install

Python 3.11 or newer. The runtime dependency is Rich, which draws the progress bar and the result tables.

```bash
pip install lupaxa-port-scanner
```

## Library

```python
from lupaxa.port_scanner import scan

report = scan("example.com", ports="web")
print(report.to_dict(open_only=True))

report = scan(["192.0.2.10", "192.0.2.11"], ports="22,80,443", exclude="192.0.2.11", timeout=2.0)
print(report.summary)
```

`scan` validates the options, resolves the targets, probes every remaining address and port, and returns a `Report`. The library report holds every result. `to_dict(open_only=True)` filters only the port lists.

## Command Line

```bash
port-scanner example.com
port-scanner example.com -p web
port-scanner 192.0.2.10 192.0.2.11 -p 22,80 --exclude 192.0.2.11
port-scanner 192.0.2.0/28 -p 8000-8100 --rate 50 --shuffle
port-scanner example.com --format json
port-scanner --list-groups
```

Targets can be hostnames, IPv4 or IPv6 addresses, CIDR blocks, or ranges such as `192.0.2.10-192.0.2.20`. `--targets-file` reads them from a file.
`--exclude` and `--exclude-ports` remove targets and ports. `--ipv4` and `--ipv6` limit the scan to one address family. `--max-hosts` defaults to 65536.

By default the scan covers ports `1-1024` and lists only open ports. `--ports` and `--ports-file` replace that range.
Named groups are `all`, `common`, `web`, `remote-access`, `databases`, `mail`, `file-sharing`, `messaging`, and `containers`.
`--all` shows every result. `--format` is `table`, `json`, or `csv`. `--output` writes that format to a file and prints nothing on stdout.
`--timeout` defaults to 2 seconds. `--concurrency` defaults to 200. `--rate` caps new connections per second and `--shuffle` randomises their order.
A terminal shows a progress bar on stderr while the scan runs. `--no-color` or `NO_COLOR` turns colour off.

The command exits 0 when the scan finished, 1 when a target could not be resolved or the output could not be written, 2 for invalid arguments or input, and 130 when interrupted.

## Port States

| State         | Meaning                                  |
| ------------- | ---------------------------------------- |
| `open`        | The TCP connection succeeded             |
| `closed`      | The host refused the connection          |
| `timeout`     | The attempt timed out                    |
| `unreachable` | The host or network could not be reached |
| `error`       | Another connection error occurred        |

Usual Service is the name commonly associated with the port. Nothing is read from or sent to the connection.

## Development

```bash
make init
make python-check
```

<a href="https://github.com/the-lupaxa-project">
    <img src="https://raw.githubusercontent.com/the-lupaxa-project/brand-assets/master/logos/components/footer-for-child-orgs.svg" alt="The Lupaxa Project Footer" width="100%" />
</a>
