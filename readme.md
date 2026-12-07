# gorecon

[![Go Version](https://img.shields.io/badge/go-1.24%2B-00ADD8?logo=go)](https://go.dev/)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

A minimal pentest reconnaissance tool written in Go, using only the standard library.

> **Legal notice:** Use this tool only against targets you own or have explicit written permission to test. Unauthorized scanning may be illegal in your jurisdiction. The tool refuses to run unless you pass `-authorized`.

## Features

- **DNS enumeration**: A, CNAME, MX, NS and TXT records
- **Subdomain brute-force**: wordlist-based, with wildcard DNS detection to filter false positives
- **TCP port scanning**: concurrent full connect scan with banner grabbing
- **HTTP probing**: status code, page title, `Server` header, redirect location, and selected headers (`X-Powered-By`, `X-AspNet-Version`, `X-Generator`, `Via`, `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `Access-Control-Allow-Origin`, `Set-Cookie`)
- **TLS inspection**: certificate subject, issuer, SANs, expiry date and negotiated TLS version
- **Output**: human-readable summary on stdout, optional JSON report

## Requirements

- Go 1.24 or newer

## Installation

```bash
git clone https://github.com/indogusmas13/go-recons.git
cd go-recons
go build -o gorecon .
```

If `go.mod` is missing, create it first:

```bash
go mod init gorecon
go build -o gorecon .
```

## Usage

```
./gorecon -t <target> -authorized [options]
```

| Flag | Default | Description |
|------|---------|-------------|
| `-t` | *(required)* | Target domain or IP address |
| `-authorized` | `false` | Confirms you have permission to test the target. Required to run. |
| `-p` | common ports list | Ports to scan, as a list and/or ranges, e.g. `22,80,8000-8100` |
| `-w` | *(none)* | Subdomain wordlist file (domains only, ignored for IPs) |
| `-c` | `100` | Number of concurrent workers |
| `-timeout` | `1.5s` | Per-connection timeout (Go duration format, e.g. `500ms`, `3s`) |
| `-o` | *(none)* | Write the JSON report to this file |
| `-no-http` | `false` | Skip HTTP and TLS probing |

Default ports:
`21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1433,1521,2049,3000,3306,3389,5000,5432,5900,6379,8000,8080,8443,8888,9200,27017`

## Examples

Basic scan of a domain with default ports:

```bash
./gorecon -t example.com -authorized
```

Subdomain brute-force, custom ports, higher concurrency, JSON output:

```bash
./gorecon -t example.com -w subdomains.txt -p 1-1024,8080,8443 -c 200 -o report.json -authorized
```

Scan an IP, ports only, no HTTP/TLS probing:

```bash
./gorecon -t 10.0.0.5 -p 22,80,443 -no-http -authorized
```

## Sample output

```
=== gorecon: 127.0.0.1 (1516ms) ===

[127.0.0.1] 127.0.0.1
  2222   open  SSH-2.0-OpenSSH_9.6 test
  8000   open
  8443   open
  HTTP http://127.0.0.1:8000/ -> 200  title="Test Page" server="SimpleHTTP/0.6 Python/3.13.18"
  HTTP https://127.0.0.1:8443/ -> 200  title="" server=""
  TLS  :8443 TLS1.3  CN/subject=CN=localhost  expires=2027-01-06T11:55:30Z  SANs=[localhost dev.local]
```

Progress messages (`[*]`, `[+]`, `[!]`) are written to stderr, and the summary to stdout, so you can redirect them separately:

```bash
./gorecon -t example.com -authorized 2>/dev/null > summary.txt
```

## JSON report structure

```json
{
  "target": "example.com",
  "started_at": "2026-12-07T11:55:31Z",
  "duration_ms": 1516,
  "dns": { "a": [], "cname": "", "mx": [], "ns": [], "txt": [] },
  "subdomains": [],
  "hosts": [
    {
      "host": "example.com",
      "ips": [],
      "open_ports": [ { "port": 22, "banner": "..." } ],
      "http": [ { "url": "", "status": 200, "title": "", "server": "", "interesting_headers": {}, "redirect": "" } ],
      "tls": [ { "port": 443, "subject": "", "issuer": "", "sans": [], "not_after": "", "tls_version": "" } ]
    }
  ]
}
```

Empty fields are omitted from the actual output.

## How it works

1. If the target is a domain, it looks up DNS records.
2. If `-w` is given, it resolves each `word.domain`. Before that, it resolves a random subdomain to detect wildcard DNS; results that only point to wildcard IPs are discarded.
3. For the target and every discovered subdomain, it attempts a TCP connection to each port and reads up to 256 bytes as a banner.
4. For each open port (unless `-no-http`), it tries a TLS handshake, then an HTTP GET over HTTPS first and HTTP second. Redirects are not followed; the `Location` header is reported instead.

## Limitations

- **TCP connect scan only**: no SYN or UDP scanning. Connect scans complete the TCP handshake, so they are more likely to be logged by the target.
- **Banner wait time**: on ports where the service does not send data first (e.g. HTTP), banner grabbing waits for the full `-timeout`. Lower `-timeout` for faster scans on low-latency networks.
- **TLS verification is disabled** during probing so that self-signed and expired certificates can still be inspected. Certificates are reported, not trusted.
- **System resolver**: DNS queries use the operating system's resolver.
- **Only `/` is requested** during HTTP probing; there is no directory or path brute-forcing.

## Project files

| File | Purpose |
|------|---------|
| `main.go` | Tool source code |
| `go.mod` | Go module definition |
| `subdomains.txt` | Small sample wordlist (30 entries) |
| `README.md` | This file |
| `LICENSE` | Apache License 2.0 |

## Contributing

Issues and pull requests are welcome at <https://github.com/indogusmas13/go-recons>.

## License

Copyright 2026 indogusmas13

Licensed under the [Apache License, Version 2.0](LICENSE). You may use, modify and distribute this software, including commercially, provided you keep the license and copyright notice and state significant changes you made. The software is provided "AS IS", without warranties of any kind.