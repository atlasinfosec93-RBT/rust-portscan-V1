# portscan

A fast, modern Rust port scanner built to outperform nmap.

## Features

- **High-performance scanning**: Async TCP connect scans with 5000+ concurrent connections
- **OS fingerprinting**: Detects operating systems via TTL and window size heuristics
- **Service detection**: Identifies 30+ common services by port
- **Flexible target input**: IP addresses, CIDR ranges, host ranges (192.168.1.1-50), hostnames
- **Multiple output formats**: Normal, grepable, and JSON
- **Progress bars**: Real-time progress with ETA

## Installation

```bash
cargo build --release
```

Binary: `target/release/portscan`

## Usage

```bash
# Basic scan
sudo ./portscan 192.168.1.1 -p 1-1000

# With OS detection and service names
sudo ./portscan 192.168.1.1 -p top1000 -O --service

# Scan multiple targets
sudo ./portscan 192.168.1.1 10.0.0.1 -p 1-500 --open-only

# JSON output
sudo ./portscan 192.168.1.1 --open-only -o json
```

## Options

| Flag | Description |
|------|-------------|
| `-p, --ports` | Port range/list (`1-1000`, `80,443,8080`, `top1000`) |
| `-O` | OS detection |
| `--service` | Show service names |
| `--open-only` | Show only open ports |
| `-o, --output` | Output file (json or txt) |
| `--timeout` | Per-port timeout ms |
| `--iface` | Network interface |

## License

MIT License

---

🤖 Generated with [Claude Code](https://claude.com/claude-code)