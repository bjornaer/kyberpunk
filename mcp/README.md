# Kyberpunk MCP server

Kyberpunk finds RSA and elliptic-curve cryptography in your code and infrastructure and replaces it with hybrid post-quantum crypto (ML-KEM, ML-DSA).

This server gives MCP clients (AI coding agents) four tools over stdio. It wraps the `kyberpunk` CLI's JSON output and runs locally; nothing leaves your machine.

| Tool | Input | Returns |
| --- | --- | --- |
| `scan_repo` | `path` | `kyberpunk.scan/1` JSON: findings with rule, priority, file and line |
| `explain_finding` | `id` (rule `KP001` or finding ID) | what the rule means, why it matters, the fix |
| `suggest_fix` | `id` | concrete migration steps using the Kyberpunk library or TLS settings |
| `generate_cbom` | `path` | CycloneDX 1.6 CBOM |

Pre-audit. Status and roadmap: https://github.com/bjornaer/kyberpunk

## Setup

1. Install the scanner: `cargo install --locked --git https://github.com/bjornaer/kyberpunk kyberpunk-scan`
2. Get the server: it is one file with no dependencies, [`kyberpunk_mcp.py`](kyberpunk_mcp.py). (Planned: `uvx kyberpunk-mcp` once the package is published.)
3. Add it to your client.

Claude Code:

```
claude mcp add kyberpunk -- python3 /path/to/kyberpunk/mcp/kyberpunk_mcp.py
```

Claude Desktop, Cursor and other clients (`mcpServers` JSON):

```json
{
  "mcpServers": {
    "kyberpunk": {
      "command": "python3",
      "args": ["/path/to/kyberpunk/mcp/kyberpunk_mcp.py"],
      "env": {"KYBERPUNK_BIN": "/path/to/kyberpunk"}
    }
  }
}
```

`KYBERPUNK_BIN` is only needed if `kyberpunk` is not on `PATH`.

## Test

```
KYBERPUNK_BIN=$(pwd)/target/debug/kyberpunk python3 -m unittest mcp/test_kyberpunk_mcp.py
```

mcp-name: io.github.bjornaer/kyberpunk
