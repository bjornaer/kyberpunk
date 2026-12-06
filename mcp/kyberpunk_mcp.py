"""Kyberpunk MCP server: the kyberpunk CLI's JSON output over MCP (stdio).

Kyberpunk finds RSA and elliptic-curve cryptography in your code and
infrastructure and replaces it with hybrid post-quantum crypto (ML-KEM, ML-DSA).

Standard library only. Needs the `kyberpunk` binary on PATH, or its path in
KYBERPUNK_BIN. The scan runs locally; nothing is sent anywhere.
"""

import json
import os
import subprocess
import sys
import tempfile

PROTOCOL_VERSION = "2025-06-18"
VERSION = "0.3.0"
BIN = os.environ.get("KYBERPUNK_BIN", "kyberpunk")

# What to do per rule, for suggest_fix. Mirrors docs/recipes.
RECIPES = {
    "KP001": "Replace with hybrid X25519 + ML-KEM-768. Python: pk, sk = kem.generate_keypair(); "
    "ct = kem.seal(pk, data, aad=b'context'); kem.open(sk, ct, aad=b'context'). "
    "Rust: kyberpunk::kem::{generate_keypair, seal, open}. Existing ciphertexts must be re-encrypted.",
    "KP002": "Replace with ML-DSA-65 + Ed25519. Python: vk, sk = sig.generate_keypair(); "
    "s = sig.sign(sk, msg); sig.verify(vk, msg, s) raises on failure. Ship verifiers before signers.",
    "KP003": "Offer X25519MLKEM768 first in the TLS group/curve list (Go: tls.X25519MLKEM768; "
    "OpenSSL: \"X25519MLKEM768:X25519\"; Node: ecdhCurve), or remove the explicit list to keep the default.",
    "KP004": "Upgrade the server's TLS stack (OpenSSL 3.5+, Go 1.24+, rustls with aws-lc-rs) and do not pin "
    "a classical-only curve list. Verify with kyberpunk scan --tls host:443.",
    "KP005": "Find the code that uses this key and migrate it (KP001/KP002), then retire the key. "
    "Move private keys out of the repository into a secret store.",
    "KP006": "Track the expiry date; reissue with post-quantum or composite certificates when your CA supports them.",
    "KP007": "Find the owner of the key pair and migrate it (KP001 or KP002).",
    "KP008": "CNSA 2.0 needs ML-KEM-1024 and ML-DSA-87. Python: kem.generate_keypair(suite='mlkem1024'), "
    "sig.generate_keypair(suite='mldsa87'); seal/open/sign/verify are unchanged. Reissue keys and certificates "
    "with ML-KEM-1024 / ML-DSA-87.",
    "KP000": "Nothing to do: post-quantum or hybrid already.",
}

TOOLS = [
    {
        "name": "scan_repo",
        "description": "Scan a directory or file for quantum-vulnerable RSA/ECC/DH crypto in code, keys and "
        "certificates. Returns kyberpunk.scan/1 JSON: findings with id, rule, priority (1 most urgent), location, line.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Directory or file to scan"}},
            "required": ["path"],
        },
    },
    {
        "name": "explain_finding",
        "description": "Explain a rule (KP001) or finding ID (KP001:path:line): what it is, why it matters, the fix.",
        "inputSchema": {
            "type": "object",
            "properties": {"id": {"type": "string", "description": "Rule ID or finding ID from scan_repo"}},
            "required": ["id"],
        },
    },
    {
        "name": "suggest_fix",
        "description": "Concrete migration steps for a rule or finding ID, using the Kyberpunk library or TLS settings. "
        "Never hand-roll cryptography.",
        "inputSchema": {
            "type": "object",
            "properties": {"id": {"type": "string", "description": "Rule ID or finding ID from scan_repo"}},
            "required": ["id"],
        },
    },
    {
        "name": "generate_cbom",
        "description": "Generate a CycloneDX 1.6 cryptography bill of materials (CBOM) for a directory or file.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Directory or file to inventory"}},
            "required": ["path"],
        },
    },
]


class ToolError(Exception):
    pass


def run(args):
    """Run the CLI; exit codes 0 (clean) and 1 (findings) are both success."""
    try:
        r = subprocess.run([BIN, *args], capture_output=True, text=True, timeout=600)
    except FileNotFoundError:
        raise ToolError(
            f"kyberpunk binary not found ({BIN}). Install it with "
            "`cargo install --locked --git https://github.com/bjornaer/kyberpunk kyberpunk-scan` "
            "or set KYBERPUNK_BIN."
        )
    if r.returncode not in (0, 1):
        raise ToolError(r.stderr.strip() or f"kyberpunk exited with {r.returncode}")
    return r.stdout


def call_tool(name, args):
    if name == "scan_repo":
        return run(["scan", "--json", args["path"]])
    if name == "explain_finding":
        return run(["explain", "--json", args["id"]])
    if name == "suggest_fix":
        rule = json.loads(run(["explain", "--json", args["id"]]))
        parts = args["id"].split(":")
        fix = {
            "rule": rule["id"],
            "finding": args["id"] if len(parts) > 1 else None,
            "location": ":".join(parts[1:]) or None,
            "steps": RECIPES.get(rule["id"], rule["fix"]),
            "why": rule["why"],
            "guide": rule["guide"],
            "verify": "Run the tests, then scan_repo again: the finding must be gone.",
        }
        return json.dumps(fix, indent=2)
    if name == "generate_cbom":
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "cbom.json")
            run(["scan", "--cbom", out, args["path"]])
            with open(out) as f:
                return f.read()
    raise ToolError(f"unknown tool {name}")


def handle(msg):
    method, mid = msg.get("method"), msg.get("id")
    if mid is None:
        return None  # notification (for example notifications/initialized)
    if method == "initialize":
        result = {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "kyberpunk", "version": VERSION},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        p = msg.get("params", {})
        try:
            text = call_tool(p.get("name"), p.get("arguments") or {})
            result = {"content": [{"type": "text", "text": text}], "isError": False}
        except (ToolError, KeyError, ValueError) as e:
            result = {"content": [{"type": "text", "text": f"error: {e}"}], "isError": True}
    else:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def main():
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            reply = handle(json.loads(line))
        except json.JSONDecodeError as e:
            reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(e)}}
        if reply is not None:
            sys.stdout.write(json.dumps(reply) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
