"""Talks MCP to the server over stdio. Needs KYBERPUNK_BIN or kyberpunk on PATH."""
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
DEMO = os.path.join(HERE, "..", "examples", "demo")


class McpServer(unittest.TestCase):
    def setUp(self):
        self.p = subprocess.Popen(
            [sys.executable, os.path.join(HERE, "kyberpunk_mcp.py")],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        self.next_id = 0

    def tearDown(self):
        self.p.stdin.close()
        self.p.wait(timeout=10)
        self.p.stdout.close()

    def rpc(self, method, params=None):
        self.next_id += 1
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params or {}}) + "\n")
        self.p.stdin.flush()
        reply = json.loads(self.p.stdout.readline())
        self.assertEqual(reply["id"], self.next_id)
        return reply["result"]

    def call(self, name, **args):
        r = self.rpc("tools/call", {"name": name, "arguments": args})
        self.assertFalse(r["isError"], r)
        return r["content"][0]["text"]

    def test_tools(self):
        init = self.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}})
        self.assertEqual(init["serverInfo"]["name"], "kyberpunk")
        names = {t["name"] for t in self.rpc("tools/list")["tools"]}
        self.assertEqual(names, {"scan_repo", "explain_finding", "suggest_fix", "generate_cbom"})

        scan = json.loads(self.call("scan_repo", path=DEMO))
        self.assertEqual(scan["schema"], "kyberpunk.scan/1")
        first = scan["findings"][0]
        self.assertEqual(first["priority"], 1)

        explain = json.loads(self.call("explain_finding", id=first["id"]))
        self.assertEqual(explain["id"], first["rule"])

        fix = json.loads(self.call("suggest_fix", id=first["id"]))
        self.assertEqual(fix["finding"], first["id"])
        self.assertTrue(fix["steps"])

        cbom = json.loads(self.call("generate_cbom", path=DEMO))
        self.assertEqual(cbom["bomFormat"], "CycloneDX")

    def test_errors_are_tool_errors(self):
        r = self.rpc("tools/call", {"name": "explain_finding", "arguments": {"id": "KP999"}})
        self.assertTrue(r["isError"])
        self.assertIn("Known rules", r["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
