# Task: discoverability for people and AI agents

Source: discoverability expert, received 4 Dec 2026. Scheduled in Milestone 2
(see `docs/SPEC.md`). Parts that only describe features that already exist may
start earlier; anything else must be labelled "Planned" as the brief requires.

Notes from planning (4 Dec 2026):
- Several CLI items (`--json`, `--format sarif`, exit codes, `explain`) are new
  scanner features, not docs. SARIF and the CI Action already sit in Milestone 2.
- "Judge (policy/risk)" in the README section is Milestone 3; mark it Planned.
- The MCP server is not in the original spec; it wraps the CLI, so it adds no
  crypto surface.
- Delivered as one PR, per the brief (the rest of the repo commits to main).

## Original brief (verbatim)

# Task: make Kyberpunk easy to find and use for people and AI agents

You are working in the Kyberpunk repository. Kyberpunk is a free, open-source toolkit
that finds RSA and elliptic-curve cryptography in code and infrastructure and replaces
it with hybrid post-quantum cryptography (ML-KEM, ML-DSA). Your job is the
in-repo part of our discoverability plan. Do not publish, push to registries,
create accounts, or post anywhere. Open one PR with all changes.

## Ground rules
- Canonical one-line description. Use it VERBATIM in the README, every package
  manifest, docs index, llms.txt, SKILL.md and server.json:
  "Kyberpunk finds RSA and elliptic-curve cryptography in your code and
  infrastructure and replaces it with hybrid post-quantum crypto (ML-KEM, ML-DSA)."
- Only describe features that exist in the code. Anything planned gets a clear
  "Planned" label. Never write "audited", "production-ready", "FIPS validated"
  or "quantum-proof" until those are true. Pre-1.0 releases say "pre-audit".
- We do not invent cryptography. State plainly that primitives come from vetted
  backends (AWS-LC via aws-lc-rs; others planned).
- Plain, specific language. No marketing adjectives, no emoji, no em dashes.
- Keep every generated file in sync with a single source (see step 6).

## 1. README.md (rewrite top to bottom)
Order:
1. Name + the one-line description.
2. A 3-line quickstart: install, `kyberpunk scan .`, what the output looks like
   (real output from running the CLI on `examples/`; placeholder for a GIF at
   `docs/assets/scan-demo.gif`).
3. "What it does": Find (scanner), Judge (policy/risk), Replace (library).
4. Before/after code for: RSA-OAEP -> `kem.seal`, ECDSA -> `sig.sign`.
5. "Use it with your AI coding agent": links to the skill, MCP server and
   prompt recipes (steps 3 to 5).
6. Status table: what works now vs planned, matching the project milestones.
7. "Related projects" crediting OpenSSL 3.5, Open Quantum Safe, PQ Code Package,
   CycloneDX CBOM. Factual, no comparisons that put others down.
8. Security policy link, licence, how to contribute.

## 2. Docs: one page per problem phrase
Create `docs/recipes/` with one Markdown page each, titled with the phrase:
- replace-rsa-with-post-quantum-python.md
- replace-rsa-with-post-quantum-go.md
- migrate-ecdh-to-ml-kem.md
- migrate-ecdsa-to-ml-dsa.md
- find-rsa-usage-in-codebase.md
- generate-cbom-cryptography-inventory.md
- hybrid-x25519-ml-kem-example.md
- nist-ir-8547-deadlines-what-to-do.md
Each page: the problem in the user's words (2 to 3 sentences), the exact command,
before/after code that compiles or runs against the current API, expected output,
"Next steps" links. Add `docs/recipes/index.md` listing them.
Also add `docs/prompt-recipes.md`: copy-paste prompts users can give their
LLM, e.g. "Use kyberpunk to scan this repo for RSA and ECC and propose fixes."

## 3. Agent Skill
Create `skills/migrate-to-post-quantum/SKILL.md` following the Agent Skills spec
(https://agentskills.io/specification). Frontmatter `name` and a `description`
that says WHEN to use it: user asks to remove/replace RSA, ECC, ECDH, ECDSA,
Ed25519, or to make code quantum-safe / post-quantum / PQC-ready.
Body: run `kyberpunk scan --json`, read findings, apply the matching recipe,
re-run scan to verify, never hand-roll crypto. Keep it under 500 lines; put long
material in `skills/migrate-to-post-quantum/references/`.

## 4. MCP server
Create `mcp/` with a minimal MCP server wrapping the CLI's JSON output.
Tools: `scan_repo(path)`, `explain_finding(id)`, `suggest_fix(id)`,
`generate_cbom(path)`. Add `mcp/server.json` following the official MCP Registry
schema (check https://modelcontextprotocol.io/registry/quickstart for the current
schema URL and required fields, including the package-name field the registry
checks). Do not publish it. Add a short `mcp/README.md` with client setup.

## 5. Agent-friendly CLI
Make sure (implement if missing, add tests):
- `--json` on every command, with a documented, versioned schema in
  `docs/reference/json-output.md`.
- `--format sarif` for scan.
- Stable exit codes: 0 clean, 1 findings, 2 usage error, 3 internal error;
  documented.
- Every error message says what to do next.
- `kyberpunk explain <finding-id>` prints the rule, why it matters, and the fix.

## 6. LLM-readable docs
- Add `scripts/build-llms-txt` that generates `docs/llms.txt` (title, one-line
  description, links to key pages per the llms.txt proposal) and
  `docs/llms-full.txt` (concatenated docs) from the docs folder. Run it in CI
  and fail if the committed files are stale.
- Add `context7.json` at the repo root to guide Context7 parsing (check
  Context7's docs for the current schema; include docs folders, exclude tests
  and vendored code).

## 7. Repository metadata
- Cargo.toml, pyproject.toml, package.json (if any): same description, keywords:
  post-quantum, pqc, ml-kem, ml-dsa, rsa, ecc, cryptography, cbom, quantum-safe,
  migration. Homepage, repository and documentation URLs.
- `AGENTS.md`: how an AI agent should build, test and contribute here.
- `CITATION.cff`, `SECURITY.md` (private reporting, 90-day disclosure),
  `CONTRIBUTING.md`, issue templates ("false positive", "missed finding",
  "new language").
- `action.yml` for a GitHub Action "Post-quantum readiness check" that runs
  the scan and uploads SARIF. Do not publish to the Marketplace.

## 8. Hand-off
In the PR description include:
- A checklist of everything created.
- A "Needs Max" list: set GitHub topics, publish packages, publish to the MCP
  Registry, add and claim on Context7, record the demo GIF, publish the Action.
- Any claim you could not verify from the code, flagged for review.
