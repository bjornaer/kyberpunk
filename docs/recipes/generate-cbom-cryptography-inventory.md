# Generate a CBOM (cryptography inventory)

Auditors and security teams ask for a list of the cryptography a system uses. A CycloneDX cryptography bill of materials (CBOM) is the open standard for that list, and tools that read CycloneDX can import it.

## Command

```
kyberpunk scan --cbom cbom.json .
```

The text report still prints; the CBOM is written to `cbom.json`. Add `--tls host:443` to include live endpoints.

## Output

CycloneDX 1.6 JSON, one `cryptographic-asset` component per finding:

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "components": [
    {
      "type": "cryptographic-asset",
      "name": "RSA-2048",
      "cryptoProperties": {"assetType": "certificate"},
      "evidence": {"occurrences": [{"location": "./certs/server.crt"}]},
      "properties": [
        {"name": "kyberpunk:kind", "value": "certificate"},
        {"name": "kyberpunk:quantum-vulnerable", "value": "true"},
        {"name": "kyberpunk:priority", "value": "3"}
      ]
    }
  ]
}
```

(Shortened; real output also has `bom-ref`, `description` and tool metadata.) The scan runs offline and the file stays on your machine.

## Next steps

- Keep one CBOM per release to show progress over time.
- [Find RSA usage](find-rsa-usage-in-codebase.md) for the text and JSON reports.
