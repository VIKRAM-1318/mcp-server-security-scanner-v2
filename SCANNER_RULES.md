# Scanner Rules Reference — MCP Sentinel

## Categories & Weights
| Category | Weight | Rules Covered |
|---|---|---|
| `ai_security` | 20% | `AI-POISON-001..003` (bidi/hidden tags/covert directives), `AI-SHADOW-001..002`, `AI-RUGPULL-001`, `AI-EXFIL-001`, `AI-INJ-001`, `AI-MEM-001`, `AI-CHAIN-001` |
| `authentication` | 15% | `AUTH-JWT-001`, `AUTH-NET-001..002`, `MCP-PROTO-004`, `DYN-AUTH-001` |
| `authorization` | 15% | `PERM-EXEC-001`, `PERM-DB-001`, `PERM-SCOPE-001`, `SAST-PY-TRAV-001`, `MCP-RES-001`, `DYN-TRAV-001` |
| `data_protection` | 15% | `SEC-KEY-*`, `SEC-ENV-ASSIGN`, `SEC-MCP-CONFIG-001`, `SAST-PY-SQLI-001`, `SAST-PY-CRYPTO-001`, `PRIV-DOC-001`, `PRIV-LOG-001`, `PERM-CRED-001`, `SAST-JS-XSS-001` |
| `protocol_security` | 10% | `MCP-PROTO-001..003`, `MCP-SCHEMA-001..005` |
| `dependencies` | 10% | `DEP-CVE-*`, `DEP-OSV-*`, `DEP-PIN-001`, `DEP-GHA-001` |
| `runtime_security` | 10% | `SAST-PY-CMDI-001`, `SAST-PY-CODE-001`, `SAST-PY-DESER-001..002`, `SAST-PY-TMP-001`, `SAST-PY-SSRF-001`, `SAST-JS/GO/JAVA/RUST-CMDI-001`, `DYN-ERR-001..003` |
| `configuration` | 5% | `SAST-PY-TLS-001`, `INFRA-DOCKER-001..002`, `INFRA-GHA-001`, `rules/default_rules.yaml` (`YAML-TLS-001`, `YAML-CORS-001`, `YAML-DEBUG-001`, `YAML-BIND-001`) |

## Custom Rules (`--rules custom.yaml`)
Add custom regex rules safely parsed via `yaml.safe_load`:
```yaml
rules:
  - id: ORG-POLICY-001
    title: Custom forbidden endpoint reference
    description: Internal legacy URL referenced directly.
    severity: medium
    confidence: high
    category: configuration
    languages: [python, typescript, json]
    pattern: "legacy-internal\\.corp"
    remediation: Migrate endpoint to authenticated gateway.
```
