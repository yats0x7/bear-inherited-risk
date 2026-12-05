# GUAC demo: s3fs==2025.12.0 locked as of 2025-12-05

Packages in the SBOM: 19. GUAC ingested it with `--add-vuln-on-ingest` and was asked:

```graphql
{
  CertifyVuln(certifyVulnSpec: {}) {
    package { namespaces { names { name versions { version } } } }
    vulnerability { type vulnerabilityIDs { vulnerabilityID } }
  }
}
```

| depth | affected packages | vulnerability links |
|---|---|---|
| 1 | 2 | 100 |
| 2 | 1 | 2 |
| 3 | 2 | 12 |

GUAC links OSV ids as it finds them, so GHSA and PYSEC copies of one flaw can both appear here.
