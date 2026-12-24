# TriageKit

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Detection CI](https://github.com/mtb0x0/triagekit/actions/workflows/detections.yml/badge.svg)](https://github.com/mtb0x0/triagekit/actions/workflows/detections.yml)

**Detection-as-code lab | Sigma | Go | Splunk · Elastic · CrowdStrike**

TriageKit demonstrates a reviewable, repeatable detection-engineering workflow:
write a vendor-neutral rule, enforce a metadata policy, check expected
behavior against synthetic fixtures, and generate platform-specific queries
for analyst review.

It is a reference implementation, not a production detection platform or an
automated deployment tool. It does not access live SIEMs or generate alerts.

## Why this matters

Maintaining the same detection separately in several query languages makes
logic changes difficult to audit and increases the chance of drift. TriageKit
keeps the Sigma rule in source control and makes validation and conversion
part of the normal pull-request workflow.

```text
Sigma source rule -> Go metadata validation + fixture tests
                  -> pinned Sigma CLI/backend conversion
                  -> Splunk SPL / Elastic Lucene / CrowdStrike CQL
                  -> manual telemetry validation and tuning (outside this lab)
```

## Evidence from the included example

The active rule detects PowerShell or PowerShell Core process creation with an
encoded-command argument. Both executable and argument selections must match.

- [Source rule](rules/windows/process_creation/suspicious_encoded_powershell.yml)
- [Synthetic process-creation fixtures](testdata/encoded-powershell.yml)
- [Fixture and regression tests](detection_fixtures_test.go)
- [Detection CI workflow](.github/workflows/detections.yml)

A matching event indicates the behavior was observed, not that the host is
compromised. Authorized administrative automation can match the rule. An
analyst needs additional context (parent process, signer, asset, user and
surrounding events) before deciding whether to escalate.

| Local validation | Result |
| --- | --- |
| Go tests and static checks | Passed |
| Public CI report-safety tests | 6/6 passed |
| Synthetic source-rule fixtures | 10/10 passed; 4 expected matches, 6 expected non-matches |
| Active rule metadata | 1 rule validated |
| Documented starter examples | 15 rules validated for metadata |
| Sigma CLI conversion | 3 nonempty output files: SPL, Lucene, CQL |

These results come from an isolated development run with Go 1.21.6 and Python
3.12 using the CLI/backend versions in [requirements.txt](requirements.txt).
The fixture test reads the actual rule and evaluates a deliberately limited
subset of Sigma syntax against inert strings. It fails on unsupported syntax.
This verifies the included source rule's expected behavior in a controlled
model; it does **not** test backend query execution in a SIEM.

The examples in [docs/examples](docs/examples/README.md) are templates, not an
active detection library. Their metadata is validated, but their behavior and
cross-platform conversions have not been demonstrated by this fixture suite.

## Reproduce the results

Requirements: Go 1.21.6 or later, Python 3.10 or later, Git. Direct Sigma CLI
and backend dependency versions are specified in `requirements.txt`.

### Windows (PowerShell)

```powershell
git clone https://github.com/mtb0x0/triagekit.git
cd triagekit
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
go test -v ./...
go vet ./...
python -m unittest discover -s scripts -p 'test_*.py'
go run . validate
go run . validate -rules docs/examples
go run . convert -sigma-binary .\.venv\Scripts\sigma.exe
```

### Linux or macOS

```bash
git clone https://github.com/mtb0x0/triagekit.git
cd triagekit
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
go test -v ./...
go vet ./...
.venv/bin/python -m unittest discover -s scripts -p 'test_*.py'
go run . validate
go run . validate -rules docs/examples
go run . convert -sigma-binary .venv/bin/sigma
```

The validation output for the active rule is `validated 1 rule(s): 0 error(s)`.
The conversion writes locally ignored artifacts into:

```text
generated/splunk/suspicious_encoded_powershell.spl
generated/elastic/suspicious_encoded_powershell.lucene
generated/crowdstrike/suspicious_encoded_powershell.cql
```

Use `go run . targets` to see the supported target names and processing
pipelines. Use `go run . help` for commands. The conversion options include
`-rules`, `-targets`, `-output`, `-timeout` and `-sigma-binary`.

## Engineering controls

- **Policy validation:** rules require a UUID, author, description, log source,
  condition, supported severity, false-positive guidance and a technique-shaped
  ATT&CK tag. This checks metadata and tag syntax, not whether the tag is
  substantively correct.
- **Fixture testing:** synthetic data includes expected matches, expected
  non-matches, missing telemetry and a benign behavior that should still
  trigger the rule. No executable payloads or captured logs are required.
- **Conversion and review:** Sigma CLI uses the Splunk Windows, ECS Windows
  and CrowdStrike Falcon processing pipelines. Target failures return a
  nonzero exit status rather than being silently ignored.
- **Pull-request CI:** Go tests, static analysis, rule-validation and conversion
  run before query artifacts are published for review. Workflow actions are
  SHA-pinned; the detection job uses read-only repository permissions.
- **Repository security:** the separate security-scanning workflow is a
  report-only Trivy/Semgrep pipeline, not a mandatory security merge gate.
  The workflow pins Trivy v0.77.0 explicitly, in addition to the action commit.
  It publishes aggregate counts instead of raw scanner output to avoid
  retaining or echoing secret matches and source snippets in job summaries
  and uploaded artifacts. Counts do not prove that every possible issue was
  scanned or that a repository is secure. Reproduce the
  full scan locally with the applicable scanner before investigating findings.
  See its actual [Actions history](https://github.com/mtb0x0/triagekit/actions)
  for run status. Dependabot proposes updates for reviewed dependency changes.

## Platform validation and limitations

Field names and semantics vary across SIEM products, integrations and
normalization pipelines. The generated query is a starting point, not a
production-ready alert.

Before deployment, a detection engineer should verify field mappings and
scope, test known matches and non-matches against representative telemetry,
measure alert volume, and document expected false positives and an approved
rollback path. No live-platform performance, detection rates, or production
false-positive rates are claimed.

## Next steps and contribution

The next maturity milestone is to collect representative, sanitized test
telemetry in a controlled environment, exercise the generated queries on a
real target platform and preserve test results by rule version. After that,
expand the active rule library and measure tuning changes over time.

Start by reading [writing your first rule](docs/writing-your-first-rule.md)
and the [ATT&CK coverage and backlog](docs/mitre-attack-coverage.md). Submit
rule changes with an explanation of intent, required telemetry, expected
behavior, false positives and local/CI validation output.

## Security and license

Do not commit live credentials, customer telemetry, exported alerts,
proprietary rules or sensitive incident data. Use synthetic fixtures;
consult [SECURITY.md](SECURITY.md) for vulnerability disclosure.

Released under the [MIT License](LICENSE).
