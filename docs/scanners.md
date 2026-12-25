<div align=center>

# Scanner Reference

What each Argus scanner finds, how to run it, and where its settings live.

</div>

Run any scanner with the SDK, locally or in any CI:

```bash
pip install argus-security
argus scan gitleaks bandit --severity-threshold high
```

On GitHub Actions, each scanner with a `scanner-*` action can also run as a step; its README lists the inputs. [`examples/github-enterprise/`](../examples/github-enterprise/) has templates for GitHub Enterprise Server. Once a scan has written `argus-results.json`, [`argus view terminal`](view-terminal.md) lets you filter, triage and export the findings.

Per-scanner `argus.yml` keys are in [`config-reference.md`, "Scanner-Specific Properties"](config-reference.md#scanner-specific-properties).

## Scanners at a glance

<!-- BEGIN GENERATED: scanner tables (python -m scripts.ci.check_scanner_docs --fix) -->

| Scanner | Category | What it does | Reads an SBOM | GitHub Action |
|---|---|---|---|---|
| [`bandit`](#bandit) | SAST | Python security linter — detects common vulnerabilities in Python code |  | [`scanner-bandit`](../.github/actions/scanner-bandit/README.md) |
| [`gosec`](#gosec) | SAST | Go security linter — detects common vulnerabilities in Go code |  |  |
| [`mumps`](#mumps) | SAST | MUMPS / M language SAST. Detects XECUTE injection, indirection injection, hard-coded credentials in globals, and structural diagnostics. |  |  |
| [`opengrep`](#opengrep) | SAST | Pattern-based SAST — fast multi-language static analysis (semgrep-compatible) |  | [`scanner-opengrep`](../.github/actions/scanner-opengrep/README.md) |
| [`gitleaks`](#gitleaks) | Secrets | Secret detection — scans git history and files for leaked credentials |  | [`scanner-gitleaks`](../.github/actions/scanner-gitleaks/README.md) |
| [`grype`](#grype) | Dependencies | Vulnerability scanner — consumes CycloneDX/SPDX/Syft SBOMs | Yes |  |
| [`osv`](#osv) | Dependencies | Dependency vulnerability scanner — checks lockfiles or an SBOM against the OSV database | Yes | [`scanner-osv`](../.github/actions/scanner-osv/README.md) |
| [`trivy`](#trivy) | Dependencies | Vulnerability scanner — consumes CycloneDX/SPDX SBOMs | Yes |  |
| [`container`](#container) | Containers | Container image vulnerability scanner — orchestrates Trivy, Grype, and Syft |  | [`scanner-container`](../.github/actions/scanner-container/README.md) |
| [`checkov`](#checkov) | Infrastructure as code | Infrastructure-as-code policy scanner — multi-framework (Terraform, K8s, CloudFormation) |  | [`scanner-checkov`](../.github/actions/scanner-checkov/README.md) |
| [`kics`](#kics) | Infrastructure as code | Multi-format IaC scanner — Ansible, Bicep, Helm, Terraform, Kubernetes, Dockerfile, CloudFormation, OpenAPI and more |  |  |
| [`trivy-iac`](#trivy-iac) | Infrastructure as code | Infrastructure-as-code scanner — Terraform, Kubernetes, Dockerfile misconfigurations |  | [`scanner-trivy-iac`](../.github/actions/scanner-trivy-iac/README.md) |
| [`guarddog`](#guarddog) | Supply chain | Malicious-package heuristics (typosquat, install hooks, obfuscation) for pip, npm, go and rubygems |  |  |
| [`supply-chain`](#supply-chain) | Supply chain | GitHub Actions workflow security — detects template injection, unpinned actions |  | [`scanner-supply-chain`](../.github/actions/scanner-supply-chain/README.md) |
| [`clamav`](#clamav) | Malware | Malware detection scanner — file-based virus and threat scanning |  | [`scanner-clamav`](../.github/actions/scanner-clamav/README.md) |
| [`zap`](#zap) | DAST | Dynamic application security testing — web application vulnerability scanning |  | [`scanner-zap`](../.github/actions/scanner-zap/README.md) |
| [`promptfoo`](#promptfoo) | LLM security | LLM-security testing — red-team and eval against provider models |  |  |

These run only as GitHub Actions, with no SDK scanner of their own:

| GitHub Action | What it does |
|---|---|
| [`scanner-codeql`](../.github/actions/scanner-codeql/README.md) | Run CodeQL SAST analysis for a single language and generate reports |
| [`scanner-dependency-review`](../.github/actions/scanner-dependency-review/README.md) | Run GitHub's dependency-review-action for PR-based dependency vulnerability and license compliance checking |
| [`scanner-syft`](../.github/actions/scanner-syft/action.yml) | Generate Software Bill of Materials (SBOM) using Syft. Supports scanning source code directories and container images |

<!-- END GENERATED: scanner tables -->

## SAST

### `bandit`

Finds common security issues in Python code (Bandit's LOW, MEDIUM and HIGH severities).

```bash
argus scan bandit --path src/
```

### `gosec`

The Go equivalent of Bandit. It inspects the Go AST for patterns such as hardcoded credentials (G101), SQL built by string formatting (G201) and file path traversal (G304).

<details>
<summary><strong>Configuration and secret redaction</strong></summary>

```yaml
scanners:
  gosec:
    config_file: .gosec.json   # passed as -conf
    exclude: G104,G304         # comma-separated rule IDs, passed as -exclude
reporting:
  severity_threshold: high
```

Both per-scanner keys are optional: `config_file` (a gosec config, passed as `-conf`) and `exclude` (comma-separated rule IDs, passed as `-exclude`).

**Unread code:** gosec reports no issues when it can't load a package, for example when `go.mod` needs a newer Go than gosec runs. Argus marks the scan as failed and says why. Findings from the packages it did read are kept. Broken packages under `testdata` don't count, unless gosec read no files at all.

**Secret redaction:** for G101, gosec's `code` excerpt and `details` string contain the matched literal. Argus drops the excerpt and scrubs the literal from the description before the finding reaches any reporter, export or the MCP server.

</details>

### `mumps`

Open-source SAST for MUMPS / M (VistA, YottaDB, GT.M, FileMan): 7 security rules for code injection and hard-coded credentials, plus 21 structural and portability diagnostics. Runs in its own container image by default.

```bash
pip install 'argus-security[mumps]'
argus scan mumps --path ./routines
```

Rules, precision data, every configuration key and the install options: **[MUMPS scanner](scanners/mumps.md)**.

### `opengrep`

Fast pattern-based static analysis with large community rule sets, compatible with Semgrep rules. Covers Python, JavaScript, TypeScript, Go, Java, Ruby, C and C++.

```bash
argus scan opengrep
```

## Secrets

### `gitleaks`

Finds hardcoded secrets, API keys, passwords and tokens in code and git history. The [`scanner-gitleaks`](../.github/actions/scanner-gitleaks/README.md) action scans the PR's changes on `pull_request`, only the new commits on `push`, and the full history on `workflow_dispatch` and `schedule`.

```bash
argus scan gitleaks
```

## Dependencies

### `osv`

Checks lockfiles, or an SBOM, against the [OSV database](https://osv.dev) using Google's osv-scanner. It runs for every SBOM given to `argus scan --sbom`.

```bash
argus scan osv                            # every lockfile under the scan path
argus scan osv --sbom image.spdx.json
```

### `grype`

Matches the packages in an SBOM against known vulnerabilities. Argus picks grype for SBOMs written by syft or grype; see [Choosing the matcher](sbom-scanning.md#choosing-the-matcher). Grype also runs inside the [`container`](#container) scanner.

```bash
argus scan grype --sbom image.spdx.json
```

### `trivy`

Matches the packages in an SBOM against known vulnerabilities. Argus picks trivy for SBOMs written by trivy; see [Choosing the matcher](sbom-scanning.md#choosing-the-matcher). Trivy also runs inside the [`container`](#container) scanner.

```bash
argus scan trivy --sbom image.cdx.json
```

## Malicious packages

### `guarddog`

Runs Datadog's [GuardDog](https://github.com/DataDog/guarddog) (Apache-2.0) on your dependencies to flag packages that look **malicious**: install-time code execution, typosquatting, obfuscation, exfiltration and suspicious metadata. `osv`, `grype` and `trivy` only catch a bad package once an advisory exists. GuardDog's heuristics can catch one nobody has reported yet. Run both.

```bash
argus scan guarddog
```

> **Opt-in, slow and needs the network.** GuardDog downloads and scans the source of every dependency in every manifest, so it is not in the default scanner set and `argus init` never enables it. Name it explicitly. A small manifest takes seconds; a large tree can take many minutes.

It finds `requirements.txt` (pypi), `package.json` (npm), `go.mod` (go) and `Gemfile.lock` (rubygems) under the scan path and runs `guarddog <ecosystem> verify` on each. No install is needed: when `guarddog` isn't on your `PATH`, Argus runs the digest-pinned official `ghcr.io/datadog/guarddog` image, like the other container-backed scanners.

GuardDog's `capability-*` rules only say a package *can* read files or open sockets, which nearly every package does, so they are not reported. Each triggered `threat-*` or metadata rule becomes one finding per package, with the severity GuardDog gives it (`MEDIUM` when it gives none). There is no VEX support, so suppress a noisy rule with `exclude_rules`. A finding's location is the manifest and the dependency's line in it (`requirements.txt:12`), so path excludes and SARIF work; the package and version are in its metadata. `skip_check` takes the rule name (`typosquatting`) or the full ID (`GUARDDOG-typosquatting`). Manifests matching `exclude` are skipped before anything is downloaded.

<details>
<summary><strong>Configuration and secret redaction</strong></summary>

| Key | Description | Default |
|-----|-------------|---------|
| `rules` | Run only these GuardDog rules (list or comma-separated) | all rules |
| `exclude_rules` | GuardDog rules to skip (list or comma-separated) | none |

```yaml
scanners:
  guarddog:
    enabled: true
    exclude_rules: [bundled_binary]
```

**Secret redaction:** GuardDog's matches carry an excerpt of the flagged package's source (`code`, `threat_code`), and some metadata rules carry free text. Argus never copies either into a finding. Only the rule id, GuardDog's own rule description, the package, its version and `file:line` locations inside the package are kept, so a malicious payload can't leak into `argus-results.json`. Re-run `guarddog <ecosystem> scan <package>` locally to read the code.

**Network:** the container runs on the default network and reaches PyPI, npm, the Go proxy and RubyGems. Offline or air-gapped runs report a scanner error rather than a clean result.

</details>

## Containers

### `container`

Scans container images. It pulls the image once and runs these sub-scanners against it, deduplicating CVEs that more than one tool reports:

| Sub-scanner | What it reports |
|---|---|
| `trivy`, `grype` | Known vulnerabilities in OS and language packages |
| `syft` | An SBOM of the image |
| `exposure` | Ports the image declares with `EXPOSE` ([details](#exposed-ports)) |
| `services` | Services the image would start, from systemd units and init scripts ([details](#services)) |

```bash
argus scan container --image nginx:latest
```

Images, registries, discovery and sub-scanner selection are configured under `containers` in `argus.yml`: see [Container Scanning](container-scanning.md) and [`config-reference.md`, "containers"](config-reference.md#containers). On GitHub Actions, use [`scanner-container`](../.github/actions/scanner-container/README.md).

#### Vulnerability finding fields

Trivy and Grype findings carry the same metadata whether they come from `argus scan container`, the `container` scanner, or `argus scan --sbom` (they share one parser). Besides `package`, `installed_version`, `fixed_version` and `purl`:

<details>
<summary><strong>Show the fields</strong></summary>

| Key | What it holds |
|-----|---------------|
| `advisory_id` | The distro or ecosystem advisory when the matcher reports one (`ALAS2023-2023-392`, `DSA-5514-1`, `GHSA-...`), else `""`. Grype reports Amazon Linux findings under the ALAS id, so `cve` is empty for those; the CVEs are in `related_cves`. |
| `related_cves` | `[{"id": "CVE-...", "severity": "high"}]`: the CVEs behind the finding, each with its own severity (Grype's `relatedVulnerabilities`; for Trivy, the CVE with its NVD severity). |
| `os_package` | `true` for an OS package: a `distro=` purl qualifier, an apk / deb / rpm / alpm package, or a Trivy `os-pkgs` result. |
| `matcher` | `grype/<matcher>` (for example `grype/rpm-matcher`) or `trivy`. Grype findings also have `match_type` (`exact-direct-match`, `cpe-match`, ...). |
| `data_source` | The advisory feed: Grype's namespace (`amazon:distro:amazonlinux:2023`) or Trivy's data source (`amazon`). |
| `vulnerability_db_built` | When the matcher's vulnerability DB was built (ISO 8601). Grype records it in its report. Trivy doesn't, so Argus reads `UpdatedAt` from the Trivy DB cache it used (`$TRIVY_CACHE_DIR`, the Argus cache, or `~/.cache/trivy`); `""` when none is found. |

</details>

#### Exposed ports

The `exposure` sub-scanner reports the network endpoints an image declares with `EXPOSE`, separately from whether they have known CVEs: "image exposes 6379/tcp" is a different question from "image has a vulnerable Redis package". It reuses the `docker inspect` the container scanner already runs, so it costs nothing extra.

<details>
<summary><strong>Output, watchlist and configuration</strong></summary>

One finding per declared port:

```
INFO   EXPOSE-8080-tcp    Port 8080/tcp declared exposed
MEDIUM EXPOSE-22-tcp      Port 22/tcp (SSH) declared exposed
MEDIUM EXPOSE-3306-tcp    Port 3306/tcp (MySQL) declared exposed
```

Ports on the built-in watchlist are MEDIUM; the rest are INFO. Each entry's rationale is in `argus/scanners/container.py::RISKY_PORTS`:

| Port | Service | Port | Service |
|------|---------|------|---------|
| 21/tcp | FTP | 3306/tcp | MySQL |
| 22/tcp | SSH | 3389/tcp | RDP |
| 23/tcp | Telnet | 5432/tcp | PostgreSQL |
| 25/tcp | SMTP | 6379/tcp | Redis |
| 110/tcp | POP3 | 9200/tcp | Elasticsearch |
| 143/tcp | IMAP | 11211/tcp | Memcached |
| 161/udp | SNMP | 27017/tcp | MongoDB |
| 389/tcp | LDAP | | |
| 445/tcp | SMB | | |

```yaml
scanners:
  container:
    image_ref: "myapp:latest"
    # The default set; remove "exposure" to opt out
    scanners: "trivy,grype,exposure,services"
    # Override the built-in WARN list (replaces the defaults).
    # Pass [] to demote every declared port to INFO.
    expose_warn_ports:
      - 22/tcp
      - 3306/tcp
      - 8080/tcp           # promote app port to WARN
    # Suppress findings entirely for ports the team has accepted.
    expose_ignore_ports:
      - 443/tcp
      - 9090/tcp
```

Both lists take `"PORT/PROTO"` strings; a bare `"PORT"` means tcp. Malformed entries fail at config load.

Out of scope: *runtime* port enumeration (starting the container and probing it with `nmap` or `ss`). Static `EXPOSE` data gives most of the value at a fraction of the cost.

</details>

#### Services

The `services` sub-scanner reads the image's systemd units (`/etc/systemd/system`, `/lib/systemd/system`, `/usr/lib/systemd/system`) and SysV init scripts (`/etc/init.d/`) and reports one finding per declared service. It copies files out with `docker create` and `docker cp` rather than running the image, so it works on distroless and scratch images, and it reads at most 1 MB per file.

<details>
<summary><strong>Output, watchlist and configuration</strong></summary>

One finding per service:

```
INFO   SVC-nginx       Service "nginx" declared (systemd unit)
MEDIUM SVC-sshd        Service "sshd" declared (systemd unit)
MEDIUM SVC-postgresql  Service "postgresql" declared (systemd unit)
```

Services on the built-in watchlist are MEDIUM; the rest are INFO. Each entry's rationale is in `argus/scanners/container.py::RISKY_SERVICES`:

| Service | Service | Service |
|---------|---------|---------|
| sshd | postgresql | redis-server |
| telnetd | mysqld | redis |
| vsftpd | mariadb | mongod |
| memcached | elasticsearch | snmpd |
| rpcbind | nfs-server | |

```yaml
scanners:
  container:
    image_ref: "myapp:latest"
    # The default set; remove "services" to opt out
    scanners: "trivy,grype,exposure,services"
    # Override the built-in WARN list (replaces the defaults).
    # Pass [] to demote every declared service to INFO.
    services_warn:
      - sshd
      - postgresql
      - nginx               # promote app service to WARN
    # Suppress findings entirely for services the team has accepted.
    services_ignore:
      - cron
      - rsyslog
```

Matching is case-insensitive. Only `.service` units and init.d scripts are reported; `.timer`, `.socket`, `.target` and `.mount` units are skipped. Malformed entries fail at config load.

Out of scope: *runtime* service probing (starting the container and watching what binds). Static unit files give most of the value at a fraction of the cost.

</details>

## Infrastructure as code

`trivy-iac`, `checkov` and `kics` are built to run together; each catches things the others miss.

```bash
argus scan trivy-iac checkov kics --path infrastructure/
```

### `trivy-iac`

Finds misconfigurations in Terraform, CloudFormation, Kubernetes manifests and Dockerfiles.

### `checkov`

Policy-as-code checks for cloud infrastructure across Terraform, Kubernetes and CloudFormation.

### `kics`

Checkmarx KICS (Apache-2.0), with about 3,000 built-in queries. It covers formats `trivy-iac` and `checkov` handle poorly or not at all, most notably **Ansible**, plus Bicep, Helm, OpenAPI, Tekton, Buildah and server-side template engines. Severities (HIGH, MEDIUM, LOW, INFO) map straight to Argus severities.

<details>
<summary><strong>Configuration and secret redaction</strong></summary>

| Key | Description | Default |
|-----|-------------|---------|
| `config_file` | Path to a KICS config file (`--config`) | `''` |
| `exclude` | Comma-separated paths to exclude (`--exclude-paths`) | `''` |

```yaml
scanners:
  kics:
    exclude: "examples,vendor"
```

**Secret redaction:** KICS echoes the offending source snippet in each match's `actual_value` / `search_value` fields, which for a secrets-class query is the secret itself. Argus redacts every per-match value field before it reaches a finding; the `file:line` location and query name remain as triage signal.

</details>

## GitHub Actions supply chain

### `supply-chain`

Audits GitHub Actions workflows with [zizmor](https://docs.zizmor.sh/) and [actionlint](https://github.com/rhysd/actionlint): template injection, unpinned actions, excessive permissions, impostor commits, credential leakage, cache poisoning and workflow syntax errors.

```bash
GITHUB_TOKEN=... argus scan supply-chain
```

Some zizmor audits call the GitHub API, so set `GITHUB_TOKEN`. Set `run_actionlint: false` under `scanners.supply-chain` to skip actionlint.

## Malware

### `clamav`

Scans files for trojans, viruses and other malware with the ClamAV engine.

```bash
argus scan clamav --path uploads/
```

## DAST

### `zap`

Runs [ZAP](https://www.zaproxy.org/) baseline, full or API scans against a running web app, or against a container image it starts for you.

```bash
argus scan zap --target http://localhost:3000
argus scan zap --image myapp:latest --port 8080
```

SDK configuration, the GitHub Action, config-file-driven scan matrices and examples: **[ZAP scanner](scanners/zap.md)**.

## LLM security

### `promptfoo`

Runs [promptfoo](https://github.com/promptfoo/promptfoo) red-team probes and eval assertions against your model endpoints, with 60+ plugins aligned to the [OWASP LLM Top 10](https://owasp.org/www-project-top-10-for-large-language-model-applications/) (prompt injection, jailbreaks, PII leakage, hallucination, bias). Argus runs it in its own container, so Node.js never touches Argus core.

> **Costs money and needs the network.** Every probe is a live request to the configured model, so promptfoo needs provider API keys and network access at scan time. Name it explicitly and budget for provider API usage.

Failed red-team probes become `HIGH` findings and failed eval assertions `MEDIUM`. Adversarial prompts and model responses are **never** copied into findings; only structural metadata (plugin id, assertion type, provider) is, so secrets and PII in prompts or responses don't leak into reports.

<details>
<summary><strong>Quick start</strong></summary>

1. Write a promptfoo config (for example `promptfooconfig.yaml`) per the [promptfoo docs](https://www.promptfoo.dev/docs/configuration/guide/), declaring your providers, prompts and red-team plugins.

2. Point Argus at it in `argus.yml`:

   ```yaml
   scanners:
     promptfoo:
       enabled: true
       config_file: "promptfooconfig.yaml"   # mounted at /app/promptfooconfig.yaml

       # Provider API keys — name the env var; argus reads os.environ at
       # scan time and exports it into the container. The literal value
       # never appears in argus.yml.
       openai_api_key_env: OPENAI_API_KEY
       anthropic_api_key_env: ANTHROPIC_API_KEY

       # Any additional provider: map the provider's native env-var name
       # to the host env var holding the secret.
       api_keys:
         MISTRAL_API_KEY: MY_MISTRAL_SECRET

       cmd_options:
         - "--max-concurrency"
         - "2"
   ```

3. Run it:

   ```bash
   OPENAI_API_KEY=sk-... argus scan promptfoo --config argus.yml
   ```

The scanner runs `promptfoo eval -c <config> -o /output/results.json --no-progress-bar` inside the container and turns failing results into Argus findings.

</details>

## Common patterns

**Pick scanners by job:**

```bash
argus scan opengrep bandit gitleaks          # code and secrets
argus scan trivy-iac checkov kics            # infrastructure as code
argus scan container --image myapp:latest    # one container image
argus scan --sbom image.spdx.json            # a pre-built SBOM
```

**On GitHub Actions**, every scanner action takes `enable_code_security: true` to upload SARIF to the Security tab, and `post_pr_comment: false` to stop PR comments (useful on scheduled scans).
