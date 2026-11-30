# ZAP scanner (`zap`)

[ZAP (Zed Attack Proxy)](https://www.zaproxy.org/) runs dynamic application security testing (DAST) against a running web application or API.

| | |
|---|---|
| **Run it** | `argus scan zap --target <url>` or `--image <ref>`, or the [`scanner-zap`](../../.github/actions/scanner-zap/README.md) action |
| **Scan types** | `baseline` (passive, fast), `full` (active attack), `api` (OpenAPI / Swagger driven) |
| **Targets** | A URL that's already running, or a container image the action starts for you |
| **Needs** | Docker, and a target ZAP can reach over the network |
| **Configure** | SDK: `scanners.zap.*` in `argus.yml`. Actions: action inputs, or a `zap-config.yml` that fans out into a scan matrix |

[Back to the scanner reference](../scanners.md)

## Run with the SDK

From the command line, give ZAP a running app or an image to start:

```bash
argus scan zap --target http://localhost:3000            # an app that's already running
argus scan zap --image myapp:latest --port 8080          # start the container, scan it, stop it
argus scan zap --target http://localhost:3000 --scan-type full
```

To keep the settings in config, put them in `argus.yml` under `scanners.zap` (ADR-024) and run `argus scan --config argus.yml`:

```yaml
scanners:
  zap:
    enabled: true
    target_url: "https://app.example.com"
    scan_type: baseline                  # baseline | full | api (api is implicit when api_spec is set)
```

<details>
<summary><strong>All <code>scanners.zap</code> keys, with authentication and private images</strong></summary>

```yaml
scanners:
  zap:
    enabled: true
    target_url: "https://app.example.com"

    # Tuning (container backend; all optional)
    scan_type: baseline                 # baseline | full | api (api is implicit
                                         # when api_spec is set)
    api_spec: "https://app.example.com/openapi.json"
    rules_file: ".zap/rules.tsv"         # mounted at /zap/wrk/rules.tsv
    max_duration_minutes: 30
    cmd_options:
      - "-z"
      - "-config view.locale=en_GB"

    # Registry auth for app_image_ref pulls (private images).
    # Name the env var; argus reads os.environ at scan time.
    # Setting registry_password directly is back-compat-supported
    # but warned at config-load if the value looks like a vendor secret.
    registry_username_env: REGISTRY_USER
    registry_password_env: REGISTRY_TOKEN

    # Web-app authentication — ZAP context-file passthrough.
    # User authors the context file (DOM selectors, logged-in regex,
    # session management); argus mounts it and exports ZAP_AUTH_USERNAME
    # / ZAP_AUTH_PASSWORD into the container for the {%username%} /
    # {%password%} placeholders to substitute.
    auth:
      context_file: ".zap/context.xml"
      username_env: ZAP_APP_USER
      password_env: ZAP_APP_PASSWORD
```

The credential-field contract is in [`config-reference.md`, "Credential fields"](../config-reference.md#credential-fields).

</details>

## Run as a GitHub Action

For one scan, call [`scanner-zap`](../../.github/actions/scanner-zap/README.md) directly. Its README lists the inputs: `target_url` for a running app, or `app_image_ref` plus `app_ports` to have the action start a container first.

```yaml
- uses: huntridge-labs/argus/.github/actions/scanner-zap@1.15.2-rc.0
  env:
    GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
  with:
    scan_type: baseline
    target_url: https://example.com
    fail_on_severity: high
```

For several scans, describe them in a `zap-config.yml`. The [`parse-zap-config`](../../.github/actions/parse-zap-config/action.yml) action turns the file into a job matrix, and a matrix job runs `scanner-zap` once per entry. [`examples/workflows/actions-scanner-zap-from-config.yml`](../../examples/workflows/actions-scanner-zap-from-config.yml) is the complete workflow, and [`examples/configs/`](../../examples/configs/) has a flat and a grouped config.

> **Which config-file fields reach the scan.** `scanner-zap` takes `scan_type`, `target_url`, `app_image_ref`, `app_ports`, `fail_on_severity` and `post_pr_comment` from each matrix entry. The schema also accepts `api_spec`, `healthcheck_url`, `build`, `compose_file`, `registry`, `rules_file`, `cmd_options`, `max_duration_minutes` and `allow_failure`, but the action no longer has inputs for them, so they have no effect there. Build, pull or log in to the image in an earlier step, then point the scan at it. For the tuning keys, use the SDK's `scanners.zap` block above.

<details>
<summary><strong><code>zap-config.yml</code> reference</strong></summary>

**Schema:** [`zap-config.schema.json`](../../.github/actions/parse-zap-config/schemas/zap-config.schema.json)

Two styles:

1. **Flat:** one target, several scans.
2. **Grouped:** several scan groups, each with its own target. Each group becomes its own set of matrix jobs, so URL scans and container scans run in parallel.

### Flat

```yaml
target:
  mode: url  # or docker-run, compose

defaults:
  max_duration_minutes: 10
  fail_on_severity: medium
  allow_failure: false
  post_pr_comment: true

scans:
  - name: baseline-scan
    type: baseline
    target_url: https://app.example.com

  - name: api-scan
    type: api
    target_url: https://api.example.com
    api_spec: https://api.example.com/openapi.json
    fail_on_severity: high  # Override default
```

### Grouped

```yaml
defaults:
  max_duration_minutes: 10
  fail_on_severity: medium
  allow_failure: true

scan_groups:
  # Group 1: URL-based scans (external targets)
  - name: url-scans
    description: "External URL Scans"
    target:
      mode: url
    scans:
      - name: baseline-prod
        type: baseline
        target_url: https://example.com

      - name: api-prod
        type: api
        target_url: https://api.example.com
        api_spec: https://api.example.com/openapi.json

  # Group 2: Container scans (start app, then scan)
  - name: docker-scans
    description: "Container-based Scans"
    target:
      mode: docker-run
      image: ghcr.io/myorg/myapp:latest
      ports: "8080:8080"
    defaults:
      target_url: http://localhost:8080
    scans:
      - name: baseline-container
        type: baseline

      - name: full-container
        type: full
        max_duration_minutes: 20
```

### Target

`target.mode` is one of:

- **`url`** (default): scan endpoints that are already running.
- **`docker-run`**: start a single container, then scan.
- **`compose`**: start a docker-compose stack, then scan.

```yaml
target:
  mode: docker-run
  image: myapp:latest
  ports: "3000:3000,8080:8080"
```

### Scans

**Required:**
- `name`: unique scan identifier (letters, digits, hyphens, underscores)
- `type`: `baseline`, `full` or `api`

**Common:**
- `target_url`: URL to scan (required for baseline and full scans)
- `fail_on_severity`: `none`, `low`, `medium`, `high` or `critical` (default `none`)
- `post_pr_comment`: post results as a PR comment (default `false`)

### Defaults

Set `defaults` at the root or per group; every scan inherits them and can override any.

```yaml
defaults:
  fail_on_severity: medium
  post_pr_comment: true
  target_url: http://localhost:8080  # Default target
```

</details>
