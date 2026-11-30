<div align=center>

# Release Management with release-it

This project uses [release-it](https://github.com/release-it/release-it) for automated releases with conventional changelog generation.

</div>

## Overview

The release system automatically:
- Analyzes commits using conventional commit format
- Determines the next semantic version
- Takes the multi-arch container images (linux/amd64 + linux/arm64) that main already built and reads their `sha256:` digests
- Generates a changelog
- Pins `<version>@sha256:<digest>` into `argus/containers.py` for every Argus-owned image
- Creates Git tags, publishes a GitHub release
- Promotes container images to `:<version>` + `:latest` and cosign-signs them by digest
- Builds the wheel from the bumped state and publishes to PyPI via OIDC trusted publishing
- Updates version references in documentation
- Runs security checks

All of the above happens inside a **single** `release` job. The job builds no images: it needs a successful merge build (see below) for its commit, so a missing or failed build stops the pipeline before anything is tagged or published. A build that is still queued or running is waited for.

## Merge-time image build

Images are built when code merges, not when it releases (ADR-598). The **Build Images** workflow (`.github/workflows/build-images.yml`) runs on every push to `main` except the `chore(release):` commit:

- It rebuilds the images whose inputs changed since the nearest earlier main commit that has a `sha-<12>` tag for every image: the image's Dockerfile, every path that Dockerfile `COPY`s, or the workflow and build script. `scripts/ci/image_changes.py` makes that call. That commit is found by walking first-parent history from the push's `before` commit, up to 20 commits, so a skipped release commit or a dropped queued run doesn't force a full rebuild. Unchanged images are re-tagged from it. A release commit bumps `argus/__init__.py` and `argus/containers.py`, so the CLI image still rebuilds after one. No usable `before`, or no fully tagged commit within 20, rebuilds everything.
- Each rebuilt image is built natively on `ubuntu-latest` (amd64) and `ubuntu-24.04-arm` (arm64), pushed by digest with no cache, then joined into one multi-arch index tagged `sha-<first 12 chars of the commit>`.
- Unchanged images get the new `sha-<12>` tag on their previous index (a re-tag, no rebuild), so every main commit has a full set.
- Every index is checked to hold exactly linux/amd64 and linux/arm64.
- The workflow can push digests and `sha-` tags only. It never signs, attests or tags a version.

Run it by hand (Actions, Build Images, Run workflow) to build every image for any branch.

The release job promotes these images. It requires a successful Build Images run for the commit it checked out, reads each image's digest from its `sha-<12>` tag (`scripts/ci/resolve_images.py`), and hands those digests to the SBOM, attestation, release-it, promote and signing steps. If that build is still queued or running, the release waits for it (up to 30 minutes, `--wait-minutes`). If it failed, or never started after about 3 minutes, the release stops: run Build Images for that commit, then start the release again.

## Configuration

### Prerequisites
- **Node.js 22.23.4+, 24.22.1+ or 26.12.1+** (release-it 21 needs 22.21+; the higher floor is the CVE-2026-111497 fix. pnpm refuses older releases)
- **npm 10.8+**
- **Release Bot Token** (required for automated releases)

### Release Bot Token Setup

Due to GitHub security restrictions, the automated release process requires a Personal Access Token (PAT) with workflow permissions to update workflow files during releases.

#### Creating the Token

1. **Create a fine-grained Personal Access Token:**
   - Go to: https://github.com/settings/tokens?type=beta
   - Click "Generate new token" (fine-grained)
   - Name it: `release-bot` or `workflow-updater`
   - Set expiration as appropriate for your security policy

2. **Configure token permissions:**
   - **Repository access**: Select "Only select repositories" → `huntridge-labs/argus`
   - **Repository permissions**:
     - `Contents`: **Read and write** (to push commits and tags)
     - `Workflows`: **Read and write** (to modify workflow files)
     - `Metadata`: **Read** (automatically included)

3. **Add token to repository:**
   - Go to repository: Settings → Environments → `prod`
   - Under "Environment secrets", click "Add secret"
   - Name: `RELEASE_BOT_TOKEN`
   - Value: Paste your token
   - Click "Add secret"

#### Why This Token Is Required

The release process automatically updates version references across documentation and example files to keep them in sync with the released version. GitHub's default `GITHUB_TOKEN` cannot modify workflow files for security reasons, so a dedicated token with workflow permissions is required.

**Without this token:**
- Will fail with permission error
- Version references will not be updated

**With this token:**
- Automated releases work seamlessly
- All version references stay synchronized

### Release Commit Signing

The "signed commits" ruleset requires verified signatures on every commit pushed to a branch. The release commit goes straight to `main`, but any PR branch that later updates from `main` pulls it in, and the ruleset rejects that push if the release commit is unsigned (#616). So the Release workflow signs its commit and tag with an SSH key.

GitHub marks an SSH signature as verified only when the key is a **signing key** on the committer's account and the committer email belongs to that account. Use the account that owns `RELEASE_BOT_TOKEN`.

1. **Make a key** (no passphrase, since CI can't type one):
   ```bash
   ssh-keygen -t ed25519 -N "" -C "argus release signing" -f release_signing_key
   ```
2. **Register the public key** on the token owner's account: Settings → SSH and GPG keys → New SSH key, **Key type: Signing Key**, paste `release_signing_key.pub`.
3. **Add to the `prod` environment** (Settings → Environments → `prod`):
   - Secret `RELEASE_SIGNING_KEY`: the contents of `release_signing_key` (the private key)
   - Variable `RELEASE_BOT_NAME`: the account's display name
   - Variable `RELEASE_BOT_EMAIL`: a verified email on that account (the `…@users.noreply.github.com` address works)
4. Delete the local key files.

Without `RELEASE_SIGNING_KEY` the release still runs, with a warning, and its commit is unsigned. With the key but no name or email, the Configure Git step fails, because the signature couldn't be verified anyway.

### Main Configuration
The release configuration is stored in `.release-it.json`:
- Conventional changelog generation
- Semantic versioning
- Git tagging and GitHub releases
- Custom hooks for build processes

### Scripts Available
- `npm run release` - Interactive release (local development)
- `npm run release:dry` - Dry run to preview changes
- `npm run release:ci` - Non-interactive release (CI/CD)
- `npm run release:preview` - Preview with detailed changelog
- `npm run release:changelog` - Generate changelog preview only

### Pipeline flow (CI)

```
push to main (non-chore-release commit)  OR  workflow_dispatch dryRun=false
       │
       ├──►  dry-run job (parallel preview — no side effects)
       │
       └──►  release job (single job, ordered steps):
             1. tests
             2. require the Build Images run for this commit, read each
                image's sha-<12> digest → $GITHUB_ENV (no build here)
             2b. work out the version release-it will cut and add one layer
                 to the CLI image with it (stamped argus/__init__.py)
             3. release-it bump
                ├── regex-bumper updates argus/containers.py version segment
                └── after:bump hook pins <version>@sha256:<digest>
             4. release-it commit + tag + push (only if version changed)
             5. re-tag containers :<VERSION> + :latest
             6. cosign sign images by digest
             7. build wheel + smoke test
             8. publish to PyPI (OIDC trusted publishing)
             9. write GitHub Step Summary
```

Step 2b exists because a re-tag can't change the CLI image, which would keep reporting the version it was built at (#596). `docker/Dockerfile.cli-version` is `FROM cli@<digest>` plus a `COPY` of `argus/__init__.py` with the new `__version__`, with no `RUN`, so nothing is emulated and every other layer is what main ran. The step builds both platforms, checks each is the base image plus exactly one layer, checks `docker run <image> --version` prints `argus <version>`, and points the CLI digest at the result. If release-it later cuts a different version than it predicted, the run warns.

If step 2 or 2b fails, nothing publishes. If release-it (step 3) determines no commits warrant a release, steps 5–9 skip and the `sha-<12>` tags stay as they were (cleaned up by `.github/workflows/ghcr-prune.yml`).

## Release Preview Options

### 1. **Automatic PR Comments** ⭐ (Recommended)
When you open a pull request, GitHub Actions automatically comments with:
- **Impact assessment**: What type of version bump this PR will cause
- **PR-specific changes**: Only commits from this PR that affect releases
- **Quick summary**: Features, fixes, and breaking changes in this PR only
- **All PR commits**: For reference (not the entire project history)

### 2. **Local Preview**
Run preview commands locally on your feature branch:

```bash
# Basic dry run - shows FULL release since last tag
npm run release:dry

# Detailed preview with complete changelog - shows EVERYTHING
npm run release:preview

# Changelog only - shows ALL changes since last release
npm run release:changelog
```

**Note**: Local commands show the complete release that would happen, including all changes since the last release, not just your current changes.

### 3. **Manual GitHub Actions**
Trigger a release preview from GitHub Actions:
1. Go to Actions → Release workflow
2. Click "Run workflow"
3. Check "Dry run" option
4. Click "Run workflow"

This runs the full release process without making any changes and shows the **complete** changelog since the last release.

## Preview Scope Comparison

| Method | Scope | Best For |
|--------|-------|----------|
| **PR Comments** | 🎯 This PR only | Quick impact assessment |
| **Local Commands** | 📚 Full release | Complete release planning |
| **GitHub Actions Dry Run** | 📚 Full release | CI environment testing |

### When to Use Each

**Use PR Comments when:**
- You want to know what impact your specific changes will have
- You're reviewing someone else's PR
- You want a quick summary without overwhelming details

**Use Local Commands when:**
- You're preparing for a release
- You want to see the complete changelog
- You need to plan release communications

**Use GitHub Actions Dry Run when:**
- You want to test the full release pipeline
- You need to verify the release will work in CI
- You're troubleshooting release issues

## Understanding Release Previews

### Version Bump Indicators
- `0.1.0...0.2.0` - Minor version bump (new features)
- `0.1.0...0.1.1` - Patch version bump (bug fixes)
- `0.1.0...1.0.0` - Major version bump (breaking changes)
- `No release needed` - No conventional commits found

### Changelog Sections
- **Features** - `feat:` commits
- **Bug Fixes** - `fix:` commits
- **Performance Improvements** - `perf:` commits
- **Code Refactoring** - `refactor:` commits
- **Documentation** - `docs:` commits
- **Tests** - `test:` commits
- **Build System** - `build:` commits
- **Chores** - `chore:` commits

### What Triggers Releases
| Commit Type | Version Bump | Example |
|-------------|--------------|---------|
| `feat:` | minor (0.1.0 → 0.2.0) | `feat: add new API endpoint` |
| `fix:` | patch (0.1.0 → 0.1.1) | `fix: resolve memory leak` |
| `perf:` | patch (0.1.0 → 0.1.1) | `perf: optimize database queries` |
| `BREAKING CHANGE:` | major (0.1.0 → 1.0.0) | Any commit with breaking change footer |
| `docs:`, `chore:`, etc. | none | Documentation and maintenance |

## Usage

### Automated Releases (Recommended)
Releases are automatically triggered when code is pushed to the `main` branch:

1. Ensure your commits follow [conventional commit format](https://www.conventionalcommits.org/):
   ```
   feat: add new security scanning feature
   fix: resolve vulnerability in dependency parsing
   docs: update installation instructions
   chore: update dependencies
   ```

2. Push to main branch:
   ```bash
   git push origin main
   ```

3. The GitHub Actions workflow will:
   - Run tests
   - Determine version bump based on commits
   - Generate changelog
   - Create release

### Manual Releases
You can also trigger releases manually:

#### From GitHub UI
1. Go to Actions → Release workflow
2. Click "Run workflow"
3. Select release type: `auto`, `patch`, `minor`, `major`, or `prerelease`
4. (Optional) Set `preReleaseId` to combine with the release type — e.g. `releaseType=major` + `preReleaseId=rc` produces `1.0.0-rc.0`. Subsequent runs with `releaseType=prerelease` + `preReleaseId=rc` produce `1.0.0-rc.1`, `1.0.0-rc.2`, etc.
5. Toggle `Dry run` off to actually publish.

#### From Command Line
```bash
# Interactive release (will prompt for version)
npm run release

# Dry run to see what would happen
npm run release:dry

# Specific version bumps
npm run release -- patch
npm run release -- minor
npm run release -- major
npm run release -- prerelease
```

### Trying a big change before it ships

There is no long-lived beta branch. Big batches of related PRs merge to `main` like any other PR, and a prerelease is how they get tried before the final release (ADR-500):

1. **One PR:** every same-repo PR that touches `argus/` or `pyproject.toml` publishes a `<version>.devN` build to TestPyPI.
2. **A batch:** once the batch is on `main`, run the Release workflow with `releaseType: prerelease` (or `minor` / `major`) and `preReleaseId: rc`. That cuts `X.Y.Z-rc.N`: the GitHub release is marked as a prerelease, the wheel goes to PyPI as `X.Y.ZrcN`, and the images get an `:X.Y.Z-rc.N` tag. `:latest` does not move.
3. **Try it:** `pip install --pre argus-security==X.Y.ZrcN`, or pull `ghcr.io/huntridge-labs/argus/<image>:X.Y.Z-rc.N`. pip and uv skip prereleases unless asked, so nobody gets one by accident.
4. **Ship it:** run the Release workflow again with the matching `releaseType` and no `preReleaseId` to cut `X.Y.Z`. That one moves `:latest`.

Prerelease tags are kept like any other version tag (the GHCR prune job never removes a version that carries a version tag or `latest`, or an image one references), because the rc wheel on PyPI pins those image digests.

## Commit Message Format

This project uses [Angular commit message conventions](https://github.com/angular/angular/blob/master/CONTRIBUTING.md#-commit-message-format):

```
<type>[optional scope]: <description>

[optional body]

[optional footer(s)]
```

### Types
- **feat**: A new feature (minor version bump)
- **fix**: A bug fix (patch version bump)
- **docs**: Documentation only changes
- **style**: Changes that do not affect the meaning of the code
- **refactor**: A code change that neither fixes a bug nor adds a feature
- **perf**: A code change that improves performance
- **test**: Adding missing tests or correcting existing tests
- **build**: Changes that affect the build system or external dependencies
- **ci**: Changes to CI configuration files and scripts
- **chore**: Other changes that don't modify src or test files
- **revert**: Reverts a previous commit

### Breaking Changes
For breaking changes (major version bump), include `BREAKING CHANGE:` in the commit footer:

```
feat: change API response format

BREAKING CHANGE: The API now returns data in a different structure.
Users need to update their integration code.
```

## Version Bumping Rules

| Commit Type | Version Bump |
|-------------|--------------|
| `feat` | minor |
| `fix` | patch |
| `perf` | patch |
| `revert` | patch |
| Breaking Change | major |
| Others | no release |

## Security Integration

The release workflow includes:
- NPM audit for high-severity vulnerabilities
- Dependency vulnerability scanning
- Build verification (pytest, wheel smoke test). Images aren't built here; the release promotes the ones the merge build made.
- **cosign keyless signing** of all Argus-owned images by `sha256:` digest, using Sigstore's Fulcio + Rekor flow via the workflow's OIDC token. Signatures are verified by `argus.core.image_verify` at scan time.
- **OIDC trusted publishing** to PyPI — no long-lived API token in the repo.
- **GHCR pruning** — `.github/workflows/ghcr-prune.yml` deletes non-release tags (`sha-<commit>`, `build-<sha>`) and unreferenced untagged versions older than 14 days nightly, without ever removing a real release or an image a kept index points at.

## Troubleshooting

### Release Failed with Workflow Permission Error
**Error**: `refusing to allow a GitHub App to create or update workflow without 'workflows' permission`

**Solution**: Ensure the `RELEASE_BOT_TOKEN` is properly configured in the `prod` environment secrets. See [Release Bot Token Setup](#release-bot-token-setup) above.

### Release Failed
1. Check the GitHub Actions logs
2. Ensure all tests pass
3. Verify commit message format
4. Check for merge conflicts
5. Verify `RELEASE_BOT_TOKEN` is set in the `prod` environment

### Version Not Bumped
- Ensure commits follow conventional format
- Check if commit types warrant a release
- Verify the branch is `main` or `master`

### Manual Release Recovery
If automated release fails, you can manually create a release:

```bash
# Check current version
npm run release:dry

# Create release manually
npm run release -- --ci
```

## Migration from semantic-release

This project was migrated from semantic-release to release-it. Key differences:
- More interactive and user-friendly CLI
- Better plugin ecosystem
- Simpler configuration
- Enhanced GitHub integration
- More flexible hooks system

## Configuration Files

- `.release-it.json` - Main release configuration (regex-bumper rules + `after:bump` hook registration)
- `package.json` - Dependencies and scripts
- `.github/workflows/release.yml` - Build-once-promote-everywhere pipeline
- `.github/workflows/ghcr-prune.yml` - Nightly GHCR cleanup of old tags and untagged versions
- `scripts/release_it/inject_image_digests.py` - `after:bump` hook; rewrites Argus-owned image lines in `argus/containers.py` with `<version>@sha256:<digest>`
- `scripts/ci/prune_ghcr_tags.py` - Used by the prune workflow
- `CHANGELOG.md` - Generated release notes