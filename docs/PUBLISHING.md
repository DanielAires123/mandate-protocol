# Publishing Mandate Protocol Packages (npm & PyPI)

Mandate Protocol ships two automated GitHub Actions publishing pipelines:

- **npm:** `.github/workflows/publish-npm.yml` — publishes all five `@mandate-protocol/*` packages in dependency order with npm provenance attestations:
  1. `@mandate-protocol/sdk`
  2. `@mandate-protocol/mcp-middleware`
  3. `@mandate-protocol/verifier-api`
  4. `@mandate-protocol/cli`
  5. `@mandate-protocol/agent-adapters`
- **PyPI:** `.github/workflows/publish-pypi.yml` — builds and publishes `mandate-protocol` (sdist + wheel) using **PyPI Trusted Publishing** (OIDC, no long-lived API token required).

Both workflows trigger automatically on `release: published` and can also be triggered manually via **Actions → Run workflow** (`workflow_dispatch`). Until you enable the repository variables below, release events skip cleanly without failing.

---

## 1. Enable npm Publishing (`@mandate-protocol/*`)

1. Create (or sign into) an npm account at <https://www.npmjs.com/>.
2. Create the public npm organization **`mandate-protocol`** (which owns the `@mandate-protocol` scope) at <https://www.npmjs.com/org/create>.
3. Generate an **Automation** (or granular read/write) access token for the `@mandate-protocol` scope under **Access Tokens** in your npm account settings.
4. In GitHub, open **Settings → Secrets and variables → Actions**:
   - Under **Secrets**, add `NPM_TOKEN` with your npm token.
   - Under **Variables**, add `NPM_ENABLED` = `true`.
5. *(Optional — npm Trusted Publishers)* If you later prefer keyless OIDC publishing on npm, configure a Trusted Publisher for `DanielAires123/mandate-protocol` → `publish-npm.yml` in npm package settings.
6. Go to **Actions → Publish npm packages → Run workflow** (branch `main`) to publish the current release immediately. Future GitHub Releases will publish automatically.

---

## 2. Enable PyPI Publishing (`mandate-protocol`)

1. Create (or sign into) a PyPI account at <https://pypi.org/> (2FA is required by PyPI).
2. Register a **Pending Trusted Publisher** at <https://pypi.org/manage/account/publishing/>:
   - **PyPI Project Name:** `mandate-protocol`
   - **Owner:** `DanielAires123`
   - **Repository name:** `mandate-protocol`
   - **Workflow name:** `publish-pypi.yml`
   - **Environment name:** `pypi`
3. In GitHub, open **Settings → Environments** and create an environment named **`pypi`** (no secrets needed).
4. In GitHub, open **Settings → Secrets and variables → Actions → Variables** and add `PYPI_ENABLED` = `true`.
5. Go to **Actions → Publish Python SDK to PyPI → Run workflow** (branch `main`) to publish `mandate-protocol` immediately. Future GitHub Releases will publish automatically.

---

## 3. Local Pre-Publish Dry Runs

Before cutting a new version tag, you can verify package contents locally:

```bash
# Verify all 5 npm tarballs
cd packages && npm ci && npm run build && npm test
for ws in sdk-ts mcp-middleware verifier-api cli agent-adapters; do
  (cd "$ws" && npm pack --dry-run)
done

# Verify Python sdist and wheel
cd packages/sdk-py && python3 -m build
```
