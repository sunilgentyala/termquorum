# Releasing TermQuorum

Nothing in this repository publishes on its own. Each step below that makes something public is a deliberate action by a maintainer.

## 1. Before tagging

1. CI and Security are green on `main` for the commit you will tag.
2. `CHANGELOG.md` has a section for the version, and the version in `Cargo.toml`, `apps/desktop/src-tauri/tauri.conf.json`, `apps/desktop/package.json` and `packaging/pypi/pyproject.toml` is the same.
3. `DEVELOPMENT_STATUS.md` says what was tested where for this commit.

## 2. Tag and draft the GitHub release

```sh
git tag -a v0.1.0 -m "TermQuorum 0.1.0"
git push origin v0.1.0
```

The tag starts three workflows:

| Workflow | What it does on a tag |
| --- | --- |
| Package | Builds installers (MSI and NSIS, DMG and app, DEB and AppImage) and command line archives on Windows, macOS and Linux; installs each one on a clean runner and starts it; writes SHA-256 checksums; adds build provenance attestations on a public repository; then creates a **draft** release with all of it and notes from the changelog. |
| PyPI | Builds and test-installs wheels. It does **not** publish on a tag. |
| Container | Not started by a tag. |

Review the draft release on GitHub (Releases, then the draft). It is visible only to people with write access. Publishing it is a button press on that page.

The installers are not signed with a publisher certificate, and the release notes say so. Do not describe them as signed.

## 3. Publish to PyPI (optional)

One-time setup on PyPI, by the maintainer:

1. Sign in to https://pypi.org and open "Your projects", then "Publishing".
2. Add a pending trusted publisher: project `termquorum`, owner `sunilgentyala`, repository `termquorum`, workflow `pypi.yml`, environment `pypi`.
3. In the GitHub repository, Settings, Environments, create `pypi` and add yourself as a required reviewer.

Then, for each release: Actions, PyPI, "Run workflow", choose the tag (not `main`), tick "publish", and approve the `pypi` environment when asked. No PyPI token is stored in GitHub.

## 4. Publish the container image (optional)

Actions, Container, "Run workflow", choose the tag and tick "publish". The image goes to `ghcr.io/sunilgentyala/termquorum:<version>`. GitHub creates the package as private; to share it, open the package's settings and change its visibility.

## 5. After publishing

- Check that the README download badges show the release and the PyPI package.
- Announce in Discussions, Announcements.
