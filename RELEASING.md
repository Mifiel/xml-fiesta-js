---
releasing_schema: 1
repo: Mifiel/xml-fiesta-js
default_branch: trunk
owners: ["@genaromadrid"]
packages:
  - id: xml-fiesta
    name: xml-fiesta
    path: "."
    registry: npm
    registry_url: https://registry.npmjs.org
    visibility: public
    version_files:
      - path: package.json
        const: version
    changelog:
      path: CHANGELOG.md
      format: UNKNOWN
    tag:
      pattern: "v{version}"
      annotated: true
      signed: true
  - id: xml-fiesta-types
    name: xml-fiesta-types
    path: xml-fiesta-types
    registry: npm
    registry_url: https://registry.npmjs.org
    visibility: public
    version_files:
      - path: xml-fiesta-types/package.json
        const: version
    changelog:
      path: UNKNOWN
      format: UNKNOWN
    tag:
      pattern: "v{version}"
      annotated: true
      signed: true
release_tool:
  name: manual
  mode: pr-only
  commands:
    prepare: []
    verify:
      - ["pnpm", "test"]
      - ["pnpm", "build"]
publish:
  mode: ci-trusted-publishing
  workflow: .github/workflows/publish.yml
  trigger: tag
  environment: release
secrets: []
bot:
  registry_credentials: none
---

# Releasing xml-fiesta

Version bumps are committed by hand. This repo has no release-please workflow or config, and no workflow creates tags. Whether an external bot opens the bump PR is UNKNOWN.

`xml-fiesta` and `xml-fiesta-types` share one version. `scripts/sync-types-package.mjs` copies the root `package.json` version into `xml-fiesta-types/package.json` during `pnpm build`. Commit that synced file; the publish workflow compares the committed versions. `CHANGELOG.md` uses `## vX.Y.Z` sections with bullet notes. It is not Keep a Changelog. `xml-fiesta-types` has no changelog of its own.

## Steps

0. In the bump PR, change the root `package.json` version, run `pnpm build`, and commit the synced `xml-fiesta-types/package.json` so both versions match.
1. Squash-merge the bump PR. The squash title is the PR title.
2. On that merge commit, which must be on `trunk`, a maintainer runs:

```sh
git tag -s vX.Y.Z -m "xml-fiesta X.Y.Z" && git push origin vX.Y.Z
```

The tag name is `v` plus the `version` in `package.json` (`v1.9.3` for `1.9.3`). The org tag ruleset restricts who can create, move, or delete `v*` tags. It does not verify tag signatures, and the publish workflow does not check them. Signing release tags with `git tag -s` is a process step. Recent tags such as `v1.9.3` are lightweight; whether any older tag was signed is UNKNOWN.

3. Approve the `release` environment deployment. Reviewers are `genaromadrid` and `alejandro25262`.
4. The workflow stages `xml-fiesta`, then `xml-fiesta-types`, with `npm stage publish` and npm OIDC trusted publishing. Staging does not make either version installable.
5. A maintainer approves each staged package on npmjs.com with 2FA. That approval is what publishes the version.

No GitHub Release. Older tags (`v1.3.4` and earlier) already have GitHub Releases. Do not create one for a new tag.

Never move or delete a pushed tag.

## Tags that are not releases

`YYMMDD` tags exist and are not release tags: `261106`, `261028`, `260518`, `260122`, `260116`, `250915`, `250722`, and `250227`. The tag `1.6.0` also exists and is not a release tag: it has no `v` prefix. None of these publish either package. A release tag matches `v` plus numeric `MAJOR.MINOR.PATCH` only.

## CDN

The browser bundle is a separate channel from npm. afterlife deploys it.

- `.afterlife.yml` installs with `pnpm install --frozen-lockfile`, builds with `pnpm build`, and sets `deploy.type` to `cdn`.
- `bin/codebuild/install` enables Corepack and activates `pnpm@latest`.
- The CDN hostname, and which built files are uploaded, are UNKNOWN.

## Secrets and 2FA

- Workflows do not read an npm token. `bot.registry_credentials` is `none`.
- Whether organization or environment secrets exist is UNKNOWN.
- npm account 2FA policy is UNKNOWN.
- Each npm trusted publisher is repository `Mifiel/xml-fiesta-js`, workflow `publish.yml`, environment `release`, for `xml-fiesta` and for `xml-fiesta-types`.
