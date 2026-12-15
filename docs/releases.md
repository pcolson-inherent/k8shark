# Releases

CI publishes stable GitHub Releases from `main` after the Go, UI, Helm, kind
and release image checks pass. The release tag is
`vMAJOR.MINOR.PATCH`. Both GHCR images use the same version without the `v`,
and `k8shark version` reports that version in the published binary image.
Main continues to publish SHA and latest tags. Older queued runs may publish
their SHA and any reserved version, but only a verified current main run
updates latest. The Helm chart version, appVersion and default image selection
follow the chart's own lifecycle.

External GitHub Actions use full commit SHAs, and the Dockerfiles pin their
base images by digest. Dependabot proposes updates to both.

## Image security gate

Each published tag of `k8shark` and `k8shark-front` points to a multi-platform
OCI index containing `linux/amd64` and `linux/arm64`. Docker and Kubernetes
select the image for the host. Existing tags are not rebuilt retroactively.

CI tests each architecture on native Linux runners. For publication from
`main` and manual `v*` tags, Buildx builds local OCI layouts using QEMU for
ARM64. CI verifies the platform descriptors, image configurations and
provenance and SBOM attestations for each platform. Trivy scans all four
runtime manifests by digest and blocks all
publication on any `CRITICAL` vulnerability for which a fix exists, or on a
scan error. CI promotes the same digests, including their provenance and SBOM,
without rebuilding. The separate CI scan still reports `HIGH` findings
without blocking. Pull requests changing the workflow, Dockerfiles or
exception policy run the same release gate without pushing images or tags.

Prefer updating the affected dependency or base image. A temporary exception
in `.trivyignore.yaml` must specify a finding `id`, a `statement` explaining why
publication can proceed, and a quoted `expired_at: "YYYY-MM-DDT00:00:00Z"`.
Trivy stops honoring it at midnight UTC on that date. Keep exceptions narrow
(use `purls` or `paths` where applicable) and remove them when the fix ships.

## Commit conventions

Write the squash commit subject (or the individual commit subjects for a merge)
as a short description of the user-visible change. Scope is optional.

| Commit message | Version change | Release notes |
| --- | --- | --- |
| `fix(ui): keep the selected row visible` | Patch | Fixes |
| `feat(cli): add a JSON output option` | Minor | Features |
| `feat(api)!: remove the legacy endpoint` or a `BREAKING CHANGE: ...` line in the commit body | Major, including from 0.x | Breaking Changes |
| Other subjects, including `docs:`, `ci:`, `chore:` and `perf:` | None | Omitted |

Use a fix or feature subject for a user-visible performance improvement. The
largest bump wins across all commits since the highest reachable stable tag.
Notes use the commit descriptions or breaking-change text verbatim, with
identical entries deduplicated within each section.

## Bootstrap and override

With no reachable stable tag, automation waits for an explicit version. Put a
`Release-As: v0.1.0` trailer in the final commit message after a blank line,
choosing the actual intended first version. Bootstrap notes cover the history
since the automation was installed. Afterwards, a single `Release-As` trailer
in the release range may raise the version or request a patch or higher on a
maintenance-only range. An override must meet the bump required by the
classified changes and use a free stable version.

## Publishing and recovery

The shared image workflow serializes publishers. A main run plans the version
before building and reserves it only after all four scans pass. The reservation is
an annotated Git tag pointing to the tested commit. The annotation stores
the release plan format version, baseline commit and version, and rendered
notes. The run pushes both versioned images before publishing the GitHub Release.
The GitHub token's tag push does not need to trigger another run.

If a scan blocks publication before reservation, fix the finding on `main`
and let a later run plan the release. A manual tag already exists when its CI
starts; a failed scan leaves its images unpublished. If a run fails after
reserving a tag, rerun the failed jobs on that commit. The rerun scans all four
runtime manifests again and uses the original version and notes for that exact commit.
A completed release on a rerun skips the builds and pushes. New releases
are blocked while an earlier reservation is unfinished; rerun that commit
first, then retry the later run. If a new finding now blocks that reserved
commit, a maintainer must reconcile the unfinished tag and any partial image
publication before retrying on a fixed commit.

A planning error is reported as a failed release job, but it does not block
ordinary SHA/latest publication if the scans pass. A reservation error blocks
publication. Check the `Plan release` or `Reserve verified release` step for
the cause. Invalid or duplicate `Release-As`
trailers remain in the release range on rerun; if there is no pending
reservation, coordinate a manual stable release whose tag includes the
offending commits to advance the baseline. A reservation with missing or
unsupported plan data fails explicitly and requires maintainer intervention.

Manual `v*` tag pushes still build and publish through CI. Coordinate manual
tags with automatic publishing and avoid reusing released versions, including
with SemVer build metadata that maps to the same Docker tag. Manual stable tags
reachable from main also serve as version baselines.

The workflow uses the built-in token. Repository and organization rules must
allow the trusted main job to create version tags and GitHub Releases and the
repository workflow to write its existing GHCR packages. Review any tag
rulesets that cover `v*` before enabling.
