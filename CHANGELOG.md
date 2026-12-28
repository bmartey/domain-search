# Changelog

All notable changes to this project are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- This changelog.
- An OpenSSF Scorecard check, with its badge in the README.
- Links to the related tools and a screenshot in the README.
- Each release is now also published as a ready-made container image on the GitHub Container Registry (`ghcr.io/bmartey/domain-search`), after its tests and a vulnerability scan pass, with signed build provenance and an SBOM.

### Changed
- Dependabot now waits 7 days before proposing a new version (cooldown); security fixes still come at once.
- The image no longer contains pip once the app's packages are installed: the app never uses it, and it carried old bundled copies of other libraries with known CVEs.

## [1.0.0] - 2026-12-25

First release: hostname search from Certificate Transparency logs and DNS, certificate and TLS grades, a watchlist with e-mail or Teams alerts, a heartbeat for sites and servers, a status board and read-only security checks.

### Fixed before release
- The first start on a brand-new database could fail with "database is locked".
- Length limits on the page-reading checks.
