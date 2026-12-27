# Changelog

All notable changes to this project are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- This changelog.
- An OpenSSF Scorecard check, with its badge in the README.
- Links to the related tools and a screenshot in the README.

### Changed
- Dependabot now waits 7 days before proposing a new version (cooldown); security fixes still come at once.

## [1.0.0] - 2026-12-25

First release: hostname search from Certificate Transparency logs and DNS, certificate and TLS grades, a watchlist with e-mail or Teams alerts, a heartbeat for sites and servers, a status board and read-only security checks.

### Fixed before release
- The first start on a brand-new database could fail with "database is locked".
- Length limits on the page-reading checks.
