# Changelog

## [1.9.5](https://github.com/Mifiel/xml-fiesta-js/compare/v1.9.4...v1.9.5) (2026-12-15)


### Bug Fixes

* publish ([11e6791](https://github.com/Mifiel/xml-fiesta-js/commit/11e67917665e9dcf263640c207229c45c63b28f2))

## [1.9.4](https://github.com/Mifiel/xml-fiesta-js/compare/v1.9.3...v1.9.4) (2026-12-15)


### Miscellaneous Chores

* release 1.9.4 ([45d70b2](https://github.com/Mifiel/xml-fiesta-js/commit/45d70b2a48b89b4e2bf8e7c29de53a30fa8ffcba))

## v1.9.3

- Republish release (1.9.2 version number was reserved after a partial
  publish; includes the Litecoin BlockCypher 429 retry).

## v1.9.2

- Retry BlockCypher Litecoin requests on HTTP 429 after a 1s delay
  (up to two retries).

## v1.9.1

- Support Litecoin colored-coin tracking via BlockCypher and LTC→LBTC
  bridge validation when building the dual-network track.
- Fix NOM-151 conservancy record hash when the certificate hash
  algorithm (sha-256) is omitted.

## v1.9.0

- Fix `versionToNumber` collisions on multi-digit components (e.g.
  `2.4.10` vs `2.5.0`) by comparing versions as semver (`parseVersion` /
  `compareVersions` / `gteVersion`) at every gate instead of scaling to
  a number. **BREAKING**: the public `XML.version_int` field is removed;
  malformed versions now raise an explicit error instead of silently
  picking a gate.
- Add OCSP time-validity check: the `revocation-status-checked`
  auditTrail event timestamp (`producedAt`) and the signature
  `@signedAt` must both fall within the signer certificate validity
  window. Surfaced per signer (`ocspProducedAt`) and per signature
  (`SignatureValidationResult.ocsp`); overall `isValid` semantics are
  unchanged.

## v1.3.4

- Remove geolocation on canonical xml

## v1.3.3

- Remove window line-endings on canonical string

## v1.3.2

- Upgrade xml-crypto to fix a bug that didnt create the canonical xml
  correctly

## v1.3.0

- Remove coffeescript in favor of typescript
- Allow to pass encrypted XMLs
- Allow an XML to have multiple signers with the same email / rfc
- Add encrypted documents validations

## v1.2.0

- Add support for NOM2016

## v1.1.0

- Add support to version 1 of XMLFiesta protocol
- Deprecate some methods
- Small buf fixes

TODO: change every method or property that implies that a PDF is always
signing. In XMLFiesta protocol version 1 you can sign any document
(image, pdf, video, etc.)

## v1.0.0

- Breaking change: Document.fromXml now returns a promise
- Move xml reader to XMLFiesta::XML
- Archive validations on Conservancy Record

## v0.0.6

- Dont throw exceptions on conservancy record when certificates are
  invalid
- Allow to verify a conservancy record cert against a CA certificate
- Minor fixes

## v0.0.5

- Add conservancy record parser and validator
  - Validates record timestamp against given timestamp
  - validates record signature against CA certificate
- Bug Fixes

## v0.0.4

- Bug fix htat prevented instanciate more than 1 certificate or
  signature in the same app.

## v0.0.3

- npm packaging
