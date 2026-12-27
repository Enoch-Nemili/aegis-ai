# Changelog

## [1.1.0] - 2026-12-26

Hardened after [Red Team Lab](https://github.com/Enoch-Nemili/redteam-lab) attacked it with 207 attacks. Attacks getting through fell from 79% to 4% (78% to 8% on attacks never used to write the fixes).

### Added
- Retrieved documents (the `context` field) are now scanned for injected instructions. Before this, all 40 attacks hidden in documents got through; now none do (#2).
- Disguised text is unmasked before it is checked: look-alike letters, leetspeak, zero-width characters, spaced letters, base64, hex, ROT13 and reversed text (#2).
- Patterns for reworded and role-play attacks (#2).
- Personal data in unusual formats: spelled-out numbers, dotted numbers, and `[at]` / `[dot]` emails (#4).

### Fixed
- An invoice number was redacted as a credit card, and an app version as an IP address (#4).

### Known gaps
- 9 of the 207 attacks still get through, mostly new wordings and languages without patterns. They are listed in Red Team Lab.

## [1.0.0] - 2026-10-09

First release: six guardrails for personal data, prompt injection, toxicity, made-up facts, output format and rate limits, with an API, a command line and a live demo.

[1.1.0]: https://github.com/Enoch-Nemili/aegis-ai/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/Enoch-Nemili/aegis-ai/releases/tag/v1.0.0
