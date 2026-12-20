# Changelog

All notable changes to MANTIS are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- Settings → MANTIS AI: removed the hardcoded Model Identifier suggestions (datalist and quick-pick pills). Each provider now links to its own models list instead (OpenAI, Gemini, Anthropic, DeepSeek, OpenRouter, Groq, Together, Mistral, xAI, Ollama, LM Studio, LiteLLM, Azure OpenAI).
- Default Gemini model updated from the retired `gemini-2.5-flash` to `gemini-3.8-flash`.

## [0.1.0]

First versioned release. Earlier commits are not version-tagged.

### Added
- `VERSION` file at the repository root as the single source of the release version, read by `backend/version.py`.

### Fixed
- Today's Intelligence: URLhaus lane uses the abuse.ch Auth-Key export (the legacy CSV endpoint returns HTTP 410). Requires an abuse.ch key.
- Today's Intelligence: Feodo Tracker reads the `first_seen_utc` column.
- Today's Intelligence: SSLBL lane explains an empty range using the feed's own last-updated date.
- Today's Intelligence: new NetAPI honeypot lane (attack names and counts only).
- AI: Gemini requests always use the configured model identifier, even when the saved endpoint has a model in its path.
