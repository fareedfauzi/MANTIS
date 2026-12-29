# Third-Party Bundled Frontend Assets & Security Review

All bundled third-party JavaScript libraries are MIT-licensed and reviewed for offline/air-gapped compliance and XSS safety.

## 1. Mermaid (`frontend/vendor/mermaid.min.js`)
- **Version:** `10.9.8`
- **Source:** `https://cdn.jsdelivr.net/npm/mermaid@10.9.8/dist/mermaid.min.js`
- **SHA-256:** `8D607D7EF1D077A8AA202E18E62212BFA992C68BFEABC5CF45D51A128FE6675D`
- **License:** MIT License (Copyright (c) Knut Sveidqvist and Mermaid contributors)
- **Security review:** Upgraded from `10.9.1` to `10.9.8` (official 10.9.x security backport patching CVE-2025-54881, CVE-2026-41148, and CVE-2026-41149). `mermaid-draw.js`, `markdown-draw.js`, and `ti-cases.js` enforce `securityLevel: 'strict'`.

## 2. Marked (`frontend/vendor/marked.min.js`)
- **Version:** `12.0.2`
- **Source:** `https://cdn.jsdelivr.net/npm/marked@12.0.2/marked.min.js`
- **SHA-256:** `15FABCE5B65898B32B03F5ED25E9F891A729AD4C0D6D877110A7744AA847A894`
- **License:** MIT License (Copyright (c) Christopher Jeffrey and Marked contributors)
- **Security review:** Used inside the analyst Markdown Studio editor and always sanitized with DOMPurify (`3.5.2`); fails closed to escaped plain text if DOMPurify is unavailable.

## 3. Chart.js (`frontend/chart.umd.min.js`)
- **Version:** `4.x` (UMD bundle)
- **License:** MIT License (Copyright (c) Chart.js Contributors)
- **Security review:** Canvas-only rendering; no HTML injection surface.

## 4. html2canvas (`frontend/html2canvas.min.js`)
- **Version:** `1.4.1`
- **License:** MIT License (Copyright (c) 2022 Niklas von Hertzen)
- **Security review:** Client-side screenshot export only; no network requests initiated by MANTIS.

## 5. DOMPurify (`frontend/vendor/purify.min.js`)
- **Version:** `3.5.2`
- **Source:** `https://cdn.jsdelivr.net/npm/dompurify@3.5.2/dist/purify.min.js`
- **SHA-256:** `4393B00A2550753CE7EA2B54034F88D9A0759242AF9D28C4315823EE52AAF4F9`
- **License:** Apache-2.0 / MPL-2.0 (Copyright (c) Mario Heiderich / Cure53)
- **Security review:** Upgraded from `3.2.6` to `3.5.2` (patching CVE-2025-15599 / CVE-2026-0540). Sanitizes all rendered Markdown HTML in `markdown-draw.js` (live preview, print/PDF popup, and standalone HTML export). Fails closed to escaped plain text and disables HTML/PDF exports if DOMPurify is unavailable.

## 6. Highlight.js (`frontend/vendor/highlight.min.js`, `frontend/vendor/atom-one-dark.min.css`)
- **Version:** `11.13.0`
- **Source:** `https://cdn.jsdelivr.net/npm/@highlightjs/cdn-assets@11.13.0/highlight.min.js`
- **SHA-256:** `06304A5DE1D3FA5B5D4029E6036B083D061E9F023F27E1EE9CC03A504FA92ABA`
- **License:** BSD-3-Clause License (Copyright (c) Ivan Sagalaev and Highlight.js contributors)
- **Security review:** Upgraded from `11.9.0` to `11.13.0` (patching CVE-2026-133937 ReDoS). Self-hosted locally for air-gapped environments.

## Flag Icons

Country flags in `frontend/assets/flags/` are the 4x3 SVG files of [flag-icons](https://github.com/lipis/flag-icons) `7.10.0`, from the npm package.
- **License:** MIT License (Copyright (c) 2013 Panayiotis Lipiridis), included as `frontend/assets/flags/LICENSE.txt`
- **Contents:** 250 files, one for each country in `backend/country_names.py`. The stylesheets and scripts of the package are not used.
- **Security review:** The files have no scripts, event handlers, external addresses or embedded pages, and MANTIS loads them only as images.

## Fonts

- **Material Symbols Outlined** (`frontend/assets/fonts/material-symbols-outlined.woff2`): Apache License 2.0 (Copyright Google LLC), <https://github.com/google/material-design-icons>
- **Plus Jakarta Sans**, **JetBrains Mono** and **Michroma** (`frontend/assets/fonts/`): SIL Open Font License 1.1, included as `*-OFL.txt` beside the files

## Simple Icons

Package ecosystem logos in `frontend/assets/` (npm, PyPI, Go, Rust, RubyGems, Apache Maven, NuGet, Packagist) come from [Simple Icons](https://simpleicons.org/), CC0 1.0. The logos are trademarks of their owners.
