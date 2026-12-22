# Third-Party Bundled Frontend Assets & Security Review

All bundled third-party JavaScript libraries are MIT-licensed and reviewed for offline/air-gapped compliance and XSS safety.

## 1. Mermaid (`frontend/vendor/mermaid.min.js`)
- **Version:** `10.9.1`
- **Source:** `https://cdn.jsdelivr.net/npm/mermaid@10.9.1/dist/mermaid.min.js`
- **SHA-256:** `61B335A46DF05A7CE1C98378F60E5F3E77A7FB608A1056997E8A649304A936D6`
- **License:** MIT License (Copyright (c) Knut Sveidqvist and Mermaid contributors)
- **Security review:** `mermaid-draw.js` and `markdown-draw.js` enforce `securityLevel: 'strict'` (remediated from `'loose'` in Phase 6) to prevent HTML/script injection via untrusted diagram definitions.

## 2. Marked (`frontend/vendor/marked.min.js`)
- **Version:** `12.0.2`
- **Source:** `https://cdn.jsdelivr.net/npm/marked@12.0.2/marked.min.js`
- **SHA-256:** `15FABCE5B65898B32B03F5ED25E9F891A729AD4C0D6D877110A7744AA847A894`
- **License:** MIT License (Copyright (c) Christopher Jeffrey and Marked contributors)
- **Security review:** Used strictly inside the analyst-local Markdown Studio editor; server-rendered AI HTML reports are served with `Content-Security-Policy: sandbox` and `X-Content-Type-Options: nosniff`.

## 3. Chart.js (`frontend/chart.umd.min.js`)
- **Version:** `4.x` (UMD bundle)
- **License:** MIT License (Copyright (c) Chart.js Contributors)
- **Security review:** Canvas-only rendering; no HTML injection surface.

## 4. html2canvas (`frontend/html2canvas.min.js`)
- **Version:** `1.4.1`
- **License:** MIT License (Copyright (c) 2022 Niklas von Hertzen)
- **Security review:** Client-side screenshot export only; no network requests initiated by MANTIS.
