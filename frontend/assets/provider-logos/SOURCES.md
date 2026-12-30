# Origin of the provider logos

The logos show which service a row or a card belongs to. They are trademarks of their owners. MANTIS is not affiliated with these companies, and the MIT license of MANTIS does not cover the logos.

[provider-logos.js](../../provider-logos.js) assigns the files to the providers. MANTIS loads them from this folder and never from the internet.

To add a logo:

1. Take a square symbol from the provider: its brand page, its website icon, or the avatar of its verified GitHub organization.
2. Save it as a transparent PNG of at most 128 px. Do not add an SVG from the internet without checking it for scripts and links.
3. Add the file and the provider's ID and name to `provider-logos.js`, and the origin to the table below.

A provider without an authentic logo gets no file. The page then shows an icon.

| File | Taken from | Note |
| --- | --- | --- |
| abusech.png | abuse.ch, `favicon.ico` | Also ThreatFox, URLhaus, MalwareBazaar and YARAify, which use the same icon. Only 16 px exist, enlarged |
| antigravity.png | antigravity.google, `apple-touch-icon.png` | |
| crowdstrike.png | GitHub organization CrowdStrike | |
| crtsh.png | sectigo.com, touch icon | Sectigo operates crt.sh, which has the same icon |
| fofa.png | GitHub account FofaInfo, which links to fofa.info | The website has only a 16 px icon |
| gitguardian.png | gitguardian.com, 256 px icon | |
| googleti.png | Google Threat Intelligence page of Google Cloud, page icon | Google Cloud symbol, because the product has no symbol of its own there |
| grayhatwarfare.png | buckets.grayhatwarfare.com, `favicon.png` | Black symbol, light background added |
| hackcheck.png | hackcheck.io, `apple-icon.png` | |
| intruder.png | intruder.io, 256 px icon | |
| kaspersky.png | GitHub organization KasperskyLab | Replaces a dark wordmark |
| leakix.png | leakix.net, touch icon | White margin removed |
| leakradar.png | leakradar.io, `apple-touch-icon.png` | |
| malshare.png | GitHub organization Malshare | |
| misp.png | GitHub organization MISP | Replaces a wordmark that was not readable |
| mwdb.png | CERT-Polska/mwdb-core, `mwdb/web/src/assets/logo.png` | |
| nvd.png | nvd.nist.gov, `favicon.ico` | Dark margin added |
| opencode.png | opencode.ai, touch icon | |
| openphish.png | openphish.com, `openphish_logo2.png` | Only a wordmark exists |
| recordedfuture.png | GitHub organization recordedfuture | |
| securitytrails.png | docs.securitytrails.com, page icon | |
| snusbase.png | snusbase.ge, `sb-deep.png` | |
| tweetfeed.png | tweetfeed.live, `apple-touch-icon.png` | |
| validin.png | validin.com, `apple-touch-icon.png` | |
| vulncheck.png | vulncheck.com, `apple-touch-icon.png` | |
| xai.png | x.ai, `icon.png` | Replaces the logo of X |

The origin of the other files was not recorded when they were added. They were compared by eye only.
