# Sample Downloader

Sidebar: **Malware Lab > Sample Downloader** (tab ID `samples-downloader`).

Checks up to 50 hashes in a malware repository and downloads the samples for analysis in an isolated environment. You choose the repository; MANTIS never switches to another one by itself.

| | VirusTotal | MalwareBazaar | MalShare |
| --- | --- | --- | --- |
| Check a hash | Any API key. Free keys allow about 4 checks a minute. | Free abuse.ch Auth-Key | Free API key, 2,000 requests a day |
| Download | VirusTotal Premium plan | Free abuse.ch Auth-Key, up to 2,000 downloads a day for each IP address | Not offered here |
| Key in Settings > API Keys | VirusTotal | abuse.ch | MalShare |
| Environment variable, used when no key is saved | `VT_API_KEY` | `ABUSECH_API_KEY` | `MALSHARE_API_KEY` |

Get the abuse.ch Auth-Key at [auth.abuse.ch](https://auth.abuse.ch/). abuse.ch allows free use for non-commercial purposes; see its [terms of use](https://abuse.ch/terms-of-use/).

## Use

1. Select the repository. The label under its name shows whether a key is saved, was accepted, or was confirmed by a download. A saved key is not a verified key. For MalShare, **Check Quota** asks for the remaining requests.
2. Enter MD5, SHA-1 or SHA-256 hashes, separated by lines, spaces, commas or semicolons.
3. Click **Check Availability** to see the malware family, file type and availability. **Details** in the row menu shows all hashes, the file name and size, the first-seen date and the source.
4. If a sample is not available, check another repository from its row.
5. Choose the format and folder, confirm that you will handle the samples safely, and click **Start Download**. You can download without a check first.

Two hashes of the same sample appear as one row after a check.

**Getting Started** below the form shows which steps are completed, pending or blocked. It is only a guide. The reasons why **Check Availability** or **Start Download** is unavailable are next to the buttons. A check needs only hashes and a key, no folder and no confirmation.

## Formats

| Format | VirusTotal | MalwareBazaar |
| --- | --- | --- |
| Protected ZIP archive (recommended) | One AES-256 archive with `<hash>.bin` files | One AES-256 archive that contains the protected archive of each sample |
| Individual files | `<hash>.bin`, **not protected** | `<hash>.zip`, protected, as MalwareBazaar delivers it |

The password is always `infected`. MANTIS does not unpack MalwareBazaar archives, and it refuses an answer that is not an archive.

## Status

| Status | Meaning |
| --- | --- |
| Record not found | The repository does not have the sample. |
| Invalid input | The repository did not accept the hash. |
| Missing credentials, Key rejected | No key is saved, or the repository rejected it. |
| Insufficient permissions | The account may not do this. |
| Rate limit reached | The remaining hashes are not requested. |
| Provider error, Connection error | The repository answered with an error or not at all. The sample may still be available. |

Each row shows when the repository answered. A saved MalShare answer keeps its original time.

## Safety

- Every hash that you check or download is disclosed to the selected repository. MANTIS uploads no files.
- MANTIS does not open or run samples and does not change antivirus settings. Antivirus software may remove unprotected files.

## API

| Route | Purpose |
| --- | --- |
| `GET /api/samples/providers` | Which repositories have a key on the server. Never returns a key. |
| `POST /api/samples/quota` | Allowed and remaining MalShare requests: `provider`, `api_key` |
| `POST /api/samples/lookup` | Metadata of one hash: `provider`, `file_hash`, `api_key` |
| `POST /api/samples/download` | One sample: `provider`, `file_hash`, `api_key` |
| `POST /api/samples/download/zip` | One protected archive: `provider`, `hashes`, `api_key`. The headers `X-Failed-Samples` and `X-Succeeded-Count` give the result. |

`provider` is `virustotal` or `malwarebazaar`; lookups also accept `malshare`. The earlier routes `POST /api/vt/download` and `POST /api/vt/download/zip` still work.
