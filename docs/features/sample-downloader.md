# Sample Downloader

Sample Downloader checks up to 50 hashes in a malware repository and downloads the samples.

![Sample Downloader](../screenshots/malware-analysis/sample-downloader.jpg)

## How to use

1. Open **Analysis & Detection > Malware Lab > Sample Downloader** and select the repository.
2. Enter MD5, SHA-1 or SHA-256 hashes.
3. Choose **Check Availability**. **Details** shows names, size and first-seen date.
4. Choose the format and folder, and confirm that you handle the samples safely.
5. Choose **Start Download**.

## Requirements

| Repository | Check a hash | Download |
| --- | --- | --- |
| VirusTotal | Any API key, about 4 checks a minute with a free one | Premium plan |
| MalwareBazaar | Free Auth-Key from [auth.abuse.ch](https://auth.abuse.ch/) | The same key |
| MalShare | Free API key | Not offered in MANTIS |

## Formats

The recommended **Protected ZIP archive** has the password `infected`. **Individual files** from VirusTotal are not protected, so your security software may react to them.

## Results

| Status | Meaning |
| --- | --- |
| Record not found | The repository does not have the sample |
| Missing credentials, Key rejected | No key, or the repository refused it |
| Insufficient permissions | Your plan does not allow it |
| Rate limit reached | The remaining hashes were not requested |

Every hash that you check is sent to the selected repository. Download samples only on a computer that is meant for malware.
