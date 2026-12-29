# Enterprise Intelligence

MANTIS can show records of three commercial services, if you have your own subscription: **Google Threat Intelligence**, **CrowdStrike Falcon Intelligence** and **Recorded Future**. MANTIS does not include or sell access.

![Enterprise Intelligence with invented accounts](../screenshots/settings/enterprise-providers.png)

The integrations were built from the public documentation and tested with invented answers, not with real accounts.

## Set up

1. Get API credentials from your provider or its administrator. MANTIS only needs read access.

| Provider | You need |
| --- | --- |
| Google Threat Intelligence | API key. Your VirusTotal key can be used if it belongs to the subscription |
| CrowdStrike | Client ID, secret and region of an API client with read rights for Falcon Intelligence |
| Recorded Future | API token |

2. Open **Settings > API Keys > Enterprise Intelligence** and enter them. Saving sends no request.
3. Choose **Verify**. **Capabilities** then shows what the provider allows.

| State | Meaning |
| --- | --- |
| Ready to verify | Saved, but no answer yet |
| Connected | The credentials were accepted |
| Limited access | The provider refused at least one capability |
| Authentication failed | The credentials were rejected |
| Rate limited | MANTIS waits for the time the provider named |
| Unavailable | No usable answer |

A provider without credentials is not shown on other pages.

## What you get

| Page | Records |
| --- | --- |
| IOC Search | Score, evidence and relations |
| Threat Actors, Malware & Tools | Profiles, with **Look Up** in a dossier |
| Vulnerability Intel | Ratings, apart from CVSS and EPSS |
| Malware Analysis | Lookup by SHA-256. The file is not uploaded |
| CTI Articles | **Enterprise Reports**: titles, dates and links |
| Today's Intelligence | Records you opened in the last 24 hours |
| Case Manager | A reference, and an assessment only if you confirm that your license allows it |

Each request follows a click or a lookup. MANTIS does not collect from these services in the background. Data feeds, detection rules, report files and uploads are not supported.

## Personal and shared credentials

Your credentials and the records you load are private to your account. On a Team Server an administrator can save shared credentials, if the contract covers all accounts of the server.

## Data handling

- Answers stay in memory for 10 minutes.
- They are never sent to MANTIS AI or Hermes.
- They are left out of exports, visualizations and the browser history.

Your contract decides what you may put into a report or give to others. MANTIS cannot check that.

[Kaspersky TIP](../kaspersky-tip.md) is set up like a normal API key and has its own page.
