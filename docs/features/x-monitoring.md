# X Monitoring

X Monitoring follows public X accounts, for example of security researchers, and picks out indicators and CVEs from their posts.

![X Monitoring](../screenshots/monitoring/x-monitoring.jpg)

## How to use

1. Open **Threat Intelligence > Threat Monitoring > X Monitoring**.
2. Choose **Manage Accounts** and add the accounts.
3. Choose **Collect Posts**.
4. Select a period or category, or open **Filters**, for example **With hashes** or **With CVEs**.
5. Use the values of a post in IOC Search. Addresses are shown defanged.

## Requirements

A key for TwitterAPI.io or the official X API under **Settings > API Keys**. It must be saved in the browser that you use. Reading posts costs credits at both.

## Understanding the results

- **Historical posts** means that the last collection is older than two days.
- The collection status shows the last successful check. A saved key alone does not mean that the provider accepts requests.
- Labels and extracted values come from rules, so check them against the post.

## Pictures

Pictures load from servers of X, which then see your address. They are off by default. Choose **Show** for one post, or **Load pictures from X** for all.
