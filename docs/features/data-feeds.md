# Data Feeds

Data Feeds manages the reputation feeds that MANTIS keeps as local copies. IOC Search checks indicators against them without asking the publisher.

![Data Feeds](../screenshots/investigation/data-feeds.jpg)

## How to use

1. Open **Investigation > C2 & Infrastructure > Data Feeds**.
2. Filter by **Enabled**, **Disabled**, **Needs attention**, **Built-in** or **Community**. **Grouped** and **Flat** change the layout.
3. Turn feeds on or off. **Bulk toggle** changes all that the filter shows.
4. Choose **Browse indicators** to look into a feed.
5. Choose **Sync directory** to load the current catalog.

You can download the selected feeds as CSV. Check the license of a feed before you pass its data on.

## Understanding the states

Each feed keeps its last good copy when an update fails, is empty or is much smaller than before. A feed is **stale** after three missed updates, or when its publisher stopped maintaining it.

Some feeds are context, not a warning: Tor exit nodes, VPN ranges and advertising lists say nothing about an attack.

Kaspersky feeds need a Kaspersky TIP key. All other built-in feeds are free. The list with sizes, licenses and intervals is in the [Provider reference](../ioc-providers.md#reputation-feeds).

## Related features

- [IOC Search](ioc-search.md)
- [AOF Intelligence](aof-intelligence.md) uses one of these feeds
