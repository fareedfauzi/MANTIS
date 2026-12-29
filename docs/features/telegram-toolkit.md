# Telegram Toolkit

Telegram Toolkit collects messages of a Telegram bot whose token you found as evidence, for example in a phishing kit or a stealer.

![Telegram Toolkit](../screenshots/specialized-tools/telegram-toolkit.jpg)

> **These requests are active.** They go to Telegram and to the bot, and its operator can notice them. Use only tokens that you may investigate, and clear this with your team or lawyer first.

## Look up a bot

1. Open **Specialized Tools > Telegram Toolkit** and select **Bot Info Lookup**.
2. Enter the token. MANTIS shows the name, user name and settings of the bot.

## Collect messages

1. Select **Dump Messages** and register the bot with **Add bot**.
2. Choose the mode:

| Mode | How it works |
| --- | --- |
| Mode A, Automatic | Uses your Telegram login. It sends `/start` to the bot. On a Team Server for administrators only |
| Mode B, Manual | Uses only the bot interface. You enter the chat IDs yourself. The page explains the steps |

3. Read the confirmation, then start the collection.
4. Search the messages, and filter by type. Files are listed with their message.

Mode A needs the login from [Telegram Auth Settings](telegram-monitoring.md#connect-your-account). MANTIS does not change existing webhooks. A bot with a webhook may deliver no messages.

The token and the messages are stored in `backend/data/telegram_intel.db`. They can contain stolen data, so restrict access and delete what you do not need.

To follow public channels, use [Telegram monitoring](telegram-monitoring.md).
