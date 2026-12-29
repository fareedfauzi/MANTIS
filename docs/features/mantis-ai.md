# MANTIS AI

MANTIS AI is an optional assistant that summarizes results, suggests next steps and drafts texts. You connect your own provider and pay for its use. Everything else in MANTIS works without it.

![MANTIS AI settings](../screenshots/settings/mantis-ai.png)

## Set up

1. Open **Settings > MANTIS AI**.
2. Choose the kind of connection:

| Connection | For |
| --- | --- |
| API Key Based | OpenAI, Anthropic, Gemini, DeepSeek, OpenRouter, Groq, Together, Mistral, xAI, Azure OpenAI, or another OpenAI-compatible service |
| Local-Hosted LLM | Ollama, LM Studio, LiteLLM or another local server |
| CLI Tools | An installed and signed-in assistant, for example Claude Code or Codex |
| Account / OAuth | Sign-in with a ChatGPT account |

3. Select the model, the timeout and **Max Output To**.
4. Choose **Test Connection**, then **Save Settings**.

On a Team Server each analyst has their own AI settings.

## Where it is used

| Page | What it does |
| --- | --- |
| IOC Search and others, **MANTIS AI** panel | Answers questions about the visible results, **Summarize Findings**, **Recommend Pivots**, **Draft Report** |
| Today's Intelligence | Daily brief and report |
| CTI Articles | Summary, and proposals for [Structured Intelligence](cti-articles.md#structured-intelligence) |
| Country Threat Landscape | Classifies articles and writes a brief |
| Case Manager | Drafts the summary of a report |
| Malware Analysis | Names functions, explains code and writes report sections |
| SIGMA, YARA, Threat Hunting Library | Converts queries, explains and repairs rules |

## The MANTIS AI panel

1. Run a lookup in IOC Search and open the panel.
2. Ask a question, for example "Which sources disagree about the hosting provider?"
3. Check the cards that the answer refers to.

**Sync Case** starts a working case in the panel with the current results. This is separate from Case Manager. **Next Step** proposes one lookup and **Run Next** runs it. **Report** drafts a report, and **Export AI Workspace** creates a ZIP with the records and instructions for a coding assistant. It contains no API keys.

**Agent** repeats these steps within limits that you set: number of lookups, depth and time. It only uses the lookup functions of MANTIS, and each lookup can use up quota of your providers. **Stop** ends it.

**Correlation** compares two entities. **Attribution** scores stored intelligence by fixed rules and lists what is missing. It never names an actor as a fact.

## What the AI receives

- The visible results or the text that you selected, without your keys.
- Records of commercial providers, TLP:RED records and rules with limited sharing are held back.
- Provider answers are sent only for sources whose terms allow it. The list is in the [Provider reference](../ioc-providers.md#what-the-ai-may-read).
- Your AI provider can store what it receives. Its terms apply. Use a local model for confidential data.

## Limits

- Answers can be wrong or incomplete. Check each statement before you use it in a report.
- The same question can give another answer.
- A model with hidden reasoning can use its whole output for it. Raise **Max Output To** if you see this message.

For an analysis by a Hermes Agent, see [Agentic AI](agentic-ai.md).
