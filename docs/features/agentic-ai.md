# Agentic AI

> **Experimental.** This feature was tested with invented evidence and a made-up model, not yet with a real one. Check every result yourself.

Agentic AI hands evidence that you selected to a [Hermes Agent](https://github.com/NousResearch/hermes-agent) and checks its answer. Hermes is a separate open-source program that runs an AI model. You do not need it for anything else in MANTIS.

## MANTIS AI or Agentic AI

| | MANTIS AI | Agentic AI |
| --- | --- | --- |
| Needs | An AI provider | A Hermes installation with its own provider |
| Use | Short tasks on many pages | Two longer analyses |
| Input | Visible results or selected text | Evidence that you tick one by one |
| Result | Text | Findings that name their evidence |

There are two workflows:

- **Agentic Malware Analysis**: in a job of Malware Analysis, tab **Agentic Analysis**
- **Agentic Threat Attribution**: in a case, tab **Attribution**

Hermes gets no tools, no files and no keys of MANTIS. MANTIS ends a run in which Hermes tries to use a tool.

## Connect Hermes on this computer

![Agentic AI settings](../screenshots/settings/agentic-ai.png)

1. Install Hermes yourself. MANTIS works with version 1.1.2 or later and does not install or update it. An installation that you already have can be used.
2. Open **Settings > Agentic AI** and choose **Check Installation**. If Hermes is not found, set its location with **Choose Program**.
3. Copy the command from the page, run it in a terminal and select a provider and model. Then choose **I Have Selected a Model**.
4. Choose **Verify Connection**. This sends one short, harmless document to the model. Your provider may charge for it.

MANTIS uses its own Hermes folder, `backend/data/hermes/home`. Your personal profile, chats and logins are not used. The new folder contains the login of your provider, so protect it.

## Connect a Hermes API server

Use this when Hermes runs on another computer, in WSL or in a container.

1. On that computer, turn on the API server with a long random key, and turn off its tools and MCP servers. The page lists the settings under **How to prepare the Hermes server**.
2. In MANTIS choose **Hermes API server** and enter the address and key.
3. Choose **Check Connection**, then **Verify Connection**.

Use HTTPS or an SSH tunnel. MANTIS refuses a server that has tools turned on. This connection has not been tested between two computers.

## Run an analysis

**1. Select the evidence.** Choose **Select Evidence**. MANTIS ticks the most relevant items first. Only ticked items are sent, 400 items and 120,000 characters at most.

![Selecting evidence](../screenshots/malware-analysis/agentic-select.png)

**2. Read what will be sent.** **Before you send** shows the size and who keeps a copy. **Show Exact Text** shows the complete request.

![The exact text of the request](../screenshots/malware-analysis/agentic-preview.png)

**3. Approve and start.** Confirm the destination and choose **Start Analysis**. You can leave the page. **Cancel** stops the run, and it ends after 15 minutes at the latest.

**4. Review the result.** Choose an evidence ID to read the text behind a statement.

![Result with invented evidence](../screenshots/malware-analysis/agentic-result.png)

**5. Add findings to a case.** Select findings and choose **Add to Case**. They are saved as unverified and AI-generated. Nothing is added by itself.

## Understanding the results

| Mark | Meaning |
| --- | --- |
| Observed | The evidence shows it directly |
| Inferred | The model concluded it |
| No evidence | The model named no evidence that exists. It cannot be added to a case |
| Tentative | An attribution without enough support |

For attribution, a claim about an actor needs at least two independent sources. Reports that quote each other count as one. MANTIS lowers the confidence when support is missing.

![Agentic Threat Attribution with invented evidence](../screenshots/investigation/agentic-attribution.png)

MANTIS checks that a statement refers to evidence that was really sent. It cannot check whether the conclusion is right.

## Privacy

- The approved evidence goes to the model provider configured in Hermes, which may store it.
- MANTIS never sends the sample, logs, sandbox results or keys. TLP:RED records and records whose terms do not allow AI are listed under **Not offered**.
- After a run MANTIS asks Hermes to delete the session. This is not a secure deletion.
- Text inside a sample can try to influence the model. The result cannot start any action in MANTIS.
- On a Team Server only administrators change the connection and decide who can start analyses. All runs use the login of the server.

## Skills

MANTIS brings three sets of instructions for Hermes: analysis standards, malware analysis and threat attribution. You can change the copies in the Hermes folder of MANTIS and return to the original with **Restore Original**. **Receipt acknowledged** means that the text reached the model, not that the model followed it.

## Problems

| Message | What to do |
| --- | --- |
| Hermes is not connected | Install Hermes, or set its location with **Choose Program** |
| Incompatible | Update Hermes to 1.1.2 or later, then check again |
| Key rejected | Enter the `API_SERVER_KEY` of that Hermes |
| Tools enabled | Turn off the tools of the API server |
| Connection lost | It is not known whether the run ended. Look at the Hermes computer before you send again |
| Interrupted | MANTIS stopped during the run. Start again |

**Turn Off** ends the connection and running analyses. To remove everything, stop MANTIS and delete `backend/data/hermes`. This also deletes the saved results.

Other agents can use MANTIS through its MCP server. This is a separate function, see the [Hermes bridge](../hermes_bridge/README.md).
