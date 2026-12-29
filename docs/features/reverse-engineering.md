# Reverse Engineering Utilities

Three tools for working with the code of a file by hand. They use the same engines and jobs as [Malware Analysis](malware-analysis.md).

Open **Analysis & Detection > Malware Lab > Reverse Engineering Utilities**.

## Binary Reversing

Binary Reversing shows the functions, strings, imports, decompiled code and assembly of an analyzed file, with references and your own notes.

![Binary Reversing](../screenshots/malware-analysis/binary-reversing.png)

1. Choose **New Extraction** to add a file, or **Open** for one that was analyzed before.
2. Select a function and read its code. Follow references by function name.
3. Write notes for a function. They are saved with the sample.

It runs locally and uses no AI.

## AI Workspace Exporter

The exporter creates a folder with code, lists and instructions, so that you can continue in a coding assistant of your choice. It uses no AI itself and sends nothing.

![AI Workspace Exporter](../screenshots/malware-analysis/ai-workspace-exporter.png)

1. Select the file and the engine.
2. Start the export.
3. Download the ZIP from the job.

Check what the folder contains before you open it in a cloud service.

## IDA Database Enrichment

This tool gives functions and variables in an IDA database descriptive names, suggested by your AI provider.

![IDA Database Enrichment](../screenshots/malware-analysis/ida-enrichment.png)

1. Select an `.i64` or `.idb` file, or a program file.
2. Check the provider and the scope.
3. Start the job and open the new database in IDA.

The original database stays unchanged. The names go into a copy. Decompiled code is sent to your AI provider. It needs IDA Pro and [MANTIS AI](mantis-ai.md). The names are suggestions, so read the code before you trust one.
