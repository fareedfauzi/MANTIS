# YARA

The YARA page searches rule collections, scans files with them, and helps you write and test your own rules.

![YARA, Rules Explorer](../screenshots/hunting-and-detection/yara-rules.jpg)

## Find a rule

1. Open **Analysis & Detection > Hunting & Detection > YARA**.
2. In **Rules Explorer**, select repositories and search. A regular expression is possible.
3. Open a rule. **License & Sharing** says what you may do with it.

Rules with limited sharing can be read and used for scans, but MANTIS keeps their text out of cases, downloads and AI requests.

## Scan a file

1. Open **Sample Scanner** and choose or drop a file, up to 64 MB.
2. Select the repositories.
3. Choose **Scan Sample** and read the matches with their strings.

A match shows that a pattern is in the file. Rules can be wrong, especially broad ones, so look at the strings that matched.

## Write a rule

1. Open **Rule Workbench** and paste a rule, or load a file with **Open**.
2. Choose **Check Syntax**.
3. Pick a local file or folder for the test. Use a set of harmless files too, to find false positives.
4. Choose **Run Test** and compare **Detections** with **Undetected**.
5. Save the rule with **Save .yar**.

**MANTIS AI Rule Assistant** offers **Explain Rule**, **Diagnose Errors** and **Fix and Optimize**. It needs [MANTIS AI](mantis-ai.md). Compare its change with your version before you save.

The included rules come from YARA Forge, Elastic, YARAify and Malpedia. Their authors and licenses are named in each rule.
