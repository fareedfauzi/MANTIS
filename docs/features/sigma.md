# SIGMA

The SIGMA page searches detection rules from SigmaHQ and other repositories, shows their ATT&CK coverage, and converts them into queries for your SIEM or EDR.

![SIGMA, Rules Explorer](../screenshots/hunting-and-detection/sigma-rules.jpg)

## Find a rule

1. Open **Analysis & Detection > Hunting & Detection > SIGMA**.
2. In **Rules Explorer**, search, or filter by severity, status and log category.
3. Open a rule to read it, copy it or add it to a case.

**Rules Stats** counts the rules by severity, status and product. **Emerging Threats** groups rules for CVEs, ransomware, APT groups and LOLBAS. **MITRE ATT&CK** shows how many rules cover each technique.

![Coverage by ATT&CK technique](../screenshots/hunting-and-detection/sigma-mitre.jpg)

## Convert a rule

![Convert Query](../screenshots/hunting-and-detection/sigma-convert.jpg)

1. Open **Convert Query** and choose a rule, or paste your own.
2. Select the target, for example Splunk SPL, Sentinel KQL, Defender XDR, Elastic, CrowdStrike LogScale or QRadar AQL.
3. Choose the method:

| Method | What it does |
| --- | --- |
| Standard (pySigma) | Fixed conversion without AI |
| AI-Assisted Repair | Standard conversion first, AI only to repair an error |
| AI Conversion | AI writes the query |

4. Convert, then read the explanation and test the query on your data.

Field names differ between environments. A converted query can be correct and still find nothing, because your logs use other fields.

## Manager

**Manager** adds repositories, updates them, and holds your own rules. You can write a rule, copy an existing one into your rules, and export your rules.

A rule in the ATT&CK view means that a rule exists, not that your environment would detect the technique.
