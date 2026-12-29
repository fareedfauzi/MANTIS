# Mapping to MITRE ATT&CK

- Map a behavior, not an API name or a keyword. First state what the code or the source shows, then choose the technique.
- Use a sub-technique only when the evidence shows that variant. Otherwise use the parent technique.
- One import is rarely enough. `CreateProcess` alone does not show T1059, and a socket import alone does not show T1071.
- Code that could do something supports a capability. Only an execution log or an incident record shows that it was used.
- Leave out a technique when no evidence ID supports it. A short correct list is the goal.
- Give the ID as `T1234` or `T1234.001`. MANTIS checks each ID against its local ATT&CK copy.
- Techniques are shared by many actors. They describe behavior and do not identify who is behind it.

Basis: the public ATT&CK knowledge base and mapping guidance (attack.mitre.org). ATT&CK is a registered trademark of The MITRE Corporation.
