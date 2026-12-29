# Seven scopes of a claim

| Scope in the answer | Question | At least needed |
| --- | --- | --- |
| `malware_family` | Which family is this? | Traits that are specific to the family |
| `technical_lineage` | Is this code related to that code? | Unusual shared code or design, not libraries |
| `activity_cluster` | Do these events belong together? | Several links of different kinds, close in time |
| `campaign` | Are they one operation with a common aim? | A cluster, plus common targets, timing or lures |
| `threat_actor` | Does a known group operate it? | Independent links of different kinds to activity that is reliably assigned to the group |
| `organization` | Which organization is behind the group? | Evidence outside the technical data, from a named source |
| `state_sponsorship` | Does a state direct or support it? | The same, plus a source that states the relation |

- Each step upward needs evidence of its own. A family used by one group today can be used by another tomorrow.
- MANTIS lowers a claim about an actor when its support comes from one source or only from indicators, techniques, notes and saved names.
- MANTIS never treats a claim about an organization or a state as established. It stays a statement of the cited source.
- Actor names of different vendors are not always the same group. Say whose name you use.
