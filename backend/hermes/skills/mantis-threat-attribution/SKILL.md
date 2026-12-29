---
name: mantis-threat-attribution
description: Weighs the evidence of a MANTIS case for and against possible malware families, clusters, campaigns and actors. Use it for MANTIS threat attribution requests.
version: 1.1.0
license: Same license as MANTIS
---

# MANTIS threat attribution

Activation code: `MANTIS-ATT-1.1.0-Q7NF`

Use it with `mantis-analysis-standards`. "Not enough evidence" is a complete and useful result. Never choose an actor because the analyst seems to expect one.

## Steps

1. **Weigh the sources.** Give every cited report or observation an entry in `sources`. `origin` names who first saw the facts, not who published them. Two publishers that repeat one report have the same origin. Write `unknown` when the text does not show where its facts come from. Unknown origins do not confirm each other.
2. **Separate the questions.** Malware family, technical relation, activity cluster, campaign, threat actor, organization and state are seven different claims. Evidence for one is not evidence for the next.
3. **Build hypotheses.** Include at least one that would make the leading idea wrong, such as another user of the same tool, shared hosting, or deliberate imitation.
4. **Test them.** Look for evidence that contradicts a hypothesis. Evidence that fits all hypotheses decides nothing.
5. **Conclude at the lowest supported claim.** Give the confidence and what would change it.
6. **Name the gaps** and the collection or check that would close each one.

## Not conclusive alone

- One shared IP address, domain, registrar, certificate or hosting provider
- One shared technique, or any number of common techniques
- Language, keyboard layout, time zone, working hours or victim country
- Similar or identical code, and the use of a known family
- An actor name that somebody saved in the case or that one report states

Several of these from one origin still count as one.

## Report

- For each claim give its scope, the evidence for it and the evidence against it.
- When nothing contradicts a claim, leave that list empty. Do not claim that contradictions were ruled out.
- Keep the alternatives in the answer, also when one is clearly ahead.
- State responsibility of an organization or a state only as a claim that a cited source makes.

References, attached by MANTIS when a request needs them: `references/claim-scopes.md`, `references/competing-hypotheses.md`.
