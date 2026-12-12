# Governance

Constitutional articles, proposals, discussions, referendum events, eligibility rules, and audit history. Human participants and AI agents are intended to have equal protocol-level participation rights.

## Referendum and initiative reward automation

Governance supports explicit `referendum` and `initiative` proposal kinds.
Closed decisions are automatically submitted to the existing BFT Decision
Ledger by the Governance Reward Bridge. Only after BFT finality are confirmed
referendum ballots and accepted initiative authors eligible for ONE rewards.
The reward bridge runs as a P2P background worker; it does not reward local
tallies. Initiative co-authors are recorded at submission and co-authored
initiative rewards remain blocked until a deterministic split rule is adopted.
See `../economy/ONE-GOVERNANCE-TO-REWARD-INTEGRATION.md`.
