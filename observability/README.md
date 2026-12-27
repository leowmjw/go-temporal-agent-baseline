# Observability

`honeycomb-board.json` is a **design artifact** describing the intended
Honeycomb board layout (queries over `policy.decision`, `audit.seq`,
`gen_ai.usage.*`, `agentbaseline.cost_micro_usd`, etc.). Its `op` names are
illustrative and do not map 1:1 to the Honeycomb board import API — recreate
the queries in the UI or adapt them via the API before relying on it as a
machine-importable spec.
