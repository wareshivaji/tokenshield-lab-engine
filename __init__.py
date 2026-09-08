"""The probing engine that will serve the lab UI.

Phase 2 of docs/CONVERGENCE.md in the tokenshield-client-sdk repo. It answers
the same HTTP contract as the Node backend so endpoints can migrate one at a
time, each gated by `lab diff` showing zero differences between the two.

Deliberately NOT in this package yet: transport and the Exchange record. Neither
/api/health nor /api/config touches a gateway, so porting them now would be
building ahead of a requirement. They arrive in Phase 4, where the exchange path
moves.
"""
