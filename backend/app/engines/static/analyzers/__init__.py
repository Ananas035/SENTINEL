"""Static analyzers: base.py holds the contract and the failure-isolating runner.

The other modules are the analyzers themselves: pe.py (structure, entropy, imports, Authenticode),
die.py, yara_scan.py, capa.py and strings.py. Each reports findings with evidence and never
computes a score.
"""
