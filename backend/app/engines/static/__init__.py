"""Static analysis engine: analyzes a file without running it and produces a StaticResult.

Contains engine.py (orchestration), scoring.py (the single scorer and verdict rules),
analyzers/ (one module per tool or technique) and config/ (versioned scoring policies).
Only the PE pipeline is built so far.
"""
