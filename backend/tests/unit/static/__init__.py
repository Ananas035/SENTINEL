"""Unit tests for the static analysis engine.

One file per area: the analyzer runner and Finding model, the PE analyzers, DIE, YARA and
capa, and the scorer. They call analyzers and the scorer directly, not through the HTTP API.
"""
