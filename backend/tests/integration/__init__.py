"""Integration tests that drive the real application through its HTTP API.

They build the FastAPI app with an in-memory database (mongomock) and call it with a test
client: register, upload a sample, wait for the run, read the stored result.
"""
