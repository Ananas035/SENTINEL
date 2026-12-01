"""Dynamic analysis engine: controls the Windows analysis VM (vmware.py) and runs one dynamic
analysis (engine.py). Today it restores the clean snapshot, starts the VM, copies the sample
into it and verifies the copy's SHA-256; executing the sample and collecting telemetry come in
later phases."""
