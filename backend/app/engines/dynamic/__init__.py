"""Dynamic analysis engine: controls the Windows analysis VM (vmware.py) and runs one dynamic
analysis (engine.py). Today it restores the clean snapshot, starts the VM, copies the sample
into it, verifies the copy's SHA-256, then removes the sample and powers the VM off. Executing
the sample and collecting telemetry come in later phases."""
