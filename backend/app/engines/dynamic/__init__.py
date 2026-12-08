"""Dynamic analysis engine: controls the Windows analysis VM (vmware.py) and runs one dynamic
analysis (engine.py). Today it restores the clean snapshot, starts the VM, copies the sample
into it, verifies the copy's SHA-256, leaves it running for a manual inspection window, then
removes the sample and powers the VM off. If configured, it also imports a Sysmon JSONL export
the reviewed guest collector already wrote, normalizes and persists the events, and derives
process lineage, connections and artifacts (telemetry.py). The sample is not executed and the
collector is not started yet; a missing export is a coverage gap."""
