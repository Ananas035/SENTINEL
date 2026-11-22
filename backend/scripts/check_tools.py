"""Reports which external static-analysis tools Sentinel can find with the current .env.

Run from backend/:  python -m scripts.check_tools
Read-only: it locates tools and prints versions; it never scans a sample.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from dotenv import load_dotenv

from app.core.config import BACKEND_DIR, StaticSettings
from app.engines.static.analyzers.capa import find_capa
from app.engines.static.analyzers.die import find_db_dir, find_diec
from app.engines.static.analyzers.yara_scan import RULE_SUFFIXES, _rule_files
from app.utils.tools import cached_dir_hash, tool_version


def main() -> int:
    env_file = os.environ.get("ENV_FILE") or str(BACKEND_DIR / ".env")
    if Path(env_file).is_file():
        load_dotenv(env_file, override=False)
    s = StaticSettings()  # only the STATIC_ group; no secrets needed
    required_ok = True
    print(
        f"External tools folder : {s.external_dir}  ({'exists' if s.external_dir.is_dir() else 'MISSING'})\n"
    )

    # --- DIE (required for PE/ELF)
    diec = find_diec(s.diec_path, s.external_dir)
    if diec:
        db = find_db_dir(diec, s.die_db_dir)
        print(f"[ok]      DIE (diec)  : {diec}\n          version     : {tool_version(diec)}")
        print(
            f"          database    : {db or 'not found -> provenance will say unrecorded (set STATIC_DIE_DB_DIR)'}"
        )
    else:
        required_ok = False
        print(
            "[MISSING] DIE (diec)  : not found. PE analysis reports DIE 'unavailable' and cannot return a benign "
            "verdict. Set STATIC_DIEC_PATH or put diec in the external folder."
        )

    # --- YARA (required for PE)
    try:
        import yara

        engine = f"yara-python {yara.__version__}"
    except Exception as exc:  # noqa: BLE001
        engine = None
        print(f"[MISSING] yara-python : not usable ({exc})")
        required_ok = False
    rules_dir = s.resolved_yara_rules_dir()
    files = _rule_files(rules_dir) if rules_dir.is_dir() else []
    if engine and files:
        print(
            f"[ok]      YARA        : {engine}\n          rules       : {len(files)} file(s) in {rules_dir}"
            f"\n          ruleset hash: {cached_dir_hash(str(rules_dir), RULE_SUFFIXES)[:16]}"
        )
    elif engine:
        required_ok = False
        print(
            f"[MISSING] YARA rules  : none in {rules_dir} ({'/'.join(RULE_SUFFIXES)}). Set STATIC_YARA_RULES_DIR."
        )

    # --- capa (optional)
    capa = find_capa(s.capa_path, s.external_dir)
    if capa:
        rules = s.resolved_capa_rules_dir()
        print(f"[ok]      capa        : {capa}\n          version     : {tool_version(capa)}")
        print(
            f"          rules       : {rules or 'capa default (STATIC_CAPA_RULES_DIR not set, no <external>/capa/rules)'}"
        )
    else:
        print(
            "[missing] capa        : not found. The capa analyzer reports 'unavailable' (not a required analyzer)."
        )

    print(
        "\nRequired coverage for a benign verdict on PE:",
        "READY" if required_ok else "NOT READY (see MISSING above)",
    )
    return 0 if required_ok else 1


if __name__ == "__main__":
    sys.exit(main())
