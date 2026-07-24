"""Reconciliation CLI: report or repair projection drift as JSON Lines.

Usage: python -m relay_ledger.reconcile --db PATH [--tenant TENANT] [--repair]

Exit codes: 0 = no drift; 2 = drift found without repair (or repair left
drift behind); 0 = drift found and successfully repaired.
"""

import argparse
import json
import sys

from .ledger import Ledger


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m relay_ledger.reconcile")
    parser.add_argument("--db", required=True, help="path to the ledger SQLite database")
    parser.add_argument("--tenant", default=None, help="limit reconciliation to one tenant")
    parser.add_argument("--repair", action="store_true", help="repair reported projections")
    args = parser.parse_args(argv)

    ledger = Ledger(args.db, secrets={})
    try:
        ledger.initialize()
        report = ledger.reconcile(tenant_id=args.tenant, repair=args.repair)
        for item in report:
            # Report values are emitted strictly as JSON data; payload strings
            # round-trip exactly and are never interpreted.
            sys.stdout.write(json.dumps(item, ensure_ascii=False, sort_keys=True) + "\n")
        if not report:
            return 0
        if args.repair:
            # Verify the repair actually converged before reporting success.
            remaining = ledger.reconcile(tenant_id=args.tenant, repair=False)
            return 0 if not remaining else 2
        return 2
    finally:
        ledger.close()


if __name__ == "__main__":
    sys.exit(main())
