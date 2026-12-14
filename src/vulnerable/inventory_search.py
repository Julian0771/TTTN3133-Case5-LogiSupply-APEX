#!/usr/bin/env python3
"""LogiSupply Case 5 - Flaw 1 (ReDoS), VULNERABLE version.

The SKU validator uses the exact nested-quantifier regex from the case study:
    ^([a-zA-Z0-9]+)+$
On a long string that fails only at the last character, CPython's backtracking
engine explores exponentially many splits of the input.

Run:  python inventory_search.py "AAAA...!"
"""
import re
import sys
import time

SKU = re.compile(r"^([a-zA-Z0-9]+)+$")


def main() -> None:
    if len(sys.argv) < 2:
        print("usage: inventory_search.py <sku>")
        return
    sku = sys.argv[1]
    started = time.perf_counter()
    valid = SKU.fullmatch(sku) is not None
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    print(
        f"result={'VALID' if valid else 'INVALID'} "
        f"input_length={len(sku)} elapsed_ms={elapsed_ms:.1f}"
    )


if __name__ == "__main__":
    main()
