#!/usr/bin/env python3
"""LogiSupply Case 5 - Flaw 1 (ReDoS), SECURE version.

1. The pattern is unrolled to ^[a-zA-Z0-9]{1,64}$ - no nested quantifier, so
   the engine performs a single linear pass.
2. The length is checked before the regex engine sees the input, which also
   caps the amount of work any single request can trigger.
"""
import re
import sys
import time

MAX_SKU_LENGTH = 64
SKU = re.compile(r"^[a-zA-Z0-9]{1,64}$")


def main() -> None:
    if len(sys.argv) < 2:
        print("usage: inventory_search.py <sku>")
        return
    sku = sys.argv[1]
    started = time.perf_counter()
    if len(sku) > MAX_SKU_LENGTH:
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        print(
            f"result=INVALID reason=length_exceeds_{MAX_SKU_LENGTH} "
            f"input_length={len(sku)} elapsed_ms={elapsed_ms:.1f}"
        )
        return
    valid = SKU.fullmatch(sku) is not None
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    print(
        f"result={'VALID' if valid else 'INVALID'} "
        f"input_length={len(sku)} elapsed_ms={elapsed_ms:.1f}"
    )


if __name__ == "__main__":
    main()
