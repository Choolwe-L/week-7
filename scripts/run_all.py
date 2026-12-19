#!/usr/bin/env python3
"""Run the full Week 7 assessment against the local lab API.

Usage:
  python app/fitness_api.py    # terminal 1 - start the target
  python scripts/run_all.py    # terminal 2 - run all three suites
"""
import test_data_exposure
import test_data_handling
import test_mass_assignment
from common import base_url, send


def main():
    base = base_url()
    status, _, _, _ = send("GET", f"{base}/health")
    if status != 200:
        raise SystemExit(f"[!] Lab API not reachable at {base} - start it with "
                         "`python app/fitness_api.py` first.")
    print(f"[+] Target healthy at {base}\n" + "=" * 78)
    test_data_exposure.main()
    print("\n" + "=" * 78)
    test_mass_assignment.main()
    print("\n" + "=" * 78)
    test_data_handling.main()
    print("\n" + "=" * 78)
    print("[+] All suites complete. Evidence JSON in evidence/.")


if __name__ == "__main__":
    main()
