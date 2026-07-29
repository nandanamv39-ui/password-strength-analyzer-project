"""
Linux Hardening Audit Tool
----------------------------
Runs all security checks and generates a compliance score + report.
"""

from hardening_checks import (
    check_firewall_status,
    check_risky_services,
    check_file_permissions,
    check_ssh_config,
    check_rootkit_indicators,
)


def run_all_checks() -> list:
    """Run every check and collect the results."""
    checks = [
        check_firewall_status,
        check_risky_services,
        check_file_permissions,
        check_ssh_config,
        check_rootkit_indicators,
    ]

    results = []
    for check_fn in checks:
        results.append(check_fn())

    return results


def print_report(results: list) -> None:
    """Print a formatted report with a compliance score."""
    total = len(results)
    passed = sum(1 for r in results if r["passed"])
    score_percent = round((passed / total) * 100)

    print("\n" + "=" * 55)
    print(" LINUX HARDENING AUDIT REPORT")
    print("=" * 55)

    for r in results:
        status = "PASS" if r["passed"] else "FAIL"
        print(f"[{status}] {r['check']}")
        print(f"       {r['message']}")

    print("-" * 55)
    print(f" COMPLIANCE SCORE: {passed}/{total} checks passed ({score_percent}%)")
    print("=" * 55)

    failed = [r for r in results if not r["passed"]]
    if failed:
        print("\nRecommended actions:")
        for r in failed:
            print(f"  - {r['message']}")
    else:
        print("\nAll checks passed — system looks well hardened.")

    print()


def main() -> None:
    results = run_all_checks()
    print_report(results)


if __name__ == "__main__":
    main()
