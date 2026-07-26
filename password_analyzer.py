"""
Password Strength Analyzer
---------------------------
Takes a password as input, scores it (0-4) using zxcvbn, and displays
estimated offline crack time along with improvement feedback.

Score scale (zxcvbn):
    0 - Too guessable       (risky password)
    1 - Very guessable      (protection from throttled online attacks)
    2 - Somewhat guessable  (protection from unthrottled online attacks)
    3 - Safely unguessable  (moderate protection from offline slow-hash attacks)
    4 - Very unguessable    (strong protection from offline slow-hash attacks)
"""

from zxcvbn import zxcvbn

SCORE_LABELS = {
    0: "Very Weak",
    1: "Weak",
    2: "Fair",
    3: "Strong",
    4: "Very Strong",
}


def analyze_password(password: str) -> dict:
    """Run zxcvbn analysis on a password and return a clean summary dict."""
    result = zxcvbn(password)

    score = result["score"]
    crack_times = result["crack_times_display"]
    feedback = result["feedback"]

    summary = {
        "password": password,
        "score": score,
        "strength_label": SCORE_LABELS[score],
        "crack_time_offline_fast_hashing": crack_times["offline_fast_hashing_1e10_per_second"],
        "crack_time_offline_slow_hashing": crack_times["offline_slow_hashing_1e4_per_second"],
        "crack_time_online_throttled": crack_times["online_throttling_100_per_hour"],
        "warning": feedback.get("warning", ""),
        "suggestions": feedback.get("suggestions", []),
    }
    return summary


def print_report(summary: dict) -> None:
    """Pretty-print the analysis result to the console."""
    print("\n" + "=" * 50)
    print(f" PASSWORD STRENGTH REPORT")
    print("=" * 50)
    print(f"Password Analyzed   : {'*' * len(summary['password'])}")
    print(f"Strength Score      : {summary['score']} / 4  ({summary['strength_label']})")
    print("-" * 50)
    print("Estimated Crack Time:")
    print(f"  Offline (fast hash, e.g. leaked MD5 hashes) : {summary['crack_time_offline_fast_hashing']}")
    print(f"  Offline (slow hash, e.g. bcrypt)             : {summary['crack_time_offline_slow_hashing']}")
    print(f"  Online (throttled, e.g. login form)          : {summary['crack_time_online_throttled']}")
    print("-" * 50)

    if summary["warning"]:
        print(f"Warning: {summary['warning']}")

    if summary["suggestions"]:
        print("Suggestions to improve:")
        for tip in summary["suggestions"]:
            print(f"  - {tip}")
    else:
        print("No specific suggestions — this password looks solid.")

    print("=" * 50 + "\n")


def run_analyzer_cli() -> None:
    """Standalone CLI loop for the analyzer module."""
    print("\n--- Password Strength Analyzer ---")
    password = input("Enter a password to analyze: ")
    summary = analyze_password(password)
    print_report(summary)


if __name__ == "__main__":
    run_analyzer_cli()
