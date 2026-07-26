"""
Password Strength Analyzer with Custom Wordlist Generator
------------------------------------------------------------
A menu-driven CLI tool combining:
    1) Password Strength Analyzer (zxcvbn-based scoring + crack time)
    2) Custom Wordlist Generator (personal-detail-based guessing)

Intended strictly for personal password testing and educational
demonstration — not for use against accounts without authorization.
"""

from password_analyzer import analyze_password, print_report
from wordlist_generator import generate_wordlist, save_wordlist


def show_menu() -> None:
    print("\n" + "=" * 55)
    print(" PASSWORD TOOLKIT")
    print("=" * 55)
    print("1. Check password strength")
    print("2. Generate custom wordlist from personal details")
    print("3. Exit")


def handle_strength_check() -> None:
    password = input("\nEnter a password to analyze: ")
    summary = analyze_password(password)
    print_report(summary)


def handle_wordlist_generation() -> None:
    print("\n--- Custom Wordlist Generator ---")
    print("Leave any field blank if not applicable.\n")

    name = input("Name: ")
    pet_name = input("Pet name: ")
    birth_year = input("Birth year (e.g. 1999): ")
    hobby = input("Favorite word / hobby: ")

    wordlist = generate_wordlist(name, pet_name, birth_year, hobby)

    if not wordlist:
        print("\nNo details provided — nothing to generate.")
        return

    filename = save_wordlist(wordlist)
    print(f"\nGenerated {len(wordlist)} password variations.")
    print(f"Saved to: {filename}")
    print("\nSample entries:")
    for sample in wordlist[:10]:
        print(f"  {sample}")


def main() -> None:
    while True:
        show_menu()
        choice = input("Choose an option (1-3): ").strip()

        if choice == "1":
            handle_strength_check()
        elif choice == "2":
            handle_wordlist_generation()
        elif choice == "3":
            print("\nExiting. Stay safe out there!")
            break
        else:
            print("\nInvalid option — please choose 1, 2, or 3.")


if __name__ == "__main__":
    main()
