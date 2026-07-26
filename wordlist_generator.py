"""
Custom Wordlist Generator
--------------------------
Accepts personal details (name, pet name, birth year, favorite word/hobby)
and produces variations using:
    - capitalization changes (lowercase, UPPERCASE, Capitalized)
    - leetspeak substitutions (a->4, e->3, o->0, i->1, s->5)
    - appended numeric/year suffixes

This mimics the logic real attackers use when building a targeted
wordlist from a victim's known personal details, instead of relying
on pure brute force.

Educational use only — for testing your OWN passwords/accounts.
"""

import itertools

LEET_MAP = {
    "a": "4",
    "e": "3",
    "o": "0",
    "i": "1",
    "s": "5",
}

COMMON_SUFFIXES = ["", "1", "12", "123", "!", "@", "#", "007"]


def get_case_variants(word: str) -> set:
    """Return lowercase, UPPERCASE, and Capitalized versions of a word."""
    if not word:
        return set()
    return {word.lower(), word.upper(), word.capitalize()}


def get_leet_variants(word: str) -> set:
    """
    Generate leetspeak variants of a word.
    Uses itertools.product to try every combination of
    'substitute this letter' vs 'keep this letter' for each
    leet-able character in the word.
    """
    word = word.lower()
    positions = [i for i, ch in enumerate(word) if ch in LEET_MAP]

    if not positions:
        return {word}

    variants = set()
    # For each position, we either keep the original letter or swap it.
    # itertools.product builds every on/off combination across all positions.
    for choices in itertools.product([0, 1], repeat=len(positions)):
        chars = list(word)
        for choice, pos in zip(choices, positions):
            if choice == 1:
                chars[pos] = LEET_MAP[chars[pos]]
        variants.add("".join(chars))

    return variants


def generate_wordlist(name: str = "", pet_name: str = "", birth_year: str = "",
                       hobby: str = "") -> list:
    """
    Build the full wordlist from whichever personal details are provided.
    Any field can be left blank.
    """
    base_words = [w for w in [name, pet_name, hobby] if w.strip()]

    all_variants = set()

    for word in base_words:
        # Step 1: case variants of the raw word
        case_variants = get_case_variants(word)

        # Step 2: leetspeak variants built on top of the lowercase word
        leet_variants = get_leet_variants(word)

        # Combine case + leet variants into one pool for this word
        word_pool = case_variants | leet_variants

        # Step 3: append common suffixes, and the birth year if given
        suffixes = COMMON_SUFFIXES.copy()
        if birth_year.strip():
            suffixes += [birth_year, birth_year[-2:] if len(birth_year) == 4 else birth_year]

        for variant in word_pool:
            for suffix in suffixes:
                all_variants.add(f"{variant}{suffix}")

    # Also add simple combinations of two fields (e.g. name + pet_name)
    if len(base_words) >= 2:
        for w1, w2 in itertools.permutations(base_words, 2):
            all_variants.add(f"{w1.lower()}{w2.lower()}")
            all_variants.add(f"{w1.capitalize()}{w2.capitalize()}")
            if birth_year.strip():
                all_variants.add(f"{w1.lower()}{w2.lower()}{birth_year}")

    return sorted(all_variants)


def save_wordlist(wordlist: list, filename: str = "custom_wordlist.txt") -> str:
    """Write the wordlist to a .txt file, one entry per line."""
    with open(filename, "w") as f:
        for word in wordlist:
            f.write(word + "\n")
    return filename


def run_generator_cli() -> None:
    """Standalone CLI loop for the wordlist generator module."""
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


if __name__ == "__main__":
    run_generator_cli()
