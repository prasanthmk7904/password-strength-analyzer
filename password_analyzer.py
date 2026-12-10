"""A small, local password strength analyzer (Python standard library only)."""

from getpass import getpass
import secrets
import string


MIN_LENGTH = 12
COMMON_PASSWORDS = {
    "password", "password1", "123456", "12345678", "qwerty", "letmein",
    "admin", "welcome", "iloveyou", "abc123", "monkey", "dragon",
}
SEQUENCES = ("0123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop")


def generate_suggestion(length: int = 18) -> str:
    """Generate a random password containing each character category."""
    groups = [string.ascii_lowercase, string.ascii_uppercase, string.digits, "!@#$%^&*()-_=+"]
    chars = [secrets.choice(group) for group in groups]
    alphabet = "".join(groups)
    chars.extend(secrets.choice(alphabet) for _ in range(length - len(chars)))
    # Fisher-Yates shuffle using the secrets module's system-backed randomness.
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)


def analyze(password: str) -> tuple[str, list[str], list[str]]:
    """Return a rating, findings, and recommendations without retaining input."""
    findings: list[str] = []
    suggestions: list[str] = []
    score = 0

    if len(password) >= 16:
        score += 2
        findings.append(f"Length: {len(password)} characters (strong length).")
    elif len(password) >= MIN_LENGTH:
        score += 1
        findings.append(f"Length: {len(password)} characters (meets the {MIN_LENGTH}-character minimum).")
    else:
        findings.append(f"Length: {len(password)} characters (below the {MIN_LENGTH}-character recommendation).")
        suggestions.append("Use at least 12 characters; 16 or more is better.")

    categories = {
        "lowercase letters": any(c in string.ascii_lowercase for c in password),
        "uppercase letters": any(c in string.ascii_uppercase for c in password),
        "numbers": any(c in string.digits for c in password),
        "symbols": any(c in string.punctuation for c in password),
    }
    present = [name for name, found in categories.items() if found]
    findings.append("Character variety: " + (", ".join(present) if present else "no standard character types found") + f" ({len(present)}/4 types).")
    score += 1 if len(present) >= 3 else 0
    if len(present) < 3:
        suggestions.append("Mix at least three types: lowercase, uppercase, numbers, and symbols.")

    lower = password.lower()
    common_match = any(candidate in lower for candidate in COMMON_PASSWORDS)
    repeated = len(password) - len(set(password))
    sequence_match = any(sequence in lower or sequence[::-1] in lower for sequence in SEQUENCES)
    findings.append(f"Uniqueness: {len(set(password))} distinct characters; {repeated} repeated character occurrence(s).")
    if common_match:
        findings.append("Common password: contains a known weak example.")
        suggestions.append("Avoid common words and predictable password templates.")
    if sequence_match:
        findings.append("Pattern check: contains a keyboard or counting sequence.")
        suggestions.append("Avoid sequences such as 1234, abcd, or qwerty.")
    if repeated > max(2, len(password) // 4):
        suggestions.append("Reduce repeated characters and use a less predictable pattern.")
    if len(set(password)) >= min(10, len(password)) and not common_match and not sequence_match:
        score += 1

    rating = "Strong" if score >= 4 and not common_match and not sequence_match else "Moderate" if score >= 2 else "Weak"
    if not suggestions:
        suggestions.append("This looks good by these basic checks. Consider using a unique password for every account.")
    return rating, findings, suggestions


def main() -> None:
    print("Password Strength Analyzer")
    print("Your password is checked locally and is not saved. Press Ctrl+C to exit.\n")
    while True:
        try:
            password = getpass("Enter a password to analyze (input hidden): ")
            if not password:
                print("Please enter a password.\n")
                continue

            rating, findings, suggestions = analyze(password)
            print(f"\nStrength: {rating}")
            for finding in findings:
                print(f"- {finding}")
            print("Suggestions:")
            for suggestion in suggestions:
                print(f"- {suggestion}")
            print("\nGenerated stronger alternative (save it in a password manager):")
            print(generate_suggestion())
            print("\nA generated alternative is not checked against your accounts or any breach database.\n")
        except (KeyboardInterrupt, EOFError):
            print("\nGoodbye.")
            break


if __name__ == "__main__":
    main()
