"""
Password Strength Analyzer
---------------------------
Internship Project: Develop a tool that evaluates the strength of
user-entered passwords.

Features:
1. Checks password length, complexity, and uniqueness
2. Calculates password entropy (basic cryptography concept)
3. Detects common weak patterns (dictionary words, sequences, repeats)
4. Suggests stronger password alternatives
5. Prevents reuse of old passwords using SHA-256 hashing
   (passwords are never stored in plain text)

Run:
    python password_strength_analyzer.py
"""

import re
import math
import hashlib
import json
import os
import random
import string

HISTORY_FILE = "password_history.json"

# A small list of very common passwords / words used for pattern detection.
# (In a real product you'd load a much bigger dictionary file.)
COMMON_PASSWORDS = {
    "password", "123456", "123456789", "qwerty", "abc123", "letmein",
    "monkey", "111111", "iloveyou", "admin", "welcome", "password1",
    "1234567", "12345678", "123123", "qwerty123"
}

SEQUENTIAL_PATTERNS = [
    "0123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm"
]


# ---------------------------------------------------------------------------
# 1. Password history management (hashing = the "basic cryptography" part)
# ---------------------------------------------------------------------------

def hash_password(password: str) -> str:
    """Return a SHA-256 hash of the password. We never store the raw password."""
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def load_history() -> list:
    if os.path.exists(HISTORY_FILE):
        with open(HISTORY_FILE, "r") as f:
            try:
                return json.load(f)
            except json.JSONDecodeError:
                return []
    return []


def save_history(history: list) -> None:
    with open(HISTORY_FILE, "w") as f:
        json.dump(history, f, indent=2)


def is_reused(password: str, history: list) -> bool:
    return hash_password(password) in history


def add_to_history(password: str, history: list) -> None:
    history.append(hash_password(password))
    save_history(history)


# ---------------------------------------------------------------------------
# 2. Entropy calculation
# ---------------------------------------------------------------------------

def calculate_entropy(password: str) -> float:
    """
    Entropy (in bits) = length * log2(pool_size)
    pool_size = size of the character set the password draws from.
    Higher entropy = harder to brute-force.
    """
    pool_size = 0
    if re.search(r"[a-z]", password):
        pool_size += 26
    if re.search(r"[A-Z]", password):
        pool_size += 26
    if re.search(r"[0-9]", password):
        pool_size += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pool_size += 32  # approx count of common special characters

    if pool_size == 0:
        return 0.0

    entropy = len(password) * math.log2(pool_size)
    return round(entropy, 2)


# ---------------------------------------------------------------------------
# 3. Pattern / weakness detection
# ---------------------------------------------------------------------------

def detect_patterns(password: str) -> list:
    issues = []
    lower = password.lower()

    if lower in COMMON_PASSWORDS:
        issues.append("This is one of the most commonly used passwords.")

    # Repeated characters, e.g. "aaaa" or "1111"
    if re.search(r"(.)\1{2,}", password):
        issues.append("Contains repeated characters (e.g. 'aaa', '111').")

    # Sequential characters, e.g. "abcd", "1234", "qwerty"
    for seq in SEQUENTIAL_PATTERNS:
        for i in range(len(seq) - 3):
            chunk = seq[i:i + 4]
            if chunk in lower:
                issues.append(f"Contains a sequential pattern ('{chunk}').")
                break

    # Purely numeric or purely alphabetic
    if password.isdigit():
        issues.append("Password is entirely numeric.")
    elif password.isalpha():
        issues.append("Password is entirely alphabetic.")

    return issues


# ---------------------------------------------------------------------------
# 4. Complexity & length checks -> scoring
# ---------------------------------------------------------------------------

def check_complexity(password: str) -> dict:
    return {
        "length_ok": len(password) >= 8,
        "has_lower": bool(re.search(r"[a-z]", password)),
        "has_upper": bool(re.search(r"[A-Z]", password)),
        "has_digit": bool(re.search(r"[0-9]", password)),
        "has_special": bool(re.search(r"[^a-zA-Z0-9]", password)),
    }


def score_password(password: str) -> tuple:
    """
    Returns (score out of 100, strength label, list of issues)
    """
    checks = check_complexity(password)
    issues = detect_patterns(password)
    entropy = calculate_entropy(password)

    score = 0

    # Length contributes up to 30 points
    if len(password) >= 8:
        score += 15
    if len(password) >= 12:
        score += 15

    # Character variety contributes up to 40 points (10 each)
    for key in ["has_lower", "has_upper", "has_digit", "has_special"]:
        if checks[key]:
            score += 10

    # Entropy contributes up to 30 points
    if entropy >= 28:
        score += 10
    if entropy >= 36:
        score += 10
    if entropy >= 60:
        score += 10

    # Deduct heavily for known weak patterns
    score -= len(issues) * 15
    score = max(0, min(100, score))

    if score >= 80:
        label = "Very Strong"
    elif score >= 60:
        label = "Strong"
    elif score >= 40:
        label = "Moderate"
    elif score >= 20:
        label = "Weak"
    else:
        label = "Very Weak"

    return score, label, issues, entropy, checks


# ---------------------------------------------------------------------------
# 5. Suggest a stronger alternative
# ---------------------------------------------------------------------------

def suggest_strong_password(length: int = 14) -> str:
    """Generates a random strong password using all character classes."""
    lower = string.ascii_lowercase
    upper = string.ascii_uppercase
    digits = string.digits
    special = "!@#$%^&*()-_=+"

    all_chars = lower + upper + digits + special

    # Guarantee at least one of each category
    password_chars = [
        random.choice(lower),
        random.choice(upper),
        random.choice(digits),
        random.choice(special),
    ]
    password_chars += [random.choice(all_chars) for _ in range(length - 4)]
    random.shuffle(password_chars)
    return "".join(password_chars)


def improve_existing_password(password: str) -> str:
    """
    Takes the user's password and strengthens it minimally
    (keeps it recognizable) by adding missing character types
    and padding length.
    """
    improved = password
    checks = check_complexity(password)

    if not checks["has_upper"]:
        improved += random.choice(string.ascii_uppercase)
    if not checks["has_digit"]:
        improved += str(random.randint(0, 9))
    if not checks["has_special"]:
        improved += random.choice("!@#$%^&*")
    while len(improved) < 12:
        improved += random.choice(string.ascii_letters + string.digits)

    return improved


# ---------------------------------------------------------------------------
# 6. Main CLI
# ---------------------------------------------------------------------------

def print_report(password: str, history: list):
    if is_reused(password, history):
        print("\n❌ REUSE DETECTED: You've used this password before.")
        print("   Please choose a different password.\n")
        return False

    score, label, issues, entropy, checks = score_password(password)

    print("\n" + "=" * 50)
    print(f"Password Strength Report")
    print("=" * 50)
    print(f"Length            : {len(password)} characters")
    print(f"Entropy           : {entropy} bits")
    print(f"Score             : {score}/100")
    print(f"Strength          : {label}")

    print("\nComplexity Checks:")
    print(f"  Lowercase letter : {'✔' if checks['has_lower'] else '✘'}")
    print(f"  Uppercase letter : {'✔' if checks['has_upper'] else '✘'}")
    print(f"  Digit            : {'✔' if checks['has_digit'] else '✘'}")
    print(f"  Special char     : {'✔' if checks['has_special'] else '✘'}")
    print(f"  Min length (8+)  : {'✔' if checks['length_ok'] else '✘'}")

    if issues:
        print("\nIssues Found:")
        for issue in issues:
            print(f"  - {issue}")

    if score < 60:
        print("\nSuggested Stronger Alternatives:")
        print(f"  1. Improved version of yours: {improve_existing_password(password)}")
        print(f"  2. Randomly generated       : {suggest_strong_password()}")
    else:
        print("\n✅ This password meets strong security standards.")

    print("=" * 50 + "\n")
    return True


def main():
    print("=" * 50)
    print(" PASSWORD STRENGTH ANALYZER ".center(50, "="))
    print("=" * 50)
    print("Type 'exit' to quit.\n")

    history = load_history()

    while True:
        password = input("Enter a password to analyze: ").strip()
        if password.lower() == "exit":
            print("Goodbye!")
            break
        if not password:
            print("Please enter a non-empty password.\n")
            continue

        ok = print_report(password, history)

        if ok:
            save_choice = input("Save this password to history? (y/n): ").strip().lower()
            if save_choice == "y":
                add_to_history(password, history)
                print("Password hash saved to history (plain text is never stored).\n")


if __name__ == "__main__":
    main()