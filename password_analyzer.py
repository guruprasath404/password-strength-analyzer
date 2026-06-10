#!/usr/bin/env python3
"""
Password Strength Analyzer
Checks and enhances the strength of user-generated passwords.
"""

import re
import string


def analyze_password(password: str) -> dict:
    """Analyze password and return detailed results."""
    results = {
        "password": password,
        "length": len(password),
        "score": 0,
        "strength": "",
        "checks": {},
        "feedback": [],
        "suggestions": []
    }

    checks = results["checks"]

    # --- Length checks ---
    checks["min_length"] = len(password) >= 8
    checks["good_length"] = len(password) >= 12
    checks["great_length"] = len(password) >= 16

    # --- Character type checks ---
    checks["has_lowercase"] = bool(re.search(r'[a-z]', password))
    checks["has_uppercase"] = bool(re.search(r'[A-Z]', password))
    checks["has_digit"]     = bool(re.search(r'\d', password))
    checks["has_special"]   = bool(re.search(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>\/?`~]', password))

    # --- Pattern-based weakness checks ---
    checks["no_spaces"]            = " " not in password
    checks["no_sequential_digits"] = not bool(re.search(r'(012|123|234|345|456|567|678|789|890)', password))
    checks["no_repeated_chars"]    = not bool(re.search(r'(.)\1{2,}', password))
    checks["no_common_words"]      = not any(
        word in password.lower()
        for word in ["password", "pass", "qwerty", "abc", "letmein", "admin", "login", "welcome", "monkey", "dragon"]
    )

    # --- Scoring ---
    score = 0

    if checks["min_length"]:   score += 10
    if checks["good_length"]:  score += 10
    if checks["great_length"]: score += 10

    if checks["has_lowercase"]: score += 10
    if checks["has_uppercase"]: score += 15
    if checks["has_digit"]:     score += 15
    if checks["has_special"]:   score += 20

    if checks["no_sequential_digits"]: score += 5
    if checks["no_repeated_chars"]:    score += 5
    if checks["no_common_words"]:      score += 10

    # Bonus for combining multiple character types
    types_used = sum([
        checks["has_lowercase"],
        checks["has_uppercase"],
        checks["has_digit"],
        checks["has_special"]
    ])
    if types_used == 4:
        score += 10  # All 4 types bonus

    results["score"] = min(score, 100)

    # --- Strength label ---
    if score < 30:
        results["strength"] = "Very Weak"
    elif score < 50:
        results["strength"] = "Weak"
    elif score < 70:
        results["strength"] = "Moderate"
    elif score < 85:
        results["strength"] = "Strong"
    else:
        results["strength"] = "Very Strong"

    # --- Feedback ---
    if not checks["min_length"]:
        results["feedback"].append("❌ Password is too short (minimum 8 characters).")
    elif not checks["good_length"]:
        results["feedback"].append("⚠️  Consider using at least 12 characters for better security.")
    elif not checks["great_length"]:
        results["feedback"].append("💡 Using 16+ characters makes your password even stronger.")

    if not checks["has_lowercase"]:
        results["feedback"].append("❌ Add lowercase letters (a-z).")
    if not checks["has_uppercase"]:
        results["feedback"].append("❌ Add uppercase letters (A-Z).")
    if not checks["has_digit"]:
        results["feedback"].append("❌ Add numbers (0-9).")
    if not checks["has_special"]:
        results["feedback"].append("❌ Add special characters (e.g. @, #, $, !).")

    if not checks["no_sequential_digits"]:
        results["feedback"].append("⚠️  Avoid sequential numbers like '123' or '456'.")
    if not checks["no_repeated_chars"]:
        results["feedback"].append("⚠️  Avoid repeating the same character 3+ times in a row.")
    if not checks["no_common_words"]:
        results["feedback"].append("⚠️  Avoid common words like 'password', 'admin', 'qwerty'.")
    if not checks["no_spaces"]:
        results["feedback"].append("⚠️  Avoid spaces in passwords.")

    if not results["feedback"]:
        results["feedback"].append("✅ Excellent password! No major issues found.")

    # --- Suggestions for improved password ---
    if results["score"] < 85:
        results["suggestions"] = generate_suggestions(password, checks)

    return results


def generate_suggestions(password: str, checks: dict) -> list:
    """Generate concrete suggestions to strengthen the password."""
    suggestions = []

    if not checks["has_uppercase"]:
        # Capitalize first letter as example
        improved = password[0].upper() + password[1:] if password else password
        suggestions.append(f"Capitalize a letter → e.g. '{improved}'")

    if not checks["has_digit"]:
        suggestions.append("Insert a number somewhere → e.g. append '4' or '7'")

    if not checks["has_special"]:
        suggestions.append("Add a special character → e.g. append '!' or '@'")

    if not checks["good_length"]:
        suggestions.append(f"Extend your password to at least 12 characters (currently {len(password)})")

    if not checks["no_common_words"]:
        suggestions.append("Replace common words with unrelated, random combinations")

    if not checks["no_repeated_chars"]:
        suggestions.append("Replace repeated characters with varied ones")

    return suggestions


def display_results(results: dict) -> None:
    """Pretty-print the analysis results."""
    bar_filled = int(results["score"] / 5)
    bar = "█" * bar_filled + "░" * (20 - bar_filled)

    strength_colors = {
        "Very Weak":  "\033[91m",   # Red
        "Weak":       "\033[93m",   # Yellow
        "Moderate":   "\033[94m",   # Blue
        "Strong":     "\033[92m",   # Green
        "Very Strong":"\033[92m",   # Green
    }
    reset = "\033[0m"
    color = strength_colors.get(results["strength"], "")

    print("\n" + "=" * 55)
    print("         🔐 PASSWORD STRENGTH ANALYSIS")
    print("=" * 55)
    print(f"  Password : {'*' * len(results['password'])}")
    print(f"  Length   : {results['length']} characters")
    print(f"  Score    : {results['score']}/100")
    print(f"  Strength : {color}{results['strength']}{reset}")
    print(f"  [{bar}]")

    print("\n📋 Detailed Checks:")
    check_labels = {
        "min_length":            "Minimum length (8+)",
        "good_length":           "Good length (12+)",
        "great_length":          "Great length (16+)",
        "has_lowercase":         "Contains lowercase",
        "has_uppercase":         "Contains uppercase",
        "has_digit":             "Contains digits",
        "has_special":           "Contains special chars",
        "no_spaces":             "No spaces",
        "no_sequential_digits":  "No sequential digits",
        "no_repeated_chars":     "No repeated characters",
        "no_common_words":       "No common words",
    }
    for key, label in check_labels.items():
        status = "✅" if results["checks"][key] else "❌"
        print(f"  {status} {label}")

    print("\n💬 Feedback:")
    for fb in results["feedback"]:
        print(f"  {fb}")

    if results["suggestions"]:
        print("\n🛠️  Suggestions to Improve:")
        for s in results["suggestions"]:
            print(f"  → {s}")

    print("=" * 55 + "\n")


def interactive_mode() -> None:
    """Run the analyzer in interactive loop."""
    print("\n" + "=" * 55)
    print("   🔐 Welcome to the Password Strength Analyzer")
    print("=" * 55)
    print("Type a password to analyze it, or 'quit' to exit.\n")

    while True:
        try:
            password = input("Enter password: ")
        except (KeyboardInterrupt, EOFError):
            print("\n👋 Exiting. Stay secure!")
            break

        if password.lower() in ("quit", "exit", "q"):
            print("👋 Exiting. Stay secure!")
            break

        if not password:
            print("⚠️  Please enter a non-empty password.\n")
            continue

        results = analyze_password(password)
        display_results(results)


def batch_analyze(passwords: list) -> None:
    """Analyze a list of passwords and print a summary table."""
    print("\n" + "=" * 65)
    print(f"  {'PASSWORD':<25} {'SCORE':>6}  {'STRENGTH':<12}")
    print("=" * 65)
    for pw in passwords:
        r = analyze_password(pw)
        masked = pw[:3] + "*" * max(0, len(pw) - 3)
        print(f"  {masked:<25} {r['score']:>5}/100  {r['strength']:<12}")
    print("=" * 65 + "\n")


if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1:
        # Passwords passed as command-line arguments
        batch_analyze(sys.argv[1:])
    else:
        interactive_mode()
