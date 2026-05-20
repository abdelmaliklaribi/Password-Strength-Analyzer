"""
Password Strength Checker
==========================
Analyzes a password across multiple security dimensions:
  - Length
  - Character diversity (uppercase, lowercase, digits, symbols)
  - Entropy (bits of randomness)
  - Common patterns (keyboard walks, repeated chars, dictionary words)
  - Common password list check
 
This is NOT a hashing tool — it's an analysis tool for understanding
what makes passwords weak or strong.
"""
 
import re
import math
import string
 
 
# Most common passwords (small sample — real tools use 10M+ lists)
COMMON_PASSWORDS = {
    "password", "123456", "password1", "qwerty", "abc123",
    "letmein", "monkey", "1234567", "dragon", "master",
    "sunshine", "princess", "welcome", "shadow", "superman",
    "michael", "football", "iloveyou", "admin", "login"
}
 
# Keyboard walk patterns
KEYBOARD_WALKS = ["qwerty", "qwertyuiop", "asdf", "asdfgh", "zxcvbn",
                  "123456", "1234567", "12345678", "123456789"]
 
 
def calculate_entropy(password: str) -> float:
    """
    Entropy = log2(charset_size ^ length) = length * log2(charset_size)
    Higher entropy = harder to brute-force.
    - < 28 bits: Very weak
    - 28–35: Weak
    - 36–59: Reasonable
    - 60–127: Strong
    - 128+:   Very strong
    """
    charset_size = 0
    if any(c in string.ascii_lowercase for c in password):
        charset_size += 26
    if any(c in string.ascii_uppercase for c in password):
        charset_size += 26
    if any(c.isdigit() for c in password):
        charset_size += 10
    if any(c in string.punctuation for c in password):
        charset_size += 32
 
    if charset_size == 0:
        return 0.0
 
    return len(password) * math.log2(charset_size)
 
 
def check_password(password: str) -> dict:
    issues = []
    score = 0  # 0–100
 
    # ── Length ──────────────────────────────
    length = len(password)
    if length < 8:
        issues.append("❌ Too short (minimum 8 characters)")
    elif length < 12:
        issues.append("⚠️  Good length, but 12+ is recommended")
        score += 10
    elif length < 16:
        score += 20
    else:
        score += 30
 
    # ── Character types ──────────────────────
    has_lower = bool(re.search(r'[a-z]', password))
    has_upper = bool(re.search(r'[A-Z]', password))
    has_digit = bool(re.search(r'\d', password))
    has_symbol = bool(re.search(r'[!@#$%^&*(),.?":{}|<>_\-+=\[\]\\;\'`~/]', password))
 
    char_types = sum([has_lower, has_upper, has_digit, has_symbol])
    score += char_types * 10
 
    if not has_lower:
        issues.append("❌ Add lowercase letters")
    if not has_upper:
        issues.append("❌ Add uppercase letters")
    if not has_digit:
        issues.append("❌ Add numbers")
    if not has_symbol:
        issues.append("⚠️  Adding symbols greatly increases strength")
 
    # ── Common passwords ─────────────────────
    if password.lower() in COMMON_PASSWORDS:
        issues.append("❌ This is one of the most commonly used passwords")
        score = max(0, score - 40)
 
    # ── Keyboard walks ───────────────────────
    p_lower = password.lower()
    for walk in KEYBOARD_WALKS:
        if walk in p_lower:
            issues.append(f"⚠️  Contains keyboard pattern: '{walk}'")
            score = max(0, score - 15)
            break
 
    # ── Repeated characters ──────────────────
    if re.search(r'(.)\1{2,}', password):
        issues.append("⚠️  Avoid repeating the same character 3+ times")
        score = max(0, score - 10)
 
    # ── Sequential numbers/letters ───────────
    if re.search(r'(012|123|234|345|456|567|678|789|890|abc|bcd|cde)', p_lower):
        issues.append("⚠️  Avoid sequential patterns (123, abc...)")
        score = max(0, score - 10)
 
    # ── Entropy ──────────────────────────────
    entropy = calculate_entropy(password)
    score += min(20, int(entropy / 5))  # up to 20 bonus points
 
    # ── Final rating ─────────────────────────
    score = max(0, min(100, score))
 
    if score < 30:
        rating = "🔴 Very Weak"
    elif score < 50:
        rating = "🟠 Weak"
    elif score < 70:
        rating = "🟡 Moderate"
    elif score < 85:
        rating = "🟢 Strong"
    else:
        rating = "💪 Very Strong"
 
    return {
        "password": password,
        "score": score,
        "rating": rating,
        "entropy_bits": round(entropy, 1),
        "length": length,
        "character_types": char_types,
        "issues": issues,
    }
 
 
def display_result(result: dict):
    print(f"\n{'─' * 45}")
    print(f"  Password : {'*' * len(result['password'])}")
    print(f"  Score    : {result['score']}/100")
    print(f"  Rating   : {result['rating']}")
    print(f"  Entropy  : {result['entropy_bits']} bits")
    print(f"  Length   : {result['length']} characters")
    print(f"  Char types: {result['character_types']}/4")
 
    if result['issues']:
        print("\n  Findings:")
        for issue in result['issues']:
            print(f"    {issue}")
    else:
        print("\n  ✅ No major issues found!")
 
    print(f"{'─' * 45}\n")
 
 
if __name__ == "__main__":
    test_passwords = [
        "password",        # very common
        "Password1",       # common pattern
        "Tr0ub4dor&3",     # XKCD-style
        "correct-horse-battery-staple",  # long passphrase
        "P@ssw0rd!2024",   # typical "strong" but predictable
        "X9#mK2$pL7@qR4!", # genuinely random
    ]
 
    print("=== Password Strength Analyzer ===")
    for pwd in test_passwords:
        result = check_password(pwd)
        display_result(result)