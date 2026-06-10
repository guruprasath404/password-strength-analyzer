# 🔐 Password Strength Analyzer

A Python command-line tool that checks and enhances the strength of user-generated passwords.

## 📋 Objective

Create a program to check and enhance the strength of user-generated passwords using scripting, regular expressions, and password policy rules.

---

## ✨ Key Features

- **Length Analysis** — Checks if password meets minimum (8), good (12), and great (16+) length thresholds
- **Complexity Checks** — Detects presence of lowercase, uppercase, digits, and special characters
- **Pattern Detection** — Flags sequential digits (e.g. `123`), repeated characters (e.g. `aaa`), and common words (e.g. `password`, `admin`)
- **Scored Strength Rating** — Assigns a score out of 100 and labels: `Very Weak`, `Weak`, `Moderate`, `Strong`, `Very Strong`
- **Actionable Feedback** — Explains exactly what's missing or weak in the password
- **Improvement Suggestions** — Generates concrete tips to make weak passwords stronger
- **Batch Mode** — Analyze multiple passwords at once via command-line arguments
- **Interactive Mode** — Loop-based CLI for real-time testing

---

## 🛠️ Skills Involved

- Python scripting
- Regular expressions (`re` module)
- Password security policies
- Input validation
- Unit testing (`unittest`)

---

## 📚 Learning Outcomes

- Understanding of password security principles
- Experience with regular expressions and input validation
- Developing user-friendly feedback mechanisms

---

## 🚀 Getting Started

### Prerequisites
- Python 3.7+
- No external dependencies — uses only the standard library

### Installation

```bash
git clone https://github.com/<your-username>/password-strength-analyzer.git
cd password-strength-analyzer
```

### Run in Interactive Mode

```bash
python3 password_analyzer.py
```

Example session:
```
Enter password: hello
  Score    : 10/100
  Strength : Very Weak
  ❌ Password is too short (minimum 8 characters).
  ❌ Add uppercase letters (A-Z).
  ❌ Add special characters (e.g. @, #, $, !).
```

### Run in Batch Mode

Analyze multiple passwords directly from the terminal:

```bash
python3 password_analyzer.py "hello" "MyP@ss2024" "X!9kLm#2pQr&wZ5v"
```

---

## 🧪 Running Tests

```bash
python3 test_analyzer.py
```

All 21 unit tests cover:
- Length thresholds
- Character type detection
- Pattern weakness detection
- Strength labels and score bounds
- Feedback and suggestion generation

---

## 📁 Project Structure

```
password-strength-analyzer/
├── password_analyzer.py   # Core analyzer + CLI
├── test_analyzer.py       # Unit tests (21 tests)
└── README.md
```

---

## 📊 Scoring Breakdown

| Criterion                  | Points |
|---------------------------|--------|
| Minimum length (8+)        | +10    |
| Good length (12+)          | +10    |
| Great length (16+)         | +10    |
| Has lowercase letters      | +10    |
| Has uppercase letters      | +15    |
| Has digits                 | +15    |
| Has special characters     | +20    |
| No sequential digits       | +5     |
| No repeated characters     | +5     |
| No common words            | +10    |
| All 4 character types used | +10    |

| Score   | Strength    |
|---------|-------------|
| 0–29    | Very Weak   |
| 30–49   | Weak        |
| 50–69   | Moderate    |
| 70–84   | Strong      |
| 85–100  | Very Strong |

---

## 📄 License

MIT License — free to use and modify.
