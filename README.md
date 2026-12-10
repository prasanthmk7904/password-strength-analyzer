# Password Strength Analyzer

A local Python command-line tool that evaluates password length, character variety, and simple uniqueness signals. It suggests improvements and can generate a stronger random alternative.

## Requirements

- Python 3.10 or newer
- No third-party packages

## Run

Open a terminal in this folder and run:

```bash
python password_analyzer.py
```

On some systems, use `python3 password_analyzer.py` instead. Enter a password when prompted; the input is hidden. Press **Ctrl+C** to quit.

## What it checks

- Password length, with 12 characters recommended and 16+ treated as stronger.
- Presence of lowercase, uppercase, numeric, and symbol characters.
- Repeated characters, common weak examples, and simple keyboard or counting sequences.
- Actionable suggestions and a random 18-character alternative.

The checks are educational heuristics, not a guarantee that a password is secure. The program does not save or transmit the entered password. It does not keep a password history, so it cannot detect reuse across accounts. A reuse database is not included because storing password history would create unnecessary risk for this small assignment; use a password manager to keep unique passwords.

## Submission description

**Password Strength Analyzer** is a Python command-line tool that checks password length, character variety, repeated characters, common weak examples, and simple predictable patterns. It explains how to strengthen a password and generates a random alternative using Python’s secure randomness source. Password input is hidden and analyzed locally without being stored. The project uses only the Python standard library.
