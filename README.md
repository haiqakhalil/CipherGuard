# CipherGuard

**A Console-Based Intrusion Detection and Secure Login System in MASM Assembly**

![Language](https://img.shields.io/badge/language-MASM%20x86%20Assembly-blue)
![Library](https://img.shields.io/badge/library-Irvine32-green)
![Platform](https://img.shields.io/badge/platform-Windows%20Console-lightgrey)

CipherGuard is a menu-driven security program written entirely in x86 assembly (MASM) using the Irvine32 library. It combines a password strength checker with login lockout, XOR encryption with tamper detection, and a rule-based intrusion detection simulator, all built from registers, loops, comparisons, and bitwise instructions.

It was built as a Computer Organization and Assembly Language (COAL) project to show how basic security ideas work at the machine level.

---

## Features

### 1. Secure Login and Password Checker
- Scans the password byte by byte and detects uppercase letters, lowercase letters, digits, and symbols
- Scores the password on length (8 or more characters) and character variety
- Rates it as **Weak**, **Medium**, or **Strong**
- Compares the stored password at login
- Locks the account after **3 failed attempts** and shows a security alert

### 2. Encryption with Tamper Detection
- Calculates a checksum (sum of all message bytes) before encrypting
- Encrypts each byte using **XOR** with a key byte
- Decrypts with the same key and recalculates the checksum
- Reports **"Tampering detected"** if the checksums do not match
- Includes a "simulate tampering" option to demonstrate the detection

### 3. Intrusion Detection Scan
Scans an array of simulated network events and applies three rules:

| Rule | Condition | Threat |
|------|-----------|--------|
| 1 | Failed attempts > 3 | Brute-force attack |
| 2 | Packet size > 1500 bytes | Abnormal packet |
| 3 | Port is 23 (Telnet) or 445 (SMB) | Blacklisted port |

Each alert prints the event index and threat type, followed by a summary with the total alert count.

---

## Computer Organization Concepts Used

- Procedures: `PROC`, `ENDP`, `CALL`, `RET`, and the stack
- Registers: `EAX`, `EBX`, `ECX`, `EDX`, `ESI`, `EDI` as counters, pointers, and results
- Arrays and addressing: `OFFSET`, indexed addressing, fixed-size records
- String handling: byte-by-byte scanning and comparison
- Control flow: `CMP`, conditional jumps (`JE`, `JNE`, `JB`, `JA`), and `LOOP`
- Bitwise operations: `XOR` for encryption
- Modular programming: separate source files linked together, shared `.inc` file, macros
- Irvine32 I/O: `WriteString`, `ReadString`, `WriteDec`, `Crlf`, `Clrscr`, `WaitMsg`, `SetTextColor`

---

## Menu Overview

```
====================================
          CIPHERGUARD
     ASSEMBLY SECURITY TOOLKIT
====================================

1. Password Strength Checker
2. Register User
3. Login User
4. Encrypt Message
5. Decrypt Message
6. Simulate Tampering
7. Intrusion Detection Scan
0. Exit

Enter your choice:
```

---

## Requirements

- Windows
- [Visual Studio Code](https://code.visualstudio.com/)
- The **MASM Runner** extension (`istareatscreens.masm-runner`), which bundles the JWasm assembler, the JWlink linker and the Irvine32 library


---

## Project Structure

```
CipherGuard/
├── .vscode/
│   ├── settings.json    makes the Run button build all six modules
│   └── tasks.json       backup build task
├── CipherGuard.inc      shared constants, macros, PROTO lines
├── main.asm             entry point + menu dispatch (only file with END main)
├── menu.asm             ShowMenu + menu text
├── password.asm         PasswordChecker (detect + score)
├── account.asm          RegisterUser, LoginUser, lockout
├── crypto.asm           EncryptMessage, DecryptMessage, SimulateTamper
├── intrusion.asm        IntrusionScan
├── build.ps1            backup build script (optional)
├── README.md
└── .gitignore
```

## Development Progress

- [x] Day 1 - project skeleton, menu, empty procedures, one-click build
- [x] Day 2 - password checker, part 1 (detect character types)
- [x] Day 3 - password checker, part 2 (score and Weak/Medium/Strong)
- [x] Day 4 - registration, login and lockout
- [x] Day 5 - XOR encryption and checksum
- [x] Day 6 - decryption and tamper check
- [x] Day 7 - intrusion scan, part 1
- [x] Day 8 - intrusion scan, part 2
- [x] Day 9 - integration and polish
- [x] Day 10 - testing and presentation

## Limitations

- XOR encryption with a single-byte key is for demonstration only and is **not secure** for real use
- The intrusion detector runs on simulated, hardcoded event data
- Passwords are stored in memory only while the program is running

## Future Improvements

- Timestamped alert log
- Flood detection based on repeated source IDs
- Randomly generated event data
- Saving accounts and alerts to a file

---

## Author

**Haiqa Khalil**
2025-CYS-57
Course: Computer Organization and Assembly Language

## License

This project is for educational purposes.
