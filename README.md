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

### 4. Password Generator
- Generates a 16-character password containing uppercase, lowercase, digits, and symbols
- Uses Irvine32's pseudorandom number generator; it is for demonstration, not production credential generation

### 5. Session Security Audit
- Summarizes whether an account is registered or locked
- Verifies the stored encrypted message and reports whether its checksum still matches
- Explains key limitations, including simulated network events and in-memory account state

### 6. File Integrity Check
- Records or verifies an FNV-1a 32-bit checksum for a selected file
- Keeps one baseline in memory for the current run and requires the same path when verifying
- Processes files in chunks, including binary files
- FNV-1a is not cryptographic and is not suitable for detecting a deliberate attacker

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
8. Generate Password
9. Security Audit
10. File Integrity Check
0. Exit

Enter your choice:
```

---

## Requirements

- Windows
- [Visual Studio Code](https://code.visualstudio.com/)
- The **MASM Runner** extension (`istareatscreens.masm-runner`), which bundles the JWasm assembler, the JWlink linker and the Irvine32 library

<<<<<<< HEAD
=======
## Build and Run (one click)

1. In VS Code choose **File > Open Folder** and open the `CipherGuard` folder itself.
2. Click the **`main.asm`** tab so it is the open file.
3. Click the **Run** button (the play icon at the top right of the editor).

MASM Runner assembles all nine source modules, links the `.obj` files with Irvine32, Kernel32 and User32, creates `bin\main.exe` and runs it in the terminal.

Notes:
- MASM Runner only builds the open file, so `.vscode/settings.json` adds the other eight modules to its compile and link commands. If you add a new module, add it to **both** settings there.
- Always press Run while the `main.asm` tab is open. Pressing it on a module tab builds that module twice and the linker reports `E2027 redefinition`.

---

## Suggested Demo Flow

The full script with exact keystrokes, an edge-case test sheet and viva answers is in [`DEMO.md`](DEMO.md).

1. Use option 1 to check a weak password and see the **Weak** rating, then a strong one
2. Register a password (option 2), then enter the wrong password 3 times at login (option 3) to trigger the lockout alert
3. Encrypt a message (option 4), simulate tampering (option 6), and see **Tampering detected**
4. Run the intrusion scan (option 7) and review the flagged events (4 suspicious out of 5)
>>>>>>> dabcaae (Update README.md)

---

## Project Structure

```
CipherGuard/
├── .vscode/
│   ├── settings.json    makes the Run button build all nine modules
│   └── tasks.json       backup build task
├── CipherGuard.inc      shared constants, macros, PROTO lines
├── main.asm             entry point + menu dispatch (only file with END main)
├── menu.asm             ShowMenu + menu text
├── password.asm         PasswordChecker (detect + score)
├── account.asm          RegisterUser, LoginUser, lockout
├── crypto.asm           EncryptMessage, DecryptMessage, SimulateTamper
├── intrusion.asm        IntrusionScan
├── password_generator.asm  PasswordGenerator
├── audit.asm            SecurityAudit + live module status checks
├── file_integrity.asm   session-only file checksum baseline and verify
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
- [x] Day 11 - password generator, session audit and file integrity module

## Limitations

- XOR encryption with a single-byte key is for demonstration only and is **not secure** for real use
- The intrusion detector runs on simulated, hardcoded event data
- Passwords are stored in memory only while the program is running
- The password generator uses a non-cryptographic pseudorandom source and displays its output
- File integrity uses a 32-bit checksum and an in-memory baseline; neither is suitable for real security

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
