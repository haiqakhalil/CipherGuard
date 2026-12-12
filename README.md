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
- Scans the password byte by byte and counts uppercase letters, lowercase letters, digits, and symbols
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
- Control flow: `CMP`, conditional jumps (`JE`, `JNE`, `JG`, `JL`), and `LOOP`
- Bitwise operations: `XOR` for encryption
- Irvine32 I/O: `WriteString`, `ReadString`, `ReadInt`, `Clrscr`, `WaitMsg`, `SetTextColor`

---

## Menu Overview

```
===== CipherGuard =====

1. Register / Login
2. Encrypt / Decrypt message
3. Run intrusion scan
4. Exit

Enter choice:
```

---

## Requirements

- Windows
- Visual Studio with the MASM (x86) build customization enabled
- [Irvine32 library](http://www.kipirvine.com/asm/) (from Kip Irvine's *Assembly Language for x86 Processors*)

## Build and Run

1. Install the Irvine32 library and set up Visual Studio for MASM by following your course or textbook setup guide.
2. Create an empty C++ project and set the platform to **x86 (Win32)**.
3. Enable **MASM** under *Build Customizations*.
4. Add `CipherGuard.asm` to the project's source files.
5. Point the project at the Irvine32 include and library folders, and add `irvine32.lib` as a dependency.
6. Build the solution and run it (**Ctrl + F5**).

Setup details vary between machines, so use the exact steps from your Irvine32 installation guide.

---

## Suggested Demo Flow

1. Register a weak password and see the **Weak** rating
2. Enter the wrong password 3 times to trigger the lockout alert
3. Encrypt a message, simulate tampering, and decrypt it to see **Tampering detected**
4. Run the intrusion scan and review the flagged events

---

## Project Structure

```
CipherGuard/
├── CipherGuard.inc   shared constants, macros, PROTO lines
├── main.asm          entry point + menu dispatch (only file with END main)
├── menu.asm          ShowMenu + menu text
├── password.asm      PasswordChecker (count + score)   <- moved from old file
├── account.asm       RegisterUser, LoginUser, lockout
├── crypto.asm        EncryptMessage, DecryptMessage, SimulateTamper
├── intrusion.asm     IntrusionScan
├── README.md
└── .gitignore
```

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
