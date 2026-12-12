# CipherGuard — Assembly-Based Security Toolkit

A console application written in x86 Assembly (MASM syntax) that demonstrates
basic cybersecurity ideas: password strength, account lockout, XOR encryption,
tamper detection and a simple intrusion-detection scan.

**Tools:** MASM-compatible JWasm assembler, JWlink linker, Irvine32 library,
Visual Studio Code with the *MASM Runner* extension, Windows PowerShell.

## Project structure

| File | Responsibility |
|---|---|
| `CipherGuard.inc` | Shared constants, macros and procedure prototypes |
| `main.asm` | Entry point (`END main`) and menu dispatch |
| `menu.asm` | Displays the menu |
| `password.asm` | Password strength checker |
| `account.asm` | Registration, login and account lockout |
| `crypto.asm` | Encryption, decryption and tamper simulation |
| `intrusion.asm` | Intrusion detection simulation |
| `.vscode/settings.json` | Tells MASM Runner to build **all six** modules |

Rules: every module owns its own data; shared declarations live in
`CipherGuard.inc`; only `main.asm` ends with `END main`, the others end with `END`.

## Build and run (one click)

1. In VS Code use **File > Open Folder** and open the `CipherGuard` folder itself.
2. Open `main.asm` (the Run button builds the project from whichever file is open,
   so always press it while `main.asm` is the open tab).
3. Click the **▶ Run** button at the top right of the editor
   (or press `Ctrl+Alt+N`).

MASM Runner then assembles the six modules, links the six `.obj` files with
Irvine32, Kernel32 and User32, creates `bin\main.exe` and runs it.

### Adding a new module later
Add its name in **both** settings inside `.vscode/settings.json`
(`addCustomCompilerArgumentsAtEnd` and `addCustomLinkArgumentsAtEnd`).

## Menu

```
1. Password Strength Checker      5. Decrypt Message
2. Register User                  6. Simulate Tampering
3. Login User                     7. Intrusion Detection Scan
4. Encrypt Message                0. Exit
```

## Development progress

- [x] Day 1 — project skeleton, menu, empty procedures, one-click build
- [ ] Day 2 — password checker, part 1 (count character types)
- [ ] Day 3 — password checker, part 2 (score and Weak/Medium/Strong)
- [ ] Day 4 — registration, login and lockout
- [ ] Day 5 — XOR encryption and checksum
- [ ] Day 6 — decryption and tamper check
- [ ] Day 7 — intrusion scan, part 1
- [ ] Day 8 — intrusion scan, part 2
- [ ] Day 9 — integration and polish
- [ ] Day 10 — testing and presentation
