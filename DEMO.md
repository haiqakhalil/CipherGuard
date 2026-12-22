# CipherGuard - Demo Script and Viva Notes

## Before the demo (1 minute)
1. Close other lab projects. In VS Code use **File > Open Folder** and open `CipherGuard`.
2. Click the **`main.asm`** tab, then press **Run** (the play button). Wait for `creating a PE executable`.
3. The colored menu appears. Keep the terminal large enough to see the whole menu.

## Demo script (about 4 minutes)

| # | You type | What appears | What to say |
|---|---|---|---|
| 1 | `1`, then `abc` | Score **1/5**, Strength **Weak** (red) | "The program scans the password byte by byte with range checks and scores length plus character types." |
| 2 | Enter, `1`, then `Abcdef1!` | Score **5/5**, **Strong** (green) | "8+ characters and all four types give the full score." |
| 3 | `2`, then `Secret1!` | User registered successfully | "The password is stored in memory only." |
| 4 | `3`, then `wrong1` | Wrong password. Attempts left: **2** | "Each failure increments a counter." |
| 5 | `3`, `wrong2`, then `3`, `wrong3` | Attempts left 1, then **SECURITY ALERT: ACCOUNT LOCKED** | "The third failure sets the lock flag." |
| 6 | `3` again | ACCOUNT LOCKED, and it does **not** ask for a password | "A locked account refuses before any guess." |
| 7 | `4`, then `Hello` | Length 5, Checksum **500**, bytes `12 3F 36 36 35` | "Checksum is saved first, then every byte is XORed with key 5Ah." |
| 8 | `6` | 3 steps: sent `12 3F 36 36 35`, attacker changes it to `13 3F 36 36 35`, receiver reads `Iello`; checksums 500 vs 501; **TAMPERING DETECTED** (red) | "An attacker changes one byte of a copy of the encrypted message. Decrypting and recomputing the checksum exposes it. My stored message is never touched." |
| 9 | `5` | Decrypted message `Hello`, checksums match (green) | "The original is still intact, so untouched data passes the integrity check." |
| 10 | `7` | Table of 5 events with an alert line under each suspicious one, summary: 1 brute-force, 1 abnormal packet, 2 blacklisted ports, **4 of 5 suspicious** | "Three rules: failed attempts > 3, packet > 1500, port 23 or 445. Each rule has its own yes/no flag." |
| 11 | `8` | A 16-character password with uppercase, lowercase, digit and symbol | "The generator shuffles required character types into the output. Irvine32's PRNG is for demonstration only." |
| 12 | `9` | Current account and message status, plus recommendations | "The audit queries the account and encryption modules; it does not inspect live network traffic." |
| 13 | `10`, `1`, then a file path; run `10`, `2`, then the same path | Checksum baseline saved, then integrity verified | "The file is read in chunks. FNV-1a is a non-cryptographic checksum, and this baseline lasts only for this run." |
| 14 | `0` | Goodbye. Stay secure! | |

Press any key after each step (the program pauses so the output can be read).

## Edge-case test sheet (tick each on your PC)

| Test | Expected | OK |
|---|---|---|
| Menu: just Enter, `x`, `12`, `9` | "Invalid choice", menu returns, no exit | [ ] |
| Option 1 with empty input | "Password cannot be empty." | [ ] |
| Option 3 before registering | "No user is registered yet" | [ ] |
| Option 2 with empty input | "Nothing was registered" | [ ] |
| Exactly 3 wrong logins | Alert appears on the 3rd, not the 2nd | [ ] |
| Right password after 2 wrong | Login successful, counter resets | [ ] |
| Option 5 or 6 before option 4 | "Nothing is encrypted yet" | [ ] |
| Option 4 with empty input | "Nothing was encrypted", old message kept | [ ] |
| Message of exactly 100 and of 101 characters | Both work; 101 is cut to 100 | [ ] |
| Message `ZZZ` | Encrypts to `00 00 00` and decrypts back | [ ] |
| Option 6 three times in a row | Same result every time (`12 -> 13`, detected) | [ ] |
| Option 5 after option 6 | Original message still intact | [ ] |
| Option 7 twice | Always "4 of 5" (no accumulation) | [ ] |
| Option 8 twice | Both outputs have 16 characters and include all four character types | [ ] |
| Option 9 before registration/encryption | Reports both states as not configured | [ ] |
| Option 10 verify before recording | "No baseline yet" | [ ] |
| Option 10 record, modify file, verify | Reports that the file differs | [ ] |

## Viva: what each procedure does

| Procedure | File | In one sentence |
|---|---|---|
| `main` | main.asm | Loops: clear screen, show menu, read one character, validate, dispatch with `CMP`/`JE`, pause. |
| `ShowMenu` | menu.asm | Prints the colored menu using the `ShowLine` macro. |
| `PasswordChecker` | password.asm | Reads a password, loops over each byte setting flags for upper/lower/digit/special, scores 0-5, prints Weak/Medium/Strong. |
| `RegisterUser` | account.asm | Reads into a scratch buffer, then copies with `REP MOVSB` so an empty entry cannot erase the stored password. |
| `LoginUser` | account.asm | Compares byte by byte; counts failures; locks at `MAX_ATTEMPTS`; resets the counter on success. |
| `EncryptMessage` | crypto.asm | Saves the checksum, XORs every byte with `XOR_KEY`, erases the typed plaintext. |
| `ChecksumOf` | crypto.asm | Adds up all the bytes of a buffer into `EAX`. |
| `XorBytes` | crypto.asm | XORs `ECX` bytes with the key; the same routine encrypts and decrypts. |
| `VerifyIntegrity` | crypto.asm | Decrypts the bytes `ESI` points at, recomputes the checksum, compares with the saved one. |
| `DecryptMessage` | crypto.asm | Shows the recovered text and the verdict. |
| `SimulateTamper` | crypto.asm | Copies the encrypted message, changes one byte of the copy, then runs the integrity check (the stored message is never touched). |
| `IntrusionScan` | intrusion.asm | Walks the event table 3 numbers at a time, sets one yes/no flag per rule, prints status plus an alert line per broken rule, then a summary. |
| `PasswordGenerator` | password_generator.asm | Generates and shuffles a 16-character password containing all four character types. |
| `SecurityAudit` | audit.asm | Queries the account and encrypted-message modules and prints their current session status and recommendations. |
| `FileIntegrityCheck` | file_integrity.asm | Records or compares an FNV-1a checksum for a selected file, reading it in chunks. |

## Viva: concept questions

- **Why does XOR decrypt itself?** `(x XOR k) XOR k = x`, so applying the same key twice restores the data.
- **Why `ReadString` and not `ReadInt` for the menu?** `ReadInt` returns 0 for an empty line, so pressing Enter would quit. Reading text lets us reject it.
- **What does `USES` do?** It pushes the listed registers on entry and pops them before `RET`, so the caller's registers are unchanged.
- **Macro vs procedure?** A macro (`ShowLine`) is pasted into the code at assembly time; a procedure is one copy reached with `CALL`/`RET`.
- **Why three flags in the scan?** One event can break several rules, so each rule gets its own yes/no flag (0 or 1), like the character-type flags in the password checker.
- **How are modules joined?** Each `.asm` is assembled to its own `.obj`; the linker resolves the `CALL`s using the names declared with `PROTO` in `CipherGuard.inc`.

## Viva: honest limitations

- A sum checksum cannot detect changes that cancel out (for example, swapping two bytes keeps the same sum). A real system would use a hash or HMAC.
- A single-byte XOR key is not secure (known-plaintext and frequency attacks break it).
- Passwords and messages live in plain memory while the program runs, and the password is visible as you type.
- Registering again resets the account and unlocks it; a real system would require an administrator.
- The intrusion data is a fixed table, not live traffic. 
- The password generator is not cryptographically secure.
- FNV-1a is not a cryptographic hash, and file baselines are not saved after exit.