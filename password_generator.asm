; ============================================================
; password_generator.asm - creates a 16-character demo password
; ============================================================
INCLUDE CipherGuard.inc

PASSWORD_LENGTH = 16

.data
generatorTitle BYTE "===== PASSWORD GENERATOR =====",0
generatorNote  BYTE "Generated password (16 characters, mixed character types):",0
generatorWarn  BYTE "Demo only: Irvine32's PRNG is not a cryptographic random source.",0
passwordChars  BYTE "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_=+",0
requiredChars  BYTE "Aa1!",0
generatedPass  BYTE PASSWORD_LENGTH+1 DUP(0)

.code
PasswordGenerator PROC USES ebx edx esi
    call Crlf
    SetColor lightCyan
    ShowLine generatorTitle
    SetColor lightGray

    ; Seed the first four positions so every output includes all four types.
    mov  ebx, 0
GenRequired:
    mov  al, requiredChars[ebx]
    mov  generatedPass[ebx], al
    inc  ebx
    cmp  ebx, 4
    jb   GenRequired

    ; Fill the remaining positions from the combined character set.
    mov  ebx, 4
GenRandom:
    mov  eax, LENGTHOF passwordChars - 1
    call RandomRange
    mov  al, passwordChars[eax]
    mov  generatedPass[ebx], al
    inc  ebx
    cmp  ebx, PASSWORD_LENGTH
    jb   GenRandom

    ; Shuffle the required characters into random positions.
    mov  ebx, PASSWORD_LENGTH - 1
GenShuffle:
    mov  eax, ebx
    inc  eax
    call RandomRange
    mov  esi, eax
    mov  al, generatedPass[ebx]
    mov  dl, generatedPass[esi]
    mov  generatedPass[ebx], dl
    mov  generatedPass[esi], al
    dec  ebx
    cmp  ebx, 0
    ja   GenShuffle

    mov  BYTE PTR generatedPass[PASSWORD_LENGTH], 0
    ShowLine generatorNote
    ShowLine generatedPass
    SetColor yellow
    ShowLine generatorWarn
    SetColor lightGray
    ret
PasswordGenerator ENDP
END
