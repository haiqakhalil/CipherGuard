; ============================================================
; password.asm  -  Module 1: Password Strength Checker
; DAY 1 : skeleton only (data + empty procedure)
; DAY 2 : read password, count character types
; DAY 3 : score 0-5 and print Weak / Medium / Strong
; ============================================================
INCLUDE CipherGuard.inc

.data
passPrompt   BYTE "Enter a password to check: ",0
passEmptyMsg BYTE "Password cannot be empty.",0
passStubMsg  BYTE "[Password Checker] not built yet - coming on Day 2 and 3.",0

passBuffer   BYTE MAX_PASS+1 DUP(0)   ; typed password (+1 byte for the 0 at the end)
passLength   DWORD 0                  ; number of characters typed

hasUpper     BYTE 0                   ; 1 = found an uppercase letter
hasLower     BYTE 0                   ; 1 = found a lowercase letter
hasDigit     BYTE 0                   ; 1 = found a digit
hasSpecial   BYTE 0                   ; 1 = found a symbol
passScore    DWORD 0                  ; final score, 0 to 5

labelWeak    BYTE "Weak",0
labelMedium  BYTE "Medium",0
labelStrong  BYTE "Strong",0

.code
PasswordChecker PROC USES edx
    ShowLine passStubMsg
    ret
PasswordChecker ENDP
END
