; ============================================================
; password.asm  -  Module 1: Password Strength Checker
; DAY 1 : skeleton (data + empty procedure)
; DAY 2 : read the password, detect which character types it has
; DAY 3 : score 0-5 and print Weak / Medium / Strong               <-- this file
; ============================================================
INCLUDE CipherGuard.inc

MIN_GOOD_LENGTH = 8                   ; a password this long (or longer) earns 1 point

.data
passPrompt     BYTE "Enter a password to check: ",0
passEmptyMsg   BYTE "Password cannot be empty.",0

passLenLabel   BYTE "Length              : ",0
passUpperLabel BYTE "Uppercase (A-Z)     : ",0
passLowerLabel BYTE "Lowercase (a-z)     : ",0
passDigitLabel BYTE "Digits (0-9)        : ",0
passSpecLabel  BYTE "Special characters  : ",0
passScoreLabel BYTE "Score               : ",0
passOutOf      BYTE "/5",0
passStrongLabel BYTE "Strength            : ",0
textYes        BYTE "Yes",0
textNo         BYTE "No",0

passBuffer   BYTE MAX_PASS+1 DUP(0)   ; typed password (+1 byte for the 0 at the end)
passLength   DWORD 0                  ; number of characters typed

hasUpper     BYTE 0                   ; 1 = found an uppercase letter
hasLower     BYTE 0                   ; 1 = found a lowercase letter
hasDigit     BYTE 0                   ; 1 = found a digit
hasSpecial   BYTE 0                   ; 1 = found a symbol
passScore    DWORD 0                  ; final score, 0 to 5

labelWeak    BYTE "Weak",0            ; shown for a score of 0, 1 or 2
labelMedium  BYTE "Medium",0          ; shown for a score of 3 or 4
labelStrong  BYTE "Strong",0          ; shown for a score of 5

; ------------------------------------------------------------
; ShowFlag label, flag : prints the label, then "Yes" if the flag byte
; is 1 or "No" if it is 0, and moves to a new line.
; (Private to this file. LOCAL gives each use its own jump labels.)
; ------------------------------------------------------------
ShowFlag MACRO flagLabel, flagVar
    LOCAL flagIsNo, flagDone
    ShowText flagLabel
    cmp  flagVar, 0
    je   flagIsNo
    ShowLine textYes
    jmp  flagDone
flagIsNo:
    ShowLine textNo
flagDone:
ENDM

.code
; ------------------------------------------------------------
; PasswordChecker
;   Asks for a password, records which character types it contains
;   (upper, lower, digit, special), turns that into a score from 0 to 5
;   and classifies it as Weak, Medium or Strong.
;     score = 1 point for length >= 8  +  1 point for each character type found
;     0-2 = Weak     3-4 = Medium     5 = Strong
; ------------------------------------------------------------
PasswordChecker PROC USES ecx edx esi
    ; ---- 1. read the password ----
    call Crlf
    ShowText passPrompt
    mov  edx, OFFSET passBuffer     ; where to store the text
    mov  ecx, SIZEOF passBuffer     ; buffer size (33) -> at most 32 characters kept
    call ReadString                 ; EAX = number of characters typed
    mov  passLength, eax

    cmp  eax, 0
    jne  HasText
    call Crlf
    ShowLine passEmptyMsg           ; empty input: report it and stop
    ret

HasText:
    ; ---- 2. clear the flags (they still hold the answer from the last run) ----
    mov  hasUpper, 0
    mov  hasLower, 0
    mov  hasDigit, 0
    mov  hasSpecial, 0

    ; ---- 3. check every character ----
    mov  esi, OFFSET passBuffer     ; ESI points at the current character
    mov  ecx, passLength            ; ECX = how many characters are left to check
NextChar:
    mov  al, [esi]                  ; AL = current character

    cmp  al, 'A'                    ; uppercase = 'A'..'Z'
    jb   NotUpper
    cmp  al, 'Z'
    ja   NotUpper
    mov  hasUpper, 1
    jmp  Advance
NotUpper:
    cmp  al, 'a'                    ; lowercase = 'a'..'z'
    jb   NotLower
    cmp  al, 'z'
    ja   NotLower
    mov  hasLower, 1
    jmp  Advance
NotLower:
    cmp  al, '0'                    ; digit = '0'..'9'
    jb   NotDigit
    cmp  al, '9'
    ja   NotDigit
    mov  hasDigit, 1
    jmp  Advance
NotDigit:
    cmp  al, 21h                    ; special = any other visible character (21h..7Eh)
    jb   Advance                    ; below 21h = space or control code: ignored
    cmp  al, 7Eh
    ja   Advance                    ; above 7Eh = not a plain keyboard symbol: ignored
    mov  hasSpecial, 1
Advance:
    inc  esi                        ; move to the next character
    loop NextChar                   ; ECX = ECX - 1, repeat while ECX is not 0

    ; ---- 4. calculate the score (0 to 5) ----
    mov  eax, 0                     ; start at 0 (EAX = the score so far)
    cmp  passLength, MIN_GOOD_LENGTH
    jb   LengthDone                 ; shorter than 8: no point for length
    inc  eax                        ; +1 for a length of 8 or more
LengthDone:
    add  al, hasUpper               ; each flag is 0 or 1, so just add them
    add  al, hasLower
    add  al, hasDigit
    add  al, hasSpecial
    mov  passScore, eax

    ; ---- 5. show the details, the score and the strength ----
    call Crlf
    ShowText passLenLabel
    mov  eax, passLength
    call WriteDec                   ; prints EAX as a number
    call Crlf
    ShowFlag passUpperLabel, hasUpper
    ShowFlag passLowerLabel, hasLower
    ShowFlag passDigitLabel, hasDigit
    ShowFlag passSpecLabel,  hasSpecial

    ShowText passScoreLabel
    mov  eax, passScore
    call WriteDec
    ShowLine passOutOf

    ShowText passStrongLabel
    mov  eax, passScore
    mov  edx, OFFSET labelWeak      ; assume Weak (score 0, 1, 2)
    cmp  eax, 3
    jb   ShowStrength
    mov  edx, OFFSET labelMedium    ; score 3 or 4
    cmp  eax, 5
    jb   ShowStrength
    mov  edx, OFFSET labelStrong    ; score 5
ShowStrength:
    call WriteString                ; EDX points at the chosen word
    call Crlf
    ret
PasswordChecker ENDP
END
