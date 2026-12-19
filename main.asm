; ============================================================
; main.asm  -  program entry point and menu dispatch
; Shows the menu, reads a choice, calls the matching procedure,
; waits for a key, and repeats until the user chooses 0.
; DAY 1 : menu loop + dispatch
; DAY 9 : Clrscr, WaitMsg and colors                               <-- this file
; ============================================================
INCLUDE CipherGuard.inc

.data
msgInvalid   BYTE "Invalid choice. Please type one number from 0 to 7.",0
msgGoodbye   BYTE "Goodbye. Stay secure!",0
choiceBuffer BYTE 8 DUP(0)     ; the text the user types at the menu

.code
main PROC
    SetColor lightGray              ; start from a known color

MenuLoop:
    call Clrscr                     ; a clean screen for every menu
    call ShowMenu                   ; draw menu + "Enter your choice:" prompt

    ; --- read the choice as TEXT, then check it ourselves ---
    ; (Irvine's ReadInt returns 0 for an empty line, so just pressing
    ;  Enter would quit the program. Reading text avoids that.)
    mov  edx, OFFSET choiceBuffer   ; where to store what was typed
    mov  ecx, SIZEOF choiceBuffer   ; size of that buffer
    call ReadString                 ; EAX = how many characters were typed
    cmp  eax, 1
    jne  BadChoice                  ; empty line, or more than one character

    movzx eax, choiceBuffer         ; EAX = ASCII code of the typed character
    sub  eax, '0'                   ; '0'..'7' become 0..7
    cmp  eax, 7
    ja   BadChoice                  ; letters, symbols, 8, 9 (unsigned compare)

    cmp  eax, 1
    je   DoPassword
    cmp  eax, 2
    je   DoRegister
    cmp  eax, 3
    je   DoLogin
    cmp  eax, 4
    je   DoEncrypt
    cmp  eax, 5
    je   DoDecrypt
    cmp  eax, 6
    je   DoTamper
    cmp  eax, 7
    je   DoIntrusion
    cmp  eax, 0
    je   DoExit

BadChoice:                          ; anything invalid lands here
    SetColor lightRed
    call Crlf
    ShowLine msgInvalid
    SetColor lightGray
    jmp  AfterAction

DoPassword:
    call PasswordChecker
    jmp  AfterAction
DoRegister:
    call RegisterUser
    jmp  AfterAction
DoLogin:
    call LoginUser
    jmp  AfterAction
DoEncrypt:
    call EncryptMessage
    jmp  AfterAction
DoDecrypt:
    call DecryptMessage
    jmp  AfterAction
DoTamper:
    call SimulateTamper
    jmp  AfterAction
DoIntrusion:
    call IntrusionScan
    jmp  AfterAction

AfterAction:                        ; every action ends here
    call Crlf
    call WaitMsg                    ; "Press any key..." so the output can be read
    jmp  MenuLoop                   ; then the screen is cleared and the menu returns

DoExit:
    SetColor lightGreen
    call Crlf
    ShowLine msgGoodbye
    SetColor lightGray
    exit                            ; Irvine32 macro: ends the program
main ENDP
END main
