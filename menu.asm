; ============================================================
; menu.asm  -  displays the application menu
; DAY 1 : menu text
; DAY 9 : colors                                                   <-- this file
; ============================================================
INCLUDE CipherGuard.inc

.data
menuBar     BYTE "====================================",0
menuTitle1  BYTE "          CIPHERGUARD",0
menuTitle2  BYTE "     ASSEMBLY SECURITY TOOLKIT",0
menuOpt1    BYTE "1. Password Strength Checker",0
menuOpt2    BYTE "2. Register User",0
menuOpt3    BYTE "3. Login User",0
menuOpt4    BYTE "4. Encrypt Message",0
menuOpt5    BYTE "5. Decrypt Message",0
menuOpt6    BYTE "6. Simulate Tampering",0
menuOpt7    BYTE "7. Intrusion Detection Scan",0
menuOpt8    BYTE "8. Generate Password",0
menuOpt9    BYTE "9. Security Audit",0
menuOpt10   BYTE "10. File Integrity Check",0
menuOpt0    BYTE "0. Exit",0
menuPrompt  BYTE "Enter your choice: ",0

.code
ShowMenu PROC USES eax edx
    call Crlf
    SetColor lightCyan              ; banner in cyan
    ShowLine menuBar
    SetColor white                  ; title in bright white
    ShowLine menuTitle1
    ShowLine menuTitle2
    SetColor lightCyan
    ShowLine menuBar
    SetColor lightGray              ; options in the normal color
    call Crlf
    ShowLine menuOpt1
    ShowLine menuOpt2
    ShowLine menuOpt3
    ShowLine menuOpt4
    ShowLine menuOpt5
    ShowLine menuOpt6
    ShowLine menuOpt7
    ShowLine menuOpt8
    ShowLine menuOpt9
    ShowLine menuOpt10
    ShowLine menuOpt0
    call Crlf
    SetColor yellow                 ; prompt in yellow
    ShowText menuPrompt             ; no new line: the user types right after it
    SetColor lightGray              ; what the user types is normal color
    ret
ShowMenu ENDP
END
