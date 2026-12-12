; ============================================================
; menu.asm  -  displays the application menu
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
menuOpt0    BYTE "0. Exit",0
menuPrompt  BYTE "Enter your choice: ",0

.code
ShowMenu PROC USES edx
    call Crlf
    ShowLine menuBar
    ShowLine menuTitle1
    ShowLine menuTitle2
    ShowLine menuBar
    call Crlf
    ShowLine menuOpt1
    ShowLine menuOpt2
    ShowLine menuOpt3
    ShowLine menuOpt4
    ShowLine menuOpt5
    ShowLine menuOpt6
    ShowLine menuOpt7
    ShowLine menuOpt0
    call Crlf
    ShowText menuPrompt        ; no new line: the user types right after it
    ret
ShowMenu ENDP
END
