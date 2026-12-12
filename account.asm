; ============================================================
; account.asm  -  Module 2 (Registration) and Module 3 (Login + lockout)
; DAY 1 : skeleton only (data + empty procedures)
; DAY 4 : registration, login, 3-attempt lockout
; ============================================================
INCLUDE CipherGuard.inc

.data
regPrompt     BYTE "Choose a password to register: ",0
loginPrompt   BYTE "Enter your password to log in: ",0
regStubMsg    BYTE "[Register User] not built yet - coming on Day 4.",0
loginStubMsg  BYTE "[Login User] not built yet - coming on Day 4.",0

regPassword   BYTE MAX_PASS+1 DUP(0)  ; the stored (registered) password
loginBuffer   BYTE MAX_PASS+1 DUP(0)  ; what the user types at login
isRegistered  BYTE 0                  ; 0 = nobody registered yet, 1 = registered
isLocked      BYTE 0                  ; 0 = account open, 1 = locked
failedLogins  DWORD 0                 ; wrong attempts in a row (max MAX_ATTEMPTS)

.code
RegisterUser PROC USES edx
    ShowLine regStubMsg
    ret
RegisterUser ENDP

LoginUser PROC USES edx
    ShowLine loginStubMsg
    ret
LoginUser ENDP
END
