; ============================================================
; account.asm  -  Module 2 (Registration) and Module 3 (Login + lockout)
; DAY 1 : skeleton only (data + empty procedures)
; DAY 4 : registration, login, 3-attempt lockout                   <-- this file
; ============================================================
INCLUDE CipherGuard.inc

.data
regPrompt       BYTE "Choose a password to register: ",0
regEmptyMsg     BYTE "Password cannot be empty. Nothing was registered.",0
regDoneMsg      BYTE "User registered successfully.",0
regReplacedMsg  BYTE "(The previous account was replaced and unlocked.)",0

loginPrompt     BYTE "Enter your password to log in: ",0
loginNoUserMsg  BYTE "No user is registered yet. Choose option 2 first.",0
loginLockedMsg  BYTE "ACCOUNT LOCKED. Too many failed login attempts.",0
loginEmptyMsg   BYTE "Password cannot be empty. This did not count as an attempt.",0
loginOkMsg      BYTE "Login successful. Welcome!",0
loginFailMsg    BYTE "Wrong password.",0
loginLeftLabel  BYTE "Attempts left: ",0
loginAlertMsg   BYTE "*** SECURITY ALERT: ACCOUNT LOCKED - too many failed login attempts ***",0

regPassword   BYTE MAX_PASS+1 DUP(0)  ; the stored (registered) password
newPassBuffer BYTE MAX_PASS+1 DUP(0)  ; scratch copy: what is typed at registration
loginBuffer   BYTE MAX_PASS+1 DUP(0)  ; what the user types at login
isRegistered  BYTE 0                  ; 0 = nobody registered yet, 1 = registered
isLocked      BYTE 0                  ; 0 = account open, 1 = locked
failedLogins  DWORD 0                 ; wrong attempts in a row (locks at MAX_ATTEMPTS)

.code
; ------------------------------------------------------------
; RegisterUser
;   Reads a password and stores it. The text is typed into a scratch
;   buffer first, so pressing Enter by mistake cannot erase a password
;   that is already stored. Registering again replaces the account
;   and starts it fresh (unlocked, 0 failed attempts).
; ------------------------------------------------------------
RegisterUser PROC USES ecx edx esi edi
    call Crlf
    ShowText regPrompt
    mov  edx, OFFSET newPassBuffer
    mov  ecx, SIZEOF newPassBuffer  ; 33 -> at most 32 characters kept
    call ReadString                 ; EAX = number of characters typed

    cmp  eax, 0
    jne  RegHasText
    call Crlf
    ShowLine regEmptyMsg            ; empty input: report it and change nothing
    ret

RegHasText:
    ; copy the password (length + 1 bytes, so the ending 0 comes too)
    mov  ecx, eax
    inc  ecx                        ; ECX = number of bytes to copy
    mov  esi, OFFSET newPassBuffer  ; copy FROM here
    mov  edi, OFFSET regPassword    ; copy TO here
    cld                             ; copy forwards
    rep  movsb                      ; repeat ECX times: [EDI] = [ESI], ESI+1, EDI+1

    call Crlf
    ShowLine regDoneMsg
    cmp  isRegistered, 0
    je   RegFinish                  ; first account: nothing more to say
    ShowLine regReplacedMsg         ; there was an account before
RegFinish:
    mov  isRegistered, 1            ; remember that a user exists
    mov  isLocked, 0                ; a new account starts unlocked
    mov  failedLogins, 0            ; ... with no failed attempts
    ret
RegisterUser ENDP

; ------------------------------------------------------------
; LoginUser
;   1. refuse if nobody is registered or the account is locked
;   2. read a password and compare it with the stored one
;   3. correct  -> success, failed attempts back to 0
;      wrong    -> count it; the 3rd wrong attempt locks the account
; ------------------------------------------------------------
LoginUser PROC USES ecx edx esi edi
    call Crlf
    cmp  isRegistered, 0
    jne  LoginCheckLock
    ShowLine loginNoUserMsg
    ret

LoginCheckLock:
    cmp  isLocked, 0
    je   LoginAsk
    ShowLine loginLockedMsg         ; locked: do not even ask for a password
    ret

LoginAsk:
    ShowText loginPrompt
    mov  edx, OFFSET loginBuffer
    mov  ecx, SIZEOF loginBuffer
    call ReadString                 ; EAX = number of characters typed
    cmp  eax, 0
    jne  LoginCompare
    call Crlf
    ShowLine loginEmptyMsg          ; empty input is rejected, not counted
    ret

LoginCompare:
    mov  esi, OFFSET regPassword    ; ESI walks the stored password
    mov  edi, OFFSET loginBuffer    ; EDI walks what was typed
CompareLoop:
    mov  al, [esi]
    cmp  al, [edi]
    jne  LoginWrong                 ; two different characters: wrong password
    cmp  al, 0
    je   LoginOk                    ; both ended together: identical strings
    inc  esi
    inc  edi
    jmp  CompareLoop

LoginOk:
    mov  failedLogins, 0            ; success resets the counter
    call Crlf
    ShowLine loginOkMsg
    ret

LoginWrong:
    inc  failedLogins
    call Crlf
    ShowLine loginFailMsg
    cmp  failedLogins, MAX_ATTEMPTS
    jae  LoginLock                  ; reached the limit
    ShowText loginLeftLabel
    mov  eax, MAX_ATTEMPTS
    sub  eax, failedLogins          ; attempts left = limit - failures so far
    call WriteDec
    call Crlf
    ret

LoginLock:
    mov  isLocked, 1
    ShowLine loginAlertMsg
    ret
LoginUser ENDP

; EAX = 0 when no account exists, 1 when ready, or 2 when locked.
GetAccountStatus PROC
    xor  eax, eax
    cmp  isRegistered, 0
    je   AccountStatusDone
    mov  eax, 1
    cmp  isLocked, 0
    je   AccountStatusDone
    mov  eax, 2
AccountStatusDone:
    ret
GetAccountStatus ENDP
END
