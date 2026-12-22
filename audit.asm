; ============================================================
; audit.asm - summarizes the current in-memory security state
; ============================================================
INCLUDE CipherGuard.inc

.data
auditTitle          BYTE "===== SESSION SECURITY AUDIT =====",0
auditAccountLabel   BYTE "Account status: ",0
auditNoAccount      BYTE "No account is registered.",0
auditAccountReady   BYTE "Registered and unlocked (memory only).",0
auditAccountLocked  BYTE "Locked after failed login attempts.",0
auditMessageLabel   BYTE "Encrypted message: ",0
auditNoMessage      BYTE "No message has been encrypted this session.",0
auditMessageIntact  BYTE "Stored message checksum matches.",0
auditMessageChanged BYTE "Stored message was modified; do not trust its contents.",0
auditAdviceTitle    BYTE "--- RECOMMENDATIONS ---",0
auditAdviceAccount  BYTE "Register an account, then use the password checker and login options.",0
auditAdviceLocked   BYTE "Register again to reset this demo account; no recovery flow is implemented.",0
auditAdviceMessage  BYTE "The message checksum is a simple demo check, not a cryptographic MAC.",0
auditAdviceNoMessage BYTE "Encrypt a message to enable the stored-message integrity check.",0
auditAdviceIds      BYTE "Option 7 analyzes simulated events; it does not inspect live network traffic.",0

.code
SecurityAudit PROC USES edx
    call Crlf
    SetColor lightCyan
    ShowLine auditTitle
    SetColor lightGray

    ShowText auditAccountLabel
    call GetAccountStatus
    cmp  eax, 0
    je   AuditHandleNoAccount
    cmp  eax, 2
    je   AuditHandleAccountLocked
    ShowLine auditAccountReady
    jmp  AuditMessage

AuditHandleNoAccount:
    ShowLine auditNoAccount
    ShowLine auditAdviceAccount
    jmp  AuditMessage
AuditHandleAccountLocked:
    SetColor lightRed
    ShowLine auditAccountLocked
    SetColor lightGray
    ShowLine auditAdviceLocked

AuditMessage:
    ShowText auditMessageLabel
    call GetMessageStatus
    cmp  eax, 0
    je   AuditHandleNoMessage
    cmp  eax, 2
    je   AuditHandleMessageChanged
    SetColor lightGreen
    ShowLine auditMessageIntact
    SetColor lightGray
    ShowLine auditAdviceMessage
    jmp  AuditRecommendations

AuditHandleNoMessage:
    ShowLine auditNoMessage
    ShowLine auditAdviceNoMessage
    jmp  AuditRecommendations
AuditHandleMessageChanged:
    SetColor lightRed
    ShowLine auditMessageChanged
    SetColor lightGray
    ShowLine auditAdviceMessage

AuditRecommendations:
    call Crlf
    ShowLine auditAdviceTitle
    ShowLine auditAdviceIds
    ret
SecurityAudit ENDP
END
