; ============================================================
; crypto.asm  -  Modules 4, 5, 6: encrypt, decrypt, tamper simulation
; DAY 1 : skeleton only (data + empty procedures)
; DAY 5 : XOR encryption + checksum
; DAY 6 : decryption + tamper detection
; ============================================================
INCLUDE CipherGuard.inc

.data
msgPrompt      BYTE "Enter a message to encrypt: ",0
encStubMsg     BYTE "[Encrypt Message] not built yet - coming on Day 5.",0
decStubMsg     BYTE "[Decrypt Message] not built yet - coming on Day 6.",0
tamperStubMsg  BYTE "[Simulate Tampering] not built yet - coming on Day 6.",0

plainMsg       BYTE MAX_MSG+1 DUP(0)  ; message exactly as typed
cipherMsg      BYTE MAX_MSG+1 DUP(0)  ; encrypted message (XOR with XOR_KEY)
decryptedMsg   BYTE MAX_MSG+1 DUP(0)  ; result of decrypting cipherMsg
msgLength      DWORD 0                ; number of characters in the message
storedChecksum DWORD 0                ; checksum saved when the message was encrypted
hasMessage     BYTE 0                 ; 0 = nothing encrypted yet, 1 = message stored

.code
EncryptMessage PROC USES edx
    ShowLine encStubMsg
    ret
EncryptMessage ENDP

DecryptMessage PROC USES edx
    ShowLine decStubMsg
    ret
DecryptMessage ENDP

SimulateTamper PROC USES edx
    ShowLine tamperStubMsg
    ret
SimulateTamper ENDP
END
