; ============================================================
; crypto.asm  -  Modules 4, 5, 6: encrypt, decrypt, tamper simulation
; DAY 1 : skeleton only (data + empty procedures)
; DAY 5 : XOR encryption + checksum
; DAY 6 : decryption + tamper detection
; DAY 6b: simpler, safer tamper demo (works on a COPY)              <-- this file
; ============================================================
INCLUDE CipherGuard.inc

.data
msgPrompt      BYTE "Enter a message to encrypt: ",0
msgEmptyMsg    BYTE "Message cannot be empty. Nothing was encrypted.",0
encDoneMsg     BYTE "Message encrypted with XOR (key 5Ah).",0
noMessageMsg   BYTE "Nothing is encrypted yet. Use option 4 first.",0
okMsg          BYTE "RESULT: checksums match - the message is intact.",0
tamperMsg      BYTE "*** RESULT: TAMPERING DETECTED - the checksums do not match! ***",0
tamperTitle    BYTE "--- TAMPERING DEMO (your stored message is not touched) ---",0
tamperNote     BYTE "Your stored message was NOT changed. Use option 5 to decrypt the original.",0

; labels (all the same width so the colons line up)
encLenLabel    BYTE "Message length             : ",0
sumThenLabel   BYTE "Checksum (original)        : ",0
encHexLabel    BYTE "Encrypted bytes (hex)      : ",0
decTextLabel   BYTE "Decrypted message          : ",0
sumNowLabel    BYTE "Checksum (decrypted)       : ",0
tamStep1       BYTE "1. Encrypted bytes (sent)  : ",0
tamStep2       BYTE "2. Attacker changes byte 1 : ",0
tamStep3       BYTE "3. Receiver decrypts to    : ",0

hexDigits      BYTE "0123456789ABCDEF"   ; lookup table used to print hex

plainMsg       BYTE MAX_MSG+1 DUP(0)  ; what the user types (erased after encryption)
cipherMsg      BYTE MAX_MSG+1 DUP(0)  ; the stored encrypted message
tamperedMsg    BYTE MAX_MSG+1 DUP(0)  ; a COPY of cipherMsg that the "attacker" changes
decryptedMsg   BYTE MAX_MSG+1 DUP(0)  ; result of decrypting something
msgLength      DWORD 0                ; number of characters in the message
storedChecksum DWORD 0                ; checksum saved when the message was encrypted
currentChecksum DWORD 0               ; checksum recomputed after decrypting
integrityOk    DWORD 0                ; 1 = checksums matched, 0 = tampering
hasMessage     BYTE 0                 ; 0 = nothing encrypted yet, 1 = message stored

.code
; ------------------------------------------------------------
; ChecksumOf  (helper)
;   IN : ESI = address of the bytes, ECX = how many bytes
;   OUT: EAX = the sum of all those bytes
; ------------------------------------------------------------
ChecksumOf PROC USES ebx ecx esi
    xor  eax, eax                   ; sum = 0
    cmp  ecx, 0
    je   SumDone
SumLoop:
    movzx ebx, BYTE PTR [esi]       ; EBX = current byte (0..255)
    add  eax, ebx                   ; sum = sum + byte
    inc  esi
    loop SumLoop
SumDone:
    ret
ChecksumOf ENDP

; ------------------------------------------------------------
; XorBytes  (helper)
;   IN : ESI = source, EDI = destination, ECX = how many bytes
;   Every byte is XORed with XOR_KEY. Running it a second time on its
;   own output gives back the original, which is how decryption works.
; ------------------------------------------------------------
XorBytes PROC USES eax ecx esi edi
    cmp  ecx, 0
    je   XorDone
XorLoop:
    mov  al, [esi]
    xor  al, XOR_KEY                ; the encryption step
    mov  [edi], al
    inc  esi
    inc  edi
    loop XorLoop
XorDone:
    ret
XorBytes ENDP

; ------------------------------------------------------------
; PrintHexByte  (helper)
;   IN : AL = a byte.  Prints it as two hex digits, e.g. 5A
; ------------------------------------------------------------
PrintHexByte PROC USES eax ebx ecx
    movzx ecx, al                   ; ECX = the byte (keep a copy)
    mov  ebx, ecx
    shr  ebx, 4                     ; high half (0..15)
    mov  al, hexDigits[ebx]         ; look the digit up in the table
    call WriteChar
    mov  ebx, ecx
    and  ebx, 0Fh                   ; low half (0..15)
    mov  al, hexDigits[ebx]
    call WriteChar
    ret
PrintHexByte ENDP

; ------------------------------------------------------------
; ShowHex  (helper) : prints bytes as hex numbers, e.g.  12 3F 36
;   IN : ESI = address of the bytes, ECX = how many bytes
;   (encrypted bytes are often unprintable, so we show them as numbers)
; ------------------------------------------------------------
ShowHex PROC USES eax ecx esi
    cmp  ecx, 0
    je   HexDone
HexLoop:
    mov  al, [esi]
    call PrintHexByte
    mov  al, ' '
    call WriteChar
    inc  esi
    loop HexLoop
HexDone:
    ret
ShowHex ENDP

; ------------------------------------------------------------
; VerifyIntegrity  (helper) : the heart of tamper detection
;   IN : ESI = address of the ENCRYPTED bytes to check
;   Decrypts them into decryptedMsg, recomputes the checksum of the
;   result and compares it with the checksum saved at encryption time.
;   Sets currentChecksum and integrityOk (1 = match, 0 = tampering).
; ------------------------------------------------------------
VerifyIntegrity PROC USES eax ebx ecx esi edi
    mov  edi, OFFSET decryptedMsg   ; (ESI already points at the encrypted bytes)
    mov  ecx, msgLength
    call XorBytes                   ; decrypt (same XOR as encrypting)
    mov  ebx, msgLength
    mov  BYTE PTR decryptedMsg[ebx], 0

    mov  esi, OFFSET decryptedMsg
    mov  ecx, msgLength
    call ChecksumOf                 ; EAX = checksum of the decrypted bytes
    mov  currentChecksum, eax

    mov  integrityOk, 0             ; assume tampering...
    cmp  eax, storedChecksum
    jne  VerifyDone
    mov  integrityOk, 1             ; ...unless the checksums are equal
VerifyDone:
    ret
VerifyIntegrity ENDP

; ------------------------------------------------------------
; ShowVerdict  (helper) : prints both checksums and the result
;   (green if intact, red if tampering was detected)
; ------------------------------------------------------------
ShowVerdict PROC USES eax edx
    ShowText sumThenLabel
    mov  eax, storedChecksum
    call WriteDec
    call Crlf
    ShowText sumNowLabel
    mov  eax, currentChecksum
    call WriteDec
    call Crlf
    cmp  integrityOk, 1
    jne  VerdictBad
    SetColor lightGreen
    ShowLine okMsg
    jmp  VerdictEnd
VerdictBad:
    SetColor lightRed
    ShowLine tamperMsg
VerdictEnd:
    SetColor lightGray              ; back to the normal color
    ret
ShowVerdict ENDP

; ------------------------------------------------------------
; EncryptMessage  (menu option 4)
;   1. read a message   2. save its checksum   3. XOR-encrypt it
;   4. erase the typed plaintext   5. show length, checksum, hex bytes
; ------------------------------------------------------------
EncryptMessage PROC USES ebx ecx edx esi edi
    call Crlf
    ShowText msgPrompt
    mov  edx, OFFSET plainMsg
    mov  ecx, SIZEOF plainMsg       ; 101 -> at most 100 characters kept
    call ReadString                 ; EAX = number of characters typed

    cmp  eax, 0
    jne  EncHasText
    call Crlf
    ShowLine msgEmptyMsg            ; empty input: report it and change nothing
    ret

EncHasText:
    mov  ebx, eax                   ; EBX = message length

    ; ---- checksum of the ORIGINAL message (before encrypting) ----
    mov  esi, OFFSET plainMsg
    mov  ecx, ebx
    call ChecksumOf                 ; EAX = sum of the bytes
    mov  storedChecksum, eax

    ; ---- encrypt: plainMsg -> cipherMsg ----
    mov  esi, OFFSET plainMsg
    mov  edi, OFFSET cipherMsg
    mov  ecx, ebx
    call XorBytes
    mov  BYTE PTR cipherMsg[ebx], 0 ; tidy ending 0 (we always use msgLength, not this 0)
    mov  msgLength, ebx
    mov  hasMessage, 1

    ; ---- erase the plaintext so it does not stay in memory ----
    mov  edi, OFFSET plainMsg
    mov  ecx, SIZEOF plainMsg
    xor  eax, eax                   ; AL = 0
    cld
    rep  stosb                      ; fill plainMsg with zeros

    ; ---- show the result ----
    call Crlf
    ShowLine encDoneMsg
    ShowText encLenLabel
    mov  eax, msgLength
    call WriteDec
    call Crlf
    ShowText sumThenLabel
    mov  eax, storedChecksum
    call WriteDec
    call Crlf
    ShowText encHexLabel
    mov  esi, OFFSET cipherMsg
    mov  ecx, msgLength
    call ShowHex
    call Crlf
    ret
EncryptMessage ENDP

; ------------------------------------------------------------
; DecryptMessage  (menu option 5)
;   Decrypts the stored message, shows it, and checks its checksum.
; ------------------------------------------------------------
DecryptMessage PROC USES edx esi
    call Crlf
    cmp  hasMessage, 0
    jne  DecHaveMessage
    ShowLine noMessageMsg           ; nothing to decrypt yet
    ret

DecHaveMessage:
    mov  esi, OFFSET cipherMsg      ; check the REAL stored message
    call VerifyIntegrity            ; fills decryptedMsg, sets integrityOk
    ShowText decTextLabel
    ShowLine decryptedMsg           ; the recovered message
    call ShowVerdict
    ret
DecryptMessage ENDP

; ------------------------------------------------------------
; SimulateTamper  (menu option 6)
;   Plays the attacker, step by step:
;     1. copy the encrypted message (the stored one is never touched)
;     2. change one byte of the COPY
;     3. decrypt the copy and compare checksums -> tampering is detected
;   Because only a copy is changed, you can run this as often as you like
;   and option 5 still decrypts your original message correctly.
; ------------------------------------------------------------
SimulateTamper PROC USES eax ecx edx esi edi
    call Crlf
    cmp  hasMessage, 0
    jne  TamHaveMessage
    ShowLine noMessageMsg           ; nothing to attack yet
    ret

TamHaveMessage:
    ; ---- copy the encrypted message (length + 1 bytes, to include the ending 0) ----
    mov  esi, OFFSET cipherMsg
    mov  edi, OFFSET tamperedMsg
    mov  ecx, msgLength
    inc  ecx
    cld
    rep  movsb

    ShowLine tamperTitle

    ; ---- step 1: what was sent ----
    ShowText tamStep1
    mov  esi, OFFSET cipherMsg
    mov  ecx, msgLength
    call ShowHex
    call Crlf

    ; ---- step 2: THE ATTACK - change the first byte of the copy by 1 ----
    inc  tamperedMsg
    ShowText tamStep2
    mov  esi, OFFSET tamperedMsg
    mov  ecx, msgLength
    call ShowHex
    call Crlf

    ; ---- step 3: the receiver decrypts the changed copy and checks the checksum ----
    mov  esi, OFFSET tamperedMsg
    call VerifyIntegrity
    ShowText tamStep3
    ShowLine decryptedMsg           ; what the receiver would now read
    call ShowVerdict
    ShowLine tamperNote
    ret
SimulateTamper ENDP
END