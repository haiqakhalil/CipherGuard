; ============================================================
; crypto.asm  -  Modules 4, 5, 6: encrypt, decrypt, tamper simulation
; DAY 1 : skeleton only (data + empty procedures)
; DAY 5 : XOR encryption + checksum
; DAY 6 : decryption + tamper detection                            <-- this file
; ============================================================
INCLUDE CipherGuard.inc

.data
msgPrompt      BYTE "Enter a message to encrypt: ",0
msgEmptyMsg    BYTE "Message cannot be empty. Nothing was encrypted.",0
encDoneMsg     BYTE "Message encrypted with XOR (key 5Ah).",0
encLenLabel    BYTE "Message length        : ",0
encSumLabel    BYTE "Checksum (original)   : ",0
encHexLabel    BYTE "Encrypted bytes (hex) : ",0

noMessageMsg   BYTE "Nothing is encrypted yet. Use option 4 first.",0
decTextLabel   BYTE "Decrypted message    : ",0
sumThenLabel   BYTE "Checksum (original)   : ",0
sumNowLabel    BYTE "Checksum (decrypted)  : ",0
okMsg          BYTE "RESULT: checksums match - the message is intact.",0
tamperMsg      BYTE "*** RESULT: TAMPERING DETECTED - the checksums do not match! ***",0
tamperAttack   BYTE "An attacker changes the first encrypted byte: ",0
tamperArrow    BYTE " -> ",0
tamperCheck    BYTE "Running the integrity check (decrypt, then recompute the checksum)...",0
tamperNote     BYTE "The stored encrypted message is now corrupted. Use option 4 to start over.",0

hexDigits      BYTE "0123456789ABCDEF"   ; lookup table used to print hex

plainMsg       BYTE MAX_MSG+1 DUP(0)  ; what the user types (erased after encryption)
cipherMsg      BYTE MAX_MSG+1 DUP(0)  ; encrypted message (XOR with XOR_KEY)
decryptedMsg   BYTE MAX_MSG+1 DUP(0)  ; result of decrypting cipherMsg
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
; ShowCipherHex  (helper) : prints every encrypted byte as hex
;   (encrypted bytes are often unprintable, so we show them as numbers)
; ------------------------------------------------------------
ShowCipherHex PROC USES eax ecx esi
    mov  esi, OFFSET cipherMsg
    mov  ecx, msgLength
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
ShowCipherHex ENDP

; ------------------------------------------------------------
; VerifyIntegrity  (helper) : the heart of tamper detection
;   Decrypts cipherMsg into decryptedMsg, recomputes the checksum of the
;   result and compares it with the checksum saved at encryption time.
;   Sets currentChecksum and integrityOk (1 = match, 0 = tampering).
; ------------------------------------------------------------
VerifyIntegrity PROC USES eax ebx ecx esi edi
    mov  esi, OFFSET cipherMsg
    mov  edi, OFFSET decryptedMsg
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
    ShowText encSumLabel
    mov  eax, storedChecksum
    call WriteDec
    call Crlf
    ShowText encHexLabel
    call ShowCipherHex
    call Crlf
    ret
EncryptMessage ENDP

; ------------------------------------------------------------
; DecryptMessage  (menu option 5)
;   Decrypts the stored message, shows it, and checks its checksum.
; ------------------------------------------------------------
DecryptMessage PROC USES edx
    call Crlf
    cmp  hasMessage, 0
    jne  DecHaveMessage
    ShowLine noMessageMsg           ; nothing to decrypt yet
    ret

DecHaveMessage:
    call VerifyIntegrity            ; fills decryptedMsg, sets integrityOk
    ShowText decTextLabel
    ShowLine decryptedMsg           ; the recovered message
    call ShowVerdict
    ret
DecryptMessage ENDP

; ------------------------------------------------------------
; SimulateTamper  (menu option 6)
;   Plays the attacker: changes one byte of the stored encrypted
;   message, then runs the integrity check to show it is detected.
; ------------------------------------------------------------
SimulateTamper PROC USES eax edx
    call Crlf
    cmp  hasMessage, 0
    jne  TamHaveMessage
    ShowLine noMessageMsg           ; nothing to attack yet
    ret

TamHaveMessage:
    ShowText tamperAttack
    mov  al, cipherMsg              ; first encrypted byte, before
    call PrintHexByte
    ShowText tamperArrow
    inc  cipherMsg                  ; THE ATTACK: change that one byte by 1
    mov  al, cipherMsg              ; first encrypted byte, after
    call PrintHexByte
    call Crlf

    ShowLine tamperCheck
    call VerifyIntegrity
    ShowText decTextLabel
    ShowLine decryptedMsg           ; what the receiver would now read
    call ShowVerdict
    ShowLine tamperNote
    ret
SimulateTamper ENDP
END
