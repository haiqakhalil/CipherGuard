; ============================================================
; crypto.asm  -  Modules 4, 5, 6: encrypt, decrypt, tamper simulation
; DAY 1 : skeleton only (data + empty procedures)
; DAY 5 : XOR encryption + checksum
; DAY 6 : decryption + tamper detection
; DAY 6b: safer tamper demo (works on a COPY)
; DAY 6c: YOU choose which letter the attacker changes               <-- this file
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
tamperIntro1   BYTE "A checksum is the sum of all the letter codes.",0
tamperIntro2   BYTE "If anyone changes a letter, the sum changes.",0
tamperIntro3   BYTE "Now YOU are the attacker: pick one letter and replace it.",0
posPrompt1     BYTE "Which letter number do you want to change (1 to ",0
posPrompt2     BYTE ")? ",0
letterPrompt   BYTE "Type the new letter: ",0
badPosMsg      BYTE "That is not a valid letter number. Choose option 6 to try again.",0
badLetterMsg   BYTE "Please type exactly one normal character. Choose option 6 to try again.",0
sameLetterMsg  BYTE "That is the same letter, so nothing would change. Choose option 6 to try again.",0
chgLabel       BYTE "Letter ",0
chgFrom        BYTE " changes from '",0
chgTo          BYTE "' to '",0
chgEnd         BYTE "'",0

; labels (all the same width so the colons line up)
encLenLabel    BYTE "Message length             : ",0
sumThenLabel   BYTE "Checksum (original)        : ",0
encHexLabel    BYTE "Encrypted bytes (hex)      : ",0
decTextLabel   BYTE "Decrypted message          : ",0
sumNowLabel    BYTE "Checksum (decrypted)       : ",0
tamStep1       BYTE "1. Sent (encrypted bytes)  : ",0
tamStep2       BYTE "2. After the attack        : ",0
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

numBuffer      BYTE 6 DUP(0)          ; what the user types for the letter number
letterBuf      BYTE 4 DUP(0)          ; what the user types for the new letter
newLetter      BYTE 0                 ; the letter the attacker puts in
origLetter     BYTE 0                 ; the letter that was there before
tamperIndex    DWORD 0                ; which byte is attacked (counted from 0)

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
; ReadNumber  (helper) : reads one line and accepts only digits
;   OUT: EAX = the number typed, or 0 if the line was empty or not a number
; ------------------------------------------------------------
ReadNumber PROC USES ebx ecx edx esi
    mov  edx, OFFSET numBuffer
    mov  ecx, SIZEOF numBuffer      ; 6 -> at most 5 characters kept
    call ReadString                 ; EAX = how many characters were typed
    mov  ecx, eax                   ; ECX = characters to check
    xor  eax, eax                   ; EAX = the number built so far
    cmp  ecx, 0
    je   RnDone                     ; empty line -> 0
    mov  esi, OFFSET numBuffer
RnLoop:
    movzx ebx, BYTE PTR [esi]
    sub  ebx, '0'                   ; '0'..'9' become 0..9
    cmp  ebx, 9
    ja   RnBad                      ; anything else is not a digit
    imul eax, eax, 10               ; number = number * 10 + digit
    add  eax, ebx
    inc  esi
    dec  ecx
    jnz  RnLoop
    jmp  RnDone
RnBad:
    xor  eax, eax                   ; not a number -> 0
RnDone:
    ret
ReadNumber ENDP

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
;   YOU play the attacker, step by step:
;     1. choose which letter of the message to change, and the new letter
;     2. the encrypted message is COPIED and that one byte of the copy is overwritten
;     3. the copy is decrypted and the checksums are compared -> tampering is detected
;   Only a copy is changed, so you can run this as often as you like and
;   option 5 still decrypts your original message correctly.
; ------------------------------------------------------------
SimulateTamper PROC USES eax ebx ecx edx esi edi
    call Crlf
    cmp  hasMessage, 0
    jne  TamHaveMessage
    ShowLine noMessageMsg           ; nothing to attack yet
    ret

TamHaveMessage:
    ShowLine tamperTitle
    ShowLine tamperIntro1
    ShowLine tamperIntro2
    ShowLine tamperIntro3
    call Crlf

    ; ---- ask which letter to change (1 .. message length) ----
    ShowText posPrompt1
    mov  eax, msgLength
    call WriteDec
    ShowText posPrompt2
    call ReadNumber                 ; EAX = the number typed (0 if not a number)
    mov  ebx, eax                   ; EBX = letter number
    cmp  ebx, 1
    jb   TamBadPosition
    cmp  ebx, msgLength
    ja   TamBadPosition

    ; ---- ask for the new letter (exactly one normal character) ----
    ShowText letterPrompt
    mov  edx, OFFSET letterBuf
    mov  ecx, SIZEOF letterBuf
    call ReadString                 ; EAX = how many characters were typed
    cmp  eax, 1
    jne  TamBadLetter
    mov  al, letterBuf
    cmp  al, 20h                    ; normal characters are 20h (space) .. 7Eh (~)
    jb   TamBadLetter
    cmp  al, 7Eh
    ja   TamBadLetter
    mov  newLetter, al

    ; ---- which letter is there now? (decrypt just that one byte) ----
    dec  ebx                        ; EBX = position counted from 0
    mov  tamperIndex, ebx
    mov  al, cipherMsg[ebx]
    xor  al, XOR_KEY                ; AL = the original letter
    mov  origLetter, al
    cmp  al, newLetter
    je   TamSameLetter              ; same letter: nothing would change

    ; ---- copy the encrypted message (length + 1 bytes, to include the ending 0) ----
    mov  esi, OFFSET cipherMsg
    mov  edi, OFFSET tamperedMsg
    mov  ecx, msgLength
    inc  ecx
    cld
    rep  movsb

    ; ---- THE ATTACK: overwrite that one byte of the COPY ----
    mov  ebx, tamperIndex
    mov  al, newLetter
    xor  al, XOR_KEY                ; the new letter, in encrypted form
    mov  tamperedMsg[ebx], al

    ; ---- say what changed, in plain words ----
    call Crlf
    ShowText chgLabel
    mov  eax, tamperIndex
    inc  eax                        ; show the letter number counted from 1
    call WriteDec
    ShowText chgFrom
    mov  al, origLetter
    call WriteChar
    ShowText chgTo
    mov  al, newLetter
    call WriteChar
    ShowLine chgEnd
    call Crlf

    ; ---- step 1: what was sent ----
    ShowText tamStep1
    mov  esi, OFFSET cipherMsg
    mov  ecx, msgLength
    call ShowHex
    call Crlf

    ; ---- step 2: what the attacker made of it ----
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

TamBadPosition:
    call Crlf
    ShowLine badPosMsg
    ret
TamBadLetter:
    call Crlf
    ShowLine badLetterMsg
    ret
TamSameLetter:
    call Crlf
    ShowLine sameLetterMsg
    ret
SimulateTamper ENDP

; Checks the stored ciphertext without changing it.
; EAX = 0 when absent, 1 when intact, or 2 when modified.
GetMessageStatus PROC USES esi
    cmp  hasMessage, 0
    jne  MessageStatusCheck
    xor  eax, eax
    ret
MessageStatusCheck:
    mov  esi, OFFSET cipherMsg
    call VerifyIntegrity
    mov  eax, 2
    cmp  integrityOk, 0
    je   MessageStatusDone
    mov  eax, 1
MessageStatusDone:
    ret
GetMessageStatus ENDP
END