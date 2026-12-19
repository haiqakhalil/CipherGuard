; ============================================================
; intrusion.asm  -  Module 7: Intrusion Detection Scan
; DAY 1 : skeleton only (event table + empty procedure)
; DAY 7 : rules 1 and 2 (failed attempts, packet size)
; DAY 8 : rule 3 (blacklisted ports) + final report                <-- this file
; ============================================================
INCLUDE CipherGuard.inc

; One bit per rule, so a single event can break several rules at once
THREAT_BRUTE  = 1          ; bit 0 : too many failed attempts
THREAT_PACKET = 2          ; bit 1 : packet too large
THREAT_PORT   = 4          ; bit 2 : blacklisted port

PORT_TELNET   = 23         ; blacklisted port: Telnet
PORT_SMB      = 445        ; blacklisted port: SMB (Windows file sharing)

.data
idsTitle       BYTE "===== INTRUSION DETECTION SCAN =====",0
idsRules       BYTE "Rules: failed attempts > 3  |  packet size > 1500  |  port 23 or 445",0
idsHeader      BYTE "Event",9,"Failed",9,"Packet",9,"Port",9,"Status",0
idsTab         BYTE 9,0                      ; a TAB character, lines the columns up
idsNormal      BYTE "Normal",0
idsSuspicious  BYTE "SUSPICIOUS:",0
idsBrute       BYTE " Brute-force attack",0
idsBigPacket   BYTE " Abnormal packet",0
idsBadPort     BYTE " Blacklisted port",0
idsTotalMsg    BYTE "Total suspicious events: ",0
idsOfMsg       BYTE " of ",0

; Each event = 3 numbers:  failed attempts, packet size, port
eventTable  DWORD 1,  500,  80
            DWORD 5,  600, 443
            DWORD 2, 2000,  22
            DWORD 0,  300,  23
            DWORD 1,  800, 445

; NOTE: LENGTHOF only counts the FIRST line of a table written on several lines,
; so we measure the whole table with $ (the current address) instead.
EVENT_COUNT = ($ - eventTable) / (EVENT_FIELDS * TYPE eventTable)   ; 60 bytes / 12 = 5 events

suspiciousCount DWORD 0               ; how many events were flagged

.code
; ------------------------------------------------------------
; IntrusionScan  (menu option 7)
;   Walks through the event table one event (3 numbers) at a time,
;   checks the three rules, prints a status line per event and a total.
;   EDI holds one flag bit per broken rule (0 = event is normal).
; ------------------------------------------------------------
IntrusionScan PROC USES eax ebx ecx edx esi edi
    mov  suspiciousCount, 0         ; start every scan from zero
    call Crlf
    SetColor lightCyan
    ShowLine idsTitle
    SetColor lightGray
    ShowLine idsRules
    call Crlf
    ShowLine idsHeader

    mov  esi, OFFSET eventTable     ; ESI points at the current event
    mov  ecx, EVENT_COUNT           ; ECX = events still to scan
    mov  ebx, 1                     ; EBX = event number shown to the user

NextEvent:
    ; ---- decide which rules this event breaks ----
    xor  edi, edi                   ; no rule broken yet
    cmp  DWORD PTR [esi], MAX_FAILED        ; rule 1: failed attempts > 3 ?
    jbe  CheckPacket
    or   edi, THREAT_BRUTE
CheckPacket:
    cmp  DWORD PTR [esi+4], MAX_PACKET      ; rule 2: packet size > 1500 ?
    jbe  CheckPort
    or   edi, THREAT_PACKET
CheckPort:
    mov  eax, [esi+8]                       ; rule 3: port is 23 or 445 ?
    cmp  eax, PORT_TELNET
    je   BadPort
    cmp  eax, PORT_SMB
    jne  RulesDone
BadPort:
    or   edi, THREAT_PORT
RulesDone:

    ; ---- print the numbers of this event ----
    mov  eax, ebx
    call WriteDec                   ; event number
    ShowText idsTab
    mov  eax, [esi]
    call WriteDec                   ; failed attempts
    ShowText idsTab
    mov  eax, [esi+4]
    call WriteDec                   ; packet size
    ShowText idsTab
    mov  eax, [esi+8]
    call WriteDec                   ; port
    ShowText idsTab

    ; ---- print the status ----
    cmp  edi, 0
    jne  IsSuspicious
    SetColor lightGreen
    ShowText idsNormal
    jmp  EndRow
IsSuspicious:
    inc  suspiciousCount
    SetColor lightRed
    ShowText idsSuspicious
    test edi, THREAT_BRUTE          ; is the "brute-force" bit set?
    jz   NoBrute
    ShowText idsBrute
NoBrute:
    test edi, THREAT_PACKET         ; is the "packet" bit set?
    jz   NoPacket
    ShowText idsBigPacket
NoPacket:
    test edi, THREAT_PORT           ; is the "port" bit set?
    jz   EndRow
    ShowText idsBadPort
EndRow:
    SetColor lightGray
    call Crlf

    add  esi, EVENT_FIELDS * 4      ; move to the next event (3 DWORDs = 12 bytes)
    inc  ebx
    dec  ecx
    jnz  NextEvent                  ; repeat until every event is scanned

    ; ---- summary ----
    call Crlf
    cmp  suspiciousCount, 0
    je   TotalGreen
    SetColor lightRed
    jmp  TotalShow
TotalGreen:
    SetColor lightGreen
TotalShow:
    ShowText idsTotalMsg
    mov  eax, suspiciousCount
    call WriteDec
    ShowText idsOfMsg
    mov  eax, EVENT_COUNT
    call WriteDec
    SetColor lightGray
    call Crlf
    ret
IntrusionScan ENDP
END
