; ============================================================
; intrusion.asm  -  Module 7: Intrusion Detection Scan
; DAY 1 : skeleton only (event table + empty procedure)
; DAY 7 : rules 1 and 2 (failed attempts, packet size)
; DAY 8 : rule 3 (blacklisted ports) + final report
; DAY 8b: simpler logic (three yes/no flags) + summary by threat   <-- this file
; ============================================================
INCLUDE CipherGuard.inc

PORT_TELNET   = 23         ; blacklisted port: Telnet
PORT_SMB      = 445        ; blacklisted port: SMB (Windows file sharing)

.data
idsTitle       BYTE "===== INTRUSION DETECTION SCAN =====",0
idsRules       BYTE "Rules: failed attempts > 3  |  packet size > 1500  |  port 23 or 445",0
idsHeader      BYTE "Event",9,"Failed",9,"Packet",9,"Port",9,"Status",0
idsTab         BYTE 9,0                      ; a TAB character, lines the columns up
idsIndent      BYTE 9,9,9,9,0                ; 4 tabs = the "Status" column
idsNormal      BYTE "Normal",0
idsSuspicious  BYTE "SUSPICIOUS",0
idsBruteAlert  BYTE "-> Brute-force attack (too many failed attempts)",0
idsPacketAlert BYTE "-> Abnormal packet (packet is too big)",0
idsPortAlert   BYTE "-> Blacklisted port (23 Telnet / 445 SMB)",0
idsSummary     BYTE "--- SUMMARY ---",0
idsBruteLabel  BYTE "Brute-force attacks     : ",0
idsPacketLabel BYTE "Abnormal packets        : ",0
idsPortLabel   BYTE "Blacklisted ports       : ",0
idsTotalLabel  BYTE "Total suspicious events : ",0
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

; three yes/no flags for the CURRENT event (1 = this rule was broken)
isBrute      BYTE 0
isBigPacket  BYTE 0
isBadPort    BYTE 0

; counters for the whole scan
bruteTotal      DWORD 0
packetTotal     DWORD 0
portTotal       DWORD 0
suspiciousCount DWORD 0               ; events that broke at least one rule

.code
; ------------------------------------------------------------
; IntrusionScan  (menu option 7)
;   For every event in the table:
;     1. check the three rules and set three yes/no flags
;     2. print the event's numbers
;     3. print Normal, or SUSPICIOUS plus one line per broken rule
;   At the end print a summary.
; ------------------------------------------------------------
IntrusionScan PROC USES eax ebx ecx edx esi
    ; ---- start every scan from zero ----
    mov  suspiciousCount, 0
    mov  bruteTotal, 0
    mov  packetTotal, 0
    mov  portTotal, 0

    call Crlf
    SetColor lightCyan
    ShowLine idsTitle
    SetColor lightGray
    ShowLine idsRules
    call Crlf
    ShowLine idsHeader

    mov  esi, OFFSET eventTable     ; ESI points at the current event (3 numbers)
    mov  ecx, EVENT_COUNT           ; ECX = events still to scan
    mov  ebx, 1                     ; EBX = event number shown to the user

NextEvent:
    ; ---- 1. check the three rules ----
    mov  isBrute, 0                 ; clear the flags from the previous event
    mov  isBigPacket, 0
    mov  isBadPort, 0

    cmp  DWORD PTR [esi], MAX_FAILED        ; rule 1: failed attempts > 3 ?
    jbe  CheckPacket
    mov  isBrute, 1
CheckPacket:
    cmp  DWORD PTR [esi+4], MAX_PACKET      ; rule 2: packet size > 1500 ?
    jbe  CheckPort
    mov  isBigPacket, 1
CheckPort:
    mov  eax, [esi+8]                       ; rule 3: port is 23 or 445 ?
    cmp  eax, PORT_TELNET
    je   PortIsBad
    cmp  eax, PORT_SMB
    jne  RulesDone
PortIsBad:
    mov  isBadPort, 1
RulesDone:

    ; ---- 2. print the numbers of this event ----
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

    ; ---- 3. print the status ----
    mov  al, isBrute                ; AL = how many rules were broken
    add  al, isBigPacket
    add  al, isBadPort
    cmp  al, 0
    jne  EventIsBad
    SetColor lightGreen             ; no rule broken
    ShowLine idsNormal
    jmp  EventDone

EventIsBad:
    inc  suspiciousCount
    SetColor lightRed
    ShowLine idsSuspicious
    cmp  isBrute, 0
    je   NoBruteAlert
    inc  bruteTotal
    ShowText idsIndent
    ShowLine idsBruteAlert
NoBruteAlert:
    cmp  isBigPacket, 0
    je   NoPacketAlert
    inc  packetTotal
    ShowText idsIndent
    ShowLine idsPacketAlert
NoPacketAlert:
    cmp  isBadPort, 0
    je   EventDone
    inc  portTotal
    ShowText idsIndent
    ShowLine idsPortAlert

EventDone:
    SetColor lightGray
    add  esi, EVENT_FIELDS * 4      ; move to the next event (3 DWORDs = 12 bytes)
    inc  ebx
    dec  ecx                        ; (LOOP only reaches short distances, so we use
    jnz  NextEvent                  ;  dec + jnz to repeat until all events are scanned)

    ; ---- summary ----
    call Crlf
    ShowLine idsSummary
    ShowText idsBruteLabel
    mov  eax, bruteTotal
    call WriteDec
    call Crlf
    ShowText idsPacketLabel
    mov  eax, packetTotal
    call WriteDec
    call Crlf
    ShowText idsPortLabel
    mov  eax, portTotal
    call WriteDec
    call Crlf

    cmp  suspiciousCount, 0
    je   TotalGreen
    SetColor lightRed
    jmp  TotalShow
TotalGreen:
    SetColor lightGreen
TotalShow:
    ShowText idsTotalLabel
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