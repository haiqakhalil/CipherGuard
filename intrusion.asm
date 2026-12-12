; ============================================================
; intrusion.asm  -  Module 7: Intrusion Detection Scan
; DAY 1 : skeleton only (event table + empty procedure)
; DAY 7 : rules 1 and 2 (failed attempts, packet size)
; DAY 8 : rule 3 (blacklisted ports) + report + total
; ============================================================
INCLUDE CipherGuard.inc

.data
idsStubMsg     BYTE "[Intrusion Scan] not built yet - coming on Day 7 and 8.",0
idsHeader      BYTE "Event  Status",0
idsNormal      BYTE "NORMAL",0
idsSuspicious  BYTE "SUSPICIOUS",0
idsTotalMsg    BYTE "Total suspicious events: ",0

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
IntrusionScan PROC USES edx
    ShowLine idsStubMsg
    ret
IntrusionScan ENDP
END
