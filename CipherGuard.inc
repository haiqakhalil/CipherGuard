; ============================================================
; CipherGuard.inc  -  shared constants, macros, prototypes
; Every .asm file in the project begins with:
;     INCLUDE CipherGuard.inc
;
; CALLING CONVENTION (same for every procedure):
;   * stdcall (set by Irvine32.inc through ".MODEL flat, stdcall")
;   * no parameters for now: each module owns its own data
;   * a result, when there is one, comes back in EAX
;   * a procedure restores every register it changes except EAX
;     (write the registers after USES and MASM does it for you)
; ============================================================

IFNDEF CIPHERGUARD_INC_LOADED
CIPHERGUARD_INC_LOADED = 1

INCLUDE Irvine32.inc

; ---------------- Shared constants ----------------
MAX_PASS     = 32          ; longest password (characters)
MAX_MSG      = 100         ; longest message (characters)
MAX_ATTEMPTS = 3           ; login attempts allowed
XOR_KEY      = 5Ah         ; XOR encryption key
MAX_FAILED   = 3           ; intrusion rule: failed attempts above this
MAX_PACKET   = 1500        ; intrusion rule: packet size above this
EVENT_FIELDS = 3           ; numbers per intrusion event

; ---------------- Macros ----------------
; ShowText label : print a null-terminated string (cursor stays on the line)
ShowText MACRO textLabel
    mov  edx, OFFSET textLabel
    call WriteString
ENDM

; ShowLine label : print a null-terminated string, then start a new line
ShowLine MACRO textLabel
    ShowText textLabel
    call Crlf
ENDM

; SetColor name : change the text color (background stays black).
; Names come from Irvine32: lightGray, white, lightCyan, lightGreen,
; lightRed, yellow ...   NOTE: this changes EAX.
SetColor MACRO colorName
    mov  eax, colorName + (black * 16)
    call SetTextColor
ENDM

; ---------------- Procedure prototypes ----------------
ShowMenu        PROTO      ; menu.asm
PasswordChecker PROTO      ; password.asm
RegisterUser    PROTO      ; account.asm
LoginUser       PROTO      ; account.asm
EncryptMessage  PROTO      ; crypto.asm
DecryptMessage  PROTO      ; crypto.asm
SimulateTamper  PROTO      ; crypto.asm
IntrusionScan   PROTO      ; intrusion.asm
PasswordGenerator PROTO    ; password_generator.asm
SecurityAudit   PROTO       ; audit.asm
FileIntegrityCheck PROTO    ; file_integrity.asm
GetAccountStatus PROTO      ; account.asm: EAX = 0 none, 1 active, 2 locked
GetMessageStatus PROTO      ; crypto.asm: EAX = 0 none, 1 intact, 2 modified

ENDIF
