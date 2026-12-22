; ============================================================
; file_integrity.asm - session-only file checksum baseline tool
; ============================================================
INCLUDE CipherGuard.inc

FILE_READ_SIZE = 512
FNV_OFFSET_BASIS = 811C9DC5h
FNV_PRIME = 01000193h

.data
fiTitle         BYTE "===== FILE INTEGRITY CHECK =====",0
fiModePrompt    BYTE "1. Record/replace baseline   2. Verify against baseline",0
fiModeAsk       BYTE "Choose 1 or 2: ",0
fiBadMode       BYTE "Invalid mode. Choose exactly 1 or 2.",0
fiNoBaseline    BYTE "No baseline yet. Choose option 1 first.",0
fiPathPrompt    BYTE "Enter the file path: ",0
fiEmptyPath     BYTE "Path cannot be empty.",0
fiOpenError     BYTE "Could not open that file. Check the path and permissions.",0
fiReadError     BYTE "The file could not be read completely.",0
fiPathMismatch  BYTE "This is not the path saved in the current baseline.",0
fiBaselineSaved BYTE "Baseline recorded for this session.",0
fiMatch         BYTE "INTEGRITY OK: the file matches the saved baseline.",0
fiChanged       BYTE "WARNING: the file differs from the saved baseline.",0
fiHashLabel     BYTE "FNV-1a 32-bit checksum: ",0
fiCaveat        BYTE "This checksum is not cryptographic and cannot resist deliberate collisions.",0

filePath        BYTE 260 DUP(0)
baselinePath    BYTE 260 DUP(0)
modeBuffer      BYTE 4 DUP(0)
readBuffer      BYTE FILE_READ_SIZE DUP(?)
filePathLength  DWORD 0
fileHandle      DWORD 0
fileHash        DWORD 0
baselineHash    DWORD 0
baselineValid   BYTE 0
fileError       BYTE 0

.code
FileIntegrityCheck PROC USES ebx ecx edx esi edi
    call Crlf
    SetColor lightCyan
    ShowLine fiTitle
    SetColor lightGray
    ShowLine fiModePrompt
    ShowText fiModeAsk
    mov  edx, OFFSET modeBuffer
    mov  ecx, SIZEOF modeBuffer
    call ReadString
    cmp  eax, 1
    jne  FIInvalidModeInput
    cmp  modeBuffer, '1'
    je   FIRecord
    cmp  modeBuffer, '2'
    jne  FIInvalidModeInput
    cmp  baselineValid, 1
    je   FIReadPath
    ShowLine fiNoBaseline
    ret

FIRecord:
    mov  fileError, 0               ; mode 1
    jmp  FIReadPath
FIInvalidModeInput:
    ShowLine fiBadMode
    ret

FIReadPath:
    ShowText fiPathPrompt
    mov  edx, OFFSET filePath
    mov  ecx, SIZEOF filePath
    call ReadString
    mov  filePathLength, eax
    cmp  eax, 0
    jne  FIPathEntered
    ShowLine fiEmptyPath
    ret

FIPathEntered:
    cmp  modeBuffer, '1'
    je   FICalculate
    call FIComparePath
    cmp  eax, 1
    je   FICalculate
    ShowLine fiPathMismatch
    ret

FICalculate:
    call HashInputFile
    cmp  eax, 1
    je   FIHashReady
    cmp  fileError, 1
    je   FIOpenFailed
    ShowLine fiReadError
    ret

FIOpenFailed:
    ShowLine fiOpenError
    ret

FIHashReady:
    ShowText fiHashLabel
    mov  eax, fileHash
    call WriteHex
    call Crlf
    ShowLine fiCaveat

    cmp  modeBuffer, '1'
    jne  FIVerify
    mov  ecx, filePathLength
    inc  ecx                         ; include the null terminator
    mov  esi, OFFSET filePath
    mov  edi, OFFSET baselinePath
    cld
    rep  movsb
    mov  eax, fileHash
    mov  baselineHash, eax
    mov  baselineValid, 1
    SetColor lightGreen
    ShowLine fiBaselineSaved
    SetColor lightGray
    ret

FIVerify:
    mov  eax, fileHash
    cmp  eax, baselineHash
    jne  FIReportChanged
    SetColor lightGreen
    ShowLine fiMatch
    SetColor lightGray
    ret
FIReportChanged:
    SetColor lightRed
    ShowLine fiChanged
    SetColor lightGray
    ret
FileIntegrityCheck ENDP

; Compare paths case-insensitively, as Windows file paths are case-insensitive.
FIComparePath PROC USES ebx esi edi
    mov  esi, OFFSET filePath
    mov  edi, OFFSET baselinePath
FIPathLoop:
    mov  al, [esi]
    mov  bl, [edi]
    cmp  al, 0
    je   FIPathEnd
    cmp  bl, 0
    je   FIPathNoMatch
    cmp  al, 'a'
    jb   FIPathAReady
    cmp  al, 'z'
    ja   FIPathAReady
    sub  al, 20h
FIPathAReady:
    cmp  bl, 'a'
    jb   FIPathBReady
    cmp  bl, 'z'
    ja   FIPathBReady
    sub  bl, 20h
FIPathBReady:
    cmp  al, bl
    jne  FIPathNoMatch
    inc  esi
    inc  edi
    jmp  FIPathLoop
FIPathEnd:
    cmp  BYTE PTR [edi], 0
    jne  FIPathNoMatch
    mov  eax, 1
    ret
FIPathNoMatch:
    xor  eax, eax
    ret
FIComparePath ENDP

; Returns EAX=1 on success. fileError: 1=open failure, 2=read failure.
HashInputFile PROC USES ebx ecx edx esi
    mov  edx, OFFSET filePath
    call OpenInputFile
    cmp  eax, -1
    jne  FIFileOpened
    mov  fileError, 1
    xor  eax, eax
    ret

FIFileOpened:
    mov  fileHandle, eax
    mov  fileHash, FNV_OFFSET_BASIS
FIReadChunk:
    mov  eax, fileHandle
    mov  edx, OFFSET readBuffer
    mov  ecx, FILE_READ_SIZE
    call ReadFromFile
    jc   FIReadFailed
    cmp  eax, 0
    je   FIEOF
    mov  ecx, eax
    mov  esi, OFFSET readBuffer
    mov  ebx, fileHash
FIHashByte:
    movzx edx, BYTE PTR [esi]
    xor  ebx, edx
    imul ebx, ebx, FNV_PRIME
    inc  esi
    loop FIHashByte
    mov  fileHash, ebx
    jmp  FIReadChunk

FIEOF:
    mov  eax, fileHandle
    call CloseFile
    mov  fileError, 0
    mov  eax, 1
    ret

FIReadFailed:
    mov  eax, fileHandle
    call CloseFile
    mov  fileError, 2
    xor  eax, eax
    ret
HashInputFile ENDP
END
