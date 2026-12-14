extern g_verSlots:qword

.code

PUBLIC VersionStubNull
VersionStubNull proc
    xor eax, eax
    ret
VersionStubNull endp

PUBLIC GetFileVersionInfoA
GetFileVersionInfoA proc
    lea rax, g_verSlots
    jmp qword ptr [rax + 0*8]
GetFileVersionInfoA endp

PUBLIC GetFileVersionInfoByHandle
GetFileVersionInfoByHandle proc
    lea rax, g_verSlots
    jmp qword ptr [rax + 1*8]
GetFileVersionInfoByHandle endp

PUBLIC GetFileVersionInfoExA
GetFileVersionInfoExA proc
    lea rax, g_verSlots
    jmp qword ptr [rax + 2*8]
GetFileVersionInfoExA endp

PUBLIC GetFileVersionInfoExW
GetFileVersionInfoExW proc
    lea rax, g_verSlots
    jmp qword ptr [rax + 3*8]
GetFileVersionInfoExW endp

PUBLIC GetFileVersionInfoSizeA
GetFileVersionInfoSizeA proc
    lea rax, g_verSlots
    jmp qword ptr [rax + 4*8]
GetFileVersionInfoSizeA endp

PUBLIC GetFileVersionInfoSizeExA
GetFileVersionInfoSizeExA proc
    lea rax, g_verSlots
    jmp qword ptr [rax + 5*8]
GetFileVersionInfoSizeExA endp

PUBLIC GetFileVersionInfoSizeExW
GetFileVersionInfoSizeExW proc
    lea rax, g_verSlots
    jmp qword ptr [rax + 6*8]
GetFileVersionInfoSizeExW endp

PUBLIC GetFileVersionInfoSizeW
GetFileVersionInfoSizeW proc
    lea rax, g_verSlots
    jmp qword ptr [rax + 7*8]
GetFileVersionInfoSizeW endp

PUBLIC GetFileVersionInfoW
GetFileVersionInfoW proc
    lea rax, g_verSlots
    jmp qword ptr [rax + 8*8]
GetFileVersionInfoW endp

PUBLIC VerFindFileA
VerFindFileA proc
    lea rax, g_verSlots
    jmp qword ptr [rax + 9*8]
VerFindFileA endp

PUBLIC VerFindFileW
VerFindFileW proc
    lea rax, g_verSlots
    jmp qword ptr [rax + 10*8]
VerFindFileW endp

PUBLIC VerInstallFileA
VerInstallFileA proc
    lea rax, g_verSlots
    jmp qword ptr [rax + 11*8]
VerInstallFileA endp

PUBLIC VerInstallFileW
VerInstallFileW proc
    lea rax, g_verSlots
    jmp qword ptr [rax + 12*8]
VerInstallFileW endp

PUBLIC VerLanguageNameA
VerLanguageNameA proc
    lea rax, g_verSlots
    jmp qword ptr [rax + 13*8]
VerLanguageNameA endp

PUBLIC VerLanguageNameW
VerLanguageNameW proc
    lea rax, g_verSlots
    jmp qword ptr [rax + 14*8]
VerLanguageNameW endp

PUBLIC VerQueryValueA
VerQueryValueA proc
    lea rax, g_verSlots
    jmp qword ptr [rax + 15*8]
VerQueryValueA endp

PUBLIC VerQueryValueW
VerQueryValueW proc
    lea rax, g_verSlots
    jmp qword ptr [rax + 16*8]
VerQueryValueW endp

end
