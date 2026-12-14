extern CallbackDispatch:proc

.code

; std::uint64_t CallNativeAsm(void* fn [rcx], const std::uint64_t* args [rdx], std::size_t count [r8], double* outXmm0 [r9])
PUBLIC CallNativeAsm
CallNativeAsm proc
    push rbp
    mov rbp, rsp
    push rbx
    push r12
    push r13
    push r14

    mov r10, rcx        ; fn
    mov r11, rdx        ; args
    mov r12, r8         ; argCount
    mov r13, r9         ; outXmm0

    mov rax, r12
    cmp rax, 4
    jae @F
    mov rax, 4
@@:
    test rax, 1
    jz @F
    inc rax
@@:
    shl rax, 3
    sub rsp, rax

    cmp r12, 4
    jbe args_regs
    mov rbx, 4
copy_loop:
    cmp rbx, r12
    jae args_regs
    mov r14, qword ptr [r11 + rbx*8]
    mov qword ptr [rsp + rbx*8], r14
    inc rbx
    jmp copy_loop

args_regs:
    xor ecx, ecx
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d

    cmp r12, 1
    jb do_call
    mov rcx, qword ptr [r11 + 0]
    movq xmm0, rcx

    cmp r12, 2
    jb do_call
    mov rdx, qword ptr [r11 + 8]
    movq xmm1, rdx

    cmp r12, 3
    jb do_call
    mov r8, qword ptr [r11 + 16]
    movq xmm2, r8

    cmp r12, 4
    jb do_call
    mov r9, qword ptr [r11 + 24]
    movq xmm3, r9

do_call:
    call r10
    test r13, r13
    jz done_call
    movsd qword ptr [r13], xmm0

done_call:
    lea rsp, [rbp - 32]
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
CallNativeAsm endp

; Entry jumped to by 22-byte generated callback stub (r11 = CallbackInfo*)
PUBLIC CallbackEntryAsm
CallbackEntryAsm proc
    mov qword ptr [rsp + 8], rcx
    mov qword ptr [rsp + 16], rdx
    mov qword ptr [rsp + 24], r8
    mov qword ptr [rsp + 32], r9

    push rbp
    mov rbp, rsp
    sub rsp, 112

    mov rax, qword ptr [rbp + 16]
    mov qword ptr [rsp + 32 + 0], rax
    mov rax, qword ptr [rbp + 24]
    mov qword ptr [rsp + 32 + 8], rax
    mov rax, qword ptr [rbp + 32]
    mov qword ptr [rsp + 32 + 16], rax
    mov rax, qword ptr [rbp + 40]
    mov qword ptr [rsp + 32 + 24], rax

    movq qword ptr [rsp + 32 + 32], xmm0
    movq qword ptr [rsp + 32 + 40], xmm1
    movq qword ptr [rsp + 32 + 48], xmm2
    movq qword ptr [rsp + 32 + 56], xmm3

    lea rax, [rbp + 48]
    mov qword ptr [rsp + 32 + 64], rax
    xor eax, eax
    mov qword ptr [rsp + 32 + 72], rax

    lea rcx, [rsp + 32]
    mov rdx, r11
    call CallbackDispatch

    movq xmm0, qword ptr [rsp + 32 + 72]
    mov rsp, rbp
    pop rbp
    ret
CallbackEntryAsm endp

end
