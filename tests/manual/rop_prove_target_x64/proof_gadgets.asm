.code

PUBLIC proof_pop_rax_ret
proof_pop_rax_ret PROC
    pop rax
    ret
proof_pop_rax_ret ENDP

PUBLIC proof_deref_rax
proof_deref_rax PROC
    mov rax, qword ptr [rax]
    ret
proof_deref_rax ENDP

PUBLIC proof_jmp_rax
proof_jmp_rax PROC
    jmp rax
proof_jmp_rax ENDP

PUBLIC proof_pivot_rax
proof_pivot_rax PROC
    xchg rax, rsp
    ret
proof_pivot_rax ENDP

END
