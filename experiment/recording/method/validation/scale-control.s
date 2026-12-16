.intel_syntax noprefix
.text
.globl scale
.type scale,@function
scale:
    movq rax, xmm0
    movsxd rdi, edi
    shl rdi, 52
    add rax, rdi
    movq xmm0, rax
    ret
.size scale,.-scale
.section .note.GNU-stack,"",@progbits
