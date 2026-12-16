.intel_syntax noprefix
.text
.global binarySearch
.type binarySearch,@function
binarySearch:
    xor r10d,r10d
.Ltest:
    cmp r10d,esi
    jae .Lmiss
    cmp WORD PTR [rdi+r10*2],dx
#ifdef WRONG
    jbe .Ladvance
#else
    jb .Ladvance
#endif
    jne .Lmiss
    mov eax,r10d
    ret
.Ladvance:
    inc r10d
    jmp .Ltest
.Lmiss:
    mov eax,r10d
    not eax
    ret
.size binarySearch,.-binarySearch
.section .note.GNU-stack,"",@progbits
