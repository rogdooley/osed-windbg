#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>

#if !defined(_M_X64)
#error Build this validation target with MSVC -A x64.
#endif

void proof_pop_rax_ret(void);
void proof_deref_rax(void);
void proof_jmp_rax(void);
void proof_pivot_rax(void);

int main(void) {
    DWORD old_protect = 0;
    unsigned char *page = (unsigned char *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (page == NULL) {
        fprintf(stderr, "VirtualAlloc failed: %lu\n", GetLastError());
        return 1;
    }
    page[0] = 0xC3;
    printf("pid=%lu page=%p VirtualProtect=%p\n", GetCurrentProcessId(), (void *)page, (void *)&VirtualProtect);
    printf("gadgets: pop=%p deref=%p jmp=%p pivot=%p\n",
        (void *)&proof_pop_rax_ret, (void *)&proof_deref_rax,
        (void *)&proof_jmp_rax, (void *)&proof_pivot_rax);
    printf("Attach WinDbg, set up the proof chain, then press Enter.\n");
    (void)getchar();
    if (!VirtualProtect(page, 0x1000, PAGE_EXECUTE_READ, &old_protect)) {
        fprintf(stderr, "VirtualProtect failed: %lu\n", GetLastError());
        VirtualFree(page, 0, MEM_RELEASE);
        return 2;
    }
    printf("page=%p is now PAGE_EXECUTE_READ; press Enter to exit.\n", (void *)page);
    (void)getchar();
    VirtualFree(page, 0, MEM_RELEASE);
    return 0;
}
