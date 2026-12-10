#include <dlfcn.h>
#include <stdio.h>
int main(void)
{
    void *h = dlopen("/workspace/build/libpgwaudit.so", RTLD_NOW);
    if (!h) { printf("dlopen failed: %s\n", dlerror()); return 1; }
    int (*s)(void *) = (int (*)(void *))dlsym(h, "pgw_audit_get_status");
    printf("status_fn=%p\n", (void *)s);
    return 0;
}
