/* memsamp.c — samples system-available physical memory 3x: 98 has no
 * per-process memory tool, so a Win32 footprint is the avail drop across start. */
#include <windows.h>
#include <stdio.h>

int main(void)
{
    int i;
    MEMORYSTATUS ms;

    ms.dwLength = sizeof(ms);
    for (i = 0; i < 3; i++) {
        GlobalMemoryStatus(&ms);
        printf("sample %d: total_phys=%lu KB avail_phys=%lu KB\n",
               i + 1, (unsigned long)(ms.dwTotalPhys / 1024),
               (unsigned long)(ms.dwAvailPhys / 1024));
        if (i < 2)
            Sleep(2000);
    }
    return 0;
}