#define _GNU_SOURCE 1
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>
int main(void)
{
    int fd = open("/tmp/pgw_sink_probe", O_WRONLY|O_CREAT|O_TRUNC, 0600);
    int e = errno;
    printf("open fd=%d errno=%d\n", fd, e);
    if (fd < 0) perror("open");
    return 0;
}
