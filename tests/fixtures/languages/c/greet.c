#include <stdio.h>
#include <string.h>

static void greet(const char *name) {
    char buf[16];
    strcpy(buf, name);
    printf("hello %s\n", buf);
}

static void greet_safe(const char *name) {
    char buf[16];
    snprintf(buf, sizeof buf, "%s", name);
    printf("hello %s\n", buf);
}

int main(int argc, char **argv) {
    if (argc > 1) {
        greet(argv[1]);
        greet_safe(argv[1]);
    }
    return 0;
}
