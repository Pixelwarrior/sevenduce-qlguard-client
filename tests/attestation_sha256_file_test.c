#include "../code/qcommon/q_shared.h"
#include "../code/qcommon/qcommon.h"

#include <stdarg.h>

FILE* Sys_FOpen(const char* path, const char* mode) {
    return fopen(path, mode);
}

char* QDECL va(char* format, ...) {
    static char text[4096];
    va_list args;

    va_start(args, format);
    vsnprintf(text, sizeof(text), format, args);
    va_end(args);
    return text;
}

int main(int argc, char** argv) {
    char actual[65];

    if (argc != 3) {
        fprintf(stderr, "usage: attestation_sha256_file_test <file> <expected-lowercase-sha256>\n");
        return 2;
    }
    if (!Com_SHA256File(argv[1], actual, sizeof(actual))) {
        fprintf(stderr, "Com_SHA256File failed\n");
        return 3;
    }
    if (strcmp(actual, argv[2])) {
        fprintf(stderr, "expected %s, got %s\n", argv[2], actual);
        return 4;
    }
    printf("%s\n", actual);
    return 0;
}
