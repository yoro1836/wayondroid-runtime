#include <string.h>

#include "runtime.h"

int main(int argc, char **argv) {
    if (argc >= 4 && strcmp(argv[1], "--stub") == 0) {
        return wr_stub_main(argc, argv);
    }
    return wr_runtime_main(argc, argv);
}
