/* Baseline Morok smoke program for preset, seed, and Obfuscation coexistence tests. */
#include <stdio.h>

static volatile int morok_sink = 0;

int mix_values(int a, int b) {
    int x = a * 3 + b;
    for (int i = 0; i < 4; ++i) {
        x = (x ^ (x >> 3)) + i * 7;
    }
    return x;
}

int branch_work(int n) {
    int acc = 0;
    for (int i = 1; i <= n; ++i) {
        if ((i & 1) == 0) {
            acc += i * 3;
        } else {
            acc ^= i + 17;
        }
    }
    return acc;
}

const char *label_text(void) {
    return "morok-smoke-constant-string";
}

int main(void) {
    int a = mix_values(5, 7);
    int b = branch_work(9);
    if (a == 0 || b == 0) {
        return 2;
    }
    morok_sink = a + b;
    puts(label_text());
    return 0;
}
