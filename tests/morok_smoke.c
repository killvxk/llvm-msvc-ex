/* Small BCF/opt IR fixture: external arithmetic function plus volatile sink. */
volatile int morok_smoke_sink;

int smoke_arith(int a, int b) {
    int x = a + b;
    int y = x * 3;
    int z = y ^ (a - b);
    if (z < 0) {
        z = -z;
    }
    return z + 11;
}

int main(void) {
    int r = smoke_arith(7, 5);
    morok_smoke_sink = r;
    return r == 0 ? 1 : 0;
}
