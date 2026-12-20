// Fixture for scheduler-only Morok passes:
//   function_fission -> morok.fission.*
//   returnless_dispatch -> morok.retless.*
// Compile with -O1 to retain the multi-block loop in sched_fission and the
// tail-position calls in sched_tail/sched_tail2.
#include <cstdio>

extern "C" __declspec(noinline) int sched_helper(int x) {
    int a = x * 3 + 7;
    int b = a ^ (a >> 2);
    return b + 11;
}

extern "C" __declspec(noinline) int sched_fission(int n) {
    int acc = 0;
    for (int i = 0; i < n; ++i) {
        if ((i & 1) == 0)
            acc += sched_helper(i + 1);
        else
            acc ^= sched_helper(i + 2);
        if ((acc & 7) == 3)
            acc += i * 5;
        else
            acc -= i;
    }
    return acc;
}

extern "C" __declspec(noinline) int sched_tail(int x) {
    return sched_helper(x + 2);
}

extern "C" __declspec(noinline) int sched_tail2(int x, int y) {
    return sched_tail(x) + sched_helper(y);
}

int main() {
    std::printf("%d %d\n", sched_fission(9), sched_tail2(3, 4));
    return 0;
}
