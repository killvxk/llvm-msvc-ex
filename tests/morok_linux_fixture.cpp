// Linux ELF64-target fixture for passes that only support POSIX targets:
// morok-nativepack, morok-tracer, morok-nanomites, morok-stackrebase, and
// morok-vtable (Itanium C++ ABI).  No standard headers are used so it can be
// cross-targeted from Windows with clang --target=x86_64-unknown-linux-gnu.

using u32 = unsigned int;

volatile u32 morok_linux_seed = 1;

__attribute__((noinline)) u32 morok_linux_mix(u32 x) {
    volatile u32 slots[4] = {1, 2, 3, 4};
    u32 acc = x;
    for (u32 i = 0; i < 4; ++i) {
        if ((x >> i) & 1u)
            acc += slots[i];
        else
            acc ^= slots[i];
    }
    return acc;
}

struct LinuxBase {
    virtual ~LinuxBase() = default;
    virtual int eval(int x) const = 0;
};

struct LinuxDerived : LinuxBase {
    int bias;
    explicit LinuxDerived(int b) : bias(b) {}
    int eval(int x) const override { return x * 5 + bias; }
};

__attribute__((noinline)) int morok_linux_dispatch(LinuxBase *p, int x) {
    return p->eval(x) + morok_linux_mix(static_cast<u32>(x));
}

__attribute__((noinline)) u32 morok_linux_branchy(u32 x) {
    u32 r = x;
    if (x & 1u) r += 3u; else r -= 5u;
    if (x & 2u) r ^= 7u; else r += 11u;
    if (x & 4u) r += 13u; else r -= 17u;
    if (x & 8u) r ^= 19u; else r += 23u;
    if (x & 16u) r += 29u; else r -= 31u;
    if (x & 32u) r ^= 37u; else r += 41u;
    if (x & 64u) r += 43u; else r -= 47u;
    if (x & 128u) r ^= 53u; else r += 59u;
    return r;
}

int main() {
    LinuxDerived d(11);
    return morok_linux_dispatch(&d, 7) + static_cast<int>(morok_linux_branchy(morok_linux_seed));
}
