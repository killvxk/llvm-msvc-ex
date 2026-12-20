// Comprehensive fixture used by test_morok_passes.bat.  It intentionally
// combines integer, narrow-width, pointer, string, global, indirect/virtual
// call, recursive call, stack-slot, multi-branch, Objective-C metadata, and
// sealed-blob patterns so every Morok pass has eligible IR.

#include <cstdint>
#include <cstdio>
#include <cstring>

volatile std::uint32_t g32 = 0x13579BDFu;
volatile std::uint64_t g64 = 0x0123456789ABCDEFull;
volatile int gsel = 3;

static const char msg0[] = "morok-all-pass: alpha-string-0123456789";
static const char msg1[] = "morok-all-pass: beta-string-abcdefghij";
static const char msg2[] = "morok-all-pass: gamma-string-XYZ";
static const char msg3[] = "morok-all-pass: delta-string-end";

__attribute__((used, section("__objc_data")))
static const char OBJC_CLASS_Foo[] = "Foo";

__attribute__((section(".morok.sealed")))
static const volatile unsigned char sealed_payload[64] = {
    0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,
    0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80,0x90,0xa0,0xb0,0xc0,0xd0,0xe0,0xf0,0x01,
    0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x12,0x13,
    0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x21,0x23,0x25,0x27
};

extern "C" __declspec(noinline) std::uint32_t op_chain32(std::uint32_t x, std::uint32_t y) {
    std::uint32_t acc = x ^ (y * 0x9e3779b9u);
    for (int i = 0; i < 12; ++i) {
        if (acc & 1u)
            acc = (acc >> 3) ^ (acc << 7) ^ (0xA5A5A5A5u + static_cast<std::uint32_t>(i));
        else
            acc = (acc + 0x01020304u * static_cast<std::uint32_t>(i + 1)) ^ (x >> (i & 7));
        switch ((acc + static_cast<std::uint32_t>(i)) & 3u) {
        case 0: acc += y; break;
        case 1: acc ^= x + 11u; break;
        case 2: acc -= y * 13u; break;
        default: acc = (acc << 1) | (acc >> 31); break;
        }
    }
    return acc;
}

extern "C" __declspec(noinline) std::uint64_t op_chain64(std::uint64_t x, std::uint64_t y) {
    std::uint64_t acc = x ^ (y * 0x9e3779b97f4a7c15ull);
    for (int i = 0; i < 10; ++i) {
        acc += (acc << 5) + (acc >> 17) + static_cast<std::uint64_t>(i * 29 + 3);
        acc ^= (y + static_cast<std::uint64_t>(i + 1)) * 0xbf58476d1ce4e5b9ull;
        acc = (acc >> 11) | (acc << 53);
        if ((acc & 3ull) == 0ull)
            acc /= ((y | 1ull) & 0xffull) + 1ull;
    }
    return acc;
}

extern "C" __declspec(noinline) int branchy(int x) {
    int r = 0;
    if (x > 10) r += x * 3;
    else if (x > 2) r -= x * 5;
    else r = x ^ 0x55;
    switch (x & 7) {
    case 0: r += 11; break;
    case 1: r ^= 0x1234; break;
    case 2: r -= 77; break;
    case 3: r *= 3; break;
    case 4: r >>= 1; break;
    case 5: r = ~r; break;
    case 6: r += 99; break;
    default: r ^= 0xbeef; break;
    }
    return r;
}

extern "C" __declspec(noinline) int leaf_helper(int x) { return x * 3 + (x >> 1) - 7; }
extern "C" __declspec(noinline) int tail_wrapper(int x) { return leaf_helper(x + 2); }
extern "C" __declspec(noinline) int tail_sum(int n, int acc) {
    if (n <= 0) return acc;
    return tail_sum(n - 1, acc + n * 5);
}

extern "C" __declspec(noinline) int many_branches(int x) {
    int r = x;
    if (x & 1) r += leaf_helper(r + 1); else r -= leaf_helper(r + 2);
    if (x & 2) r += leaf_helper(r + 3); else r -= leaf_helper(r + 4);
    if (x & 4) r += leaf_helper(r + 5); else r -= leaf_helper(r + 6);
    if (x & 8) r += leaf_helper(r + 7); else r -= leaf_helper(r + 8);
    if (x & 16) r += leaf_helper(r + 9); else r -= leaf_helper(r + 10);
    if (x & 32) r += leaf_helper(r + 11); else r -= leaf_helper(r + 12);
    if (x & 64) r += leaf_helper(r + 13); else r -= leaf_helper(r + 14);
    if (x & 128) r += leaf_helper(r + 15); else r -= leaf_helper(r + 16);
    if (x & 256) r += leaf_helper(r + 17); else r -= leaf_helper(r + 18);
    if (x & 512) r += leaf_helper(r + 19); else r -= leaf_helper(r + 20);
    if (x & 1024) r += leaf_helper(r + 21); else r -= leaf_helper(r + 22);
    if (x & 2048) r += leaf_helper(r + 23); else r -= leaf_helper(r + 24);
    if (x & 4096) r += leaf_helper(r + 25); else r -= leaf_helper(r + 26);
    if (x & 8192) r += leaf_helper(r + 27); else r -= leaf_helper(r + 28);
    if (x & 16384) r += leaf_helper(r + 29); else r -= leaf_helper(r + 30);
    if (x & 32768) r += leaf_helper(r + 31); else r -= leaf_helper(r + 32);
    return r;
}

extern "C" __declspec(noinline) int merge_a(int x, int y) { return (x * 7 + y * 3) ^ (x - y); }
extern "C" __declspec(noinline) int merge_b(int x, int y) { return (x * 5 + y * 11) + (x ^ y); }
extern "C" __declspec(noinline) int merge_c(int x, int y) { return (x * 13 - y * 2) ^ (x + y); }

__attribute__((annotate("sensitive")))
extern "C" __declspec(noinline) int license_check(int x) { return (x * 33) ^ (x >> 4); }

extern "C" __declspec(noinline) unsigned char narrow8(unsigned char a, unsigned char b) {
    return static_cast<unsigned char>((a + b) ^ 0x5a);
}

extern "C" __declspec(noinline) unsigned short narrow16(unsigned short a, unsigned short b) {
    return static_cast<unsigned short>(a * 7u + (b | 0x1234u));
}

extern "C" __declspec(noinline) int narrow_cmp(unsigned char a, unsigned char b,
                                               unsigned short c, unsigned short d) {
    return (a < b ? 1 : 0) + (c > d ? 1 : 0);
}

extern "C" __declspec(noinline) int stack_noise(int x) {
    volatile int a[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    volatile int b[8] = {8, 7, 6, 5, 4, 3, 2, 1};
    int sum = 0;
    for (int i = 0; i < 8; ++i)
        sum += a[i] * b[(i + x) & 7];
    return sum;
}

extern "C" __declspec(noinline) int use_sealed(std::uint32_t x) {
    return static_cast<int>(sealed_payload[0]) +
           static_cast<int>(sealed_payload[17]) +
           static_cast<int>(sealed_payload[63]) +
           static_cast<int>(x & 1u);
}

extern "C" __declspec(noinline) int use_strings(std::uint32_t x) {
    const char *p = (x & 1u) ? msg0 : msg1;
    const char *q = (x & 2u) ? msg2 : msg3;
    return static_cast<int>(p[x & 15u]) + static_cast<int>(q[(x >> 2) & 15u]) + static_cast<int>(std::strlen(p));
}

struct Base {
    virtual ~Base() = default;
    virtual int eval(int x) const = 0;
};
struct DerivedA : Base {
    int bias;
    explicit DerivedA(int b) : bias(b) {}
    int eval(int x) const override { return x * 3 + bias; }
};
struct DerivedB : Base {
    int bias;
    explicit DerivedB(int b) : bias(b) {}
    int eval(int x) const override { return x * 7 - bias; }
};

extern "C" __declspec(noinline) int dispatch_virtual(int x) {
    DerivedA da(11);
    DerivedB db(5);
    Base *p = (x & 1) ? static_cast<Base *>(&da) : static_cast<Base *>(&db);
    return p->eval(x) + branchy(x);
}

int main() {
    std::uint32_t a = op_chain32(g32, 7u);
    std::uint64_t b = op_chain64(g64, 0x1020304050607080ull);
    int c = branchy(gsel);
    int d = tail_wrapper(c) + tail_sum(9, 0);
    int e = license_check(static_cast<int>(a));
    int f = use_sealed(a) + use_strings(a);
    int g = merge_a(c, 3) + merge_b(c, 5) + merge_c(c, 7);
    int h = dispatch_virtual(c) + stack_noise(c) + many_branches(c) +
            narrow8(static_cast<unsigned char>(a), static_cast<unsigned char>(c)) +
            narrow16(static_cast<unsigned short>(a), static_cast<unsigned short>(c)) +
            narrow_cmp(static_cast<unsigned char>(a), static_cast<unsigned char>(c),
                       static_cast<unsigned short>(a), static_cast<unsigned short>(c));
    std::printf("%08x %016llx %d %d %d %d %d %d\n", a,
                static_cast<unsigned long long>(b), c, d, e, f, g, h);
    return 0;
}
