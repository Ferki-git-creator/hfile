// HFILE
// Tiny HTTP-only fetcher.
// Outputs body to stdout.
//
// URL
//   http://A.B.C.D[:PORT]/path
//   http://[IPv6][:PORT]/path
//   http://A.B.C.D[:PORT]/path|HOST
//   http://[IPv6][:PORT]/path|HOST
//
// NOTES
// - No DNS.
// - No HTTPS.
// - One AF_INET6 socket for IPv6 and IPv4 via v4-mapped.
// - Best effort: IPV6_V6ONLY set to 0.
//
// SUPPORTED
// - Linux: x86_64, aarch64, i386, armv7, riscv64, mips o32
// - Android: main entry (PIE)

typedef unsigned long  u64;
typedef unsigned int   u32;
typedef unsigned short u16;
typedef unsigned char  u8;
typedef long           s64;
typedef unsigned long  usize;

typedef struct {
    const char *p;
    usize n;
} HfStr;

typedef struct {
    u16 port;
    HfStr path;
    HfStr host_hdr;
    u8 addr16[16];
} HfUrl;

typedef struct {
    u16 sin6_family;
    u16 sin6_port;
    u32 sin6_flowinfo;
    u8  sin6_addr[16];
    u32 sin6_scope_id;
} HfSockaddrIn6;

typedef enum {
    HF_OK = 0,
    HF_USAGE = 1,
    HF_BADURL = 2,
    HF_NET = 3,
    HF_IO = 4,
    HF_HTTP = 5
} HfRc;

typedef enum {
    HF_AF_INET6 = 10,
    HF_SOCK_STREAM = 1
} HfSockConst;

typedef enum {
    HF_IPPROTO_IPV6 = 41,
    HF_IPV6_V6ONLY  = 26
} HfIpv6Const;

/* =========================
   SYSCALL ABI
   ========================= */

#if defined(__x86_64__)

// SYSCALL NUMBERS
enum {
    HF_SYS_READ       = 0x0,
    HF_SYS_WRITE      = 0x1,
    HF_SYS_CLOSE      = 0x3,
    HF_SYS_EXIT       = 0x3c,
    HF_SYS_SOCKET     = 0x29,
    HF_SYS_CONNECT    = 0x2a,
    HF_SYS_SETSOCKOPT = 0x36
};

static inline s64 hf_sys1(u64 n, u64 a1)
{
    s64 r;

    __asm__ volatile(
        "syscall"
        : "=a"(r)
        : "a"(n), "D"(a1)
        : "rcx", "r11", "memory"
    );

    return r;
}

static inline s64 hf_sys3(u64 n, u64 a1, u64 a2, u64 a3)
{
    s64 r;

    __asm__ volatile(
        "syscall"
        : "=a"(r)
        : "a"(n), "D"(a1), "S"(a2), "d"(a3)
        : "rcx", "r11", "memory"
    );

    return r;
}

static inline s64 hf_sys5(u64 n, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5)
{
    s64 r;
    register u64 r10 __asm__("r10") = a4;
    register u64 r8  __asm__("r8")  = a5;

    __asm__ volatile(
        "syscall"
        : "=a"(r)
        : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8)
        : "rcx", "r11", "memory"
    );

    return r;
}

#elif defined(__aarch64__)

// SYSCALL NUMBERS
enum {
    HF_SYS_READ       = 0x3f,
    HF_SYS_WRITE      = 0x40,
    HF_SYS_CLOSE      = 0x39,
    HF_SYS_EXIT       = 0x5d,
    HF_SYS_SOCKET     = 0xc6,
    HF_SYS_CONNECT    = 0xcb,
    HF_SYS_SETSOCKOPT = 0xd0
};

static inline s64 hf_sys1(u64 n, u64 a1)
{
    register u64 x8 __asm__("x8") = n;
    register u64 x0 __asm__("x0") = a1;

    __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8) : "memory");

    return (s64)x0;
}

static inline s64 hf_sys3(u64 n, u64 a1, u64 a2, u64 a3)
{
    register u64 x8 __asm__("x8") = n;
    register u64 x0 __asm__("x0") = a1;
    register u64 x1 __asm__("x1") = a2;
    register u64 x2 __asm__("x2") = a3;

    __asm__ volatile("svc 0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");

    return (s64)x0;
}

static inline s64 hf_sys5(u64 n, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5)
{
    register u64 x8 __asm__("x8") = n;
    register u64 x0 __asm__("x0") = a1;
    register u64 x1 __asm__("x1") = a2;
    register u64 x2 __asm__("x2") = a3;
    register u64 x3 __asm__("x3") = a4;
    register u64 x4 __asm__("x4") = a5;

    __asm__ volatile("svc 0"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory");

    return (s64)x0;
}

#elif defined(__i386__)

// SYSCALL NUMBERS
enum {
    HF_SYS_EXIT       = 0x1,
    HF_SYS_READ       = 0x3,
    HF_SYS_WRITE      = 0x4,
    HF_SYS_CLOSE      = 0x6,
    HF_SYS_SOCKETCALL = 0x66
};

// SOCKETCALL OPS
enum {
    HF_SC_SOCKET     = 0x1,
    HF_SC_CONNECT    = 0x3,
    HF_SC_SETSOCKOPT = 0xe
};

static inline s64 hf_sys1(u64 n, u64 a1)
{
    s64 r;

    __asm__ volatile(
        "int $0x80"
        : "=a"(r)
        : "a"(n), "b"(a1)
        : "memory"
    );

    return r;
}

static inline s64 hf_sys3(u64 n, u64 a1, u64 a2, u64 a3)
{
    s64 r;

    __asm__ volatile(
        "int $0x80"
        : "=a"(r)
        : "a"(n), "b"(a1), "c"(a2), "d"(a3)
        : "memory"
    );

    return r;
}

static inline s64 hf_sys_socketcall(u64 call, u64 args_ptr)
{
    s64 r;

    __asm__ volatile(
        "int $0x80"
        : "=a"(r)
        : "a"((u64)HF_SYS_SOCKETCALL), "b"(call), "c"(args_ptr)
        : "memory"
    );

    return r;
}

static inline s64 hf_sys5(u64 n, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5)
{
    // UNUSED
    (void)n;
    (void)a1;
    (void)a2;
    (void)a3;
    (void)a4;
    (void)a5;

    return -1;
}

#elif defined(__arm__)

// SYSCALL NUMBERS
enum {
    HF_SYS_EXIT       = 0x1,
    HF_SYS_READ       = 0x3,
    HF_SYS_WRITE      = 0x4,
    HF_SYS_CLOSE      = 0x6,
    HF_SYS_SOCKET     = 0x119, // 281
    HF_SYS_CONNECT    = 0x11b, // 283
    HF_SYS_SETSOCKOPT = 0x126  // 294
};

static inline s64 hf_sys1(u64 n, u64 a1)
{
    register u64 r7 __asm__("r7") = n;
    register u64 r0 __asm__("r0") = a1;

    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7) : "memory");

    return (s64)r0;
}

static inline s64 hf_sys3(u64 n, u64 a1, u64 a2, u64 a3)
{
    register u64 r7 __asm__("r7") = n;
    register u64 r0 __asm__("r0") = a1;
    register u64 r1 __asm__("r1") = a2;
    register u64 r2 __asm__("r2") = a3;

    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory");

    return (s64)r0;
}

static inline s64 hf_sys5(u64 n, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5)
{
    register u64 r7 __asm__("r7") = n;
    register u64 r0 __asm__("r0") = a1;
    register u64 r1 __asm__("r1") = a2;
    register u64 r2 __asm__("r2") = a3;
    register u64 r3 __asm__("r3") = a4;
    register u64 r4 __asm__("r4") = a5;

    __asm__ volatile("svc 0"
        : "+r"(r0)
        : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r7)
        : "memory");

    return (s64)r0;
}

#elif defined(__riscv) && (__riscv_xlen == 64)

// SYSCALL NUMBERS
enum {
    HF_SYS_READ       = 0x3f,
    HF_SYS_WRITE      = 0x40,
    HF_SYS_CLOSE      = 0x39,
    HF_SYS_EXIT       = 0x5d,
    HF_SYS_SOCKET     = 0xc6,
    HF_SYS_CONNECT    = 0xcb,
    HF_SYS_SETSOCKOPT = 0xd0
};

static inline s64 hf_sys1(u64 n, u64 a1)
{
    register u64 a7 __asm__("a7") = n;
    register u64 a0 __asm__("a0") = a1;

    __asm__ volatile("ecall" : "+r"(a0) : "r"(a7) : "memory");

    return (s64)a0;
}

static inline s64 hf_sys3(u64 n, u64 a1, u64 a2, u64 a3)
{
    register u64 a7 __asm__("a7") = n;
    register u64 a0 __asm__("a0") = a1;
    register u64 a1r __asm__("a1") = a2;
    register u64 a2r __asm__("a2") = a3;

    __asm__ volatile("ecall" : "+r"(a0) : "r"(a1r), "r"(a2r), "r"(a7) : "memory");

    return (s64)a0;
}

static inline s64 hf_sys5(u64 n, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5)
{
    register u64 a7 __asm__("a7") = n;
    register u64 a0 __asm__("a0") = a1;
    register u64 a1r __asm__("a1") = a2;
    register u64 a2r __asm__("a2") = a3;
    register u64 a3r __asm__("a3") = a4;
    register u64 a4r __asm__("a4") = a5;

    __asm__ volatile("ecall"
        : "+r"(a0)
        : "r"(a1r), "r"(a2r), "r"(a3r), "r"(a4r), "r"(a7)
        : "memory");

    return (s64)a0;
}

#elif defined(__mips__) && !defined(__mips64)

// SYSCALL NUMBERS mips o32
enum {
    HF_SYS_EXIT       = 0x0fa1, // 4001
    HF_SYS_READ       = 0x0fa3, // 4003
    HF_SYS_WRITE      = 0x0fa4, // 4004
    HF_SYS_CLOSE      = 0x0fa6, // 4006
    HF_SYS_CONNECT    = 0x104a, // 4170
    HF_SYS_SETSOCKOPT = 0x1055, // 4181
    HF_SYS_SOCKET     = 0x1057  // 4183
};

// INTERNAL
// MIPS error: a3 nonzero, v0 is errno.
static inline s64 hf_mips_sys1(u64 n, u64 a1)
{
    register u64 v0 __asm__("$2") = n;
    register u64 a0 __asm__("$4") = a1;
    register u64 a3 __asm__("$7");

    __asm__ volatile(
        "syscall\n\t"
        : "+r"(v0), "+r"(a0), "=r"(a3)
        :
        : "memory"
    );

    if (a3) {
        v0 = (u64)(0 - v0);
    }

    return (s64)v0;
}

static inline s64 hf_mips_sys3(u64 n, u64 a1, u64 a2, u64 a3i)
{
    register u64 v0 __asm__("$2") = n;
    register u64 a0 __asm__("$4") = a1;
    register u64 a1r __asm__("$5") = a2;
    register u64 a2r __asm__("$6") = a3i;
    register u64 a3 __asm__("$7");

    __asm__ volatile(
        "syscall\n\t"
        : "+r"(v0), "+r"(a0), "+r"(a1r), "+r"(a2r), "=r"(a3)
        :
        : "memory"
    );

    if (a3) {
        v0 = (u64)(0 - v0);
    }

    return (s64)v0;
}

// INTERNAL
// o32: arg5 goes on stack.
static inline s64 hf_mips_sys5(u64 n, u64 a1, u64 a2, u64 a3i, u64 a4, u64 a5)
{
    register u64 v0 __asm__("$2") = n;
    register u64 a0 __asm__("$4") = a1;
    register u64 a1r __asm__("$5") = a2;
    register u64 a2r __asm__("$6") = a3i;
    register u64 a3r __asm__("$7") = a4;
    register u64 a3e __asm__("$7");

    __asm__ volatile(
        "addiu $sp, $sp, -32\n\t"
        "sw %5, 16($sp)\n\t"
        "syscall\n\t"
        "addiu $sp, $sp, 32\n\t"
        : "+r"(v0), "+r"(a0), "+r"(a1r), "+r"(a2r), "+r"(a3r), "=r"(a3e)
        : "r"(a5)
        : "memory"
    );

    if (a3e) {
        v0 = (u64)(0 - v0);
    }

    return (s64)v0;
}

static inline s64 hf_sys1(u64 n, u64 a1) { return hf_mips_sys1(n, a1); }
static inline s64 hf_sys3(u64 n, u64 a1, u64 a2, u64 a3) { return hf_mips_sys3(n, a1, a2, a3); }
static inline s64 hf_sys5(u64 n, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) { return hf_mips_sys5(n, a1, a2, a3, a4, a5); }

#else
#error Unsupported arch
#endif

/* =========================
   CORE HELPERS
   ========================= */

static inline u16 hf_htons16(u16 x)
{
    u16 y;

    y = (u16)((x << 8) | (x >> 8));

    return y;
}

static inline int hf_is_digit(char c)
{
    int ok;

    ok = 0;

    if (c >= '0') {
        if (c <= '9') {
            ok = 1;
        } else {
            ok = 0;
        }
    } else {
        ok = 0;
    }

    return ok;
}

static inline int hf_is_hex(char c)
{
    int ok;

    ok = 0;

    if (c >= '0' && c <= '9') {
        ok = 1;
    } else if (c >= 'a' && c <= 'f') {
        ok = 1;
    } else if (c >= 'A' && c <= 'F') {
        ok = 1;
    } else {
        ok = 0;
    }

    return ok;
}

static inline u8 hf_hex_val(char c)
{
    u8 v;

    v = 0;

    if (c >= '0' && c <= '9') {
        v = (u8)(c - '0');
    } else if (c >= 'a' && c <= 'f') {
        v = (u8)(c - 'a' + 10);
    } else {
        v = (u8)(c - 'A' + 10);
    }

    return v;
}

// INTERNAL
// Tiny prefix check.
static int hf_starts_with(const char *s, const char *pfx)
{
    int ok;
    usize i;

    ok = 1;
    i = 0;

    // Scan prefix
    while (ok) {
        if (pfx[i] == 0) {
            ok = 1;
        } else {
            if (s[i] == pfx[i]) {
                i++;
            } else {
                ok = 0;
            }
        }

        // Stop when prefix ends
        if (pfx[i] == 0) {
            ok = ok;
            break;
        }
    }

    return ok;
}

// INTERNAL
// Write all bytes.
static int hf_write_all(int fd, const void *buf, usize n)
{
    int ok;
    const u8 *p;
    usize left;

    ok = 1;
    p = (const u8 *)buf;
    left = n;

    while (left) {
        s64 w;

        w = hf_sys3((u64)HF_SYS_WRITE, (u64)fd, (u64)p, (u64)left);

        if (w > 0) {
            p += (usize)w;
            left -= (usize)w;
        } else {
            ok = 0;
            left = 0;
        }
    }

    return ok;
}

// INTERNAL
// Write a slice.
static int hf_write_str(int fd, HfStr s)
{
    int ok;

    ok = hf_write_all(fd, s.p, s.n);

    return ok;
}

// INTERNAL
// Parse port.
static int hf_parse_u16(const char *p, usize n, u16 *out)
{
    int ok;
    u32 v;
    usize i;

    ok = 1;
    v = 0;
    i = 0;

    if (n == 0) {
        ok = 0;
    } else {
        ok = ok;
    }

    while (ok) {
        if (i < n) {
            char c;

            c = p[i];

            if (hf_is_digit(c)) {
                v = v * 10u + (u32)(c - '0');
                if (v > 65535u) {
                    ok = 0;
                } else {
                    ok = ok;
                }
            } else {
                ok = 0;
            }

            i++;
        } else {
            break;
        }
    }

    if (ok) {
        *out = (u16)v;
    } else {
        ok = 0;
    }

    return ok;
}

// INTERNAL
// Parse IPv4 into 4 bytes.
static int hf_parse_ipv4_bytes(const char *p, usize n, u8 out4[4])
{
    int ok;
    u32 acc;
    int part;
    int have;
    usize i;

    ok = 1;
    acc = 0;
    part = 0;
    have = 0;
    i = 0;

    while (ok) {
        if (i < n) {
            char c;

            c = p[i];

            if (hf_is_digit(c)) {
                acc = acc * 10u + (u32)(c - '0');
                if (acc > 255u) {
                    ok = 0;
                } else {
                    have = 1;
                }
            } else if (c == '.') {
                if (have) {
                    if (part < 3) {
                        out4[part] = (u8)acc;
                        part++;
                        acc = 0;
                        have = 0;
                    } else {
                        ok = 0;
                    }
                } else {
                    ok = 0;
                }
            } else {
                ok = 0;
            }

            i++;
        } else {
            break;
        }
    }

    if (ok) {
        if (have) {
            if (part == 3) {
                out4[3] = (u8)acc;
            } else {
                ok = 0;
            }
        } else {
            ok = 0;
        }
    } else {
        ok = 0;
    }

    return ok;
}

// INTERNAL
// Parse IPv6 inside brackets.
// Supports :: compression.
static int hf_parse_ipv6(const char *p, usize n, u8 out16[16])
{
    int ok;
    u16 groups[8];
    int gcount;
    int zpos;
    usize i;
    int k;

    ok = 1;
    gcount = 0;
    zpos = -1;
    i = 0;

    // Init groups
    k = 0;
    while (k < 8) {
        groups[k] = 0;
        k++;
    }

    if (n == 0) {
        ok = 0;
    } else {
        ok = ok;
    }

    // Parse groups
    while (ok) {
        if (i < n) {
            if (p[i] == ':') {
                if ((i + 1) < n) {
                    if (p[i + 1] == ':') {
                        if (zpos < 0) {
                            zpos = gcount;
                            i += 2;
                            if (i >= n) {
                                // End
                                i = n;
                            } else {
                                ok = ok;
                            }
                        } else {
                            ok = 0;
                        }
                    } else {
                        ok = 0;
                    }
                } else {
                    ok = 0;
                }
            } else {
                u32 v;
                int digs;

                v = 0;
                digs = 0;

                while (ok) {
                    if (i < n) {
                        if (hf_is_hex(p[i])) {
                            v = (v << 4) | (u32)hf_hex_val(p[i]);
                            digs++;
                            if (digs > 4) {
                                ok = 0;
                            } else {
                                i++;
                            }
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                }

                if (ok) {
                    if (digs == 0) {
                        ok = 0;
                    } else if (gcount >= 8) {
                        ok = 0;
                    } else {
                        groups[gcount] = (u16)v;
                        gcount++;
                    }
                } else {
                    ok = 0;
                }

                if (ok) {
                    if (i < n) {
                        if (p[i] == ':') {
                            if ((i + 1) < n) {
                                if (p[i + 1] == ':') {
                                    if (zpos < 0) {
                                        zpos = gcount;
                                        i += 2;
                                        if (i >= n) {
                                            i = n;
                                        } else {
                                            ok = ok;
                                        }
                                    } else {
                                        ok = 0;
                                    }
                                } else {
                                    i++;
                                }
                            } else {
                                i++;
                            }
                        } else {
                            ok = 0;
                        }
                    } else {
                        ok = ok;
                    }
                } else {
                    ok = 0;
                }
            }
        } else {
            break;
        }
    }

    // Expand ::
    if (ok) {
        if (zpos >= 0) {
            int need;
            int tail;

            need = 8 - gcount;
            tail = gcount - zpos;

            // Move tail to end
            k = 0;
            while (k < tail) {
                groups[7 - k] = groups[zpos + tail - 1 - k];
                k++;
            }

            // Zero gap
            k = 0;
            while (k < need) {
                groups[zpos + k] = 0;
                k++;
            }

            gcount = 8;
        } else {
            ok = ok;
        }
    } else {
        ok = 0;
    }

    // Must be 8 groups
    if (ok) {
        if (gcount == 8) {
            k = 0;
            while (k < 8) {
                out16[k * 2 + 0] = (u8)(groups[k] >> 8);
                out16[k * 2 + 1] = (u8)(groups[k] & 0xff);
                k++;
            }
        } else {
            ok = 0;
        }
    } else {
        ok = 0;
    }

    return ok;
}

// INTERNAL
// Parse URL into addr16, port, path, host header.
static int hf_parse_url(const char *url, HfUrl *u)
{
    int ok;
    const char *p;
    const char *host0;
    const char *host1;
    const char *port0;
    const char *port1;
    const char *path0;
    const char *path1;
    const char *hdr0;
    const char *hdr1;
    u8 v4[4];
    int i;

    ok = 1;
    p = url;

    // Prefix
    if (!hf_starts_with(url, "http://")) {
        ok = 0;
    } else {
        p = url + 7;
    }

    // Default port
    u->port = 80;

    // IPv6 in brackets
    if (ok) {
        if (*p == '[') {
            p++;
            host0 = p;

            while (*p && *p != ']') {
                p++;
            }

            host1 = p;

            if (*p != ']') {
                ok = 0;
            } else {
                p++;
            }

            if (ok) {
                if (!hf_parse_ipv6(host0, (usize)(host1 - host0), u->addr16)) {
                    ok = 0;
                } else {
                    ok = ok;
                }
            } else {
                ok = 0;
            }

            // Default Host header: bracketed literal
            hdr0 = host0 - 1;
            hdr1 = host1 + 1;

            // Optional port
            if (ok) {
                if (*p == ':') {
                    p++;
                    port0 = p;

                    while (*p && *p != '/') {
                        p++;
                    }

                    port1 = p;

                    if (port1 == port0) {
                        ok = 0;
                    } else if (!hf_parse_u16(port0, (usize)(port1 - port0), &u->port)) {
                        ok = 0;
                    } else {
                        ok = ok;
                    }
                } else {
                    ok = ok;
                }
            } else {
                ok = 0;
            }

            // Path
            if (ok) {
                if (*p == '/') {
                    path0 = p;

                    while (*p && *p != '|') {
                        p++;
                    }

                    path1 = p;
                } else {
                    path0 = "/";
                    path1 = path0 + 1;
                }

                // Optional Host override
                if (*p == '|') {
                    p++;
                    hdr0 = p;

                    while (*p) {
                        p++;
                    }

                    hdr1 = p;

                    if (hdr1 == hdr0) {
                        ok = 0;
                    } else {
                        ok = ok;
                    }
                } else {
                    ok = ok;
                }

                u->path.p = path0;
                u->path.n = (usize)(path1 - path0);
                u->host_hdr.p = hdr0;
                u->host_hdr.n = (usize)(hdr1 - hdr0);
            } else {
                ok = 0;
            }
        } else {
            ok = ok;
        }
    } else {
        ok = 0;
    }

    // IPv4 literal
    if (ok) {
        if (url + 7 == p) {
            host0 = p;

            while (*p && *p != ':' && *p != '/') {
                p++;
            }

            host1 = p;

            if (host1 == host0) {
                ok = 0;
            } else if (!hf_parse_ipv4_bytes(host0, (usize)(host1 - host0), v4)) {
                ok = 0;
            } else {
                // ::ffff mapping
                i = 0;
                while (i < 10) {
                    u->addr16[i] = 0;
                    i++;
                }
                u->addr16[10] = 0xff;
                u->addr16[11] = 0xff;
                u->addr16[12] = v4[0];
                u->addr16[13] = v4[1];
                u->addr16[14] = v4[2];
                u->addr16[15] = v4[3];
            }

            hdr0 = host0;
            hdr1 = host1;

            // Optional port
            if (ok) {
                if (*p == ':') {
                    p++;
                    port0 = p;

                    while (*p && *p != '/') {
                        p++;
                    }

                    port1 = p;

                    if (port1 == port0) {
                        ok = 0;
                    } else if (!hf_parse_u16(port0, (usize)(port1 - port0), &u->port)) {
                        ok = 0;
                    } else {
                        ok = ok;
                    }
                } else {
                    ok = ok;
                }
            } else {
                ok = 0;
            }

            // Path
            if (ok) {
                if (*p == '/') {
                    path0 = p;

                    while (*p && *p != '|') {
                        p++;
                    }

                    path1 = p;
                } else {
                    path0 = "/";
                    path1 = path0 + 1;
                }

                // Optional Host override
                if (*p == '|') {
                    p++;
                    hdr0 = p;

                    while (*p) {
                        p++;
                    }

                    hdr1 = p;

                    if (hdr1 == hdr0) {
                        ok = 0;
                    } else {
                        ok = ok;
                    }
                } else {
                    ok = ok;
                }

                u->path.p = path0;
                u->path.n = (usize)(path1 - path0);
                u->host_hdr.p = hdr0;
                u->host_hdr.n = (usize)(hdr1 - hdr0);
            } else {
                ok = 0;
            }
        } else {
            ok = ok;
        }
    } else {
        ok = 0;
    }

    return ok;
}

// INTERNAL
// Create AF_INET6 socket.
static int hf_open_socket(void)
{
    int fd;
    int rc;

    fd = -1;
    rc = 0;

#if defined(__i386__)
    // socketcall args
    {
        u32 args[3];

        args[0] = (u32)HF_AF_INET6;
        args[1] = (u32)HF_SOCK_STREAM;
        args[2] = 0;

        fd = (int)hf_sys_socketcall((u64)HF_SC_SOCKET, (u64)&args[0]);
    }
#else
    fd = (int)hf_sys3((u64)HF_SYS_SOCKET, (u64)HF_AF_INET6, (u64)HF_SOCK_STREAM, 0);
#endif

    if (fd < 0) {
        rc = -1;
    } else {
        rc = 0;
    }

    return fd;
}

// INTERNAL
// Best effort: allow v4-mapped.
static void hf_set_v6only0(int sock)
{
    u32 v6only0;

    v6only0 = 0;

#if defined(__i386__)
    {
        u32 args[5];

        args[0] = (u32)sock;
        args[1] = (u32)HF_IPPROTO_IPV6;
        args[2] = (u32)HF_IPV6_V6ONLY;
        args[3] = (u32)(u64)&v6only0;
        args[4] = (u32)sizeof(v6only0);

        (void)hf_sys_socketcall((u64)HF_SC_SETSOCKOPT, (u64)&args[0]);
    }
#else
    (void)hf_sys5((u64)HF_SYS_SETSOCKOPT,
                  (u64)sock,
                  (u64)HF_IPPROTO_IPV6,
                  (u64)HF_IPV6_V6ONLY,
                  (u64)&v6only0,
                  (u64)sizeof(v6only0));
#endif
}

// INTERNAL
// Connect to address.
static int hf_connect(int sock, const HfUrl *u)
{
    int ok;
    HfSockaddrIn6 sa;
    int i;

    ok = 1;

    // Fill sockaddr_in6
    sa.sin6_family = (u16)HF_AF_INET6;
    sa.sin6_port = hf_htons16(u->port);
    sa.sin6_flowinfo = 0;
    i = 0;
    while (i < 16) {
        sa.sin6_addr[i] = u->addr16[i];
        i++;
    }
    sa.sin6_scope_id = 0;

#if defined(__i386__)
    {
        u32 args[3];

        args[0] = (u32)sock;
        args[1] = (u32)(u64)&sa;
        args[2] = (u32)sizeof(sa);

        if (hf_sys_socketcall((u64)HF_SC_CONNECT, (u64)&args[0]) < 0) {
            ok = 0;
        } else {
            ok = ok;
        }
    }
#else
    if (hf_sys3((u64)HF_SYS_CONNECT, (u64)sock, (u64)&sa, (u64)sizeof(sa)) < 0) {
        ok = 0;
    } else {
        ok = ok;
    }
#endif

    return ok;
}

// INTERNAL
// Send request.
static int hf_send_get(int sock, const HfUrl *u)
{
    int ok;

    // Request parts
    static const char P0[] = "GET ";
    static const char P1[] = " HTTP/1.0\r\nHost: ";
    static const char P2[] = "\r\nConnection: close\r\n\r\n";

    ok = 1;

    if (!hf_write_all(sock, P0, sizeof(P0) - 1)) {
        ok = 0;
    } else if (!hf_write_str(sock, u->path)) {
        ok = 0;
    } else if (!hf_write_all(sock, P1, sizeof(P1) - 1)) {
        ok = 0;
    } else if (!hf_write_str(sock, u->host_hdr)) {
        ok = 0;
    } else if (!hf_write_all(sock, P2, sizeof(P2) - 1)) {
        ok = 0;
    } else {
        ok = ok;
    }

    return ok;
}

// INTERNAL
// Read headers, write first body bytes after marker.
static int hf_skip_headers_and_write(int sock, u8 *buf, usize cap, usize *have_out)
{
    int ok;
    usize have;
    int done;

    ok = 1;
    have = 0;
    done = 0;

    while (ok) {
        if (done) {
            // Done
            break;
        } else {
            ok = ok;
        }

        if (have == cap) {
            ok = 0;
        } else {
            s64 r;

            r = hf_sys3((u64)HF_SYS_READ, (u64)sock, (u64)(buf + have), (u64)(cap - have));

            if (r > 0) {
                have += (usize)r;
            } else {
                ok = 0;
            }
        }

        if (ok) {
            usize i;
            int found;

            i = 0;
            found = 0;

            // Scan for CRLFCRLF
            while (!found) {
                if ((i + 3) < have) {
                    if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
                        usize off;
                        usize n;

                        off = i + 4;
                        n = have - off;

                        if (n) {
                            if (!hf_write_all(1, buf + off, n)) {
                                ok = 0;
                            } else {
                                ok = ok;
                            }
                        } else {
                            ok = ok;
                        }

                        found = 1;
                        done = 1;
                    } else {
                        i++;
                    }
                } else {
                    found = 1;
                }
            }
        } else {
            ok = 0;
        }
    }

    *have_out = have;

    return ok;
}

// INTERNAL
// Stream body to stdout.
static int hf_stream_body(int sock, u8 *buf, usize cap)
{
    int ok;

    ok = 1;

    while (ok) {
        s64 r;

        r = hf_sys3((u64)HF_SYS_READ, (u64)sock, (u64)buf, (u64)cap);

        if (r == 0) {
            // EOF
            ok = ok;
            break;
        } else if (r > 0) {
            if (!hf_write_all(1, buf, (usize)r)) {
                ok = 0;
            } else {
                ok = ok;
            }
        } else {
            ok = 0;
        }
    }

    return ok;
}

// DOWNLOAD
static int hf_download_http(const char *url)
{
    int rc;
    int sock;
    HfUrl u;
    u8 buf[8192];
    usize have;

    rc = HF_OK;
    sock = -1;
    have = 0;

    // Parse URL
    if (!hf_parse_url(url, &u)) {
        rc = HF_BADURL;
    } else {
        rc = rc;
    }

    // Socket
    if (rc == HF_OK) {
        sock = hf_open_socket();
        if (sock < 0) {
            rc = HF_NET;
        } else {
            rc = rc;
        }
    } else {
        rc = rc;
    }

    // v6only
    if (rc == HF_OK) {
        hf_set_v6only0(sock);
    } else {
        rc = rc;
    }

    // Connect
    if (rc == HF_OK) {
        if (!hf_connect(sock, &u)) {
            rc = HF_NET;
        } else {
            rc = rc;
        }
    } else {
        rc = rc;
    }

    // Request
    if (rc == HF_OK) {
        if (!hf_send_get(sock, &u)) {
            rc = HF_NET;
        } else {
            rc = rc;
        }
    } else {
        rc = rc;
    }

    // Headers
    if (rc == HF_OK) {
        if (!hf_skip_headers_and_write(sock, buf, (usize)sizeof(buf), &have)) {
            rc = HF_HTTP;
        } else {
            rc = rc;
        }
    } else {
        rc = rc;
    }

    // Body
    if (rc == HF_OK) {
        if (!hf_stream_body(sock, buf, (usize)sizeof(buf))) {
            rc = HF_NET;
        } else {
            rc = rc;
        }
    } else {
        rc = rc;
    }

    // Close
    if (sock >= 0) {
        (void)hf_sys1((u64)HF_SYS_CLOSE, (u64)sock);
    } else {
        rc = rc;
    }

    return rc;
}

// MAIN LOGIC
static int hfile_run(int argc, char **argv)
{
    int rc;

    rc = HF_OK;

    if (argc != 2) {
        rc = HF_USAGE;
    } else {
        rc = hf_download_http(argv[1]);
    }

    return rc;
}

/* =========================
   ENTRYPOINT
   ========================= */

#if defined(__ANDROID__)

// ANDROID ENTRY
int main(int argc, char **argv)
{
    int rc;

    rc = hfile_run(argc, argv);

    return rc;
}

#else

static int hfile_entry(int argc, char **argv)
{
    int rc;

    rc = hfile_run(argc, argv);

    return rc;
}

#if defined(__x86_64__)

__asm__(
".global _start\n"
"_start:\n"
"    mov (%rsp), %rdi\n"
"    lea 8(%rsp), %rsi\n"
"    call hfile_entry\n"
"    mov %rax, %rdi\n"
"    mov $0x3c, %rax\n"
"    syscall\n"
);

#elif defined(__aarch64__)

__asm__(
".global _start\n"
"_start:\n"
"    mov x2, sp\n"
"    ldr x0, [x2]\n"
"    add x1, x2, #8\n"
"    bl hfile_entry\n"
"    mov x8, #0x5d\n"
"    svc #0\n"
);

#elif defined(__i386__)

__asm__(
".global _start\n"
"_start:\n"
"    mov (%esp), %eax\n"
"    lea 4(%esp), %edx\n"
"    push %edx\n"
"    push %eax\n"
"    call hfile_entry\n"
"    add $8, %esp\n"
"    mov %eax, %ebx\n"
"    mov $0x1, %eax\n"
"    int $0x80\n"
);

#elif defined(__arm__)

__asm__(
".global _start\n"
"_start:\n"
"    mov r2, sp\n"
"    ldr r0, [r2]\n"
"    add r1, r2, #4\n"
"    bl hfile_entry\n"
"    mov r7, #0x1\n"
"    svc 0\n"
);

#elif defined(__riscv) && (__riscv_xlen == 64)

__asm__(
".global _start\n"
"_start:\n"
"    mv a2, sp\n"
"    ld a0, 0(a2)\n"
"    addi a1, a2, 8\n"
"    call hfile_entry\n"
"    li a7, 0x5d\n"
"    ecall\n"
);

#elif defined(__mips__) && !defined(__mips64)

__asm__(
".global _start\n"
"_start:\n"
"    move $t0, $sp\n"
"    lw   $a0, 0($t0)\n"
"    addiu $a1, $t0, 4\n"
"    jal  hfile_entry\n"
"    nop\n"
"    move $a0, $v0\n"
"    li   $v0, 0x0fa1\n"
"    syscall\n"
);

#endif

#endif