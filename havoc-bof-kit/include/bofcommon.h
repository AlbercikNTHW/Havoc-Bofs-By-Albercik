/*
 * bofcommon.h - tiny freestanding runtime shared by the havoc-bof-kit BOFs.
 *
 * Why this exists:
 *   - Havoc packs arguments as: <u32 total_size> followed by length-prefixed
 *     strings / plain integers, while `inline-execute file.o arg1 arg2` passes
 *     the raw command line as a plain string, and Cobalt Strike's bof_pack has
 *     no leading total_size.  The parser below accepts all three forms.
 *   - BOFs are loaded as COFF without a C runtime, so no libc calls and no
 *     .bss sections (Havoc's COFF loader allocates SizeOfRawData only).
 */
#ifndef BOFCOMMON_H
#define BOFCOMMON_H

#include <windows.h>

/* Zero-initialised globals must live in .data, because .bss is not backed by
 * raw data in a COFF object and Havoc's loader ignores VirtualSize. */
#ifndef BOF_DATA
#define BOF_DATA __attribute__((section(".data")))
#endif

#define BA_SLOTS 4
#define BA_LEN   512

typedef struct {
    const char *args;
    int         len;
    int         pos;        /* cursor for packed modes */
    int         mode;       /* 0 raw text, 1 havoc (4-byte header), 2 cs packed */
    int         raw_pos;
    int         next_slot;
    char        slots[BA_SLOTS][BA_LEN];
} bof_args_state;

static bof_args_state g_bof_args BOF_DATA;

/* ------------------------------------------------------------------ */
/* freestanding memory/string helpers (no libc)                        */
/* ------------------------------------------------------------------ */

static void bof_zero(void *dst, size_t n)
{
    unsigned char *p = (unsigned char *)dst;
    while (n--) {
        *p++ = 0;
    }
}

static void bof_memcopy(void *dst, const void *src, size_t n)
{
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (n--) {
        *d++ = *s++;
    }
}

static size_t bof_slen(const char *s)
{
    size_t n = 0;
    if (!s) {
        return 0;
    }
    while (s[n]) {
        n++;
    }
    return n;
}

static int bof_tolower(int c)
{
    if (c >= 'A' && c <= 'Z') {
        return c - 'A' + 'a';
    }
    return c;
}

static int bof_scmp(const char *a, const char *b)
{
    if (!a) a = "";
    if (!b) b = "";
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

static int bof_sicmp(const char *a, const char *b)
{
    if (!a) a = "";
    if (!b) b = "";
    while (*a && bof_tolower((unsigned char)*a) == bof_tolower((unsigned char)*b)) {
        a++;
        b++;
    }
    return bof_tolower((unsigned char)*a) - bof_tolower((unsigned char)*b);
}

static int bof_sicmpn(const char *a, const char *b, size_t n)
{
    if (!a) a = "";
    if (!b) b = "";
    while (n && *a && bof_tolower((unsigned char)*a) == bof_tolower((unsigned char)*b)) {
        a++;
        b++;
        n--;
    }
    if (n == 0) {
        return 0;
    }
    return bof_tolower((unsigned char)*a) - bof_tolower((unsigned char)*b);
}

static int bof_contains_ci(const char *hay, const char *needle)
{
    size_t i;
    if (!needle || !needle[0]) {
        return 1;
    }
    if (!hay) {
        return 0;
    }
    for (; *hay; hay++) {
        for (i = 0; needle[i]; i++) {
            if (bof_tolower((unsigned char)hay[i]) != bof_tolower((unsigned char)needle[i])) {
                break;
            }
        }
        if (!needle[i]) {
            return 1;
        }
        if (!hay[i]) {
            break;
        }
    }
    return 0;
}

static void bof_scpy(char *dst, size_t cap, const char *src)
{
    size_t i = 0;
    if (!dst || cap == 0) {
        return;
    }
    if (src) {
        while (src[i] && i + 1 < cap) {
            dst[i] = src[i];
            i++;
        }
    }
    dst[i] = 0;
}

static void bof_scat(char *dst, size_t cap, const char *src)
{
    size_t n;
    if (!dst || cap == 0 || !src) {
        return;
    }
    n = bof_slen(dst);
    if (n + 1 >= cap) {
        return;
    }
    bof_scpy(dst + n, cap - n, src);
}

static const char *bof_basename(const char *path)
{
    const char *base = path;
    if (!path) {
        return "";
    }
    while (*path) {
        if (*path == '\\' || *path == '/') {
            base = path + 1;
        }
        path++;
    }
    return base;
}

/* Format an unsigned 64-bit integer in decimal. */
static void bof_utoa_u64(unsigned long long v, char *out)
{
    char tmp[24];
    int n = 0;

    if (!out) {
        return;
    }
    if (v == 0) {
        out[0] = '0';
        out[1] = 0;
        return;
    }
    while (v && n < (int)sizeof(tmp)) {
        tmp[n++] = (char)('0' + (unsigned int)(v % 10ULL));
        v /= 10ULL;
    }
    while (n > 0) {
        *out++ = tmp[--n];
    }
    *out = 0;
}

/* Parse a decimal argument as unsigned int, clamp to [lo, hi]; fall back
 * to defval when the string is empty or contains no digits. */
static unsigned int bof_parse_uint(const char *s, unsigned int defval,
                                   unsigned int lo, unsigned int hi)
{
    unsigned long long v = 0;
    int any = 0;

    if (!s) {
        return defval;
    }
    while (*s == ' ' || *s == '\t') {
        s++;
    }
    if (*s == '+') {
        s++;
    }
    while (*s >= '0' && *s <= '9') {
        v = v * 10ULL + (unsigned long long)(*s - '0');
        if (v > 0xFFFFFFFFULL) {
            v = 0xFFFFFFFFULL;
        }
        any = 1;
        s++;
    }
    if (!any) {
        return defval;
    }
    if (v < (unsigned long long)lo) {
        return lo;
    }
    if (v > (unsigned long long)hi) {
        return hi;
    }
    return (unsigned int)v;
}

/* ------------------------------------------------------------------ */
/* UTF-16 <-> UTF-8 helpers for the wide (Unicode) Win32 APIs          */
/* ------------------------------------------------------------------ */

/* Convert a NUL-terminated UTF-16 string (may be NULL) to UTF-8. */
static void bof_w2a(const WCHAR *w, char *out, size_t cap)
{
    size_t o = 0;

    if (!out || cap == 0) {
        return;
    }
    if (!w) {
        out[0] = 0;
        return;
    }
    while (*w) {
        unsigned int c = (unsigned int)(unsigned short)*w++;
        if (c >= 0xD800u && c <= 0xDBFFu && *w >= (WCHAR)0xDC00 && *w <= (WCHAR)0xDFFF) {
            c = 0x10000u + ((c - 0xD800u) << 10) + ((unsigned int)(unsigned short)*w - 0xDC00u);
            w++;
        }
        if (c < 0x80u) {
            if (o + 1 >= cap) break;
            out[o++] = (char)c;
        } else if (c < 0x800u) {
            if (o + 2 >= cap) break;
            out[o++] = (char)(0xC0u | (c >> 6));
            out[o++] = (char)(0x80u | (c & 0x3Fu));
        } else if (c < 0x10000u) {
            if (o + 3 >= cap) break;
            out[o++] = (char)(0xE0u | (c >> 12));
            out[o++] = (char)(0x80u | ((c >> 6) & 0x3Fu));
            out[o++] = (char)(0x80u | (c & 0x3Fu));
        } else {
            if (o + 4 >= cap) break;
            out[o++] = (char)(0xF0u | (c >> 18));
            out[o++] = (char)(0x80u | ((c >> 12) & 0x3Fu));
            out[o++] = (char)(0x80u | ((c >> 6) & 0x3Fu));
            out[o++] = (char)(0x80u | (c & 0x3Fu));
        }
    }
    out[o] = 0;
}

/* Convert a NUL-terminated UTF-8 string (may be NULL) to UTF-16. */
static void bof_a2w(const char *s, WCHAR *out, size_t cap)
{
    size_t o = 0;
    const unsigned char *p = (const unsigned char *)(s ? s : "");

    if (!out || cap == 0) {
        return;
    }
    while (*p && o + 1 < cap) {
        unsigned int c = *p;
        unsigned int cp;

        if (c < 0x80u) {
            cp = c;
            p += 1;
        } else if ((c & 0xE0u) == 0xC0u && (p[1] & 0xC0u) == 0x80u) {
            cp = ((c & 0x1Fu) << 6) | (p[1] & 0x3Fu);
            p += 2;
        } else if ((c & 0xF0u) == 0xE0u && (p[1] & 0xC0u) == 0x80u && (p[2] & 0xC0u) == 0x80u) {
            cp = ((c & 0x0Fu) << 12) | ((p[1] & 0x3Fu) << 6) | (p[2] & 0x3Fu);
            p += 3;
        } else if ((c & 0xF8u) == 0xF0u && (p[1] & 0xC0u) == 0x80u
                   && (p[2] & 0xC0u) == 0x80u && (p[3] & 0xC0u) == 0x80u) {
            cp = ((c & 0x07u) << 18) | ((p[1] & 0x3Fu) << 12)
               | ((p[2] & 0x3Fu) << 6) | (p[3] & 0x3Fu);
            p += 4;
        } else {
            /* Invalid byte: emit '?' and skip it. */
            out[o++] = (WCHAR)'?';
            p += 1;
            continue;
        }

        if (cp >= 0x10000u) {
            if (o + 2 >= cap) break;
            cp -= 0x10000u;
            out[o++] = (WCHAR)(0xD800u + (cp >> 10));
            out[o++] = (WCHAR)(0xDC00u + (cp & 0x3FFu));
        } else {
            out[o++] = (WCHAR)cp;
        }
    }
    out[o] = 0;
}

/* ------------------------------------------------------------------ */
/* argument parser                                                     */
/* ------------------------------------------------------------------ */

static unsigned int ba_rd32(const char *p)
{
    const unsigned char *b = (const unsigned char *)p;
    return (unsigned int)b[0]
         | ((unsigned int)b[1] << 8)
         | ((unsigned int)b[2] << 16)
         | ((unsigned int)b[3] << 24);
}

static int ba_printable4(const char *p)
{
    int i;
    for (i = 0; i < 4; i++) {
        unsigned char c = (unsigned char)p[i];
        if (c != '\t' && c != '\r' && c != '\n' && (c < 0x20 || c > 0x7e)) {
            return 0;
        }
    }
    return 1;
}

/* Returns 1 when [a+start, a+len) is exactly a sequence of <u32 len><bytes>
 * items.  Used to disambiguate a genuine Havoc payload from Cobalt Strike
 * bof_pack data whose first string length happens to equal len - 4. */
static int ba_valid_items(const char *a, int len, int start)
{
    int pos = start;

    while (pos < len) {
        unsigned int l;
        if (pos + 4 > len) {
            return 0;
        }
        l = ba_rd32(a + pos);
        pos += 4;
        if (l > (unsigned int)(len - pos)) {
            return 0;
        }
        pos += (int)l;
    }
    return pos == len;
}

static void ba_init(const char *args, int len)
{
    unsigned int w0;
    int i;

    bof_zero(&g_bof_args, sizeof(g_bof_args));
    g_bof_args.args = args;
    g_bof_args.len  = (args && len > 0) ? len : 0;

    if (!args || len < 4) {
        g_bof_args.mode = 0;
        return;
    }

    w0 = ba_rd32(args);
    if (w0 == (unsigned int)(len - 4) && ba_valid_items(args, len, 4)) {
        /* Havoc's Python Packer prepends the total payload size. */
        g_bof_args.mode = 1;
        g_bof_args.pos  = 4;
    } else if (w0 > 0 && w0 <= (unsigned int)(len - 4)) {
        /* Cobalt Strike bof_pack style: first item is a string. */
        g_bof_args.mode = 2;
        g_bof_args.pos  = 0;
    } else if (len == 4 && w0 != 0 && !ba_printable4(args)) {
        /* CS bof_pack with a single integer argument. */
        g_bof_args.mode = 2;
        g_bof_args.pos  = 0;
    } else {
        g_bof_args.mode = 0;
    }

    for (i = 0; i < BA_SLOTS; i++) {
        g_bof_args.slots[i][0] = 0;
    }
}

static char *ba_raw_token(void)
{
    int n = 0;
    char quote = 0;
    char *out;
    const char *a = g_bof_args.args;
    int len = g_bof_args.len;

    while (g_bof_args.raw_pos < len) {
        char c = a[g_bof_args.raw_pos];
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
            break;
        }
        g_bof_args.raw_pos++;
    }
    if (g_bof_args.raw_pos >= len) {
        return NULL;
    }

    if (a[g_bof_args.raw_pos] == '"' || a[g_bof_args.raw_pos] == '\'') {
        quote = a[g_bof_args.raw_pos];
        g_bof_args.raw_pos++;
    }

    out = g_bof_args.slots[g_bof_args.next_slot++ % BA_SLOTS];
    while (g_bof_args.raw_pos < len) {
        char c = a[g_bof_args.raw_pos];
        if (quote) {
            if (c == quote) {
                g_bof_args.raw_pos++;
                break;
            }
        } else if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            break;
        }
        if (n < BA_LEN - 1) {
            out[n++] = c;
        }
        g_bof_args.raw_pos++;
    }
    out[n] = 0;
    return out;
}

static char *ba_str(void)
{
    for (;;) {
        unsigned int l;
        char *out;
        unsigned int n;
        unsigned int i;

        if (g_bof_args.mode == 0) {
            return ba_raw_token();
        }

        if (g_bof_args.pos + 4 > g_bof_args.len) {
            return NULL;
        }

        l = ba_rd32(g_bof_args.args + g_bof_args.pos);
        if (l > (unsigned int)(g_bof_args.len - g_bof_args.pos - 4)) {
            return NULL;
        }
        g_bof_args.pos += 4;

        out = g_bof_args.slots[g_bof_args.next_slot++ % BA_SLOTS];
        n = l;
        if (n >= BA_LEN) {
            n = BA_LEN - 1;
        }
        for (i = 0; i < n; i++) {
            out[i] = g_bof_args.args[g_bof_args.pos + i];
        }
        out[n] = 0;
        g_bof_args.pos += (int)l;

        /* A packed length includes the terminating NUL. */
        if (n > 0 && out[n - 1] == 0) {
            out[n - 1] = 0;
        }
        return out;
    }
}

static int ba_int(int *ok)
{
    if (ok) {
        *ok = 0;
    }

    if (g_bof_args.mode == 0) {
        char *t = ba_raw_token();
        const char *p = t;
        int neg = 0;
        int base = 10;
        unsigned int v = 0;
        int any = 0;

        if (!t) {
            return 0;
        }
        if (*p == '-') {
            neg = 1;
            p++;
        }
        if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
            base = 16;
            p += 2;
        }
        while (*p) {
            int d;
            if (*p >= '0' && *p <= '9') {
                d = *p - '0';
            } else if (base == 16 && *p >= 'a' && *p <= 'f') {
                d = *p - 'a' + 10;
            } else if (base == 16 && *p >= 'A' && *p <= 'F') {
                d = *p - 'A' + 10;
            } else {
                return 0;
            }
            v = v * (unsigned int)base + (unsigned int)d;
            any = 1;
            p++;
        }
        if (!any) {
            return 0;
        }
        if (ok) {
            *ok = 1;
        }
        return neg ? -(int)v : (int)v;
    }

    if (g_bof_args.pos + 4 > g_bof_args.len) {
        return 0;
    }

    {
        unsigned int u = ba_rd32(g_bof_args.args + g_bof_args.pos);
        g_bof_args.pos += 4;
        if (ok) {
            *ok = 1;
        }
        return (int)u;
    }
}

#endif /* BOFCOMMON_H */
