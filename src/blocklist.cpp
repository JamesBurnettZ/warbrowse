/* blocklist.cpp - blocklist parsing, merging and matching
 *
 * Compiled file layout (all integers little-endian u32 unless noted), the
 * same as the GTK version so existing files keep working:
 *
 *   "TMBL0001"                       8-byte magic
 *   nsources
 *   nsources x { u16 len, name bytes }   padded to 4 bytes afterwards
 *   nrecords, blob_size
 *   nrecords x BlRecord              sorted by domain (strcmp order)
 *   blob                             NUL-terminated domain strings
 *
 * Lookups binary search the record array. */
#include "blocklist.h"

#include <QFile>
#include <QSaveFile>
#include <QtEndian>

#include <algorithm>
#include <cstring>
#include <vector>

#define BL_MAGIC      "TMBL0001"
#define BL_FLAG_ALLOW 1u

struct Blocklist::Record {
    uint32_t offset;      /* into blob */
    uint32_t exact_mask;  /* sources that list exactly this name */
    uint32_t wild_mask;   /* sources that list this name and its subdomains */
    uint32_t flags;
};

static inline char ascii_lower(char c) { return c >= 'A' && c <= 'Z' ? char(c - 'A' + 'a') : c; }
static inline bool ascii_digit(char c) { return c >= '0' && c <= '9'; }
static inline bool ascii_alnum(char c)
{
    return ascii_digit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}
static inline bool ascii_xdigit(char c)
{
    return ascii_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
static inline bool ascii_space(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

/* ------------------------------------------------------------------ */
/* Parsing                                                             */
/* ------------------------------------------------------------------ */

bool bl_normalize_domain(const char *in, size_t len, char *out, size_t out_size)
{
    if (len > 0 && in[len - 1] == '.')
        len--;
    if (len == 0 || len > 253 || len >= out_size)
        return false;

    size_t label = 0;
    bool has_dot = false, all_digits = true;
    for (size_t i = 0; i < len; i++) {
        char c = ascii_lower(in[i]);
        if (c == '.') {
            if (label == 0 || out[i - 1] == '-')
                return false;
            label = 0;
            has_dot = true;
        } else if (ascii_alnum(c) || c == '-' || c == '_') {
            if (label == 0 && c == '-')
                return false;
            if (++label > 63)
                return false;
            if (!ascii_digit(c))
                all_digits = false;
        } else {
            return false;
        }
        out[i] = c;
    }
    if (label == 0)
        return false;
    out[len] = '\0';

    /* Single labels other than real TLD-style entries and bare IPv4
     * addresses are not useful as hostnames. */
    if (all_digits)
        return false;
    if (!has_dot)
        return strcmp(out, "localhost") != 0 && strcmp(out, "local") != 0 && strcmp(out, "broadcasthost") != 0 &&
               strncmp(out, "ip6-", 4) != 0;
    return strcmp(out, "localhost.localdomain") != 0;
}

static bool is_ip_token(const char *s, size_t len)
{
    /* Good enough for hosts files: 0.0.0.0, 127.0.0.1, ::, ::1, fe80::... */
    if (len == 0)
        return false;
    bool colon = false, dot = false;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (c == ':')
            colon = true;
        else if (c == '.')
            dot = true;
        else if (!ascii_xdigit(c) && c != '%')
            return false;
    }
    return colon || dot;
}

static unsigned emit_entry(const char *s, size_t len, bool wildcard, const BlEntryFunc &func)
{
    char buf[256];
    if (!bl_normalize_domain(s, len, buf, sizeof buf))
        return 0;
    func(buf, wildcard);
    return 1;
}

static bool has_prefix(const char *s, size_t len, const char *prefix)
{
    size_t pl = strlen(prefix);
    return len >= pl && memcmp(s, prefix, pl) == 0;
}

static unsigned parse_line(const char *s, size_t len, bool subdomains_default, const BlEntryFunc &func)
{
    while (len && ascii_space(*s)) {
        s++;
        len--;
    }
    while (len && ascii_space(s[len - 1]))
        len--;
    if (len == 0 || s[0] == '#' || s[0] == '!' || s[0] == '[')
        return 0;

    /* Adblock: ||domain^ with no further options (those are page rules). */
    if (len > 3 && s[0] == '|' && s[1] == '|') {
        const char *caret = static_cast<const char *>(memchr(s, '^', len));
        if (!caret)
            return 0;
        size_t rest = len - size_t(caret - s) - 1;
        if (rest > 0 && !(rest == 1 && caret[1] == '|'))
            return 0;
        return emit_entry(s + 2, size_t(caret - s) - 2, true, func);
    }
    if (s[0] == '@' || s[0] == '|' || s[0] == '/')
        return 0;

    /* dnsmasq: address=/domain/ip  or  server=/domain/ (or local=). */
    if (has_prefix(s, len, "address=/") || has_prefix(s, len, "server=/") || has_prefix(s, len, "local=/")) {
        const char *start = static_cast<const char *>(memchr(s, '/', len)) + 1;
        const char *end = static_cast<const char *>(memchr(start, '/', len - size_t(start - s)));
        if (!end)
            return 0;
        return emit_entry(start, size_t(end - start), true, func);
    }

    /* Strip trailing comments. */
    const char *hash = static_cast<const char *>(memchr(s, '#', len));
    if (hash) {
        len = size_t(hash - s);
        while (len && ascii_space(s[len - 1]))
            len--;
    }

    /* Tokenise on whitespace. */
    const char *tok[16];
    size_t tlen[16];
    int n = 0;
    size_t i = 0;
    while (i < len && n < 16) {
        while (i < len && ascii_space(s[i]))
            i++;
        if (i >= len)
            break;
        tok[n] = s + i;
        while (i < len && !ascii_space(s[i]))
            i++;
        tlen[n] = size_t(s + i - tok[n]);
        n++;
    }
    if (n == 0)
        return 0;

    unsigned count = 0;
    if (n >= 2 && is_ip_token(tok[0], tlen[0])) {
        /* hosts file: IP name [name...]; exact names by definition, but
         * honour the source default so a wildcard hosts list still works. */
        for (int t = 1; t < n; t++)
            count += emit_entry(tok[t], tlen[t], subdomains_default, func);
        return count;
    }
    if (n != 1)
        return 0;

    const char *d = tok[0];
    size_t dl = tlen[0];
    if (dl > 2 && d[0] == '*' && d[1] == '.')
        return emit_entry(d + 2, dl - 2, true, func);
    if (dl > 1 && d[0] == '.')   /* ".example.com" also means subdomains */
        return emit_entry(d + 1, dl - 1, true, func);
    if (is_ip_token(d, dl))
        return 0;
    return emit_entry(d, dl, subdomains_default, func);
}

unsigned bl_parse_buffer(const char *data, size_t len, bool subdomains_default, const BlEntryFunc &func)
{
    unsigned count = 0;
    const char *p = data, *end = data + len;

    /* Skip a UTF-8 BOM. */
    if (len >= 3 && uint8_t(p[0]) == 0xEF && uint8_t(p[1]) == 0xBB && uint8_t(p[2]) == 0xBF)
        p += 3;

    while (p < end) {
        const char *nl = static_cast<const char *>(memchr(p, '\n', size_t(end - p)));
        const char *line_end = nl ? nl : end;
        count += parse_line(p, size_t(line_end - p), subdomains_default, func);
        p = line_end + 1;
    }
    return count;
}

/* ------------------------------------------------------------------ */
/* Builder                                                             */
/* ------------------------------------------------------------------ */

int BlBuilder::addSource(const QString &name)
{
    if (m_sources.size() >= BL_MAX_SOURCES)
        return -1;
    m_sources << name;
    return int(m_sources.size() - 1);
}

void BlBuilder::add(const char *domain, int source_bit, bool wildcard)
{
    if (source_bit < 0 || source_bit >= BL_MAX_SOURCES)
        return;
    Value &v = m_entries[QByteArray(domain)];
    if (wildcard)
        v.wild_mask |= 1u << source_bit;
    else
        v.exact_mask |= 1u << source_bit;
}

void BlBuilder::addAllow(const QString &domain)
{
    char buf[256];
    QByteArray d = domain.toUtf8();
    if (bl_normalize_domain(d.constData(), size_t(d.size()), buf, sizeof buf))
        m_entries[QByteArray(buf)].flags |= BL_FLAG_ALLOW;
}

unsigned BlBuilder::addBuffer(int source_bit, const char *data, size_t len, bool subdomains_default)
{
    return bl_parse_buffer(data, len, subdomains_default,
                           [&](const char *domain, bool wildcard) { add(domain, source_bit, wildcard); });
}

static void put_u32(QByteArray &out, uint32_t v)
{
    uint32_t le = qToLittleEndian(v);
    out.append(reinterpret_cast<const char *>(&le), 4);
}

bool BlBuilder::write(const QString &path, QString *error) const
{
    std::vector<const QByteArray *> keys;
    keys.reserve(size_t(m_entries.size()));
    for (auto it = m_entries.constBegin(); it != m_entries.constEnd(); ++it)
        keys.push_back(&it.key());
    std::sort(keys.begin(), keys.end(), [](const QByteArray *a, const QByteArray *b) {
        return strcmp(a->constData(), b->constData()) < 0;
    });

    QByteArray out;
    out.reserve(qsizetype(keys.size()) * 40 + 1024);
    out.append(BL_MAGIC, 8);
    put_u32(out, uint32_t(m_sources.size()));
    for (const QString &s : m_sources) {
        QByteArray name = s.toUtf8().left(255);
        uint16_t l = qToLittleEndian(uint16_t(name.size()));
        out.append(reinterpret_cast<const char *>(&l), 2);
        out.append(name);
    }
    while (out.size() % 4)
        out.append('\0');

    uint32_t blob_size = 0;
    for (const QByteArray *k : keys)
        blob_size += uint32_t(k->size()) + 1;
    put_u32(out, uint32_t(keys.size()));
    put_u32(out, blob_size);

    uint32_t off = 0;
    for (const QByteArray *k : keys) {
        const Value &v = m_entries[*k];
        put_u32(out, off);
        put_u32(out, v.exact_mask);
        put_u32(out, v.wild_mask);
        put_u32(out, v.flags);
        off += uint32_t(k->size()) + 1;
    }
    for (const QByteArray *k : keys) {
        out.append(*k);
        out.append('\0');
    }

    QSaveFile f(path);
    if (!f.open(QIODevice::WriteOnly) || f.write(out) != out.size() || !f.commit()) {
        if (error)
            *error = QStringLiteral("%1: %2").arg(path, f.errorString());
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------ */
/* Matcher                                                             */
/* ------------------------------------------------------------------ */

static bool read_u32(const char *base, size_t size, size_t *pos, uint32_t *v)
{
    if (*pos + 4 > size)
        return false;
    uint32_t raw;
    memcpy(&raw, base + *pos, 4);
    *v = qFromLittleEndian(raw);
    *pos += 4;
    return true;
}

Blocklist *Blocklist::open(const QString &path, QString *error, BlError *code)
{
    auto fail = [&](BlError c, const QString &why) -> Blocklist * {
        if (error)
            *error = QStringLiteral("%1: %2").arg(path, why);
        if (code)
            *code = c;
        return nullptr;
    };
    QFile f(path);
    if (!f.exists())
        return fail(BlError::NotFound, QStringLiteral("No such file"));
    if (!f.open(QIODevice::ReadOnly))
        return fail(BlError::Io, f.errorString());

    auto *bl = new Blocklist;
    bl->m_data = f.readAll();
    const char *base = bl->m_data.constData();
    const size_t size = size_t(bl->m_data.size());
    size_t pos = 8;
    uint32_t nsrc = 0;

    auto corrupt = [&](const char *why) {
        delete bl;
        return fail(BlError::InvalidData, QString::fromLatin1(why));
    };
    if (size < 16 || memcmp(base, BL_MAGIC, 8) != 0)
        return corrupt("not a warbrowse blacklist");
    if (!read_u32(base, size, &pos, &nsrc) || nsrc > BL_MAX_SOURCES)
        return corrupt("corrupt header");
    for (uint32_t i = 0; i < nsrc; i++) {
        uint16_t l;
        if (pos + 2 > size)
            return corrupt("corrupt or truncated file");
        memcpy(&l, base + pos, 2);
        l = qFromLittleEndian(l);
        pos += 2;
        if (pos + l > size)
            return corrupt("corrupt or truncated file");
        bl->m_sources << QString::fromUtf8(base + pos, l);
        pos += l;
    }
    pos = (pos + 3) & ~size_t(3);
    if (!read_u32(base, size, &pos, &bl->m_nrecords) || !read_u32(base, size, &pos, &bl->m_blob_size))
        return corrupt("corrupt or truncated file");
    if (uint64_t(bl->m_nrecords) * sizeof(Record) + bl->m_blob_size + pos != size)
        return corrupt("corrupt or truncated file");
    bl->m_records = reinterpret_cast<const Record *>(base + pos);
    bl->m_blob = base + pos + size_t(bl->m_nrecords) * sizeof(Record);
    if (bl->m_blob_size && bl->m_blob[bl->m_blob_size - 1] != '\0')
        return corrupt("corrupt or truncated file");
    for (uint32_t i = 0; i < bl->m_nrecords; i++)
        if (qFromLittleEndian(bl->m_records[i].offset) >= bl->m_blob_size)
            return corrupt("corrupt or truncated file");
    if (code)
        *code = BlError::None;
    return bl;
}

QString Blocklist::sourceName(unsigned bit) const
{
    return bit < unsigned(m_sources.size()) ? m_sources[int(bit)] : QString();
}

const Blocklist::Record *Blocklist::find(const char *name) const
{
    uint32_t lo = 0, hi = m_nrecords;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        int c = strcmp(name, m_blob + qFromLittleEndian(m_records[mid].offset));
        if (c == 0)
            return &m_records[mid];
        if (c < 0)
            hi = mid;
        else
            lo = mid + 1;
    }
    return nullptr;
}

uint32_t Blocklist::match(const QString &host) const
{
    char buf[256];
    QByteArray h = host.toUtf8();
    if (!bl_normalize_domain(h.constData(), size_t(h.size()), buf, sizeof buf))
        return 0;

    uint32_t mask = 0;
    for (const char *p = buf; p;) {
        const Record *r = find(p);
        if (r) {
            if (qFromLittleEndian(r->flags) & BL_FLAG_ALLOW)
                return 0;
            mask |= qFromLittleEndian(r->wild_mask);
            if (p == buf)
                mask |= qFromLittleEndian(r->exact_mask);
        }
        p = strchr(p, '.');
        if (p)
            p++;
    }
    return mask;
}

QString Blocklist::maskNames(uint32_t mask) const
{
    QStringList out;
    for (unsigned i = 0; i < BL_MAX_SOURCES; i++) {
        if (!(mask & (1u << i)))
            continue;
        QString name = sourceName(i);
        out << (name.isEmpty() ? QStringLiteral("#%1").arg(i) : name);
    }
    return out.join(QStringLiteral(", "));
}
