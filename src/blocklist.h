/* blocklist.h - parse DNS blocklists, merge them into one compiled
 * blacklist file, and match hostnames against it. */
#pragma once

#include <QByteArray>
#include <QHash>
#include <QString>
#include <QStringList>

#include <cstddef>
#include <cstdint>
#include <functional>

#define BL_MAX_SOURCES 32

/* Called for every domain found while parsing a list. `wildcard` is true
 * when the entry also covers subdomains. */
using BlEntryFunc = std::function<void(const char *domain, bool wildcard)>;

/* Lower-cases and validates a hostname (strips a trailing dot). Returns
 * false for anything that is not a plausible DNS name. */
bool bl_normalize_domain(const char *in, size_t len, char *out, size_t out_size);

/* Parses hosts files, plain domain lists, wildcard lists (*.example.com),
 * Adblock-style rules (||example.com^) and dnsmasq rules
 * (address=/example.com/...). Lines that are none of these are skipped.
 * `subdomains_default` decides whether plain entries cover subdomains.
 * Returns the number of entries emitted. */
unsigned bl_parse_buffer(const char *data, size_t len, bool subdomains_default, const BlEntryFunc &func);

/* ---- Building the merged blacklist ---- */

class BlBuilder
{
public:
    /* Registers a source name; returns its bit index or -1 when full. */
    int addSource(const QString &name);
    void add(const char *domain, int source_bit, bool wildcard);
    /* Allowlisted domains (and their subdomains) never match. */
    void addAllow(const QString &domain);
    /* Adds every entry of a list buffer; returns the number of entries. */
    unsigned addBuffer(int source_bit, const char *data, size_t len, bool subdomains_default);
    unsigned count() const { return unsigned(m_entries.size()); }
    /* Writes the compiled file atomically (temp file + rename). */
    bool write(const QString &path, QString *error = nullptr) const;

private:
    struct Value {
        uint32_t exact_mask = 0;
        uint32_t wild_mask = 0;
        uint32_t flags = 0;
    };
    QHash<QByteArray, Value> m_entries;
    QStringList m_sources;
};

/* ---- Matching ---- */

enum class BlError { None, NotFound, InvalidData, Io };

class Blocklist
{
public:
    /* nullptr on failure; `error` / `code` say why. */
    static Blocklist *open(const QString &path, QString *error = nullptr, BlError *code = nullptr);

    unsigned count() const { return m_nrecords; }
    unsigned sourceCount() const { return unsigned(m_sources.size()); }
    QString sourceName(unsigned bit) const;

    /* Bitmask of the sources that list `host` (exactly, or via a parent
     * domain for subdomain entries), or 0 when the host is not listed or is
     * allowlisted. */
    uint32_t match(const QString &host) const;
    /* "StevenBlack, HaGeZi Pro" for a mask returned by match(). */
    QString maskNames(uint32_t mask) const;

private:
    struct Record;
    const Record *find(const char *name) const;

    QByteArray m_data;           /* the whole file; read, not mapped, so it can be replaced */
    const Record *m_records = nullptr;
    const char *m_blob = nullptr;
    uint32_t m_nrecords = 0;
    uint32_t m_blob_size = 0;
    QStringList m_sources;
};

/* NULL-safe helpers mirroring the C API. */
inline uint32_t blocklist_match(const Blocklist *bl, const QString &host) { return bl ? bl->match(host) : 0; }
inline unsigned blocklist_count(const Blocklist *bl) { return bl ? bl->count() : 0; }
inline QString blocklist_mask_names(const Blocklist *bl, uint32_t mask)
{
    if (bl)
        return bl->maskNames(mask);
    QStringList out;
    for (unsigned i = 0; i < BL_MAX_SOURCES; i++)
        if (mask & (1u << i))
            out << QStringLiteral("#%1").arg(i);
    return out.join(QStringLiteral(", "));
}
