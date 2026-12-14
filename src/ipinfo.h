/* ipinfo.h - IP geolocation through the free ipinfo Lite API
 * (https://api.ipinfo.io/lite/<ip>?token=...), with an on-disk cache. */
#pragma once

#include <QHash>
#include <QObject>
#include <QQueue>
#include <QSet>
#include <QString>

#include <functional>

class QNetworkAccessManager;
class QNetworkReply;

struct IpInfo {
    QString ip;
    QString country_code;   /* ISO2, empty if unknown */
    QString country;
    QString continent;
    QString asn;            /* "AS15169" */
    QString as_name;        /* "Google LLC" */
    QString as_domain;
    bool    bogon = false;  /* private/reserved address: no location */
    QString error;          /* lookup failed; other fields may be empty */
};

/* Parses an ipinfo Lite (or legacy /json) response. */
bool ipinfo_parse_json(const QByteArray &json, IpInfo *out, QString *error);

/* Loopback, RFC 1918, link-local, CGNAT, ULA, multicast, etc. */
bool ip_is_private(const QString &ip);

class IpInfoClient : public QObject
{
    Q_OBJECT
public:
    using Func = std::function<void(const IpInfo &)>;

    /* `cache_path` may be empty for no persistence. Results (including
     * from the cache, which are delivered synchronously) go to `func`. */
    IpInfoClient(const QString &token, const QString &cache_path, Func func, QObject *parent = nullptr);
    ~IpInfoClient() override;

    void setToken(const QString &token);
    void lookup(const QString &ip);
    /* Cached result or nullptr; no network access. */
    const IpInfo *peek(const QString &ip) const;
    void save();
    int pending() const { return int(m_pending.size()); }

private:
    struct CacheEntry {
        IpInfo info;
        qint64 fetched = 0;
    };
    void load();
    const IpInfo &store(const QString &ip, IpInfo info);
    void pump();
    void onReply(QNetworkReply *reply, const QString &ip);

    QNetworkAccessManager *m_nam;
    QString m_token;
    QString m_cache_path;
    QHash<QString, CacheEntry> m_cache;
    QSet<QString> m_pending;     /* queued or in flight */
    QQueue<QString> m_queue;     /* waiting for a slot */
    int m_in_flight = 0;
    Func m_func;
    bool m_dirty = false;
    bool m_closing = false;
};
