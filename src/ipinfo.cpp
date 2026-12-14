/* ipinfo.cpp - ipinfo Lite client */
#include "ipinfo.h"

#include "config.h"

#include <QDateTime>
#include <QFile>
#include <QHostAddress>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QSaveFile>
#include <QUrl>

#define MAX_IN_FLIGHT  6
#define CACHE_TTL_SECS (7 * 24 * 3600)

static QString str_member(const QJsonObject &o, const char *name)
{
    QJsonValue v = o.value(QLatin1String(name));
    return v.isString() ? v.toString() : QString();
}

bool ipinfo_parse_json(const QByteArray &json, IpInfo *out, QString *error)
{
    QJsonParseError perr;
    QJsonDocument doc = QJsonDocument::fromJson(json, &perr);
    if (perr.error != QJsonParseError::NoError) {
        if (error)
            *error = perr.errorString();
        return false;
    }
    if (!doc.isObject()) {
        if (error)
            *error = QStringLiteral("Expected an object");
        return false;
    }
    const QJsonObject o = doc.object();

    /* {"error": {"title": "...", "message": "..."}} or {"status":..., "error": "..."} */
    if (o.contains(QLatin1String("error"))) {
        QJsonValue e = o.value(QLatin1String("error"));
        QString msg;
        if (e.isObject()) {
            msg = str_member(e.toObject(), "message");
            if (msg.isEmpty())
                msg = str_member(e.toObject(), "title");
        } else {
            msg = str_member(o, "error");
        }
        if (error)
            *error = QStringLiteral("ipinfo: %1").arg(msg.isEmpty() ? QStringLiteral("unknown error") : msg);
        return false;
    }

    *out = IpInfo();
    out->ip = str_member(o, "ip");
    out->bogon = o.value(QLatin1String("bogon")).toBool(false);

    /* Lite: country_code + country name. Legacy /json: country is the code. */
    out->country_code = str_member(o, "country_code");
    if (!out->country_code.isEmpty()) {
        out->country = str_member(o, "country");
    } else {
        QString c = str_member(o, "country");
        if (c.size() == 2)
            out->country_code = c;
        else
            out->country = c;
    }
    out->country_code = out->country_code.toUpper();
    out->continent = str_member(o, "continent");
    out->asn = str_member(o, "asn");
    out->as_name = str_member(o, "as_name");
    out->as_domain = str_member(o, "as_domain");
    if (out->asn.isEmpty()) {
        /* Legacy: "org": "AS15169 Google LLC" */
        QString org = str_member(o, "org");
        if (org.startsWith(QLatin1String("AS"))) {
            int sp = org.indexOf(QLatin1Char(' '));
            out->asn = sp >= 0 ? org.left(sp) : org;
            out->as_name = sp >= 0 ? org.mid(sp + 1) : QString();
        }
    }
    return true;
}

bool ip_is_private(const QString &ip)
{
    QHostAddress a;
    if (!a.setAddress(ip))
        return true;   /* not an address at all */
    if (a.protocol() == QAbstractSocket::IPv4Protocol) {
        if (ip.count(QLatin1Char('.')) != 3)
            return true;
        quint32 v = a.toIPv4Address();
        return (v >> 24) == 0 || (v >> 24) == 10 || (v >> 24) == 127 ||
               (v & 0xFFC00000) == 0x64400000 ||       /* 100.64/10 CGNAT */
               (v & 0xFFFF0000) == 0xA9FE0000 ||       /* 169.254/16 */
               (v & 0xFFF00000) == 0xAC100000 ||       /* 172.16/12 */
               (v & 0xFFFF0000) == 0xC0A80000 ||       /* 192.168/16 */
               (v & 0xFFFFFF00) == 0xC0000000 ||       /* 192.0.0/24 */
               (v & 0xFFFE0000) == 0xC6120000 ||       /* 198.18/15 */
               (v >> 28) >= 0xE;                       /* multicast, reserved */
    }
    if (a.protocol() == QAbstractSocket::IPv6Protocol) {
        Q_IPV6ADDR b = a.toIPv6Address();
        bool zero = true;
        for (int i = 0; i < 16; i++)
            zero &= b[i] == 0;
        bool loopback = true;
        for (int i = 0; i < 15; i++)
            loopback &= b[i] == 0;
        loopback &= b[15] == 1;
        if (zero || loopback || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) || b[0] == 0xff || (b[0] & 0xFE) == 0xFC)
            return true;
        bool mapped = true;
        for (int i = 0; i < 10; i++)
            mapped &= b[i] == 0;
        mapped &= b[10] == 0xff && b[11] == 0xff;
        if (mapped)
            return ip_is_private(QStringLiteral("%1.%2.%3.%4").arg(b[12]).arg(b[13]).arg(b[14]).arg(b[15]));
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------ */

IpInfoClient::IpInfoClient(const QString &token, const QString &cache_path, Func func, QObject *parent)
    : QObject(parent), m_nam(new QNetworkAccessManager(this)), m_token(token), m_cache_path(cache_path),
      m_func(std::move(func))
{
    load();
}

IpInfoClient::~IpInfoClient()
{
    m_closing = true;   /* replies aborted below must not call back */
    const auto replies = m_nam->findChildren<QNetworkReply *>();
    for (QNetworkReply *r : replies)
        r->abort();
    save();
}

void IpInfoClient::load()
{
    if (m_cache_path.isEmpty())
        return;
    QFile f(m_cache_path);
    if (!f.open(QIODevice::ReadOnly))
        return;
    QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    if (!doc.isObject())
        return;
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    const QJsonObject o = doc.object();
    for (auto it = o.constBegin(); it != o.constEnd(); ++it) {
        if (!it.value().isObject())
            continue;
        QJsonObject e = it.value().toObject();
        qint64 fetched = qint64(e.value(QLatin1String("_fetched")).toDouble(0));
        if (now - fetched > CACHE_TTL_SECS)
            continue;
        CacheEntry ce;
        if (!ipinfo_parse_json(QJsonDocument(e).toJson(QJsonDocument::Compact), &ce.info, nullptr))
            continue;
        ce.fetched = fetched;
        ce.info.ip = it.key();
        m_cache.insert(it.key(), ce);
    }
}

void IpInfoClient::save()
{
    if (m_cache_path.isEmpty() || !m_dirty)
        return;
    QJsonObject root;
    for (auto it = m_cache.constBegin(); it != m_cache.constEnd(); ++it) {
        const IpInfo &i = it->info;
        if (!i.error.isEmpty())
            continue;   /* retry failures next run */
        QJsonObject e;
        auto set = [&](const char *k, const QString &v) {
            if (!v.isEmpty())
                e.insert(QLatin1String(k), v);
        };
        set("ip", i.ip);
        set("country_code", i.country_code);
        set("country", i.country);
        set("continent", i.continent);
        set("asn", i.asn);
        set("as_name", i.as_name);
        set("as_domain", i.as_domain);
        if (i.bogon)
            e.insert(QStringLiteral("bogon"), true);
        e.insert(QStringLiteral("_fetched"), double(it->fetched));
        root.insert(it.key(), e);
    }
    QSaveFile f(m_cache_path);
    if (f.open(QIODevice::WriteOnly)) {
        f.write(QJsonDocument(root).toJson(QJsonDocument::Compact));
        if (f.commit())
            m_dirty = false;
    }
}

void IpInfoClient::setToken(const QString &token)
{
    m_token = token;
    /* Forget failures so they are retried with the new token. */
    for (auto it = m_cache.begin(); it != m_cache.end();) {
        if (!it->info.error.isEmpty())
            it = m_cache.erase(it);
        else
            ++it;
    }
}

const IpInfo *IpInfoClient::peek(const QString &ip) const
{
    auto it = m_cache.constFind(ip);
    return it == m_cache.constEnd() ? nullptr : &it->info;
}

const IpInfo &IpInfoClient::store(const QString &ip, IpInfo info)
{
    CacheEntry e;
    e.info = std::move(info);
    e.info.ip = ip;
    e.fetched = QDateTime::currentSecsSinceEpoch();
    m_dirty = true;
    return m_cache.insert(ip, e)->info;
}

void IpInfoClient::lookup(const QString &ip)
{
    auto it = m_cache.constFind(ip);
    if (it != m_cache.constEnd()) {
        IpInfo copy = it->info;   /* the callback may change the cache */
        m_func(copy);
        return;
    }
    if (m_pending.contains(ip))
        return;
    if (ip_is_private(ip)) {
        IpInfo info;
        info.bogon = true;
        IpInfo copy = store(ip, info);
        m_func(copy);
        return;
    }
    if (m_token.isEmpty()) {
        IpInfo info;
        info.error = QStringLiteral("No ipinfo token configured");
        IpInfo copy = store(ip, info);
        m_func(copy);
        return;
    }
    m_pending.insert(ip);
    m_queue.enqueue(ip);
    pump();
}

void IpInfoClient::pump()
{
    while (m_in_flight < MAX_IN_FLIGHT && !m_queue.isEmpty()) {
        QString ip = m_queue.dequeue();
        QString url = QStringLiteral("https://api.ipinfo.io/lite/") + QString::fromLatin1(QUrl::toPercentEncoding(ip));
        if (!m_token.isEmpty())
            url += QStringLiteral("?token=") + QString::fromLatin1(QUrl::toPercentEncoding(m_token));
        QNetworkRequest req{ QUrl(url) };
        req.setRawHeader("Accept", "application/json");
        req.setHeader(QNetworkRequest::UserAgentHeader, QStringLiteral(TM_APP_NAME "/1.0"));
        req.setTransferTimeout(15000);
        m_in_flight++;
        QNetworkReply *reply = m_nam->get(req);
        connect(reply, &QNetworkReply::finished, this, [this, reply, ip] { onReply(reply, ip); });
    }
}

void IpInfoClient::onReply(QNetworkReply *reply, const QString &ip)
{
    reply->deleteLater();
    if (m_closing)
        return;
    IpInfo info;
    QString error;
    int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    QByteArray body = reply->readAll();
    if (status == 0 && reply->error() != QNetworkReply::NoError) {
        error = reply->errorString();
    } else if (!ipinfo_parse_json(body, &info, &error)) {
        if (error.isEmpty())
            error = QStringLiteral("HTTP %1").arg(status);
    } else if (status != 200) {
        error = QStringLiteral("HTTP %1").arg(status);
    }
    if (!error.isEmpty()) {
        info = IpInfo();
        info.error = error;
    }
    IpInfo copy = store(ip, info);
    m_pending.remove(ip);
    m_in_flight--;
    m_func(copy);
    pump();
}
