/* dns.cpp - hostname lookups */
#include "dns.h"

#include "config.h"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QHostAddress>
#include <QHostInfo>
#include <QPointer>
#include <QRandomGenerator>
#include <QThreadPool>
#include <QUdpSocket>
#include <QUrl>

static void add_unique(QStringList &arr, const QString &ip)
{
    if (!arr.contains(ip))
        arr << ip;
}

static QString addr_string(const QHostAddress &a)
{
    bool ok = false;
    quint32 v4 = a.toIPv4Address(&ok);   /* IPv4-mapped IPv6 is shown as IPv4 */
    if (ok)
        return QHostAddress(v4).toString();
    return a.toString();
}

DnsResult dns_resolve_system(const QString &host)
{
    DnsResult r;
    QHostInfo info = QHostInfo::fromName(host);
    if (info.error() == QHostInfo::HostNotFound) {
        r.ok = true;
        return r;
    }
    if (info.error() != QHostInfo::NoError) {
        r.error = info.errorString();
        return r;
    }
    QStringList v4, v6;
    for (const QHostAddress &a : info.addresses()) {
        if (a.protocol() == QAbstractSocket::IPv4Protocol)
            add_unique(v4, a.toString());
        else if (a.protocol() == QAbstractSocket::IPv6Protocol)
            add_unique(v6, addr_string(a));
    }
    for (const QString &ip : v6)
        add_unique(v4, ip);
    r.ok = true;
    r.ips = v4;
    return r;
}

/* ------------------------------------------------------------------ */
/* Plain DNS over UDP                                                  */
/* ------------------------------------------------------------------ */

namespace {
enum { TYPE_A = 1, TYPE_AAAA = 28 };

QByteArray build_query(quint16 id, const QByteArray &ace_name, quint16 type)
{
    QByteArray q;
    auto u16 = [&](quint16 v) {
        q.append(char(v >> 8));
        q.append(char(v & 0xff));
    };
    u16(id);
    u16(0x0100);   /* standard query, recursion desired */
    u16(1);        /* QDCOUNT */
    u16(0);
    u16(0);
    u16(0);
    for (const QByteArray &label : ace_name.split('.')) {
        if (label.isEmpty())
            continue;
        q.append(char(label.size()));
        q.append(label);
    }
    q.append('\0');
    u16(type);
    u16(1);        /* IN */
    return q;
}

/* Skips a (possibly compressed) name; false when malformed. */
bool skip_name(const QByteArray &m, int *pos)
{
    int p = *pos;
    for (int guard = 0; guard < 128; guard++) {
        if (p >= m.size())
            return false;
        quint8 len = quint8(m[p]);
        if (len == 0) {
            *pos = p + 1;
            return true;
        }
        if ((len & 0xC0) == 0xC0) {
            if (p + 1 >= m.size())
                return false;
            *pos = p + 2;
            return true;
        }
        p += 1 + len;
    }
    return false;
}

quint16 rd16(const QByteArray &m, int p)
{
    return quint16((quint8(m[p]) << 8) | quint8(m[p + 1]));
}

/* 0 = answer parsed (possibly no records), -1 = failure with *why set. */
int query_type(QUdpSocket &sock, const QHostAddress &server, const QByteArray &name, quint16 type,
               QStringList &out, QString *why)
{
    const quint16 id = quint16(QRandomGenerator::global()->bounded(1, 65535));
    const QByteArray query = build_query(id, name, type);
    /* Two tries, 2 s each: the comparison must never hang the UI. */
    for (int attempt = 0; attempt < 2; attempt++) {
        if (sock.writeDatagram(query, server, 53) < 0) {
            *why = sock.errorString();
            return -1;
        }
        QElapsedTimer t;
        t.start();
        while (t.elapsed() < 2000) {
            if (!sock.hasPendingDatagrams() && !sock.waitForReadyRead(int(2000 - t.elapsed())))
                break;
            while (sock.hasPendingDatagrams()) {
                QByteArray m(int(sock.pendingDatagramSize()), '\0');
                QHostAddress from;
                sock.readDatagram(m.data(), m.size(), &from);
                if (m.size() < 12 || rd16(m, 0) != id)
                    continue;   /* not our answer */
                quint16 flags = rd16(m, 2);
                int rcode = flags & 0x0f;
                if (rcode == 3)
                    return 0;   /* NXDOMAIN */
                if (rcode == 2) {
                    *why = QStringLiteral("server did not answer");
                    return -1;
                }
                if (rcode != 0) {
                    *why = QStringLiteral("query refused or failed");
                    return -1;
                }
                int qd = rd16(m, 4), an = rd16(m, 6);
                int p = 12;
                for (int i = 0; i < qd; i++) {
                    if (!skip_name(m, &p) || p + 4 > m.size()) {
                        *why = QStringLiteral("malformed DNS response");
                        return -1;
                    }
                    p += 4;
                }
                for (int i = 0; i < an; i++) {
                    if (!skip_name(m, &p) || p + 10 > m.size())
                        break;
                    quint16 rtype = rd16(m, p);
                    quint16 rdlen = rd16(m, p + 8);
                    p += 10;
                    if (p + rdlen > m.size())
                        break;
                    if (rtype == TYPE_A && rdlen == 4) {
                        quint32 v = (quint32(quint8(m[p])) << 24) | (quint32(quint8(m[p + 1])) << 16) |
                                    (quint32(quint8(m[p + 2])) << 8) | quint32(quint8(m[p + 3]));
                        add_unique(out, QHostAddress(v).toString());
                    } else if (rtype == TYPE_AAAA && rdlen == 16) {
                        add_unique(out, addr_string(QHostAddress(reinterpret_cast<const quint8 *>(m.constData() + p))));
                    }
                    p += rdlen;
                }
                return 0;
            }
        }
    }
    *why = QStringLiteral("server did not answer");
    return -1;
}
} // namespace

DnsResult dns_resolve_server(const QString &server_ipv4, const QString &host)
{
    DnsResult r;
    QHostAddress server;
    if (!server.setAddress(server_ipv4) || server.protocol() != QAbstractSocket::IPv4Protocol) {
        r.error = QStringLiteral("Invalid DNS server address '%1'").arg(server_ipv4);
        return r;
    }
    QByteArray name = QUrl::toAce(host);
    if (name.isEmpty())
        name = host.toLatin1();
    QUdpSocket sock;
    if (!sock.bind(QHostAddress::AnyIPv4, 0)) {
        r.error = sock.errorString();
        return r;
    }
    QString why;
    /* Only our server, no search domains: names are queried verbatim. */
    if (query_type(sock, server, name, TYPE_A, r.ips, &why) < 0) {
        /* Don't wait for a second timeout if the server is unreachable. */
        r.error = QStringLiteral("%1: %2").arg(server_ipv4, why);
        r.ips.clear();
        return r;
    }
    QString ignored;
    query_type(sock, server, name, TYPE_AAAA, r.ips, &ignored);
    r.ok = true;
    return r;
}

QString dns_reverse(const QString &ip)
{
    QHostAddress a;
    if (!a.setAddress(ip))
        return QString();
    QHostInfo info = QHostInfo::fromName(ip);   /* an address literal means a PTR lookup */
    if (info.error() != QHostInfo::NoError)
        return QString();
    QString name = info.hostName();
    if (name.isEmpty() || name == ip || QHostAddress(name) == a)
        return QString();
    return name;
}

/* ------------------------------------------------------------------ */

/* Lookups block (a silent server takes 4 s to give up), so they get
 * their own pool instead of tying up the global one. */
static QThreadPool *dns_pool()
{
    static QThreadPool *pool = [] {
        auto *p = new QThreadPool;
        p->setMaxThreadCount(16);
        return p;
    }();
    return pool;
}

template <typename Result, typename Work, typename Done>
static void run_async(QObject *context, Work work, Done done)
{
    QPointer<QObject> guard(context);
    dns_pool()->start([guard, work, done]() {
        Result r = work();
        if (QCoreApplication *app = QCoreApplication::instance())
            QMetaObject::invokeMethod(app, [guard, done, r]() {
                if (guard)
                    done(r);
            }, Qt::QueuedConnection);
    });
}

void dns_shutdown()
{
    dns_pool()->clear();
    dns_pool()->waitForDone(6000);
}

void dns_resolve_async(QObject *context, const QString &server, const QString &host,
                       std::function<void(const DnsResult &)> done)
{
    const bool custom = !server.isEmpty() && server != QLatin1String(TM_DNS_SYSTEM);
    run_async<DnsResult>(context, [custom, server, host]() {
        return custom ? dns_resolve_server(server, host) : dns_resolve_system(host);
    }, done);
}

void dns_reverse_async(QObject *context, const QString &ip, std::function<void(const QString &)> done)
{
    run_async<QString>(context, [ip]() { return dns_reverse(ip); }, done);
}

bool dns_results_disjoint(const QStringList &a, const QStringList &b)
{
    if (a.isEmpty() || b.isEmpty())
        return false;
    for (const QString &x : a)
        if (b.contains(x))
            return false;
    return true;
}
