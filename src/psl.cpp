/* psl.cpp - Public Suffix List lookups
 *
 * The algorithm from https://github.com/publicsuffix/list/wiki/Format:
 * the longest matching rule wins, exception rules (!) beat wildcard rules
 * (*), and an unlisted TLD falls back to the implicit "*" rule. */
#include "psl.h"

#include <QFile>
#include <QHash>
#include <QHostAddress>
#include <QMutex>
#include <QSet>
#include <QStringList>
#include <QUrl>

namespace {
struct Rules {
    QSet<QString> normal;      /* "co.uk" */
    QSet<QString> wildcard;    /* "*.ck" stored as "ck" */
    QSet<QString> exception;   /* "!www.ck" stored as "www.ck" */
};

const Rules &rules()
{
    static const Rules r = [] {
        Rules out;
        QFile f(QStringLiteral(":/public_suffix_list.dat"));
        if (!f.open(QIODevice::ReadOnly)) {
            qCritical("public_suffix_list.dat resource missing");
            return out;
        }
        const QList<QByteArray> lines = f.readAll().split('\n');
        for (const QByteArray &raw : lines) {
            QString line = QString::fromUtf8(raw).trimmed();
            int sp = line.indexOf(QLatin1Char(' '));
            if (sp >= 0)
                line.truncate(sp);
            if (line.isEmpty() || line.startsWith(QLatin1String("//")))
                continue;
            QSet<QString> *set = &out.normal;
            if (line.startsWith(QLatin1Char('!'))) {
                set = &out.exception;
                line = line.mid(1);
            } else if (line.startsWith(QLatin1String("*."))) {
                set = &out.wildcard;
                line = line.mid(2);
            }
            /* Requests carry ASCII (punycode) hostnames; the list is in Unicode. */
            QByteArray ace = QUrl::toAce(line);
            set->insert(ace.isEmpty() ? line.toLower() : QString::fromLatin1(ace).toLower());
        }
        return out;
    }();
    return r;
}
} // namespace

bool host_is_ip_literal(const QString &host)
{
    QString h = host;
    if (h.startsWith(QLatin1Char('[')) && h.endsWith(QLatin1Char(']')))
        h = h.mid(1, h.size() - 2);
    QHostAddress a;
    if (!a.setAddress(h))
        return false;
    /* QHostAddress also accepts "1" or "1.2" as IPv4; require a full literal. */
    return a.protocol() == QAbstractSocket::IPv6Protocol || h.count(QLatin1Char('.')) == 3;
}

static QString compute_base(const QString &host)
{
    const Rules &r = rules();
    const QStringList labels = host.split(QLatin1Char('.'));
    const int n = int(labels.size());
    if (n < 2)
        return host;
    /* Length (in labels) of the public suffix. */
    int suffix = 1;   /* implicit "*" rule */
    for (int i = 0; i < n; i++) {
        QString cand = QStringList(labels.mid(i)).join(QLatin1Char('.'));
        int len = n - i;
        if (r.exception.contains(cand)) {
            suffix = len - 1;   /* an exception's suffix is the rule minus its first label */
            break;
        }
        if (r.normal.contains(cand))
            suffix = qMax(suffix, len);
        if (i + 1 < n && r.wildcard.contains(QStringList(labels.mid(i + 1)).join(QLatin1Char('.'))))
            suffix = qMax(suffix, len);
    }
    if (suffix >= n)
        return host;   /* the host is itself a public suffix */
    return QStringList(labels.mid(n - suffix - 1)).join(QLatin1Char('.'));
}

QString psl_base_domain(const QString &host_in)
{
    if (host_in.isEmpty() || host_is_ip_literal(host_in))
        return host_in;
    QString host = host_in.toLower();
    if (host.endsWith(QLatin1Char('.')))
        host.chop(1);

    static QMutex lock;
    static QHash<QString, QString> cache;
    QMutexLocker guard(&lock);
    auto it = cache.constFind(host);
    if (it != cache.constEnd())
        return *it;
    QString base = compute_base(host);
    if (cache.size() > 50000)
        cache.clear();
    cache.insert(host, base);
    return base;
}
