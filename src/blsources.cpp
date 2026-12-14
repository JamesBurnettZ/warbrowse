/* blsources.cpp - blocklist source configuration and refresh */
#include "blsources.h"

#include "blocklist.h"
#include "config.h"
#include "ini.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QPointer>
#include <QSaveFile>
#include <QThread>

#include <limits>

#define MAX_LIST_BYTES (128 * 1024 * 1024)

BlSources bl_sources_defaults()
{
    struct Def {
        const char *name, *url;
        BlMatch match;
        bool enabled;
    };
    static const Def defs[] = {
        { "StevenBlack Unified", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", BL_MATCH_EXACT, true },
        { "HaGeZi Pro", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt",
          BL_MATCH_SUBDOMAINS, true },
        { "OISD Big", "https://big.oisd.nl/domainswild2", BL_MATCH_SUBDOMAINS, true },
        { "OISD Small", "https://small.oisd.nl/domainswild2", BL_MATCH_SUBDOMAINS, false },
        { "HaGeZi Light", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt",
          BL_MATCH_SUBDOMAINS, false },
        { "HaGeZi Multi Normal",
          "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/multi-onlydomains.txt",
          BL_MATCH_SUBDOMAINS, false },
        { "HaGeZi Pro++", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.plus-onlydomains.txt",
          BL_MATCH_SUBDOMAINS, false },
        { "HaGeZi Native Windows/Office",
          "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.winoffice-onlydomains.txt",
          BL_MATCH_SUBDOMAINS, false },
        { "HaGeZi Threat Intelligence (large)",
          "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt",
          BL_MATCH_SUBDOMAINS, false },
    };
    BlSources out;
    for (const Def &d : defs) {
        BlSource s;
        s.name = QString::fromUtf8(d.name);
        s.url = QString::fromUtf8(d.url);
        s.match = d.match;
        s.enabled = d.enabled;
        out << s;
    }
    return out;
}

static QString sources_path()
{
    return tm_config_dir() + QStringLiteral("/blocklists.ini");
}

QString bl_blacklist_path() { return tm_data_dir() + QStringLiteral("/blacklist.bin"); }
QString bl_custom_path() { return tm_config_dir() + QStringLiteral("/custom-blocklist.txt"); }
QString bl_allow_path() { return tm_config_dir() + QStringLiteral("/allowlist.txt"); }

QString bl_source_cache_path(const BlSource &src)
{
    /* Key the cache on the URL so renaming a source keeps its download. */
    QString sum = QString::fromLatin1(QCryptographicHash::hash(src.url.toUtf8(), QCryptographicHash::Sha1).toHex());
    QString dir = tm_cache_dir() + QStringLiteral("/lists");
    QDir().mkpath(dir);
    return dir + QLatin1Char('/') + sum.left(16) + QStringLiteral(".txt");
}

BlSources bl_sources_load()
{
    IniFile kf;
    if (!kf.load(sources_path())) {
        BlSources defs = bl_sources_defaults();
        bl_sources_save(defs);
        return defs;
    }
    BlSources arr;
    for (const QString &g : kf.groups()) {
        if (!g.startsWith(QLatin1String("source ")))
            continue;
        QString name = kf.value(g, QStringLiteral("name"));
        QString url = kf.value(g, QStringLiteral("url"));
        if (name.isEmpty() || url.isEmpty())
            continue;
        BlSource s;
        s.name = name;
        s.url = url;
        s.match = kf.value(g, QStringLiteral("match")) == QLatin1String("exact") ? BL_MATCH_EXACT : BL_MATCH_SUBDOMAINS;
        s.enabled = kf.boolValue(g, QStringLiteral("enabled"), false);
        s.entries = unsigned(kf.intValue(g, QStringLiteral("entries"), 0));
        s.updated = kf.intValue(g, QStringLiteral("updated"), 0);
        s.error = kf.value(g, QStringLiteral("error"));
        arr << s;
        if (arr.size() >= BL_MAX_SOURCES - 1)   /* last bit is the custom list */
            break;
    }
    return arr;
}

bool bl_sources_save(const BlSources &sources, QString *error)
{
    IniFile kf;
    for (int i = 0; i < sources.size(); i++) {
        const BlSource &s = sources[i];
        QString g = QStringLiteral("source %1").arg(i, 2, 10, QLatin1Char('0'));
        kf.setValue(g, QStringLiteral("name"), s.name);
        kf.setValue(g, QStringLiteral("url"), s.url);
        kf.setBool(g, QStringLiteral("enabled"), s.enabled);
        kf.setValue(g, QStringLiteral("match"), s.match == BL_MATCH_EXACT ? QStringLiteral("exact") : QStringLiteral("subdomains"));
        kf.setInt(g, QStringLiteral("entries"), s.entries);
        kf.setInt(g, QStringLiteral("updated"), s.updated);
        kf.setValue(g, QStringLiteral("error"), s.error);
    }
    return kf.save(sources_path(), error);
}

qint64 bl_sources_oldest_update(const BlSources &sources)
{
    qint64 oldest = std::numeric_limits<qint64>::max();
    for (const BlSource &s : sources)
        if (s.enabled)
            oldest = qMin(oldest, s.updated);
    return oldest;
}

/* ------------------------------------------------------------------ */
/* Refresh                                                             */
/* ------------------------------------------------------------------ */

static bool download(QNetworkAccessManager &nam, const QString &url, QByteArray *body, QString *error)
{
    QUrl u(url);
    if (!u.isValid() || u.scheme().isEmpty()) {
        *error = QStringLiteral("Invalid URL");
        return false;
    }
    QNetworkRequest req(u);
    req.setHeader(QNetworkRequest::UserAgentHeader, QStringLiteral(TM_APP_NAME "/2.0 (blocklist refresh)"));
    req.setTransferTimeout(60000);
    QNetworkReply *reply = nam.get(req);
    bool too_big = false;
    QObject::connect(reply, &QNetworkReply::downloadProgress, reply, [&](qint64 got, qint64) {
        if (got > MAX_LIST_BYTES && !too_big) {
            too_big = true;
            reply->abort();
        }
    });
    QEventLoop loop;
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    if (!reply->isFinished())
        loop.exec();

    bool ok = false;
    int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    if (too_big) {
        *error = QStringLiteral("List larger than %1 MB").arg(MAX_LIST_BYTES >> 20);
    } else if (status && status != 200) {
        *error = QStringLiteral("HTTP %1 %2")
                     .arg(status)
                     .arg(reply->attribute(QNetworkRequest::HttpReasonPhraseAttribute).toString());
    } else if (reply->error() != QNetworkReply::NoError) {
        *error = reply->errorString();
    } else {
        *body = reply->readAll();
        ok = true;
    }
    reply->deleteLater();
    return ok;
}

static void add_file(BlBuilder &b, int bit, const QString &path, bool allow)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        return;
    QByteArray data = f.readAll();
    if (!allow) {
        b.addBuffer(bit, data.constData(), size_t(data.size()), true);
        return;
    }
    for (const QByteArray &raw : data.split('\n')) {
        QString d = QString::fromUtf8(raw).trimmed();
        if (d.isEmpty() || d.startsWith(QLatin1Char('#')))
            continue;
        if (d.startsWith(QLatin1String("*.")))
            d = d.mid(2);
        b.addAllow(d);
    }
}

bool bl_refresh_sync(BlSources &sources, bool do_download, unsigned *total_entries, QString *error,
                     const BlProgressFunc &progress)
{
    auto report = [&](double fraction, const QString &msg) {
        if (progress)
            progress(msg, fraction);
    };
    QNetworkAccessManager nam;
    BlBuilder b;
    int enabled = 0, done = 0, usable = 0;
    for (const BlSource &s : sources)
        enabled += s.enabled;

    for (BlSource &s : sources) {
        if (!s.enabled)
            continue;
        const QString cache = bl_source_cache_path(s);
        QByteArray body;
        bool have = false;
        s.error.clear();

        if (do_download) {
            report(double(done) / (enabled + 1), QStringLiteral("Downloading %1â€¦").arg(s.name));
            QString err;
            if (download(nam, s.url, &body, &err)) {
                QSaveFile f(cache);
                if (f.open(QIODevice::WriteOnly)) {
                    f.write(body);
                    f.commit();
                }
                s.updated = QDateTime::currentSecsSinceEpoch();
                have = true;
            } else {
                s.error = QStringLiteral("Download failed: %1").arg(err);
            }
        }
        if (!have) {
            QFile f(cache);
            if (f.open(QIODevice::ReadOnly)) {
                body = f.readAll();
                have = true;
                if (!s.error.isEmpty())
                    s.error += QStringLiteral(" (using cached copy)");
            } else if (s.error.isEmpty()) {
                s.error = QStringLiteral("Not downloaded yet");
            }
        }
        done++;
        if (!have)
            continue;

        int bit = b.addSource(s.name);
        if (bit < 0) {
            s.error = QStringLiteral("Too many sources");
            continue;
        }
        report(double(done) / (enabled + 1), QStringLiteral("Parsing %1â€¦").arg(s.name));
        s.entries = b.addBuffer(bit, body.constData(), size_t(body.size()), s.match == BL_MATCH_SUBDOMAINS);
        if (s.entries == 0 && s.error.isEmpty())
            s.error = QStringLiteral("No entries recognised in this list");
        usable++;
    }

    int custom_bit = b.addSource(QStringLiteral("Custom"));
    if (custom_bit >= 0)
        add_file(b, custom_bit, bl_custom_path(), false);
    add_file(b, -1, bl_allow_path(), true);

    report(double(enabled) / (enabled + 1), QStringLiteral("Merging %1 listsâ€¦").arg(usable));
    unsigned total = b.count();
    if (!b.write(bl_blacklist_path(), error))
        return false;
    if (total_entries)
        *total_entries = total;
    report(1.0, QStringLiteral("Blacklist built: %1 unique domains").arg(total));
    return true;
}

void BlRefresher::start(const BlSources &sources, bool do_download)
{
    if (m_running)
        return;
    m_running = true;
    QPointer<BlRefresher> self(this);
    QThread *thread = QThread::create([self, input = sources, do_download]() {
        BlSources sources = input;
        unsigned total = 0;
        QString error;
        auto progress = [self](const QString &msg, double f) {
            QMetaObject::invokeMethod(QCoreApplication::instance(), [self, msg, f] {
                if (self)
                    emit self->progress(msg, f);
            }, Qt::QueuedConnection);
        };
        bool ok = bl_refresh_sync(sources, do_download, &total, &error, progress);
        QMetaObject::invokeMethod(QCoreApplication::instance(), [self, ok, total, error, sources] {
            if (!self)
                return;
            self->m_running = false;
            emit self->finished(ok, total, error, sources);
        }, Qt::QueuedConnection);
    });
    QObject::connect(thread, &QThread::finished, thread, &QObject::deleteLater);
    thread->start();
}
