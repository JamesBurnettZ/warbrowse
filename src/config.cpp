/* config.cpp - persistent user settings */
#include "config.h"

#include "ini.h"

#include <QDir>
#include <QFile>
#include <QHostAddress>
#include <QStandardPaths>

/* No token ships with warbrowse: each user enters their own free ipinfo
 * Lite token in Settings (or sets WARBROWSE_IPINFO_TOKEN). */
#define TM_DEFAULT_DNS    "1.1.1.1"
#define TM_DEFAULT_ORIGIN "US"

namespace {
struct Dirs {
    QString config, cache, data;
};

const Dirs &dirs()
{
    static Dirs d = [] {
        Dirs r;
        QByteArray home = qgetenv("WARBROWSE_HOME");
        if (!home.isEmpty()) {
            QString h = QString::fromLocal8Bit(home);
            r.config = h + QStringLiteral("/config");
            r.cache = h + QStringLiteral("/cache");
            r.data = h + QStringLiteral("/data");
        } else {
            const QString app = QStringLiteral(TM_APP_NAME);
            r.config = QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation) + QLatin1Char('/') + app;
            r.cache = QStandardPaths::writableLocation(QStandardPaths::GenericCacheLocation) + QLatin1Char('/') + app;
            r.data = QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation) + QLatin1Char('/') + app;
        }
        for (const QString *p : { &r.config, &r.cache, &r.data }) {
            QDir().mkpath(*p);
            QFile::setPermissions(*p, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
        }
        return r;
    }();
    return d;
}

QString config_path()
{
    return tm_config_dir() + QStringLiteral("/config.ini");
}
} // namespace

QString tm_config_dir() { return dirs().config; }
QString tm_cache_dir() { return dirs().cache; }
QString tm_data_dir() { return dirs().data; }

bool tm_valid_country_code(const QString &code)
{
    return code.size() == 2 && code[0].isLetter() && code[0].unicode() < 128 && code[1].isLetter() &&
           code[1].unicode() < 128;
}

bool tm_valid_dns_server(const QString &server)
{
    if (server.isEmpty())
        return false;
    if (server == QLatin1String(TM_DNS_SYSTEM))
        return true;
    /* The comparison queries go to an IPv4 server (as in the GTK version). */
    QHostAddress a;
    return a.setAddress(server) && a.protocol() == QAbstractSocket::IPv4Protocol &&
           server.count(QLatin1Char('.')) == 3;
}

TmConfig tm_config_new_defaults()
{
    TmConfig cfg;
    cfg.originCountry = QStringLiteral(TM_DEFAULT_ORIGIN);
    cfg.dnsServer = QStringLiteral(TM_DEFAULT_DNS);
    cfg.listMaxAgeDays = 7;
    /* Like Chrome, so measurements show what sites attempt. */
    cfg.allowThirdPartyCookies = true;
    cfg.mapStyle = QStringLiteral("dark");
    return cfg;
}

TmConfig tm_config_load()
{
    TmConfig cfg = tm_config_new_defaults();
    IniFile kf;
    if (!kf.load(config_path())) {
        tm_config_save(cfg);   /* write defaults so users can find the file */
        return cfg;
    }
    const QString g = QStringLiteral("general");
    auto str = [&](const char *key, QString &dest) {
        if (kf.hasKey(g, QLatin1String(key)))
            dest = kf.value(g, QLatin1String(key)).trimmed();
    };
    str("origin_country", cfg.originCountry);
    str("dns_server", cfg.dnsServer);
    str("ipinfo_token", cfg.ipinfoToken);
    cfg.allowThirdPartyCookies = kf.boolValue(g, QStringLiteral("allow_third_party_cookies"), cfg.allowThirdPartyCookies);
    cfg.reloadOnce = kf.boolValue(g, QStringLiteral("reload_once"), cfg.reloadOnce);
    str("map_style", cfg.mapStyle);
    if (cfg.mapStyle != QLatin1String("light") && cfg.mapStyle != QLatin1String("system"))
        cfg.mapStyle = QStringLiteral("dark");

    qint64 age = kf.intValue(g, QStringLiteral("list_max_age_days"), -1);
    if (age >= 0)
        cfg.listMaxAgeDays = int(age);

    if (!tm_valid_country_code(cfg.originCountry))
        cfg.originCountry = QStringLiteral(TM_DEFAULT_ORIGIN);
    else
        cfg.originCountry = cfg.originCountry.toUpper();
    if (!tm_valid_dns_server(cfg.dnsServer)) {
        qWarning("Invalid dns_server '%s' in config, using %s", qPrintable(cfg.dnsServer), TM_DEFAULT_DNS);
        cfg.dnsServer = QStringLiteral(TM_DEFAULT_DNS);
    }
    return cfg;
}

QString tm_ipinfo_token(const TmConfig &cfg)
{
    if (!cfg.ipinfoToken.isEmpty())
        return cfg.ipinfoToken;
    return qEnvironmentVariable("WARBROWSE_IPINFO_TOKEN").trimmed();
}

bool tm_config_save(const TmConfig &cfg, QString *error)
{
    IniFile kf;
    const QString g = QStringLiteral("general");
    kf.setComment(QStringLiteral(" warbrowse settings. dns_server is 'system' or an IPv4 address."));
    kf.setValue(g, QStringLiteral("origin_country"), cfg.originCountry);
    kf.setValue(g, QStringLiteral("dns_server"), cfg.dnsServer);
    kf.setValue(g, QStringLiteral("ipinfo_token"), cfg.ipinfoToken);
    kf.setInt(g, QStringLiteral("list_max_age_days"), cfg.listMaxAgeDays);
    kf.setBool(g, QStringLiteral("allow_third_party_cookies"), cfg.allowThirdPartyCookies);
    kf.setBool(g, QStringLiteral("reload_once"), cfg.reloadOnce);
    kf.setValue(g, QStringLiteral("map_style"), cfg.mapStyle);

    /* The file holds the API token, so keep it private. */
    const QString path = config_path();
    bool ok = kf.save(path, error);
    if (ok)
        QFile::setPermissions(path, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    return ok;
}
