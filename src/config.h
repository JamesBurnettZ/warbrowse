/* config.h - persistent user settings (config.ini in the config directory) */
#pragma once

#include <QString>

#define TM_APP_ID   "io.github.warbrowse"
#define TM_APP_NAME "warbrowse"

/* Value of dns_server that means "use the system resolver only". */
#define TM_DNS_SYSTEM "system"

struct TmConfig {
    QString originCountry;            /* ISO 3166-1 alpha-2, upper case */
    QString dnsServer;                /* TM_DNS_SYSTEM or an IPv4 address */
    QString ipinfoToken;              /* may be empty: ipinfo Lite requires one */
    int     listMaxAgeDays = 7;       /* auto-refresh blocklists when older; 0 = never */
    bool    allowThirdPartyCookies = true;
    bool    reloadOnce = true;   /* refresh each entered address once, to catch what loads late */
    QString mapStyle;                 /* "dark" (inverted atlas), "light" or "system" */
};

/* Directories honour $WARBROWSE_HOME (used by the test suite) and are
 * created on first use.
 *   Linux:   ~/.config/warbrowse, ~/.cache/warbrowse, ~/.local/share/warbrowse
 *   Windows: %LOCALAPPDATA%\warbrowse, %LOCALAPPDATA%\cache\warbrowse
 *   macOS:   ~/Library/Preferences/warbrowse, ~/Library/Caches/warbrowse,
 *            ~/Library/Application Support/warbrowse */
QString tm_config_dir();
QString tm_cache_dir();
QString tm_data_dir();

TmConfig tm_config_new_defaults();
TmConfig tm_config_load();
bool     tm_config_save(const TmConfig &cfg, QString *error = nullptr);
/* The ipinfo token to use: the one from Settings, else the
 * WARBROWSE_IPINFO_TOKEN environment variable (never saved), else empty. */
QString  tm_ipinfo_token(const TmConfig &cfg);

/* Validation helpers shared with the settings dialog. */
bool tm_valid_country_code(const QString &code);
bool tm_valid_dns_server(const QString &server);
