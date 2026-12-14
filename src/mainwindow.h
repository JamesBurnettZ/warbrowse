/* mainwindow.h - the measuring browser: page, map, host table and the
 * privacy panel, plus all tracking logic.
 *
 * Every request the page makes passes the request interceptor. For each
 * new hostname we:
 *   1. match it against the merged blacklist,
 *   2. resolve it with the system resolver (the same path the browser
 *      uses) and, when configured, with a chosen DNS server to spot
 *      mismatches,
 *   3. geolocate the addresses through ipinfo Lite.
 * In parallel ConnTracker reports the TCP connections the browser engine's
 * network process really opens; those are attributed to hostnames by IP. */
#pragma once

#include "blocklist.h"
#include "blsources.h"
#include "config.h"
#include "conntrack.h"
#include "ipinfo.h"
#include "privacy.h"

#include <QElapsedTimer>
#include <QHash>
#include <QMainWindow>
#include <QPointer>
#include <QSet>
#include <QStringList>

#include <memory>

class BlocklistsWindow;
class GeoMap;
class MeasuredPage;
class QComboBox;
class QLabel;
class QLineEdit;
class QProgressBar;
class QTimer;
class QToolButton;
class QTreeView;
class QWebEngineLoadingInfo;
class QWebEngineProfile;
class QWebEngineView;
class RequestInterceptor;
class ResearchClient;
class RowModel;
class SeverityProxy;

struct HostEntry {
    QString name;                /* hostname, or the IP for unattributed rows */
    qint64 first_seen = 0;       /* unix time */
    unsigned requests = 0;
    uint32_t mask = 0;           /* blocklist sources that list this host */
    QString lists;
    bool third_party = false;
    bool unattributed = false;   /* connection seen with no matching hostname */
    bool sys_done = false;       /* system resolver answered (sys_ips valid) */
    QStringList sys_ips;
    bool dns_done = false;       /* configured resolver answered */
    QStringList dns_ips;
    QString sys_error, dns_error;
    QStringList connected;       /* IPs with observed connections, in order */
    QString ptr;                 /* reverse DNS name (unattributed rows) */
};

struct IpEntry {
    QString ip;
    QSet<QString> hosts;         /* hostnames that resolve to this IP */
    QSet<QString> dns_hosts;     /* hostnames the configured resolver maps here */
    unsigned conns = 0;
    unsigned fresh_conns = 0;    /* connections opened since the last reset */
    qint64 first_conn = 0;       /* monotonic usec */
    IpInfo info;
    bool info_done = false;
};

/* Progress of the current page load. */
struct LoadStats {
    unsigned started = 0;        /* requests */
    QSet<QString> hosts;         /* hostnames contacted by this page load */
    unsigned conns = 0;          /* new TCP connections opened */
    qint64 t0 = 0, t_done = 0;   /* monotonic usec; t_done = page's load event */
    qint64 t_last = 0;           /* last request */
    bool loading = false;
};

class MainWindow : public QMainWindow, public PrivacyHost
{
    Q_OBJECT
public:
    struct Options {
        QString initialUrl, dumpPath, reportPath, markdownPath, nextUrl;
        QString screenshotPath;   /* image of this window only, taken on quit */
        int quitAfter = 0, clearAfter = 0, privacyTab = -1;
    };

    MainWindow(const TmConfig &cfg, const BlSources &sources, const Options &opts);
    ~MainWindow() override;
    /* Call once after show(): loads the first page, starts timers. */
    void start();

    /* PrivacyHost */
    QString pageBase() const override { return m_pageBase; }
    QString pageUrl() const override;
    const Blocklist *blacklist() const override { return m_blacklist.get(); }
    bool hostSeenWithin(const QString &domain) const override;
    bool allowThirdPartyCookies() const override { return m_cfg.allowThirdPartyCookies; }

    /* For the dialogs. */
    TmConfig &config() { return m_cfg; }
    BlSources &sources() { return m_sources; }
    bool refreshing() const { return m_refreshing; }
    void startRefresh(bool download);
    void applySettings(const TmConfig &old);
    void blacklistReload();

signals:
    void refreshProgress(const QString &message, double fraction);
    void refreshDone(bool ok, const QString &message);

private:
    /* Engine */
    void buildEngine();
    void onRequest(const QUrl &url);
    void onLoadingChanged(const QWebEngineLoadingInfo &info);
    void onLoadStarted(const QUrl &url);
    /* Load an address the user entered (URL bar, command line). With
     * reloadOnce, the page is refreshed once automatically after it has
     * loaded and gone quiet, so late and rotating content is caught too. */
    void loadEntered(const QString &url);
    void autoReloadCheck();
    void autoReloadCancel();
    void onCommitted(const QUrl &url);
    void onConnection(const ConnEntry &c, bool stale);
    void onIpInfo(const IpInfo &info);

    /* Hosts */
    IpEntry *ipGet(const QString &ip);
    HostEntry *hostNew(const QString &name, bool unattributed);
    void hostSeen(const QString &name);
    void hostSetMask(HostEntry *h);
    void hostUpdateRow(HostEntry *h);
    void removeHost(const QString &name);
    void linkHostIp(HostEntry *h, const QString &ip);
    void startLookup(HostEntry *h, bool custom);
    QStringList hostIps(const HostEntry *h) const;
    QString hostStatus(const HostEntry *h) const;
    QString hostDnsCheck(const HostEntry *h) const;
    bool hostIsMismatch(const HostEntry *h) const { return hostDnsCheck(h) == QLatin1String("Mismatch"); }
    QString hostTooltip(const HostEntry *h) const;
    int sameNetwork(const QStringList &a, const QStringList &b) const;
    bool dnsIsSystem() const;
    void onTick();
    unsigned connectionCount() const;

    /* Session */
    void clearSession();
    void updatePageBase();
    void setStatus();
    void scheduleMap();
    void rebuildMap();
    void scheduleProgress();
    void updateProgress();
    void statsReset();
    void syncToolbar();
    void onClear();
    void finishClear();

    /* Actions */
    void onUrlActivate();
    void onReload();
    void onExport();
    void onExportReport();
    void onHostActivated(const QModelIndex &index);
    void showSettings();
    void showBlocklists();
    void reportTables(QList<QStringList> &summary, QList<QStringList> &domain_rows);
    QString buildReport();
    QString buildMarkdown();
    void dumpState(const QString &path);
    void onQuitTimer();
    QString chooseSavePath(const QString &title, const QString &name, const QString &filter);

    QWidget *buildTable();
    bool filterVisible(int source_row) const;

    TmConfig m_cfg;
    BlSources m_sources;
    Options m_opts;
    std::unique_ptr<Blocklist> m_blacklist;
    IpInfoClient *m_ipinfo = nullptr;
    ConnTracker *m_conns = nullptr;
    BlRefresher *m_refresher = nullptr;
    ResearchClient *m_research = nullptr;
    Privacy *m_privacy = nullptr;

    QWebEngineProfile *m_profile = nullptr;
    MeasuredPage *m_page = nullptr;
    QWebEngineView *m_web = nullptr;
    RequestInterceptor *m_interceptor = nullptr;

    QLineEdit *m_urlEntry = nullptr, *m_search = nullptr;
    QToolButton *m_back = nullptr, *m_forward = nullptr, *m_reload = nullptr;
    GeoMap *m_map = nullptr;
    QTreeView *m_tree = nullptr;
    SeverityProxy *m_proxy = nullptr;
    QLabel *m_status = nullptr, *m_pageLabel = nullptr;
    QComboBox *m_filterCombo = nullptr;
    QProgressBar *m_loadBar = nullptr;
    RowModel *m_store = nullptr;
    QPointer<BlocklistsWindow> m_blWindow;

    QHash<QString, std::shared_ptr<HostEntry>> m_hosts;
    QHash<QString, std::shared_ptr<IpEntry>> m_ips;
    QString m_pageBase;           /* registrable domain of the current page */
    QString m_measureSite;        /* site being measured; results add up until it changes */
    QStringList m_visited;        /* pages of the current measurement, in order */
    qint64 m_measureStarted = 0;  /* unix time of its first page, 0 = none yet */
    unsigned m_generation = 0;    /* bumped on clear; stale async results are dropped */
    qint64 m_settleUntil = 0;     /* monotonic usec; while the old page unloads */
    QSet<QString> m_prevIps;      /* addresses the previous page used */
    /* Addresses of the servers warbrowse itself talks to (ipinfo, blocklist
     * downloads) -> expiry in m_clock ms. Their sockets share our process
     * with the engine's network service and must not count as the page's. */
    QHash<QString, qint64> m_ownIps;
    void ignoreOwnHost(const QString &host, qint64 for_ms);
    bool isOwnIp(const QString &ip) const;
    int m_clearing = 0;           /* Clear in progress */
    bool m_afterClear = false;    /* blank after Clear; late sockets of the old page are ignored */
    bool m_refreshing = false;
    LoadStats m_stats;
    QString m_progressText;
    int m_engineProgress = 0;     /* loadProgress, 0..100 */
    bool m_committed = false;     /* the current load has committed */

    QTimer *m_mapTimer, *m_progressTimer, *m_tick;

    enum class AutoReload { Off, AwaitLoad, Scheduled, Reloading };
    AutoReload m_autoReload = AutoReload::Off;
    QTimer *m_autoReloadTimer = nullptr;
    bool m_secondLoad = false;    /* the current load is the automatic refresh */
    QElapsedTimer m_clock;
};
