/* mainwindow.cpp - main window and tracking logic (see mainwindow.h) */
#include "mainwindow.h"

#include "ask.h"
#include "dialogs.h"
#include "dns.h"
#include "geodata.h"
#include "geomap.h"
#include "psl.h"
#include "report.h"
#include "research.h"
#include "rowmodel.h"
#include "widgets.h"

#include <QApplication>
#include <QComboBox>
#include <QDateTime>
#include <QDialog>
#include <QDir>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QProgressBar>
#include <QPushButton>
#include <QSaveFile>
#include <QSplitter>
#include <QStandardPaths>
#include <QStyle>
#include <QTabWidget>
#include <QTimer>
#include <QToolButton>
#include <QTreeView>
#include <QVBoxLayout>
#include <QWebEngineHistory>
#include <QWebEngineLoadingInfo>
#include <QWebEnginePage>
#include <QWebEngineProfile>
#include <QWebEngineSettings>
#include <QWebEngineUrlRequestInfo>
#include <QWebEngineUrlRequestInterceptor>
#include <QWebEngineView>

#include <algorithm>
#include <bitset>
#include <functional>
#include <limits>

enum {
    COL_HOST,
    COL_LISTS,
    COL_PARTY,
    COL_REQUESTS,
    COL_STATUS,
    COL_IPS,
    COL_COUNTRY,
    COL_NETWORK,
    COL_DNS,
    COL_FIRST,
    COL_FIRST_TS,
    COL_IS_TRACKER,
    COL_IS_THIRD,
    COL_FG,
    COL_TOOLTIP,
    COL_KEY,
    COL_SEVERITY,
    COL_DOMAIN,      /* registrable domain, researched on double-click */
    N_COLS
};

enum { FILTER_ALL, FILTER_TRACKERS, FILTER_THIRD_PARTY, FILTER_MISMATCH };

#define UNATTRIBUTED_GRACE_USEC (3 * 1000000LL)
#define STILL_LOADING_USEC      (2 * 1000000LL)

/* ------------------------------------------------------------------ */
/* Engine glue                                                         */
/* ------------------------------------------------------------------ */

/* Every request of the measured page; runs on the UI thread in Qt 6. */
class RequestInterceptor : public QWebEngineUrlRequestInterceptor
{
public:
    explicit RequestInterceptor(std::function<void(const QUrl &)> f, QObject *parent)
        : QWebEngineUrlRequestInterceptor(parent), m_f(std::move(f))
    {
    }
    void interceptRequest(QWebEngineUrlRequestInfo &info) override { m_f(info.requestUrl()); }

private:
    std::function<void(const QUrl &)> m_f;
};

/* The measured page: popups open in place, probe reports arrive as
 * console messages. */
class MeasuredPage : public QWebEnginePage
{
public:
    MeasuredPage(QWebEngineProfile *profile, std::function<bool(const QString &)> console, QObject *parent)
        : QWebEnginePage(profile, parent), m_console(std::move(console))
    {
    }

protected:
    QWebEnginePage *createWindow(WebWindowType) override { return this; }
    void javaScriptConsoleMessage(JavaScriptConsoleMessageLevel, const QString &message, int, const QString &) override
    {
        m_console(message);
    }
private:
    std::function<bool(const QString &)> m_console;
};

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

static QString uri_host(const QUrl &u)
{
    if (!u.isValid() || u.host().isEmpty())
        return QString();
    const QString s = u.scheme();
    if (s != QLatin1String("http") && s != QLatin1String("https") && s != QLatin1String("ws") &&
        s != QLatin1String("wss"))
        return QString();
    QString h = u.host().toLower();
    if (h.size() > 1 && h.endsWith(QLatin1Char('.')))
        h.chop(1);
    return h;
}

static QString esc(const QString &s)
{
    return s.toHtmlEscaped();
}

static QString join_limited(const QStringList &ips, int max)
{
    return QStringList(ips.mid(0, max)).join(QStringLiteral(", "));
}

/* ------------------------------------------------------------------ */
/* Construction                                                        */
/* ------------------------------------------------------------------ */

MainWindow::MainWindow(const TmConfig &cfg, const BlSources &sources, const Options &opts)
    : m_cfg(cfg), m_sources(sources), m_opts(opts), m_mapTimer(new QTimer(this)), m_progressTimer(new QTimer(this)),
      m_tick(new QTimer(this))
{
    m_clock.start();
    setWindowTitle(QStringLiteral("warbrowse"));
    setWindowIcon(QIcon(QStringLiteral(":/warbrowse.svg")));
    resize(1440, 900);

    m_ipinfo = new IpInfoClient(tm_ipinfo_token(m_cfg),tm_cache_dir() + QStringLiteral("/ipinfo-cache.json"),
                                [this](const IpInfo &i) { onIpInfo(i); }, this);
    m_conns = new ConnTracker(250, QString(), [this](const ConnEntry &c, bool stale) { onConnection(c, stale); }, this);
    m_conns->setTrackSelf(true);   /* the network service runs in our process */
    m_autoReloadTimer = new QTimer(this);
    m_autoReloadTimer->setInterval(250);
    connect(m_autoReloadTimer, &QTimer::timeout, this, &MainWindow::autoReloadCheck);
    m_refresher = new BlRefresher(this);
    connect(m_refresher, &BlRefresher::progress, this, &MainWindow::refreshProgress);
    connect(m_refresher, &BlRefresher::finished, this,
            [this](bool ok, unsigned total, const QString &error, const BlSources &updated) {
                m_refreshing = false;
                /* Keep edits made meanwhile; take over the status fields. */
                for (BlSource &s : m_sources)
                    for (const BlSource &u : updated)
                        if (u.url == s.url && u.name == s.name) {
                            s.entries = u.entries;
                            s.updated = u.updated;
                            s.error = u.error;
                        }
                bl_sources_save(m_sources);
                QString msg = ok ? QStringLiteral("Blacklist built: %1 unique domains").arg(total)
                                 : QStringLiteral("Refresh failed: %1").arg(error);
                if (ok)
                    blacklistReload();
                else
                    qWarning("%s", qPrintable(msg));
                setStatus();
                emit refreshDone(ok, msg);
            });
    m_research = new ResearchClient(this);
    connect(m_research, &ResearchClient::processStarted, this, [this](qint64 pid) { m_conns->exclude(pid); });
    m_interceptor = new RequestInterceptor([this](const QUrl &u) { onRequest(u); }, this);

    m_mapTimer->setSingleShot(true);
    m_mapTimer->setInterval(250);
    connect(m_mapTimer, &QTimer::timeout, this, &MainWindow::rebuildMap);
    m_progressTimer->setSingleShot(true);
    m_progressTimer->setInterval(100);   /* requests arrive hundreds of times a second */
    connect(m_progressTimer, &QTimer::timeout, this, &MainWindow::updateProgress);
    connect(m_tick, &QTimer::timeout, this, &MainWindow::onTick);

    /* Toolbar. */
    auto *tbw = new QWidget;
    auto *tb = new QHBoxLayout(tbw);
    tb->setContentsMargins(4, 4, 4, 4);
    tb->setSpacing(4);
    auto icon_button = [](QStyle::StandardPixmap icon, const QString &tip) {
        auto *b = new QToolButton;
        b->setIcon(qApp->style()->standardIcon(icon));
        b->setToolTip(tip);
        b->setAutoRaise(true);
        return b;
    };
    m_back = icon_button(QStyle::SP_ArrowBack, QStringLiteral("Back"));
    m_forward = icon_button(QStyle::SP_ArrowForward, QStringLiteral("Forward"));
    m_reload = icon_button(QStyle::SP_BrowserReload, QStringLiteral("Reload / stop"));
    m_back->setEnabled(false);
    m_forward->setEnabled(false);
    m_urlEntry = new QLineEdit;
    m_urlEntry->setPlaceholderText(QStringLiteral("Enter a URL or search"));
    m_urlEntry->setClearButtonEnabled(true);
    connect(m_urlEntry, &QLineEdit::returnPressed, this, &MainWindow::onUrlActivate);
    connect(m_back, &QToolButton::clicked, this, [this] { m_web->back(); });
    connect(m_forward, &QToolButton::clicked, this, [this] { m_web->forward(); });
    connect(m_reload, &QToolButton::clicked, this, &MainWindow::onReload);

    auto *clear = new QPushButton(QStringLiteral("Clear"));
    clear->setToolTip(QStringLiteral("Start over: empty all tables and the map, and delete the browser's cookies, "
                                     "storage and caches so the next page is a first visit"));
    connect(clear, &QPushButton::clicked, this, &MainWindow::onClear);
    auto *report = new QPushButton(QStringLiteral("Export report…"));
    report->setToolTip(QStringLiteral("Save every table as CSV in one .txt file, headed by an AI prompt that turns it "
                                      "into a scored privacy report"));
    connect(report, &QPushButton::clicked, this, &MainWindow::onExportReport);
    auto *lists = new QPushButton(QStringLiteral("Blocklists…"));
    connect(lists, &QPushButton::clicked, this, &MainWindow::showBlocklists);
    auto *settings = new QPushButton(QStringLiteral("Settings…"));
    connect(settings, &QPushButton::clicked, this, &MainWindow::showSettings);

    tb->addWidget(m_back);
    tb->addWidget(m_forward);
    tb->addWidget(m_reload);
    tb->addWidget(m_urlEntry, 1);
    tb->addWidget(clear);
    tb->addWidget(report);
    tb->addWidget(lists);
    tb->addWidget(settings);

    /* Browser column. */
    m_privacy = new Privacy(this, this);
    m_web = new QWebEngineView;
    buildEngine();
    m_loadBar = new QProgressBar;
    m_loadBar->setRange(0, 1000);
    m_loadBar->setTextVisible(true);
    m_loadBar->setToolTip(QStringLiteral("Requests: requests the page started.\n"
                                         "Still loading: the page has fired its load event but keeps making "
                                         "requests (ads, analytics, lazy images).\n"
                                         "Hosts: distinct hostnames contacted.\n"
                                         "New connections: TCP connections the browser opened for this page."));
    auto *browser = new QWidget;
    auto *bl = new QVBoxLayout(browser);
    bl->setContentsMargins(0, 0, 0, 0);
    bl->setSpacing(0);
    bl->addWidget(m_web, 1);
    auto *pbox = new QHBoxLayout;
    pbox->setContentsMargins(4, 4, 4, 4);
    pbox->addWidget(m_loadBar);
    bl->addLayout(pbox);

    /* Map column. */
    m_map = new GeoMap;
    m_map->setOrigin(m_cfg.originCountry);
    m_map->setMapStyle(m_cfg.mapStyle);

    /* Row 1: browser | map. Row 2: host table | privacy tabs. */
    auto *top = new QSplitter(Qt::Horizontal);
    top->addWidget(browser);
    top->addWidget(m_map);
    top->setStretchFactor(0, 3);
    top->setStretchFactor(1, 2);
    top->setSizes({ 760, 680 });
    auto *bottom = new QSplitter(Qt::Horizontal);
    bottom->addWidget(buildTable());
    auto *pw = new QWidget;
    auto *pl = new QVBoxLayout(pw);
    pl->setContentsMargins(6, 6, 6, 6);
    pl->addWidget(m_privacy->widget());
    bottom->addWidget(pw);
    bottom->setSizes({ 760, 680 });
    auto *rows = new QSplitter(Qt::Vertical);
    rows->addWidget(top);
    rows->addWidget(bottom);
    rows->setStretchFactor(0, 3);
    rows->setStretchFactor(1, 2);
    rows->setSizes({ 560, 340 });

    auto *central = new QWidget;
    auto *v = new QVBoxLayout(central);
    v->setContentsMargins(0, 0, 0, 0);
    v->setSpacing(0);
    v->addWidget(tbw);
    v->addWidget(rows, 1);
    setCentralWidget(central);
    updateProgress();
}

MainWindow::~MainWindow()
{
    m_tick->stop();
    m_mapTimer->stop();
    delete m_blWindow;
    /* A page must be destroyed before its profile. */
    delete m_page;
    m_page = nullptr;
    delete m_profile;
    m_profile = nullptr;
    m_ipinfo->save();
    dns_shutdown();
}

/* A fresh off-the-record profile and page. Nothing is cached: every page
 * load must fetch everything from the network, or a revisit would hide
 * requests from the measurement. */
void MainWindow::buildEngine()
{
    MeasuredPage *old_page = m_page;
    QWebEngineProfile *old_profile = m_profile;

    m_profile = new QWebEngineProfile(this);   /* no storage name = off the record */
    m_profile->setHttpCacheType(QWebEngineProfile::NoCache);
    m_profile->setPersistentCookiesPolicy(QWebEngineProfile::NoPersistentCookies);
    m_profile->setSpellCheckEnabled(false);

    m_page = new MeasuredPage(m_profile, [this](const QString &m) { return m_privacy->onConsoleMessage(m); }, this);
    QWebEngineSettings *s = m_page->settings();
    /* Prefetching would resolve hostnames that are never requested. */
    s->setAttribute(QWebEngineSettings::DnsPrefetchEnabled, false);
    s->setAttribute(QWebEngineSettings::FullScreenSupportEnabled, true);
    m_page->setUrlRequestInterceptor(m_interceptor);

    connect(m_page, &QWebEnginePage::loadingChanged, this, &MainWindow::onLoadingChanged);
    /* The profile has no HTTP cache, but each renderer keeps an in-memory
     * cache of images, scripts and stylesheets that would serve the next
     * page of the same site without a request. Clearing the cache through
     * the profile empties those too; doing it once a page has loaded keeps
     * it from interfering with a navigation in progress. */
    connect(m_page, &QWebEnginePage::loadFinished, m_profile, [profile = m_profile] { profile->clearHttpCache(); });
    connect(m_page, &QWebEnginePage::urlChanged, this, &MainWindow::onCommitted);
    connect(m_page, &QWebEnginePage::titleChanged, this, &MainWindow::syncToolbar);
    connect(m_page, &QWebEnginePage::loadProgress, this, [this](int p) {
        m_engineProgress = p;
        scheduleProgress();
    });
    m_privacy->attach(m_profile, m_page);
    m_web->setPage(m_page);

    delete old_page;
    delete old_profile;
}

void MainWindow::start()
{
    blacklistReload();
    m_tick->start(1000);

    /* Re-resolve now and then: the address may rotate. */
    const qint64 always = std::numeric_limits<qint64>::max() / 2;
    ignoreOwnHost(QStringLiteral("api.ipinfo.io"), always);
    auto *own = new QTimer(this);
    connect(own, &QTimer::timeout, this, [this, always] { ignoreOwnHost(QStringLiteral("api.ipinfo.io"), always); });
    own->start(5 * 60 * 1000);

    /* First run, or lists are stale: refresh in the background. */
    const qint64 oldest = bl_sources_oldest_update(m_sources);
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    if (!m_blacklist || (m_cfg.listMaxAgeDays > 0 && oldest != std::numeric_limits<qint64>::max() &&
                         now - oldest > qint64(m_cfg.listMaxAgeDays) * 86400))
        startRefresh(true);

    /* No home page: nothing loads until a URL is given or typed. */
    const QString norm = normalize_url(m_opts.initialUrl);
    if (!norm.isEmpty()) {
        m_urlEntry->setText(norm);
        loadEntered(norm);
    } else {
        m_urlEntry->setFocus();   /* ready to type the site to measure */
    }
    if (m_opts.quitAfter > 0)
        QTimer::singleShot(m_opts.quitAfter * 1000, this, &MainWindow::onQuitTimer);
    if (m_opts.clearAfter > 0)
        QTimer::singleShot(m_opts.clearAfter * 1000, this, &MainWindow::onClear);
    if (m_opts.quitAfter > 1 && !m_opts.nextUrl.isEmpty())
        QTimer::singleShot(m_opts.quitAfter / 2 * 1000, this, [this] { loadEntered(normalize_url(m_opts.nextUrl)); });
}

QString MainWindow::pageUrl() const
{
    return m_page ? m_page->url().toString() : QString();
}

bool MainWindow::hostSeenWithin(const QString &d) const
{
    for (auto it = m_hosts.constBegin(); it != m_hosts.constEnd(); ++it) {
        if (it.value()->unattributed)
            continue;
        const QString &h = it.key();
        if (h.compare(d, Qt::CaseInsensitive) == 0 ||
            (h.size() > d.size() && h.at(h.size() - d.size() - 1) == QLatin1Char('.') &&
             h.right(d.size()).compare(d, Qt::CaseInsensitive) == 0))
            return true;
    }
    return false;
}

bool MainWindow::dnsIsSystem() const
{
    return m_cfg.dnsServer == QLatin1String(TM_DNS_SYSTEM);
}

/* ------------------------------------------------------------------ */
/* Table rows                                                          */
/* ------------------------------------------------------------------ */

IpEntry *MainWindow::ipGet(const QString &ip)
{
    auto it = m_ips.find(ip);
    if (it != m_ips.end())
        return it->get();
    auto e = std::make_shared<IpEntry>();
    e->ip = ip;
    m_ips.insert(ip, e);
    m_ipinfo->lookup(ip);   /* may call back immediately */
    return e.get();
}

/* Connected addresses first, then the remaining DNS answers. */
QStringList MainWindow::hostIps(const HostEntry *h) const
{
    QStringList out = h->connected;
    for (const QString &ip : h->sys_ips)
        if (!h->connected.contains(ip))
            out << ip;
    return out;
}

QString MainWindow::hostStatus(const HostEntry *h) const
{
    if (!h->connected.isEmpty() || h->unattributed)
        return QStringLiteral("Connected");
    if (!h->sys_done)
        return QStringLiteral("Resolving…");
    if (!h->sys_error.isEmpty())
        return QStringLiteral("DNS error");
    if (h->sys_ips.isEmpty())
        return QStringLiteral("No address");
    return QStringLiteral("Resolved");
}

/* 1 = the two answers share an operator (ASN), 0 = they do not,
 * -1 = geolocation still pending. */
int MainWindow::sameNetwork(const QStringList &a, const QStringList &b) const
{
    QSet<QString> asns;
    bool pending = false;
    for (const QString &ip : a) {
        auto e = m_ips.value(ip);
        if (!e || !e->info_done)
            pending = true;
        else if (!e->info.asn.isEmpty())
            asns.insert(e->info.asn);
    }
    for (const QString &ip : b) {
        auto e = m_ips.value(ip);
        if (!e || !e->info_done)
            pending = true;
        else if (!e->info.asn.isEmpty() && asns.contains(e->info.asn))
            return 1;
    }
    return pending ? -1 : 0;
}

QString MainWindow::hostDnsCheck(const HostEntry *h) const
{
    if (dnsIsSystem() || h->unattributed || host_is_ip_literal(h->name))
        return QStringLiteral("—");
    if (!h->dns_done)
        return QStringLiteral("…");
    if (!h->dns_error.isEmpty())
        return QStringLiteral("Error");
    if (!h->sys_done)
        return QStringLiteral("…");
    if (h->sys_ips.isEmpty() && h->dns_ips.isEmpty())
        return QStringLiteral("Match");
    if (h->sys_ips.isEmpty() || h->dns_ips.isEmpty())
        return QStringLiteral("Mismatch");
    if (!dns_results_disjoint(h->sys_ips, h->dns_ips))
        return QStringLiteral("Match");
    /* CDNs routinely hand different resolvers different edge servers;
     * only a different operator is worth flagging. */
    switch (sameNetwork(h->sys_ips, h->dns_ips)) {
    case 1: return QStringLiteral("Same network");
    case -1: return QStringLiteral("…");
    default: return QStringLiteral("Mismatch");
    }
}

QString MainWindow::hostTooltip(const HostEntry *h) const
{
    QString s = QStringLiteral("<b>%1</b>  <i>(double-click for a privacy summary)</i>").arg(esc(h->name));
    if (h->mask)
        s += QStringLiteral("\nListed by: %1").arg(esc(h->lists));
    if (h->unattributed) {
        s += QStringLiteral("\nConnection opened by the browser with no matching request hostname"
                            " (e.g. WebSocket, preconnect, or a DNS answer that rotated).");
        if (!h->ptr.isEmpty())
            s += QStringLiteral("\nReverse DNS: %1").arg(esc(h->ptr));
    }
    const QString check = hostDnsCheck(h);
    if (check == QLatin1String("Same network"))
        s += QStringLiteral("\n<i>DNS: the resolvers returned different addresses on the same network "
                            "(normal for CDNs).</i>");
    else if (check == QLatin1String("Mismatch"))
        s += QStringLiteral("\n<i>DNS: the resolvers sent this host to different networks. This can be "
                            "geo-steering, a filtering resolver, or DNS tampering.</i>");
    if (h->sys_done) {
        QString ips = join_limited(h->sys_ips, 16);
        s += QStringLiteral("\nSystem resolver: %1")
                 .arg(esc(!ips.isEmpty() ? ips : !h->sys_error.isEmpty() ? h->sys_error : QStringLiteral("no address")));
    }
    if (!dnsIsSystem() && h->dns_done) {
        QString ips = join_limited(h->dns_ips, 16);
        s += QStringLiteral("\n%1: %2").arg(esc(m_cfg.dnsServer),
                                            esc(!ips.isEmpty() ? ips
                                                : !h->dns_error.isEmpty() ? h->dns_error : QStringLiteral("no address")));
    }
    if (!h->connected.isEmpty()) {
        s += QStringLiteral("\nConnected to:");
        for (const QString &ip : h->connected) {
            auto e = m_ips.value(ip);
            s += QStringLiteral("\n&nbsp;&nbsp;%1&nbsp;&nbsp;%2 %3")
                     .arg(esc(ip), e ? esc(e->info.country_code) : QString(), e ? esc(e->info.as_name) : QString());
        }
    }
    return s;
}

void MainWindow::hostUpdateRow(HostEntry *h)
{
    const QStringList ips = hostIps(h);
    QString ip_text;
    QString country;
    QString network;
    QStringList seen_cc;
    for (int i = 0; i < ips.size(); i++) {
        if (i < 3) {
            if (!ip_text.isEmpty())
                ip_text += QStringLiteral(", ");
            ip_text += ips[i];
        } else if (i == 3) {
            ip_text += QStringLiteral(" (+%1)").arg(ips.size() - 3);
        }
        auto e = m_ips.value(ips[i]);
        if (!e || !e->info_done)
            continue;
        if (network.isEmpty() && !e->info.as_name.isEmpty())
            network = e->info.as_name;
        QString cc = !e->info.country_code.isEmpty() ? e->info.country_code
                     : e->info.bogon                 ? QStringLiteral("LAN")
                                                     : QString();
        if (!cc.isEmpty() && !seen_cc.contains(cc)) {
            seen_cc << cc;
            if (!country.isEmpty())
                country += QStringLiteral(", ");
            if (seen_cc.size() == 1 && !e->info.country.isEmpty())
                country += QStringLiteral("%1 %2").arg(cc, e->info.country);
            else
                country += cc;
        }
    }
    if (country.isEmpty() && !ips.isEmpty()) {
        auto e = m_ips.value(ips[0]);
        if (e && e->info_done && !e->info.error.isEmpty())
            country = QStringLiteral("?");
        else if (!e || !e->info_done)
            country = QStringLiteral("…");
    }

    const bool tracker = h->mask != 0;
    /* The Host column shows the registrable domain (ads.example.co.uk ->
     * example.co.uk); the full hostname is in the tooltip. */
    const QString domain = psl_base_domain(h->unattributed && !h->ptr.isEmpty() ? h->ptr : h->name);
    const QString label = h->unattributed ? QStringLiteral("(unknown) %1").arg(h->ptr) : domain;
    const QString dns = hostDnsCheck(h);
    int row = m_store->ensureRow(h->name);
    m_store->setFields(row, {
        { COL_HOST, label },
        { COL_DOMAIN, domain },
        { COL_LISTS, tracker ? h->lists : QString() },
        { COL_PARTY, h->unattributed ? QStringLiteral("?") : h->third_party ? QStringLiteral("3rd") : QStringLiteral("1st") },
        { COL_REQUESTS, h->requests },
        { COL_STATUS, hostStatus(h) },
        { COL_IPS, ip_text },
        { COL_COUNTRY, country },
        { COL_NETWORK, network },
        { COL_DNS, dns },
        { COL_FIRST, QDateTime::fromSecsSinceEpoch(h->first_seen).toString(QStringLiteral("HH:mm:ss")) },
        { COL_FIRST_TS, h->first_seen },
        { COL_IS_TRACKER, tracker },
        { COL_IS_THIRD, h->third_party },
        { COL_FG, tracker ? QStringLiteral(TRACKER_COLOR) : QString() },
        { COL_TOOLTIP, hostTooltip(h) },
        { COL_KEY, h->name },
        { COL_SEVERITY, (tracker ? 1000 + 100 * int(std::bitset<32>(h->mask).count()) : 0) +
                            (dns == QLatin1String("Mismatch") ? 50 : 0) + (h->third_party ? 10 : 0) +
                            (h->connected.isEmpty() ? 0 : 1) },
    });
}

void MainWindow::hostSetMask(HostEntry *h)
{
    h->mask = h->unattributed ? 0 : blocklist_match(m_blacklist.get(), h->name);
    h->lists = h->mask ? blocklist_mask_names(m_blacklist.get(), h->mask) : QString();
}

void MainWindow::removeHost(const QString &name)
{
    m_store->removeKey(name);
    m_hosts.remove(name);
}

/* ------------------------------------------------------------------ */
/* Attribution                                                         */
/* ------------------------------------------------------------------ */

void MainWindow::linkHostIp(HostEntry *h, const QString &ip)
{
    IpEntry *e = ipGet(ip);
    e->hosts.insert(h->name);
    if (e->conns && !h->connected.contains(ip))
        h->connected << ip;

    /* The address now has a name: drop its placeholder row. */
    auto orphan = m_hosts.value(ip);
    if (orphan && orphan->unattributed)
        removeHost(ip);
}

void MainWindow::startLookup(HostEntry *h, bool custom)
{
    const unsigned gen = m_generation;
    const QString name = h->name;
    dns_resolve_async(this, custom ? m_cfg.dnsServer : QString(), name, [this, gen, name, custom](const DnsResult &r) {
        if (gen != m_generation)
            return;
        auto hp = m_hosts.value(name);
        if (!hp)
            return;
        HostEntry *h = hp.get();
        if (custom) {
            h->dns_done = true;
            h->dns_ips = r.ips;
            h->dns_error = r.ok ? QString() : r.error;
        } else {
            h->sys_done = true;
            h->sys_ips = r.ips;
            h->sys_error = r.ok ? QString() : r.error;
            for (const QString &ip : r.ips)
                linkHostIp(h, ip);
            scheduleMap();
        }
        /* Different addresses: geolocate the other resolver's answer too,
         * so the check can tell a CDN edge from a different operator. */
        if (h->sys_done && h->dns_done && dns_results_disjoint(h->sys_ips, h->dns_ips))
            for (const QString &ip : h->dns_ips)
                ipGet(ip)->dns_hosts.insert(h->name);
        hostUpdateRow(h);
        setStatus();
    });
}

HostEntry *MainWindow::hostNew(const QString &name, bool unattributed)
{
    auto h = std::make_shared<HostEntry>();
    h->name = name;
    h->first_seen = QDateTime::currentSecsSinceEpoch();
    h->unattributed = unattributed;
    m_hosts.insert(name, h);
    hostSetMask(h.get());
    return h.get();
}

void MainWindow::hostSeen(const QString &name)
{
    auto hp = m_hosts.value(name);
    if (hp && hp->unattributed) {
        /* An IP-literal request for an address we only saw as a connection. */
        removeHost(name);
        hp.reset();
    }
    HostEntry *h = hp.get();
    if (!h) {
        h = hostNew(name, false);
        h->third_party = !m_pageBase.isEmpty() && psl_base_domain(name) != m_pageBase;
        if (host_is_ip_literal(name)) {
            h->sys_done = true;
            h->sys_ips = { name };
            linkHostIp(h, name);
        } else {
            startLookup(h, false);
            if (!dnsIsSystem())
                startLookup(h, true);
        }
    }
    h->requests++;
    hostUpdateRow(h);
    setStatus();
}

void MainWindow::onConnection(const ConnEntry &c, bool stale)
{
    /* Beacons and keepalive requests outlive their page in the network
     * process; after Clear the page is blank and opens nothing. */
    if (m_clearing || m_afterClear)
        return;
    /* warbrowse's own requests (ipinfo, list downloads) share the process
     * with the engine's network service. */
    if (isOwnIp(c.ip) && !m_ips.contains(c.ip))
        return;
    IpEntry *e = ipGet(c.ip);
    e->conns++;
    /* Connections the previous page opens while unloading (final beacons)
     * may still be attributed by hostname, but get no row of their own. */
    const qint64 now = m_clock.nsecsElapsed() / 1000;
    if (now < m_settleUntil && m_prevIps.contains(c.ip))
        stale = true;
    if (!stale) {
        e->fresh_conns++;
        m_stats.conns++;
        scheduleProgress();
        if (!e->first_conn)
            e->first_conn = now;
    }
    const QSet<QString> hosts = e->hosts;
    for (const QString &name : hosts) {
        auto h = m_hosts.value(name);
        if (h) {
            if (!h->connected.contains(c.ip))
                h->connected << c.ip;
            hostUpdateRow(h.get());
        }
    }
    scheduleMap();
    setStatus();
}

/* Once a second: give connections that never matched a hostname a row. */
void MainWindow::onTick()
{
    const qint64 now = m_clock.nsecsElapsed() / 1000;
    QList<std::shared_ptr<IpEntry>> orphans;
    for (const auto &e : std::as_const(m_ips))
        if (e->fresh_conns && e->hosts.isEmpty() && now - e->first_conn > UNATTRIBUTED_GRACE_USEC &&
            !m_hosts.contains(e->ip) && !isOwnIp(e->ip))
            orphans << e;
    for (const auto &e : orphans) {
        HostEntry *h = hostNew(e->ip, true);
        h->sys_done = true;
        h->sys_ips = { e->ip };
        h->connected = { e->ip };
        hostUpdateRow(h);

        const unsigned gen = m_generation;
        const QString ip = e->ip;
        dns_reverse_async(this, ip, [this, gen, ip](const QString &name) {
            if (gen != m_generation || name.isEmpty())
                return;
            auto hp = m_hosts.value(ip);
            if (hp && hp->unattributed) {
                hp->ptr = name;
                hostUpdateRow(hp.get());
            }
        });
    }
    if (!orphans.isEmpty()) {
        scheduleMap();
        setStatus();
    }
    /* "Still loading" turns into "Loaded" without a new event. */
    if (m_stats.t0 && !m_stats.loading)
        scheduleProgress();
}

void MainWindow::onIpInfo(const IpInfo &info)
{
    auto e = m_ips.value(info.ip);
    if (!e)
        return;
    e->info = info;
    e->info_done = true;
    if (!info.error.isEmpty())
        qInfo("ipinfo %s: %s", qPrintable(info.ip), qPrintable(info.error));

    QSet<QString> names = e->hosts;
    names.unite(e->dns_hosts);
    for (const QString &name : std::as_const(names)) {
        auto h = m_hosts.value(name);
        if (h)
            hostUpdateRow(h.get());
    }
    auto orphan = m_hosts.value(e->ip);
    if (orphan && orphan->unattributed)
        hostUpdateRow(orphan.get());
    scheduleMap();
    setStatus();
}

/* ------------------------------------------------------------------ */
/* Map                                                                 */
/* ------------------------------------------------------------------ */

namespace {
struct CountryAgg {
    QSet<QString> hosts, trackers;
    bool confirmed = false;
};
} // namespace

void MainWindow::scheduleMap()
{
    if (!m_mapTimer->isActive())
        m_mapTimer->start();
}

void MainWindow::rebuildMap()
{
    m_mapTimer->stop();
    QHash<QString, CountryAgg> by_cc;
    auto add = [&](const QString &cc, const HostEntry *h, bool confirmed) {
        CountryAgg &a = by_cc[cc];
        a.hosts.insert(h->name);
        if (h->mask)
            a.trackers.insert(h->name);
        a.confirmed |= confirmed;
    };
    for (const auto &h : std::as_const(m_hosts)) {
        const bool confirmed = !h->connected.isEmpty();
        const QStringList &ips = confirmed ? h->connected : h->sys_ips;
        for (const QString &ip : ips) {
            auto e = m_ips.value(ip);
            if (e && !e->info.country_code.isEmpty())
                add(e->info.country_code, h.get(), confirmed);
        }
    }

    m_map->clear();
    for (auto it = by_cc.constBegin(); it != by_cc.constEnd(); ++it) {
        const CountryAgg &a = it.value();
        QStringList trackers(a.trackers.begin(), a.trackers.end());
        std::sort(trackers.begin(), trackers.end());
        QStringList others;
        for (const QString &n : a.hosts)
            if (!a.trackers.contains(n))
                others << n;
        std::sort(others.begin(), others.end());
        QStringList lines;
        for (const QString &n : trackers)
            if (lines.size() < 15)
                lines << QStringLiteral("● %1 (tracker)").arg(n);
        for (const QString &n : others)
            if (lines.size() < 15)
                lines << QStringLiteral("○ %1").arg(n);
        const int total = int(trackers.size() + others.size());
        if (total > lines.size())
            lines << QStringLiteral("… and %1 more").arg(total - lines.size());
        m_map->setDestination(it.key(), unsigned(a.hosts.size()), unsigned(a.trackers.size()), a.confirmed,
                              lines.join(QLatin1Char('\n')));
    }
    setStatus();
}

/* ------------------------------------------------------------------ */
/* Session control                                                     */
/* ------------------------------------------------------------------ */

void MainWindow::clearSession()
{
    m_generation++;
    m_prevIps.clear();
    for (auto it = m_ips.constBegin(); it != m_ips.constEnd(); ++it)
        m_prevIps.insert(it.key());
    m_hosts.clear();
    m_ips.clear();
    m_visited.clear();
    m_measureStarted = 0;
    m_store->clear();
    m_map->clear();
    m_conns->reset();
    setStatus();
}

unsigned MainWindow::connectionCount() const
{
    /* Connections that belong to a row in the table (open sockets left
     * over from before a clear are not counted until a host claims them). */
    unsigned conns = 0;
    for (const auto &e : m_ips) {
        auto orphan = m_hosts.value(e->ip);
        if (!e->hosts.isEmpty() || (orphan && orphan->unattributed))
            conns += e->conns;
    }
    return conns;
}

void MainWindow::setStatus()
{
    unsigned hosts = 0, trackers = 0, third = 0, mismatch = 0;
    for (const auto &h : std::as_const(m_hosts)) {
        hosts++;
        trackers += h->mask != 0;
        third += h->third_party;
        mismatch += hostIsMismatch(h.get());
    }
    const QString gap = QStringLiteral("&nbsp;&nbsp;&nbsp;");
    QString s = QStringLiteral("Hosts: %1%2Trackers: <span style='color:" TRACKER_COLOR "'><b>%3</b></span>"
                               "%2Third-party: %4%2Connections: %5%2Countries: %6")
                    .arg(hosts)
                    .arg(gap)
                    .arg(trackers)
                    .arg(third)
                    .arg(connectionCount())
                    .arg(m_map->destinationCount());
    if (mismatch)
        s += QStringLiteral("%1DNS mismatches: %2").arg(gap).arg(mismatch);
    if (m_refreshing)
        s += gap + QStringLiteral("│") + gap + QStringLiteral("Updating blocklists…");
    else if (m_blacklist)
        s += gap + QStringLiteral("│") + gap + QStringLiteral("Blacklist: %1 domains").arg(m_blacklist->count());
    else
        s += gap + QStringLiteral("│") + gap + QStringLiteral("<b>No blacklist yet</b> (Blocklists → Refresh)");
    s += gap + QStringLiteral("│") + gap + QStringLiteral("DNS: %1").arg(esc(m_cfg.dnsServer));
    if (tm_ipinfo_token(m_cfg).isEmpty())
        s += gap + QStringLiteral("│") + gap +
             QStringLiteral("<b>No ipinfo token:</b> countries and networks need a free token (Settings…)");
    m_status->setText(s);
}

void MainWindow::blacklistReload()
{
    QString error;
    BlError code = BlError::None;
    Blocklist *bl = Blocklist::open(bl_blacklist_path(), &error, &code);
    if (!bl) {
        if (code != BlError::NotFound)
            qWarning("Blacklist: %s", qPrintable(error));
    } else {
        m_blacklist.reset(bl);
    }
    for (const auto &h : std::as_const(m_hosts)) {
        hostSetMask(h.get());
        hostUpdateRow(h.get());
    }
    m_privacy->refresh();
    scheduleMap();
    setStatus();
}

void MainWindow::startRefresh(bool download)
{
    if (m_refreshing)
        return;
    m_refreshing = true;
    setStatus();
    if (download)
        for (const BlSource &s : std::as_const(m_sources))
            if (s.enabled)
                ignoreOwnHost(QUrl(s.url).host(), 15 * 60 * 1000);
    m_refresher->start(m_sources, download);
}

void MainWindow::ignoreOwnHost(const QString &host, qint64 for_ms)
{
    if (host.isEmpty())
        return;
    /* The system resolver, like the one QNetworkAccessManager uses (and
     * shares a cache with), so the answers match what it connects to. */
    dns_resolve_async(this, QString(), host, [this, for_ms](const DnsResult &r) {
        const qint64 until = m_clock.elapsed() + for_ms;
        for (const QString &ip : r.ips)
            m_ownIps[ip] = std::max(m_ownIps.value(ip), until);
    });
}

bool MainWindow::isOwnIp(const QString &ip) const
{
    auto it = m_ownIps.constFind(ip);
    return it != m_ownIps.constEnd() && *it > m_clock.elapsed();
}

void MainWindow::applySettings(const TmConfig &old)
{
    m_map->setOrigin(m_cfg.originCountry);
    m_map->setMapStyle(m_cfg.mapStyle);
    m_privacy->applySettings();

    if (old.ipinfoToken != m_cfg.ipinfoToken) {
        m_ipinfo->setToken(tm_ipinfo_token(m_cfg));
        for (const auto &e : std::as_const(m_ips)) {
            if (!e->info_done || !e->info.error.isEmpty()) {
                e->info_done = false;
                m_ipinfo->lookup(e->ip);
            }
        }
    }
    if (old.dnsServer != m_cfg.dnsServer) {
        for (const auto &h : std::as_const(m_hosts)) {
            h->dns_done = false;
            h->dns_ips.clear();
            h->dns_error.clear();
            if (!dnsIsSystem() && !h->unattributed && !host_is_ip_literal(h->name))
                startLookup(h.get(), true);
            hostUpdateRow(h.get());
        }
    }
    setStatus();
}

/* ------------------------------------------------------------------ */
/* Engine events                                                       */
/* ------------------------------------------------------------------ */

void MainWindow::onRequest(const QUrl &url)
{
    if (m_clearing)
        return;   /* the page being torn down by Clear */
    const QString host = uri_host(url);
    m_stats.started++;
    m_stats.t_last = m_clock.nsecsElapsed() / 1000;
    if (!host.isEmpty()) {
        m_stats.hosts.insert(host);
        hostSeen(host);
    }
    m_privacy->onRequest(url.toString(QUrl::FullyEncoded));
    scheduleProgress();
}

void MainWindow::updatePageBase()
{
    const QString host = uri_host(m_page->url());
    m_pageBase = host.isEmpty() ? QString() : psl_base_domain(host);
    for (const auto &h : std::as_const(m_hosts)) {
        if (h->unattributed)
            continue;
        const bool third = !m_pageBase.isEmpty() && psl_base_domain(h->name) != m_pageBase;
        if (third != h->third_party) {
            h->third_party = third;
            hostUpdateRow(h.get());
        }
    }
    m_pageLabel->setText(m_pageBase);
    m_privacy->refresh();
}

void MainWindow::onLoadingChanged(const QWebEngineLoadingInfo &info)
{
    if (m_clearing)
        return;
    if (info.status() == QWebEngineLoadingInfo::LoadStartedStatus) {
        onLoadStarted(info.url());
    } else {
        m_stats.loading = false;
        m_stats.t_done = m_clock.nsecsElapsed() / 1000;
        /* No URL change after the load started (same URL as requested):
         * the navigation committed all the same. */
        if (!m_committed && info.status() == QWebEngineLoadingInfo::LoadSucceededStatus)
            onCommitted(m_page->url());
        if (m_settleUntil == std::numeric_limits<qint64>::max())
            m_settleUntil = m_stats.t_done + 5 * 1000000LL;
        if (m_autoReload == AutoReload::AwaitLoad) {
            if (info.status() == QWebEngineLoadingInfo::LoadSucceededStatus) {
                m_autoReload = AutoReload::Scheduled;
                m_autoReloadTimer->start();
            } else {
                autoReloadCancel();   /* failed or stopped: nothing to refresh */
            }
        }
        scheduleProgress();
    }
    syncToolbar();
}

void MainWindow::statsReset()
{
    m_stats = LoadStats();
    m_stats.t0 = m_clock.nsecsElapsed() / 1000;
    m_stats.loading = true;
    scheduleProgress();
}

void MainWindow::onLoadStarted(const QUrl &url)
{
    /* The automatic refresh starting; or any other navigation (a link, Back,
     * the reload button) before it fired, which cancels it. */
    m_secondLoad = m_autoReload == AutoReload::Reloading;
    if (m_autoReload == AutoReload::Reloading || m_autoReload == AutoReload::Scheduled)
        autoReloadCancel();
    m_afterClear = false;
    m_committed = false;
    statsReset();
    m_settleUntil = std::numeric_limits<qint64>::max();
    m_privacy->newPage();
    const QString host = uri_host(url);
    /* Pages of the same site add up into one measurement, so browsing a
     * site captures as much as possible. A different site starts a new
     * measurement. */
    const QString site = host.isEmpty() ? QString() : psl_base_domain(host);
    if (m_measureSite.isEmpty() || site != m_measureSite) {
        clearSession();
        m_privacy->clear();
        m_measureSite = site;
    }
    /* The main document's request may have been reported before the load
     * started and cleared the table; make sure it is listed. */
    if (!host.isEmpty() && !m_hosts.contains(host))
        hostSeen(host);
    updatePageBase();
}

/* The page's URL changed: the navigation committed (or the page changed
 * its URL itself, e.g. history.pushState). */
void MainWindow::onCommitted(const QUrl &url)
{
    if (m_clearing)
        return;
    const QString host = uri_host(url);
    const QString site = host.isEmpty() ? QString() : psl_base_domain(host);
    /* The URL of a navigation that has not started yet: its load-started
     * event decides whether a new measurement begins. */
    if (!m_stats.loading && site != m_measureSite)
        return;
    if (m_stats.loading || m_stats.t0)
        m_committed = true;
    m_settleUntil = m_clock.nsecsElapsed() / 1000 + 5 * 1000000LL;
    updatePageBase();
    /* After redirects (bit.ly -> nytimes.com) the site is the one that
     * actually loaded; what was captured on the way is kept. */
    m_measureSite = m_pageBase;
    const QString u = url.toString();
    if (!u.isEmpty() && !u.startsWith(QLatin1String("about:"))) {
        if (!m_measureStarted)
            m_measureStarted = QDateTime::currentSecsSinceEpoch();
        if (m_visited.isEmpty() || m_visited.last() != u)
            m_visited << u;
    }
    syncToolbar();
}

/* ------------------------------------------------------------------ */
/* Page load progress                                                  */
/* ------------------------------------------------------------------ */

void MainWindow::scheduleProgress()
{
    if (!m_progressTimer->isActive())
        m_progressTimer->start();
}

void MainWindow::updateProgress()
{
    auto set = [this](double fraction, const QString &text) {
        m_progressText = text;
        m_loadBar->setValue(int(fraction * 1000));
        m_loadBar->setFormat(QString(text).replace(QLatin1Char('%'), QStringLiteral("%%")));
    };
    if (m_clearing) {
        set(0, QStringLiteral("Stopping the page and clearing…"));
        return;
    }
    const LoadStats &st = m_stats;
    if (!st.t0) {
        set(0, m_afterClear ? QStringLiteral("Cleared — load a page to start a new measurement") : QStringLiteral("Idle"));
        return;
    }
    const qint64 now = m_clock.nsecsElapsed() / 1000;
    QString host = m_page->url().host();
    if (host.isEmpty())
        host = QStringLiteral("page");
    QString s;
    double f;
    const double secs = (st.t_done - st.t0) / 1e6;
    if (st.loading) {
        s = QStringLiteral("Loading %1 — %2 requests").arg(host).arg(st.started);
        f = 0;   /* filled in below from the engine's estimate */
    } else if (now - st.t_last < STILL_LOADING_USEC) {
        s = QStringLiteral("Page loaded in %1 s, still loading — %2 requests").arg(secs, 0, 'f', 1).arg(st.started);
        f = 1;
    } else {
        s = QStringLiteral("Loaded in %1 s — %2 requests").arg(secs, 0, 'f', 1).arg(st.started);
        f = 1;
    }
    s += QStringLiteral(" · %1 hosts · %2 new connections").arg(st.hosts.size()).arg(st.conns);
    if (m_secondLoad)
        s = QStringLiteral("Refresh: ") + s;
    else if (m_autoReload == AutoReload::Scheduled)
        s += QStringLiteral(" · refreshing once when quiet");
    if (st.loading)
        f = m_engineProgress / 100.0;
    set(f, s);
}

void MainWindow::syncToolbar()
{
    if (!m_page)
        return;
    const QUrl u = m_page->url();
    if (!m_urlEntry->hasFocus())
        m_urlEntry->setText(u.toString());
    m_back->setEnabled(m_page->history()->canGoBack());
    m_forward->setEnabled(m_page->history()->canGoForward());
    m_reload->setIcon(style()->standardIcon(m_stats.loading ? QStyle::SP_BrowserStop : QStyle::SP_BrowserReload));
    const QString title = m_page->title();
    setWindowTitle(!title.isEmpty() && title != u.toString() ? QStringLiteral("%1 — warbrowse").arg(title)
                                                             : QStringLiteral("warbrowse"));
    updateProgress();
}

/* ------------------------------------------------------------------ */
/* Toolbar                                                             */
/* ------------------------------------------------------------------ */

void MainWindow::onUrlActivate()
{
    const QString url = normalize_url(m_urlEntry->text());
    if (url.isEmpty())
        return;
    loadEntered(url);
    m_web->setFocus();
}

/* ---- Automatic second load ---- */

#define AUTO_RELOAD_QUIET_USEC (3 * 1000000LL)    /* no new request for this long */
#define AUTO_RELOAD_MAX_USEC   (15 * 1000000LL)   /* pages that never go quiet */

void MainWindow::loadEntered(const QString &url)
{
    autoReloadCancel();
    if (m_cfg.reloadOnce)
        m_autoReload = AutoReload::AwaitLoad;
    m_page->load(QUrl(url));
}

void MainWindow::autoReloadCancel()
{
    m_autoReload = AutoReload::Off;
    m_autoReloadTimer->stop();
}

/* After the first load: refresh once the page has gone quiet. */
void MainWindow::autoReloadCheck()
{
    if (m_autoReload != AutoReload::Scheduled || m_stats.loading) {
        m_autoReloadTimer->stop();
        return;
    }
    const qint64 now = m_clock.nsecsElapsed() / 1000;
    const qint64 since_done = now - m_stats.t_done;
    const qint64 since_request = now - std::max(m_stats.t_done, m_stats.t_last);
    if (since_request < AUTO_RELOAD_QUIET_USEC && since_done < AUTO_RELOAD_MAX_USEC)
        return;
    m_autoReloadTimer->stop();
    m_autoReload = AutoReload::Reloading;
    m_page->triggerAction(QWebEnginePage::ReloadAndBypassCache);
}

void MainWindow::onReload()
{
    if (m_stats.loading)
        m_page->triggerAction(QWebEnginePage::Stop);
    else
        m_page->triggerAction(QWebEnginePage::ReloadAndBypassCache);   /* never use cached copies */
}

void MainWindow::showSettings()
{
    SettingsDialog dlg(this);
    dlg.exec();
}

void MainWindow::showBlocklists()
{
    if (!m_blWindow)
        m_blWindow = new BlocklistsWindow(this);
    m_blWindow->show();
    m_blWindow->raise();
    m_blWindow->activateWindow();
}

/* Toolbar "Clear": a clean slate. Stops the page and everything it runs
 * (scripts, timers, ad refreshes, sockets) by discarding it together with
 * its browsing session, then empties every table and the map, so the next
 * page load is a true first visit (cookie banners included). */
void MainWindow::onClear()
{
    if (m_clearing)
        return;
    m_clearing = 1;
    autoReloadCancel();
    m_secondLoad = false;
    m_page->triggerAction(QWebEnginePage::Stop);
    updateProgress();
    /* Let the stop take effect before the page goes away. */
    QTimer::singleShot(0, this, &MainWindow::finishClear);
}

void MainWindow::finishClear()
{
    /* A new off-the-record profile has no cookies, storage or caches. */
    buildEngine();
    clearSession();
    m_privacy->forgetSiteData();
    m_measureSite.clear();
    m_stats = LoadStats();
    m_clearing = 0;
    m_afterClear = true;
    updatePageBase();
    updateProgress();
    syncToolbar();
}

QString MainWindow::chooseSavePath(const QString &title, const QString &name, const QString &filter)
{
    QString dir = QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation);
    return QFileDialog::getSaveFileName(this, title, dir + QLatin1Char('/') + name, filter);
}

static bool write_file(const QString &path, const QString &text, QString *error)
{
    QSaveFile f(path);
    if (!f.open(QIODevice::WriteOnly) || f.write(text.toUtf8()) < 0 || !f.commit()) {
        if (error)
            *error = f.errorString();
        return false;
    }
    return true;
}

static const QStringList &host_csv_headers()
{
    static const QStringList h = { "domain", "host", "lists", "party", "requests", "status", "ips",
                                   "country", "network", "dns_check", "first_seen" };
    return h;
}

static const QList<int> &host_csv_cols()
{
    static const QList<int> c = { COL_DOMAIN, COL_KEY, COL_LISTS, COL_PARTY, COL_REQUESTS, COL_STATUS, COL_IPS,
                                  COL_COUNTRY, COL_NETWORK, COL_DNS, COL_FIRST };
    return c;
}

/* "Export Markdown…": an AI prompt (data/md-prompt.md) asking for a full
 * privacy report and a social media post, followed by every table of the
 * window as Markdown. The summary keys and scoring match the privacy
 * report export, so both give the same score. */
QString MainWindow::buildMarkdown()
{
    QList<QStringList> summary, domains;
    reportTables(summary, domains);
    const QString site = m_measureSite.isEmpty() ? QStringLiteral("(no site)") : m_measureSite;

    QString s = report_md_prompt();
    s += QStringLiteral("\n# Measurement data: %1\n").arg(report_md_cell(site));
    report_md_rows(s, QStringLiteral("Measurement Summary"), { "Key", "Value" }, summary);
    report_md_rows(s, QStringLiteral("Domains"),
                   { "Domain", "Party", "Hosts", "Host names", "Requests", "Tracker lists", "Connected", "Countries",
                     "Networks" },
                   domains);
    report_md_model(s, QStringLiteral("Detected Hosts"), m_store,
                    { "Domain", "Host", "Tracker lists", "Party", "Requests", "Status", "IP addresses", "Country",
                      "Network", "DNS check", "First seen" },
                    host_csv_cols(), 0);
    m_privacy->reportMarkdown(s);
    s += QStringLiteral("\n---\n\n*End of measurement data.*\n");
    return s;
}

void MainWindow::onExport()
{
    const QString name = QStringLiteral("warbrowse-%1-%2.md")
                             .arg(m_measureSite.isEmpty() ? QStringLiteral("session") : m_measureSite,
                                  QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmm")));
    const QString path = chooseSavePath(QStringLiteral("Export Markdown"), name, QStringLiteral("Markdown files (*.md)"));
    if (path.isEmpty())
        return;
    QString error;
    if (!write_file(path, buildMarkdown(), &error)) {
        QMessageBox::critical(this, QStringLiteral("Export failed"), QStringLiteral("Export failed: %1").arg(error));
        return;
    }
    QMessageBox box(QMessageBox::Information, QStringLiteral("Markdown saved"), QStringLiteral("Markdown file saved"),
                    QMessageBox::Ok, this);
    box.setInformativeText(QStringLiteral("%1\n\nPaste the whole file into an AI assistant (one that can browse the web "
                                          "gives the best domain research). It returns a full privacy report and a "
                                          "short post for social media.")
                               .arg(QDir::toNativeSeparators(path)));
    box.exec();
}

/* ---- Privacy report export ---- */

namespace {
struct DomainRow {
    bool first = false, third = false, unknown = false, connected = false;
    unsigned requests = 0;
    QSet<QString> hosts, lists, countries, networks;
};

QString set_join(const QSet<QString> &set)
{
    QStringList l(set.begin(), set.end());
    std::sort(l.begin(), l.end());
    return l.join(QStringLiteral(", "));
}

QString format_unix(qint64 t)
{
    if (!t)
        return QString();
    QDateTime dt = QDateTime::fromSecsSinceEpoch(t);
    int off = dt.offsetFromUtc();
    QChar sign = off < 0 ? QLatin1Char('-') : QLatin1Char('+');
    off = std::abs(off);
    return dt.toString(QStringLiteral("yyyy-MM-dd HH:mm:ss ")) +
           QStringLiteral("%1%2%3").arg(sign).arg(off / 3600, 2, 10, QLatin1Char('0')).arg(off % 3600 / 60, 2, 10, QLatin1Char('0'));
}
} // namespace

/* The Measurement Summary (key, value) and Domains rows shared by both
 * exports. The keys are the names the scoring formulas use. */
void MainWindow::reportTables(QList<QStringList> &summary, QList<QStringList> &domain_rows)
{
    /* Registrable domain -> DomainRow, from every host in the table. */
    QHash<QString, DomainRow> domains;
    for (const auto &h : std::as_const(m_hosts)) {
        DomainRow &d = domains[psl_base_domain(h->unattributed && !h->ptr.isEmpty() ? h->ptr : h->name)];
        d.hosts.insert(h->name);
        d.requests += h->requests;
        if (h->unattributed)
            d.unknown = true;
        else if (h->third_party)
            d.third = true;
        else
            d.first = true;
        if (h->mask)
            for (const QString &l : h->lists.split(QLatin1Char(',')))
                if (!l.trimmed().isEmpty())
                    d.lists.insert(l.trimmed());
        if (!h->connected.isEmpty() || h->unattributed)
            d.connected = true;
        for (const QString &ip : hostIps(h.get())) {
            auto e = m_ips.value(ip);
            if (!e || !e->info_done)
                continue;
            if (!e->info.country_code.isEmpty())
                d.countries.insert(e->info.country_code);
            if (!e->info.as_name.isEmpty())
                d.networks.insert(e->info.as_name);
        }
    }

    /* Summary. */
    auto row = [&summary](const char *k, const QString &v) { summary << QStringList{ QString::fromLatin1(k), v }; };
    auto num = [&row](const char *k, unsigned v) { row(k, QString::number(v)); };

    unsigned third_domains = 0, tracker_domains = 0;
    for (const DomainRow &d : std::as_const(domains)) {
        third_domains += d.third || (d.unknown && !d.first);
        tracker_domains += !d.lists.isEmpty();
    }
    unsigned hosts = 0, trackers = 0, mismatches = 0;
    QSet<QString> countries;
    for (const auto &h : std::as_const(m_hosts)) {
        hosts++;
        trackers += h->mask != 0;
        mismatches += hostIsMismatch(h.get());
        /* Countries data actually went to: connected addresses only. */
        for (const QString &ip : h->connected) {
            auto e = m_ips.value(ip);
            if (e && e->info_done && !e->info.country_code.isEmpty())
                countries.insert(e->info.country_code);
        }
    }
    unsigned foreign = 0;
    for (const QString &cc : countries)
        foreign += cc.compare(m_cfg.originCountry, Qt::CaseInsensitive) != 0;
    QStringList lists;
    for (const BlSource &src : m_sources)
        if (src.enabled)
            lists << src.name;
    const PrivacyCounts pc = m_privacy->counts();

    row("site", m_measureSite);
    row("pages_visited", m_visited.join(QStringLiteral(" | ")));
    num("page_count", unsigned(m_visited.size()));
    row("measured_at", format_unix(m_measureStarted));
    row("exported_at", format_unix(QDateTime::currentSecsSinceEpoch()));
    row("tool", QStringLiteral("warbrowse (QtWebEngine research browser; nothing blocked, no cache)"));
    row("origin_country", m_cfg.originCountry);
    row("dns_comparison_resolver", m_cfg.dnsServer);
    row("third_party_cookies", m_cfg.allowThirdPartyCookies ? QStringLiteral("allowed") : QStringLiteral("blocked"));
    row("blocklists", lists.join(QStringLiteral(", ")));
    num("blocklist_domains", blocklist_count(m_blacklist.get()));
    num("hosts", hosts);
    num("tracker_hosts", trackers);
    num("domains", unsigned(domains.size()));
    num("third_party_domains", third_domains);
    num("tracker_domains", tracker_domains);
    num("connections", connectionCount());
    row("countries_connected", set_join(countries));
    num("foreign_countries", foreign);
    num("dns_mismatches", mismatches);
    num("fingerprinting_scripts", pc.fp_scripts);
    num("fingerprinting_likely_scripts", pc.fp_likely);
    num("fingerprinting_possible_scripts", pc.fp_possible);
    num("cookies", pc.cookies);
    num("third_party_id_cookies", pc.third_id_cookies);
    num("first_party_id_cookies_set_by_third_party_scripts", pc.first_id_by_third_scripts);
    num("other_id_cookies", pc.other_id_cookies);
    num("storage_items", pc.storage);
    num("id_like_storage_items", pc.id_storage);
    num("identifier_leaks", pc.leaks);
    num("leaks_email", pc.leak_kind[LEAK_EMAIL]);
    num("leaks_hashed_email", pc.leak_kind[LEAK_HASHED_EMAIL]);
    num("leaks_cookie_storage_id", pc.leak_kind[LEAK_COOKIE_ID]);
    num("leaks_user_device_id", pc.leak_kind[LEAK_USER_ID]);
    num("leaks_click_id", pc.leak_kind[LEAK_CLICK_ID]);
    num("leaks_page_url", pc.leak_kind[LEAK_PAGE_URL]);
    num("leaks_screen_size", pc.leak_kind[LEAK_SCREEN]);
    row("last_page_load", m_progressText);

    /* Domains. */
    QStringList keys = domains.keys();
    std::sort(keys.begin(), keys.end());
    for (const QString &k : keys) {
        const DomainRow &d = domains[k];
        domain_rows << QStringList{ k, d.third ? QStringLiteral("3rd") : d.first ? QStringLiteral("1st") : QStringLiteral("?"),
                                    QString::number(d.hosts.size()), set_join(d.hosts), QString::number(d.requests),
                                    set_join(d.lists), d.connected ? QStringLiteral("Yes") : QStringLiteral("No"),
                                    set_join(d.countries), set_join(d.networks) };
    }
}

QString MainWindow::buildReport()
{
    QList<QStringList> summary, domains;
    reportTables(summary, domains);
    QString s = report_prompt();
    report_csv_begin(s, QStringLiteral("Measurement Summary"), { "key", "value" });
    for (const QStringList &r : std::as_const(summary))
        report_csv_row(s, r);
    report_csv_begin(s, QStringLiteral("Domains"),
                     { "domain", "party", "hosts", "host_names", "requests", "lists", "connected", "countries", "networks" });
    for (const QStringList &r : std::as_const(domains))
        report_csv_row(s, r);
    report_csv_model(s, QStringLiteral("Detected Hosts"), m_store, host_csv_headers(), host_csv_cols(), 0);
    m_privacy->reportCsv(s);
    report_end(s);
    return s;
}

void MainWindow::onExportReport()
{
    const QString path = chooseSavePath(QStringLiteral("Export privacy report"),
                                        report_file_name(m_measureSite, QDateTime::currentDateTime()),
                                        QStringLiteral("Text files (*.txt)"));
    if (path.isEmpty())
        return;
    QString error;
    if (!write_file(path, buildReport(), &error)) {
        QMessageBox::critical(this, QStringLiteral("Export failed"), QStringLiteral("Export failed: %1").arg(error));
        return;
    }
    QMessageBox box(QMessageBox::Information, QStringLiteral("Privacy report saved"),
                    QStringLiteral("Privacy report saved"), QMessageBox::Ok, this);
    box.setInformativeText(QStringLiteral("%1\n\nPaste the whole file into an AI assistant (one that can browse the web "
                                          "gives the best domain research). It contains the instructions, the scoring "
                                          "rules and all table data.")
                               .arg(QDir::toNativeSeparators(path)));
    box.exec();
}

/* ------------------------------------------------------------------ */
/* Host table                                                          */
/* ------------------------------------------------------------------ */

bool MainWindow::filterVisible(int r) const
{
    const int mode = m_filterCombo ? m_filterCombo->currentIndex() : FILTER_ALL;
    if (mode == FILTER_TRACKERS && !m_store->get(r, COL_IS_TRACKER).toBool())
        return false;
    if (mode == FILTER_THIRD_PARTY && !m_store->get(r, COL_IS_THIRD).toBool())
        return false;
    if (mode == FILTER_MISMATCH && m_store->get(r, COL_DNS).toString() != QLatin1String("Mismatch"))
        return false;
    const QString q = m_search ? m_search->text() : QString();
    if (!q.isEmpty() && !m_store->get(r, COL_KEY).toString().contains(q) && !m_store->get(r, COL_IPS).toString().contains(q))
        return false;
    return true;
}

/* Double-click: Brave Search privacy summary of the row's domain, shown
 * in the Research window. */
void MainWindow::onHostActivated(const QModelIndex &index)
{
    const int r = table_source_row(m_tree, index);
    const QString domain = m_store->get(r, COL_DOMAIN).toString();
    if (!domain.isEmpty())
        m_research->open(ask_url(domain));
}

QWidget *MainWindow::buildTable()
{
    using C = RowModel::Column;
    const auto right = Qt::AlignRight | Qt::AlignVCenter;
    m_store = new RowModel(N_COLS,
                           { C{ "Host", COL_HOST }, C{ "Tracker lists", COL_LISTS }, C{ "Party", COL_PARTY },
                             C{ "Requests", COL_REQUESTS, -1, right }, C{ "Status", COL_STATUS },
                             C{ "IP addresses", COL_IPS }, C{ "Country", COL_COUNTRY }, C{ "Network", COL_NETWORK },
                             C{ "DNS check", COL_DNS }, C{ "First seen", COL_FIRST, COL_FIRST_TS } },
                           this);
    m_store->setForegroundField(COL_FG);
    m_store->setTooltipField(COL_TOOLTIP);
    /* Most severe first: blacklisted hosts (more lists = higher), then DNS
     * mismatches, then other third parties. */
    m_store->setSeverityField(COL_SEVERITY);
    m_tree = make_table(m_store, { 230, 160, 50, 70, 90, 210, 150, 170, 85, 70 }, &m_proxy);
    m_proxy->setFilter([this](int r) { return filterVisible(r); });
    connect(m_tree, &QTreeView::doubleClicked, this, &MainWindow::onHostActivated);

    auto *title = new QLabel(QStringLiteral("<b>Detected hosts</b>"));
    m_pageLabel = new QLabel;
    m_pageLabel->setEnabled(false);
    m_filterCombo = new QComboBox;
    m_filterCombo->addItems({ "All hosts", "Trackers only", "Third-party only", "DNS mismatches" });
    connect(m_filterCombo, &QComboBox::currentIndexChanged, this, [this] { m_proxy->refilter(); });
    m_search = new QLineEdit;
    m_search->setPlaceholderText(QStringLiteral("Filter host or IP"));
    m_search->setClearButtonEnabled(true);
    connect(m_search, &QLineEdit::textChanged, this, [this] { m_proxy->refilter(); });
    auto *exp = new QPushButton(QStringLiteral("Export Markdown…"));
    exp->setToolTip(QStringLiteral("Save one Markdown (.md) file to paste into an AI assistant: a prompt for a full "
                                   "privacy report and a social media post (280 characters max), followed by the "
                                   "hosts, Fingerprinting, Cookies, Storage and Identifier leakage tables"));
    connect(exp, &QPushButton::clicked, this, &MainWindow::onExport);

    auto *bar = new QHBoxLayout;
    bar->addWidget(title);
    bar->addWidget(m_pageLabel);
    bar->addStretch(1);
    bar->addWidget(m_filterCombo);
    bar->addWidget(m_search);
    bar->addWidget(exp);

    m_status = new QLabel;
    m_status->setTextFormat(Qt::RichText);
    m_status->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    m_status->setTextInteractionFlags(Qt::TextSelectableByMouse);

    auto *w = new QWidget;
    auto *box = new QVBoxLayout(w);
    box->setContentsMargins(6, 6, 6, 6);
    box->setSpacing(4);
    box->addLayout(bar);
    box->addWidget(m_tree, 1);
    box->addWidget(m_status);
    return w;
}

/* ------------------------------------------------------------------ */
/* Test hooks                                                          */
/* ------------------------------------------------------------------ */

void MainWindow::dumpState(const QString &path)
{
    QJsonObject root;
    root.insert(QStringLiteral("page"), m_page->url().toString());
    root.insert(QStringLiteral("page_base"), m_pageBase);
    root.insert(QStringLiteral("blacklist_entries"), qint64(blocklist_count(m_blacklist.get())));
    root.insert(QStringLiteral("network_processes"), m_conns->processCount());
    root.insert(QStringLiteral("map_countries"), qint64(m_map->destinationCount()));
    QJsonObject load;
    load.insert(QStringLiteral("started"), qint64(m_stats.started));
    load.insert(QStringLiteral("hosts"), qint64(m_stats.hosts.size()));
    load.insert(QStringLiteral("new_connections"), qint64(m_stats.conns));
    load.insert(QStringLiteral("page_loaded"), !m_stats.loading);
    load.insert(QStringLiteral("refreshed"), m_secondLoad);   /* this is the automatic second load */
    load.insert(QStringLiteral("text"), m_progressText);
    root.insert(QStringLiteral("load"), load);
    root.insert(QStringLiteral("table_rows"), m_store->rows());

    auto arr = [](const QStringList &l) { return QJsonArray::fromStringList(l); };
    QJsonArray hosts;
    for (const auto &h : std::as_const(m_hosts)) {
        QJsonObject o;
        o.insert(QStringLiteral("host"), h->name);
        o.insert(QStringLiteral("lists"), h->lists);
        o.insert(QStringLiteral("tracker"), h->mask != 0);
        o.insert(QStringLiteral("third_party"), h->third_party);
        o.insert(QStringLiteral("unattributed"), h->unattributed);
        o.insert(QStringLiteral("requests"), qint64(h->requests));
        o.insert(QStringLiteral("status"), hostStatus(h.get()));
        o.insert(QStringLiteral("dns_check"), hostDnsCheck(h.get()));
        o.insert(QStringLiteral("ptr"), h->ptr);
        o.insert(QStringLiteral("system_ips"), arr(h->sys_ips));
        o.insert(QStringLiteral("dns_ips"), arr(h->dns_ips));
        o.insert(QStringLiteral("connected_ips"), arr(h->connected));
        QStringList ccs;
        for (const QString &ip : hostIps(h.get())) {
            auto e = m_ips.value(ip);
            if (e && !e->info.country_code.isEmpty())
                ccs << e->info.country_code;
        }
        o.insert(QStringLiteral("countries"), arr(ccs));
        hosts.append(o);
    }
    root.insert(QStringLiteral("hosts"), hosts);
    m_privacy->dump(root);

    QSaveFile f(path);
    if (!f.open(QIODevice::WriteOnly) || f.write(QJsonDocument(root).toJson(QJsonDocument::Indented)) < 0 || !f.commit())
        qWarning("Dump failed: %s", qPrintable(f.errorString()));
}

void MainWindow::onQuitTimer()
{
    /* Close any modal dialog first so its exec() returns. */
    if (QWidget *modal = QApplication::activeModalWidget()) {
        if (auto *d = qobject_cast<QDialog *>(modal))
            d->reject();
        else
            modal->close();
        QTimer::singleShot(100, this, &MainWindow::onQuitTimer);
        return;
    }
    rebuildMap();
    updateProgress();
    if (!m_opts.screenshotPath.isEmpty()) {
        /* README screenshots: the window's own pixels, never the desktop. */
        if (m_opts.privacyTab >= 0) {
            QWidget *pw = m_privacy->widget();
            auto *tabs = qobject_cast<QTabWidget *>(pw);
            if (!tabs)
                tabs = pw->findChild<QTabWidget *>();
            if (tabs)
                tabs->setCurrentIndex(m_opts.privacyTab);
        }
        QApplication::processEvents();
        if (!grab().save(m_opts.screenshotPath))
            qWarning("Screenshot failed: %s", qPrintable(m_opts.screenshotPath));
    }
    if (!m_opts.dumpPath.isEmpty())
        dumpState(m_opts.dumpPath);
    if (!m_opts.reportPath.isEmpty()) {
        QString error;
        if (!write_file(m_opts.reportPath, buildReport(), &error))
            qWarning("Report failed: %s", qPrintable(error));
    }
    if (!m_opts.markdownPath.isEmpty()) {
        QString error;
        if (!write_file(m_opts.markdownPath, buildMarkdown(), &error))
            qWarning("Markdown export failed: %s", qPrintable(error));
    }
    qApp->quit();
}
