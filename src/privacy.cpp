/* privacy.cpp - Fingerprinting / Cookies / Storage / Identifier leakage panel */
#include "privacy.h"

#include "blocklist.h"
#include "psl.h"
#include "report.h"
#include "rowmodel.h"
#include "widgets.h"

#include <QDateTime>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QTabWidget>
#include <QTimer>
#include <QTreeView>
#include <QUrl>
#include <QVBoxLayout>
#include <QWebEngineCookieStore>
#include <QWebEnginePage>
#include <QWebEngineProfile>
#include <QWebEngineScript>
#include <QWebEngineScriptCollection>

#include <algorithm>

#define COOKIE_POLL_MS 2000
#define PROBE_PREFIX   "__warbrowse__"
#define PROBE_NAME     "warbrowse-probe"
#define NOCACHE_NAME   "warbrowse-nocache"

enum { TAB_FP, TAB_COOKIES, TAB_STORAGE, TAB_LEAKS, N_TABS };

/* Fingerprinting fields. */
enum { FP_SCRIPT, FP_PARTY, FP_VERDICT, FP_TECHNIQUES, FP_CALLS, FP_LISTS, FP_RANK, FP_FG, FP_TIP, FP_SEV,
       FP_URL, FP_APIS, FP_N };
/* Cookie fields. */
enum { CK_DOMAIN, CK_NAME, CK_PARTY, CK_SETBY, CK_LIFETIME, CK_LIFETIME_SECS, CK_FLAGS, CK_ID, CK_LISTS,
       CK_VALUE, CK_FG, CK_TIP, CK_SEV, CK_N };
/* Storage fields. */
enum { ST_ORIGIN, ST_PARTY, ST_KIND, ST_KEY, ST_SIZE, ST_ID, ST_WRITER, ST_LISTS, ST_VALUE, ST_FG, ST_TIP, ST_SEV, ST_N };
/* Leak fields. */
enum { LK_DEST, LK_LISTS, LK_KIND, LK_PARAM, LK_VALUE, LK_SOURCE, LK_VIA, LK_FG, LK_TIP, LK_SEV, LK_N };

static const QChar SEP(0x1f);

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

static QString host_of(const QString &url)
{
    if (url.isEmpty())
        return QString();
    QUrl u(url);
    QString h = u.isValid() ? u.host() : QString();
    return h.toLower();
}

static QString esc(const QString &s)
{
    return s.toHtmlEscaped();
}

static QString truncate_value(const QString &v, int max)
{
    if (v.size() <= max)
        return v;
    return v.left(max) + QChar(0x2026);
}

static QString read_resource(const char *path)
{
    QFile f(QString::fromLatin1(path));
    if (!f.open(QIODevice::ReadOnly)) {
        qCritical("%s resource missing", path);
        return QString();
    }
    return QString::fromUtf8(f.readAll());
}

bool Privacy::isThirdParty(const QString &host) const
{
    const QString base = m_host->pageBase();
    if (host.isEmpty() || base.isEmpty())
        return false;
    return psl_base_domain(host) != base;
}

QString Privacy::listsFor(const QString &host) const
{
    const Blocklist *bl = m_host->blacklist();
    uint32_t mask = host.isEmpty() ? 0 : blocklist_match(bl, host);
    return mask ? blocklist_mask_names(bl, mask) : QString();
}

void Privacy::updateTabLabels()
{
    RowModel *models[N_TABS] = { m_fpModel, m_ckModel, m_stModel, m_lkModel };
    for (int i = 0; i < N_TABS; i++) {
        int n = models[i]->rows();
        m_tabs->setTabText(i, n ? QStringLiteral("%1 (%2)").arg(m_tabNames[i]).arg(n) : m_tabNames[i]);
    }
}

/* ------------------------------------------------------------------ */
/* Construction                                                        */
/* ------------------------------------------------------------------ */

static QWidget *make_page(const QString &hint, QTreeView *view)
{
    auto *w = new QWidget;
    auto *box = new QVBoxLayout(w);
    box->setContentsMargins(4, 4, 4, 4);
    box->setSpacing(4);
    box->addWidget(hint_label(hint));
    box->addWidget(view, 1);
    return w;
}

Privacy::Privacy(PrivacyHost *host, QObject *parent)
    : QObject(parent), m_host(host), m_cookieTimer(new QTimer(this)),
      m_allow3p(std::make_shared<std::atomic<bool>>(true))
{
    using C = RowModel::Column;
    const auto right = Qt::AlignRight | Qt::AlignVCenter;
    m_fpModel = new RowModel(FP_N, { C{ "Script", FP_SCRIPT }, C{ "Party", FP_PARTY }, C{ "Verdict", FP_VERDICT, FP_RANK },
                                     C{ "Techniques", FP_TECHNIQUES }, C{ "Calls", FP_CALLS, -1, right },
                                     C{ "Tracker lists", FP_LISTS } },
                             this);
    m_fpModel->setForegroundField(FP_FG);
    m_fpModel->setTooltipField(FP_TIP);
    m_fpModel->setSeverityField(FP_SEV);

    m_ckModel = new RowModel(CK_N, { C{ "Domain", CK_DOMAIN }, C{ "Name", CK_NAME }, C{ "Party", CK_PARTY },
                                     C{ "Set by", CK_SETBY }, C{ "Expires", CK_LIFETIME, CK_LIFETIME_SECS },
                                     C{ "ID?", CK_ID }, C{ "Flags", CK_FLAGS }, C{ "Tracker lists", CK_LISTS },
                                     C{ "Value", CK_VALUE } },
                             this);
    m_ckModel->setForegroundField(CK_FG);
    m_ckModel->setTooltipField(CK_TIP);
    m_ckModel->setSeverityField(CK_SEV);

    m_stModel = new RowModel(ST_N, { C{ "Origin", ST_ORIGIN }, C{ "Party", ST_PARTY }, C{ "Type", ST_KIND },
                                     C{ "Key", ST_KEY }, C{ "Size", ST_SIZE, -1, right }, C{ "ID?", ST_ID },
                                     C{ "Written by", ST_WRITER }, C{ "Tracker lists", ST_LISTS },
                                     C{ "Value", ST_VALUE } },
                             this);
    m_stModel->setForegroundField(ST_FG);
    m_stModel->setTooltipField(ST_TIP);
    m_stModel->setSeverityField(ST_SEV);

    m_lkModel = new RowModel(LK_N, { C{ "Sent to", LK_DEST }, C{ "Tracker lists", LK_LISTS }, C{ "Type", LK_KIND },
                                     C{ "Parameter", LK_PARAM }, C{ "Value", LK_VALUE }, C{ "Matches", LK_SOURCE },
                                     C{ "Via", LK_VIA } },
                             this);
    m_lkModel->setForegroundField(LK_FG);
    m_lkModel->setTooltipField(LK_TIP);
    m_lkModel->setSeverityField(LK_SEV);

    m_tabNames = { QStringLiteral("Fingerprinting"), QStringLiteral("Cookies"), QStringLiteral("Storage"),
                   QStringLiteral("Identifier leakage") };
    static const char *const hints[N_TABS] = {
        "Scripts reading device characteristics that can identify this browser without cookies. "
        "\"Likely\" means several techniques combined. Hover a row for the exact calls.",
        "Cookies created or changed by this page. \"Set by\" names the script that wrote a first-party "
        "cookie (e.g. an analytics tag). ID? = value looks like an identifier.",
        "localStorage, sessionStorage and IndexedDB used by the page and its frames: a cookie-free way to "
        "keep identifiers.",
        "Identifiers and personal data sent to third parties in request URLs, beacons and POST bodies. "
        "\"Matches\" names the cookie or storage item a value came from (ID syncing).",
    };
    m_tabs = new QTabWidget;
    m_tabs->setUsesScrollButtons(true);
    m_tabs->setDocumentMode(true);
    m_tabs->addTab(make_page(QString::fromUtf8(hints[0]), make_table(m_fpModel, { 180, 45, 70, 220, 55, 130 })),
                   m_tabNames[0]);
    m_tabs->addTab(make_page(QString::fromUtf8(hints[1]),
                             make_table(m_ckModel, { 150, 120, 45, 160, 75, 40, 130, 130, 160 })),
                   m_tabNames[1]);
    m_tabs->addTab(make_page(QString::fromUtf8(hints[2]),
                             make_table(m_stModel, { 150, 45, 105, 140, 55, 40, 140, 130, 160 })),
                   m_tabNames[2]);
    m_tabs->addTab(make_page(QString::fromUtf8(hints[3]), make_table(m_lkModel, { 170, 130, 120, 90, 160, 170, 70 })),
                   m_tabNames[3]);

    m_probeSrc = read_resource(":/probe.js");
    m_nocacheSrc = read_resource(":/nocache.js");

    connect(m_cookieTimer, &QTimer::timeout, this, &Privacy::pollCookies);
    m_cookieTimer->start(COOKIE_POLL_MS);
}

Privacy::~Privacy() = default;   /* the panel belongs to the window it was placed in */

QWidget *Privacy::widget() const
{
    return m_tabs;
}

/* ------------------------------------------------------------------ */
/* Fingerprinting                                                      */
/* ------------------------------------------------------------------ */

void Privacy::fpUpdateRow(const QString &key)
{
    const FpScript &s = m_fp[key];
    QHash<QString, unsigned> api;
    for (auto it = s.frame_counts.constBegin(); it != s.frame_counts.constEnd(); ++it) {
        int sep = it.key().indexOf(SEP);
        api[sep >= 0 ? it.key().mid(sep + 1) : it.key()] += it.value();
    }
    QString techniques;
    FpVerdict v = fp_classify(api, &techniques);

    unsigned calls = 0;
    QString tip = QStringLiteral("<b>%1</b>").arg(esc(s.url.isEmpty() ? QStringLiteral("inline script in the page") : s.url));
    QStringList apis;   /* plain text for the report export */
    QStringList names = api.keys();
    std::sort(names.begin(), names.end());
    for (const QString &name : names) {
        unsigned c = api[name];
        calls += c;
        tip += QStringLiteral("\n%1 × %2").arg(esc(name)).arg(c);
        apis << QStringLiteral("%1 x %2").arg(name).arg(c);
    }

    const QString lists = listsFor(s.host);
    const bool third = !s.url.isEmpty() && isThirdParty(s.host);
    int row = m_fpModel->ensureRow(key);
    m_fpModel->setFields(row, {
        { FP_SCRIPT, s.label },
        { FP_PARTY, third ? QStringLiteral("3rd") : QStringLiteral("1st") },
        { FP_VERDICT, fp_verdict_label(v) },
        { FP_TECHNIQUES, techniques.isEmpty() ? QStringLiteral("Common properties only") : techniques },
        { FP_CALLS, calls },
        { FP_LISTS, lists },
        { FP_RANK, int(v) },
        { FP_FG, v == FP_LIKELY ? QStringLiteral(TRACKER_COLOR) : v == FP_POSSIBLE ? QStringLiteral(MAYBE_COLOR) : QString() },
        { FP_TIP, tip },
        { FP_SEV, int(v) * 100000 + (lists.isEmpty() ? 0 : 50000) + (third ? 20000 : 0) + int(std::min(calls, 19999u)) },
        { FP_URL, s.url.isEmpty() ? QStringLiteral("(inline script in the page)") : s.url },
        { FP_APIS, apis.join(QStringLiteral("; ")) },
    });
}

/* "cdn.example.com/…/tag.js", or "(inline) example.com" */
static QString script_label(const QString &url, const QString &host)
{
    if (url.isEmpty())
        return QStringLiteral("(inline) %1").arg(host);
    QUrl u(url);
    const QString path = u.isValid() ? u.path() : QString();
    int slash = path.lastIndexOf(QLatin1Char('/'));
    QString file = slash >= 0 ? path.mid(slash + 1) : QString();
    if (file.isEmpty())
        return host.isEmpty() ? url : host;
    bool nested = slash > 0;
    return QStringLiteral("%1/%2%3").arg(host, nested ? QStringLiteral("…/") : QString(), file);
}

void Privacy::onFpEvent(const QJsonObject &e, const QString &frame, const QString &origin)
{
    const QString api = e.value(QLatin1String("api")).toString();
    const QString script = e.value(QLatin1String("script")).toString();
    const qint64 n = e.value(QLatin1String("n")).toInteger(0);
    if (api.isEmpty() || n <= 0)
        return;

    const QString key = script.isEmpty() ? QStringLiteral("inline:") + origin : script;
    auto it = m_fp.find(key);
    if (it == m_fp.end()) {
        FpScript s;
        s.key = key;
        s.url = script;
        s.host = script.isEmpty() ? host_of(origin) : host_of(script);
        s.label = script_label(s.url, s.host);
        it = m_fp.insert(key, s);
    }
    it->frame_counts[frame + SEP + api] = unsigned(n);
    fpUpdateRow(key);
}

/* ------------------------------------------------------------------ */
/* Storage                                                             */
/* ------------------------------------------------------------------ */

void Privacy::storageUpdateRow(const QString &k)
{
    const StorageItem &s = m_storage[k];
    const bool id = value_looks_like_id(s.value);
    QString lists = listsFor(s.origin_host);
    if (lists.isEmpty() && !s.writer.isEmpty())
        lists = listsFor(s.writer);
    const bool third = isThirdParty(s.origin_host);
    const QString tip = QStringLiteral("<b>%1</b> on %2\n%3")
                            .arg(esc(s.key), esc(s.origin_host.isEmpty() ? QStringLiteral("?") : s.origin_host), esc(s.value));
    int row = m_stModel->ensureRow(k);
    m_stModel->setFields(row, {
        { ST_ORIGIN, s.origin_host },
        { ST_PARTY, third ? QStringLiteral("3rd") : QStringLiteral("1st") },
        { ST_KIND, s.kind },
        { ST_KEY, s.key },
        { ST_SIZE, s.size },
        { ST_ID, id ? QStringLiteral("Yes") : QString() },
        { ST_WRITER, s.writer },
        { ST_LISTS, lists },
        { ST_VALUE, truncate_value(s.value, 80) },
        { ST_FG, id && !lists.isEmpty() ? QStringLiteral(TRACKER_COLOR) : QString() },
        { ST_TIP, tip },
        { ST_SEV, (lists.isEmpty() ? 0 : 40) + (id ? 20 : 0) + (third ? 10 : 0) +
                      (!s.writer.isEmpty() && isThirdParty(s.writer) ? 5 : 0) },
    });
}

void Privacy::storageItem(const QString &origin, const QString &kind, const QString &key, const QString &value,
                          unsigned size, const QString &script)
{
    QString ohost = host_of(origin);
    if (ohost.isEmpty())
        ohost = QStringLiteral("(opaque origin)");
    const QString k = ohost + SEP + kind + SEP + key;
    auto it = m_storage.find(k);
    if (it == m_storage.end()) {
        StorageItem s;
        s.origin_host = ohost;
        s.kind = kind;
        s.key = key;
        it = m_storage.insert(k, s);
    }
    it->value = value;
    it->size = size;
    if (!script.isEmpty())
        it->writer = host_of(script);
    if (!value.isEmpty()) {
        const QString label = QStringLiteral("%1 %2 (%3)").arg(kind, key, ohost);
        leak_add_known_tokens(m_known, value, psl_base_domain(ohost) + SEP + label);
    }
    storageUpdateRow(k);
}

/* ------------------------------------------------------------------ */
/* Identifier leakage                                                  */
/* ------------------------------------------------------------------ */

/* Personal data first, then identifiers that link visits, then context. */
static int leak_severity(LeakKind kind)
{
    switch (kind) {
    case LEAK_EMAIL: return 100;
    case LEAK_HASHED_EMAIL: return 90;
    case LEAK_COOKIE_ID: return 80;
    case LEAK_USER_ID: return 70;
    case LEAK_CLICK_ID: return 50;
    case LEAK_PAGE_URL: return 30;
    case LEAK_SCREEN: return 10;
    case LEAK_N_KINDS: break;
    }
    return 0;
}

void Privacy::reportLeaks(const QString &url, const QString &dest, const QList<Leak> &leaks, const QString &via)
{
    const QString dest_base = psl_base_domain(dest);
    for (const Leak &l : leaks) {
        QString source = l.source;
        if (!source.isEmpty()) {
            /* A tracker reading back its own cookie is not a leak. */
            int sep = source.indexOf(SEP);
            if (sep >= 0 && source.left(sep) == dest_base)
                continue;
            if (sep >= 0)
                source = source.mid(sep + 1);
        }
        const QString key = dest + SEP + QString::number(int(l.kind)) + SEP + l.param;
        if (m_leaks.contains(key))
            continue;
        m_leaks.insert(key);

        const QString lists = listsFor(dest);
        const QString tip = QStringLiteral("<b>%1</b> sent to %2\n%3 = %4\n\n%5")
                                .arg(esc(leak_kind_label(l.kind)), esc(dest), esc(l.param), esc(l.value),
                                     esc(url.left(1500)));
        const bool serious = l.kind == LEAK_EMAIL || l.kind == LEAK_HASHED_EMAIL || l.kind == LEAK_COOKIE_ID ||
                             l.kind == LEAK_USER_ID;
        int row = m_lkModel->ensureRow(key);
        m_lkModel->setFields(row, {
            { LK_DEST, dest },
            { LK_LISTS, lists },
            { LK_KIND, leak_kind_label(l.kind) },
            { LK_PARAM, l.param },
            { LK_VALUE, truncate_value(l.value, 60) },
            { LK_SOURCE, source },
            { LK_VIA, via },
            { LK_FG, serious ? QStringLiteral(TRACKER_COLOR) : QString() },
            { LK_TIP, tip },
            { LK_SEV, leak_severity(l.kind) + (lists.isEmpty() ? 0 : 15) },
        });
    }
}

void Privacy::analyze(const QString &url, const QString *body, const QString &via)
{
    const QString dest = host_of(url);
    if (dest.isEmpty() || !isThirdParty(dest))
        return;
    LeakContext ctx;
    ctx.page_url = m_host->pageUrl();
    ctx.known = &m_known;
    if (body) {
        reportLeaks(url, dest, leak_analyze_url(url, ctx), QStringLiteral("URL"));
        reportLeaks(url, dest, leak_analyze_body(*body, ctx), via);
    } else {
        reportLeaks(url, dest, leak_analyze_url(url, ctx), via);
    }
    updateTabLabels();
}

void Privacy::onRequest(const QString &url)
{
    if (url.startsWith(QLatin1String("http:")) || url.startsWith(QLatin1String("https:")))
        analyze(url, nullptr, QStringLiteral("URL"));
}

/* ------------------------------------------------------------------ */
/* Probe messages                                                      */
/* ------------------------------------------------------------------ */

void Privacy::handleEvent(const QJsonObject &e, const QString &frame, const QString &origin)
{
    const QString t = e.value(QLatin1String("t")).toString();
    auto str = [&](const char *k, const char *def = "") {
        QJsonValue v = e.value(QLatin1String(k));
        return v.isString() ? v.toString() : QString::fromLatin1(def);
    };
    if (t == QLatin1String("fp")) {
        onFpEvent(e, frame, origin);
    } else if (t == QLatin1String("cookie")) {
        const QString name = str("name");
        const QString script = str("script");
        QString host = script.isEmpty() ? host_of(origin) : host_of(script);
        if (!name.isEmpty() && !host.isEmpty())
            m_jsCookies.insert(name, host);
    } else if (t == QLatin1String("storage")) {
        storageItem(origin, str("kind", "storage"), str("key"), str("value"),
                    unsigned(e.value(QLatin1String("size")).toInteger(0)), str("script"));
    } else if (t == QLatin1String("snapshot")) {
        const QString kind = str("kind", "storage");
        const QJsonArray items = e.value(QLatin1String("items")).toArray();
        for (const QJsonValue &iv : items) {
            const QJsonArray it = iv.toArray();
            if (it.size() < 3)
                continue;
            storageItem(origin, kind, it.at(0).toString(), it.at(1).toString(), unsigned(it.at(2).toInteger(0)),
                        QString());
        }
    } else if (t == QLatin1String("body")) {
        const QJsonValue url = e.value(QLatin1String("url")), body = e.value(QLatin1String("body"));
        if (url.isString() && body.isString()) {
            const QString b = body.toString();
            analyze(url.toString(), &b, QStringLiteral("%1 body").arg(str("via", "body")));
        }
    }
}

bool Privacy::onConsoleMessage(const QString &message)
{
    if (!message.startsWith(QLatin1String(PROBE_PREFIX)))
        return false;
    QJsonParseError err;
    QJsonDocument doc = QJsonDocument::fromJson(message.mid(int(strlen(PROBE_PREFIX))).toUtf8(), &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject())
        return true;
    const QJsonObject o = doc.object();
    if (o.value(QLatin1String("gen")).toInteger(-1) != qint64(m_pageGen))
        return true;   /* sent by the page being replaced */
    const QString frame = o.value(QLatin1String("frame")).toString();
    const QString origin = o.value(QLatin1String("origin")).toString();
    const QJsonArray events = o.value(QLatin1String("events")).toArray();
    for (const QJsonValue &v : events)
        if (v.isObject())
            handleEvent(v.toObject(), frame, origin);
    updateTabLabels();
    return true;
}

/* ------------------------------------------------------------------ */
/* Cookies                                                             */
/* ------------------------------------------------------------------ */

static QString cookie_key(const QNetworkCookie &c)
{
    return c.domain() + SEP + QString::fromUtf8(c.name()) + SEP + c.path();
}

void Privacy::updateCookieRow(const QNetworkCookie &c, const QString &key)
{
    const QString domain = c.domain();
    const QString name = QString::fromUtf8(c.name());
    const QString value = QString::fromUtf8(c.value());
    const QString host = domain.startsWith(QLatin1Char('.')) ? domain.mid(1) : domain;

    qint64 secs = 0;
    if (!c.isSessionCookie() && c.expirationDate().isValid())
        secs = c.expirationDate().toSecsSinceEpoch() - QDateTime::currentSecsSinceEpoch();
    const QString lifetime = format_lifetime(secs);

    QString flags;
    if (c.isSecure())
        flags += QStringLiteral("Secure ");
    if (c.isHttpOnly())
        flags += QStringLiteral("HttpOnly ");
    switch (c.sameSitePolicy()) {
    case QNetworkCookie::SameSite::None: flags += QStringLiteral("SameSite=None"); break;
    case QNetworkCookie::SameSite::Lax: flags += QStringLiteral("SameSite=Lax"); break;
    case QNetworkCookie::SameSite::Strict: flags += QStringLiteral("SameSite=Strict"); break;
    default: break;
    }

    const QString js = m_jsCookies.value(name);
    const bool third = isThirdParty(host);
    const QString setby = !js.isEmpty() && !c.isHttpOnly() && !third ? QStringLiteral("%1 (script)").arg(js)
                                                                     : QStringLiteral("HTTP response");
    QString lists = listsFor(host);
    if (lists.isEmpty() && !js.isEmpty()) {
        QString via = listsFor(js);
        if (!via.isEmpty())
            lists = QStringLiteral("via script: %1").arg(via);
    }
    const bool id = value_looks_like_id(value);
    const QString first = m_cookieFirst.value(key, QStringLiteral("?"));
    const QString tip = QStringLiteral("<b>%1</b> for %2%3\nFirst seen on: %4\nExpires in: %5\n%6")
                            .arg(esc(name), esc(domain), esc(c.path()), esc(first), esc(lifetime), esc(value));
    int row = m_ckModel->ensureRow(key);
    m_ckModel->setFields(row, {
        { CK_DOMAIN, host },
        { CK_NAME, name },
        { CK_PARTY, third ? QStringLiteral("3rd") : QStringLiteral("1st") },
        { CK_SETBY, setby },
        { CK_LIFETIME, lifetime },
        { CK_LIFETIME_SECS, secs },
        { CK_FLAGS, flags },
        { CK_ID, id ? QStringLiteral("Yes") : QString() },
        { CK_LISTS, lists },
        { CK_VALUE, truncate_value(value, 60) },
        { CK_FG, id && !lists.isEmpty() ? QStringLiteral(TRACKER_COLOR) : QString() },
        { CK_TIP, tip },
        { CK_SEV, (lists.isEmpty() ? 0 : 40) + (id ? 20 : 0) + (third ? 10 : 0) +
                      (secs >= 365 * 86400 ? 5 : secs >= 30 * 86400 ? 3 : 0) },
    });
}

/* A cookie can only be set by a response from, or a script running on,
 * a host within its domain. Requiring one of the current page's hosts to
 * match keeps out cookies the previous page wrote while unloading. */
bool Privacy::cookieFromThisPage(const QString &domain) const
{
    return m_host->hostSeenWithin(domain.startsWith(QLatin1Char('.')) ? domain.mid(1) : domain);
}

void Privacy::pollCookies()
{
    QSet<QString> alive;
    for (auto it = m_live.constBegin(); it != m_live.constEnd(); ++it) {
        const QNetworkCookie &c = it.value();
        const QString &key = it.key();
        const QString value = QString::fromUtf8(c.value());
        alive.insert(key);
        m_jar.insert(key, value);
        if (!m_cookieFirst.contains(key)) {
            QString base = m_host->pageBase();
            m_cookieFirst.insert(key, base.isEmpty() ? QStringLiteral("?") : base);
        }

        /* Only cookies created or changed since this page started loading;
         * older ones belong to sites visited before. */
        const bool listed = m_ckModel->rowForKey(key) >= 0;
        auto before = m_baseline.constFind(key);
        if (listed || ((before == m_baseline.constEnd() || *before != value) && cookieFromThisPage(c.domain())))
            updateCookieRow(c, key);

        const QString host = c.domain().startsWith(QLatin1Char('.')) ? c.domain().mid(1) : c.domain();
        leak_add_known_tokens(m_known, value,
                              psl_base_domain(host) + SEP +
                                  QStringLiteral("cookie %1 (%2)").arg(QString::fromUtf8(c.name()), host));
    }

    /* Remove cookies that were deleted or expired. */
    QStringList gone;
    for (int r = 0; r < m_ckModel->rows(); r++)
        if (!alive.contains(m_ckModel->keyAt(r)))
            gone << m_ckModel->keyAt(r);
    for (const QString &k : gone) {
        m_jar.remove(k);
        m_ckModel->removeKey(k);
    }
    updateTabLabels();
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

void Privacy::newPage()
{
    m_pageGen++;
    installProbe();
}

void Privacy::clear()
{
    m_fp.clear();
    m_storage.clear();
    m_leaks.clear();
    m_fpModel->clear();
    m_ckModel->clear();
    m_stModel->clear();
    m_lkModel->clear();
    /* The jar as of the last poll becomes the baseline. Using the last
     * poll (not a fresh read) means cookies the new page sets straight
     * away can never be mistaken for old ones. */
    m_baseline = m_jar;
    updateTabLabels();
}

void Privacy::refresh()
{
    for (auto it = m_fp.constBegin(); it != m_fp.constEnd(); ++it)
        fpUpdateRow(it.key());
    for (auto it = m_storage.constBegin(); it != m_storage.constEnd(); ++it)
        storageUpdateRow(it.key());
    pollCookies();
}

void Privacy::forgetSiteData()
{
    m_jar.clear();
    m_baseline.clear();
    m_cookieFirst.clear();
    m_jsCookies.clear();
    m_known.clear();
    clear();
}

void Privacy::applySettings()
{
    m_allow3p->store(m_host->allowThirdPartyCookies());
}

/* (Re)installs the probe stamped with the current page number. Documents
 * created from now on (the new page and its frames) report that number. */
void Privacy::installProbe()
{
    if (!m_page || m_probeSrc.isEmpty())
        return;
    QWebEngineScriptCollection &scripts = m_page->scripts();
    for (const QWebEngineScript &s : scripts.find(QStringLiteral(PROBE_NAME)))
        scripts.remove(s);
    QWebEngineScript script;
    script.setName(QStringLiteral(PROBE_NAME));
    script.setInjectionPoint(QWebEngineScript::DocumentCreation);
    script.setWorldId(QWebEngineScript::MainWorld);
    script.setRunsOnSubFrames(true);
    script.setSourceCode(QString(m_probeSrc).replace(QLatin1String("__WARBROWSE_PAGE__"), QString::number(m_pageGen)));
    scripts.insert(script);
}

void Privacy::attach(QWebEngineProfile *profile, QWebEnginePage *page)
{
    m_page = page;
    if (!m_nocacheSrc.isEmpty()) {
        QWebEngineScript nc;
        nc.setName(QStringLiteral(NOCACHE_NAME));
        nc.setInjectionPoint(QWebEngineScript::DocumentCreation);
        nc.setWorldId(QWebEngineScript::MainWorld);
        nc.setRunsOnSubFrames(true);
        nc.setSourceCode(m_nocacheSrc);
        page->scripts().insert(nc);
    }
    installProbe();

    if (m_store)
        disconnect(m_store, nullptr, this, nullptr);
    m_live.clear();
    m_store = profile->cookieStore();
    connect(m_store, &QWebEngineCookieStore::cookieAdded, this,
            [this](const QNetworkCookie &c) { m_live.insert(cookie_key(c), c); });
    connect(m_store, &QWebEngineCookieStore::cookieRemoved, this,
            [this](const QNetworkCookie &c) { m_live.remove(cookie_key(c)); });
    /* Runs on the network thread: only touch the atomic flag. */
    std::shared_ptr<std::atomic<bool>> allow = m_allow3p;
    m_store->setCookieFilter([allow](const QWebEngineCookieStore::FilterRequest &r) {
        return allow->load() || !r.thirdParty;
    });
    applySettings();
    m_store->loadAllCookies();
}

/* ------------------------------------------------------------------ */
/* JSON dump (tests) and report export                                 */
/* ------------------------------------------------------------------ */

static QJsonArray dump_model(const RowModel *m, const QStringList &keys, const QList<int> &fields)
{
    QJsonArray arr;
    for (int r = 0; r < m->rows(); r++) {
        QJsonObject o;
        for (int i = 0; i < fields.size(); i++) {
            QVariant v = m->get(r, fields[i]);
            switch (v.typeId()) {
            case QMetaType::UInt:
            case QMetaType::Int:
            case QMetaType::LongLong:
            case QMetaType::ULongLong:
                o.insert(keys[i], v.toLongLong());
                break;
            case QMetaType::UnknownType:
                o.insert(keys[i], QString());
                break;
            default:
                o.insert(keys[i], v.toString());
            }
        }
        arr.append(o);
    }
    return arr;
}

void Privacy::dump(QJsonObject &root) const
{
    root.insert(QStringLiteral("fingerprinting"),
                dump_model(m_fpModel, { "script", "party", "verdict", "techniques", "calls", "lists" },
                           { FP_SCRIPT, FP_PARTY, FP_VERDICT, FP_TECHNIQUES, FP_CALLS, FP_LISTS }));
    root.insert(QStringLiteral("cookies"),
                dump_model(m_ckModel,
                           { "domain", "name", "party", "set_by", "expires", "lifetime_secs", "flags", "id_like", "lists" },
                           { CK_DOMAIN, CK_NAME, CK_PARTY, CK_SETBY, CK_LIFETIME, CK_LIFETIME_SECS, CK_FLAGS, CK_ID,
                             CK_LISTS }));
    root.insert(QStringLiteral("storage"),
                dump_model(m_stModel, { "origin", "party", "type", "key", "size", "id_like", "written_by", "lists" },
                           { ST_ORIGIN, ST_PARTY, ST_KIND, ST_KEY, ST_SIZE, ST_ID, ST_WRITER, ST_LISTS }));
    root.insert(QStringLiteral("leaks"),
                dump_model(m_lkModel, { "sent_to", "lists", "type", "parameter", "value", "matches", "via" },
                           { LK_DEST, LK_LISTS, LK_KIND, LK_PARAM, LK_VALUE, LK_SOURCE, LK_VIA }));
}

void Privacy::reportCsv(QString &s) const
{
    /* Cookie and storage values are left out: the report needs to know
     * that an identifier exists, not what it is. */
    report_csv_model(s, QStringLiteral("Fingerprinting"), m_fpModel,
                     { "script", "script_url", "party", "verdict", "techniques", "call_count", "calls", "lists" },
                     { FP_SCRIPT, FP_URL, FP_PARTY, FP_VERDICT, FP_TECHNIQUES, FP_CALLS, FP_APIS, FP_LISTS }, 2000);
    report_csv_model(s, QStringLiteral("Cookies"), m_ckModel,
                     { "domain", "name", "party", "set_by", "expires", "lifetime_secs", "flags", "id_like", "lists" },
                     { CK_DOMAIN, CK_NAME, CK_PARTY, CK_SETBY, CK_LIFETIME, CK_LIFETIME_SECS, CK_FLAGS, CK_ID, CK_LISTS },
                     300);
    report_csv_model(s, QStringLiteral("Storage"), m_stModel,
                     { "origin", "party", "type", "key", "size_bytes", "id_like", "written_by", "lists" },
                     { ST_ORIGIN, ST_PARTY, ST_KIND, ST_KEY, ST_SIZE, ST_ID, ST_WRITER, ST_LISTS }, 300);
    report_csv_model(s, QStringLiteral("Identifier Leakage"), m_lkModel,
                     { "sent_to", "lists", "type", "parameter", "value", "matches", "via" },
                     { LK_DEST, LK_LISTS, LK_KIND, LK_PARAM, LK_VALUE, LK_SOURCE, LK_VIA }, 120);
}

void Privacy::reportMarkdown(QString &s) const
{
    /* The columns of the tabs, with full script URLs and exact counts.
     * The file is meant to be pasted into an AI assistant: cookie and
     * storage values are left out, only whether they look like IDs. */
    report_md_model(s, QStringLiteral("Fingerprinting"), m_fpModel,
                    { "Script", "Script URL", "Party", "Verdict", "Techniques", "Calls", "APIs used", "Tracker lists" },
                    { FP_SCRIPT, FP_URL, FP_PARTY, FP_VERDICT, FP_TECHNIQUES, FP_CALLS, FP_APIS, FP_LISTS }, 400);
    report_md_model(s, QStringLiteral("Cookies"), m_ckModel,
                    { "Domain", "Name", "Party", "Set by", "Expires", "Lifetime (s)", "ID?", "Flags", "Tracker lists" },
                    { CK_DOMAIN, CK_NAME, CK_PARTY, CK_SETBY, CK_LIFETIME, CK_LIFETIME_SECS, CK_ID, CK_FLAGS, CK_LISTS },
                    300);
    report_md_model(s, QStringLiteral("Storage"), m_stModel,
                    { "Origin", "Party", "Type", "Key", "Size", "ID?", "Written by", "Tracker lists" },
                    { ST_ORIGIN, ST_PARTY, ST_KIND, ST_KEY, ST_SIZE, ST_ID, ST_WRITER, ST_LISTS }, 300);
    report_md_model(s, QStringLiteral("Identifier Leakage"), m_lkModel,
                    { "Sent to", "Tracker lists", "Type", "Parameter", "Value", "Matches", "Via" },
                    { LK_DEST, LK_LISTS, LK_KIND, LK_PARAM, LK_VALUE, LK_SOURCE, LK_VIA }, 120);
}

/* Is the script named in a cookie's "set by" ("<script host> (script)")
 * on another site? */
bool Privacy::setbyIsThirdParty(const QString &setby) const
{
    static const QString suffix = QStringLiteral(" (script)");
    if (!setby.endsWith(suffix))
        return false;
    QString script = setby.left(setby.size() - suffix.size());
    if (script.contains(QLatin1String("://")))
        return isThirdParty(QUrl(script).host());
    int slash = script.indexOf(QLatin1Char('/'));   /* "cdn.example.com/…/tag.js" */
    if (slash >= 0)
        script.truncate(slash);
    return script.contains(QLatin1Char('.')) && !script.contains(QLatin1Char(' ')) && isThirdParty(script);
}

PrivacyCounts Privacy::counts() const
{
    PrivacyCounts out;
    auto is = [](const RowModel *m, int r, int f, const QString &v) { return m->get(r, f).toString() == v; };
    for (int r = 0; r < m_fpModel->rows(); r++) {
        out.fp_scripts++;
        out.fp_likely += is(m_fpModel, r, FP_VERDICT, QStringLiteral("Likely"));
        out.fp_possible += is(m_fpModel, r, FP_VERDICT, QStringLiteral("Possible"));
    }
    for (int r = 0; r < m_ckModel->rows(); r++) {
        out.cookies++;
        if (!is(m_ckModel, r, CK_ID, QStringLiteral("Yes")))
            continue;
        if (is(m_ckModel, r, CK_PARTY, QStringLiteral("3rd")))
            out.third_id_cookies++;
        else if (setbyIsThirdParty(m_ckModel->get(r, CK_SETBY).toString()))
            out.first_id_by_third_scripts++;
        else
            out.other_id_cookies++;
    }
    for (int r = 0; r < m_stModel->rows(); r++) {
        out.storage++;
        out.id_storage += is(m_stModel, r, ST_ID, QStringLiteral("Yes"));
    }
    for (int r = 0; r < m_lkModel->rows(); r++) {
        out.leaks++;
        for (int k = 0; k < LEAK_N_KINDS; k++)
            out.leak_kind[k] += is(m_lkModel, r, LK_KIND, leak_kind_label(LeakKind(k)));
    }
    return out;
}
