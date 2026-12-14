/* privacy.h - the Fingerprinting / Cookies / Storage / Identifier leakage
 * panel. Data comes from the in-page probe (data/probe.js), the browser's
 * cookie store, and the URLs of the requests the page makes. */
#pragma once

#include "analysis.h"

#include <QHash>
#include <QJsonObject>
#include <QNetworkCookie>
#include <QObject>
#include <QPointer>
#include <QSet>

#include <atomic>
#include <memory>

class Blocklist;
class QTabWidget;
class QTimer;
class QWebEngineCookieStore;
class QWebEnginePage;
class QWebEngineProfile;
class RowModel;

/* What the panel needs to know about the measurement. */
class PrivacyHost
{
public:
    virtual ~PrivacyHost() = default;
    virtual QString pageBase() const = 0;             /* registrable domain of the page, may be empty */
    virtual QString pageUrl() const = 0;
    virtual const Blocklist *blacklist() const = 0;
    /* Is any (attributed) host of this measurement within `domain`? */
    virtual bool hostSeenWithin(const QString &domain) const = 0;
    virtual bool allowThirdPartyCookies() const = 0;
};

/* The counts the report prompt's scoring formula uses. */
struct PrivacyCounts {
    unsigned fp_scripts = 0, fp_likely = 0, fp_possible = 0;
    unsigned cookies = 0, third_id_cookies = 0, first_id_by_third_scripts = 0, other_id_cookies = 0;
    unsigned storage = 0, id_storage = 0;
    unsigned leaks = 0, leak_kind[LEAK_N_KINDS] = { 0 };   /* indexed by LeakKind */
};

class Privacy : public QObject
{
    Q_OBJECT
public:
    explicit Privacy(PrivacyHost *host, QObject *parent = nullptr);
    ~Privacy() override;

    QWidget *widget() const;

    /* Installs the probe in `page` and follows the profile's cookies.
     * Call again after the profile is replaced (Clear). */
    void attach(QWebEngineProfile *profile, QWebEnginePage *page);

    /* Every request URL the page makes (for identifier leakage). */
    void onRequest(const QString &url);
    /* A console message from the page; true if it was a probe report. */
    bool onConsoleMessage(const QString &message);

    /* A page load started: reports still arriving from the page being
     * replaced are ignored from now on. Findings are kept. */
    void newPage();
    /* Empty all four tabs. Cookies already in the jar are not listed again
     * unless they change. */
    void clear();
    /* After the browser's cookies and site data were wiped: forget what was
     * known about them too. */
    void forgetSiteData();
    /* Blacklist changed or the page's registrable domain changed. */
    void refresh();
    /* Applies the third-party cookie setting. */
    void applySettings();

    /* Adds "fingerprinting", "cookies", "storage" and "leaks" members. */
    void dump(QJsonObject &root) const;
    /* Appends the Fingerprinting, Cookies, Storage and Identifier Leakage
     * tables as "CSV DATA:" sections. */
    void reportCsv(QString &s) const;
    /* The four tabs as Markdown tables (Export Markdown). */
    void reportMarkdown(QString &s) const;
    PrivacyCounts counts() const;

private:
    struct FpScript {
        QString key, url, host, label;
        QHash<QString, unsigned> frame_counts;   /* "frame\x1f" "api" -> cumulative count */
    };
    struct StorageItem {
        QString origin_host, kind, key, value, writer;
        unsigned size = 0;
    };

    bool isThirdParty(const QString &host) const;
    QString listsFor(const QString &host) const;
    void updateTabLabels();
    void installProbe();

    void fpUpdateRow(const QString &key);
    void onFpEvent(const QJsonObject &e, const QString &frame, const QString &origin);
    void storageUpdateRow(const QString &key);
    void storageItem(const QString &origin, const QString &kind, const QString &key, const QString &value,
                     unsigned size, const QString &script);
    void reportLeaks(const QString &url, const QString &dest, const QList<Leak> &leaks, const QString &via);
    void analyze(const QString &url, const QString *body, const QString &via);
    void handleEvent(const QJsonObject &e, const QString &frame, const QString &origin);

    void pollCookies();
    void updateCookieRow(const QNetworkCookie &c, const QString &key);
    bool cookieFromThisPage(const QString &domain) const;
    bool setbyIsThirdParty(const QString &setby) const;

    PrivacyHost *m_host;
    QTabWidget *m_tabs;
    RowModel *m_fpModel, *m_ckModel, *m_stModel, *m_lkModel;
    QStringList m_tabNames;

    QHash<QString, FpScript> m_fp;
    QHash<QString, StorageItem> m_storage;      /* "origin\x1fkind\x1fkey" */
    QSet<QString> m_leaks;                      /* "dest\x1fkind\x1fparam" */
    QHash<QString, QString> m_cookieFirst;      /* cookie key -> page base where first seen */
    QHash<QString, QString> m_jar;              /* cookie key -> value at the last poll */
    QHash<QString, QString> m_baseline;         /* cookie key -> value when the current page started */
    QHash<QString, QString> m_jsCookies;        /* cookie name -> host of the script that wrote it */
    QHash<QString, QString> m_known;            /* identifier token -> "base\x1flabel" */
    QHash<QString, QNetworkCookie> m_live;      /* the cookie store as reported by its signals */

    QPointer<QWebEnginePage> m_page;
    QPointer<QWebEngineCookieStore> m_store;
    QString m_probeSrc, m_nocacheSrc;
    unsigned m_pageGen = 0;
    QTimer *m_cookieTimer;
    std::shared_ptr<std::atomic<bool>> m_allow3p;
};
