/* blsources.h - the user's configured blocklist sources, and refreshing
 * (download + merge) them into the compiled blacklist. */
#pragma once

#include <QList>
#include <QObject>
#include <QString>

#include <functional>

enum BlMatch {
    BL_MATCH_EXACT,        /* entry matches only that hostname (hosts files) */
    BL_MATCH_SUBDOMAINS,   /* entry matches the domain and all subdomains */
};

struct BlSource {
    QString name;
    QString url;
    bool    enabled = true;
    BlMatch match = BL_MATCH_SUBDOMAINS;
    /* Status, updated by a refresh. */
    unsigned entries = 0;
    qint64   updated = 0;  /* unix time of last successful download, 0 = never */
    QString  error;        /* last refresh problem, or empty */
};

using BlSources = QList<BlSource>;

BlSources bl_sources_defaults();
BlSources bl_sources_load();                       /* defaults when no file yet */
bool      bl_sources_save(const BlSources &sources, QString *error = nullptr);

QString bl_blacklist_path();   /* compiled merged list */
QString bl_custom_path();      /* user's own block entries */
QString bl_allow_path();       /* user's allowlist */
QString bl_source_cache_path(const BlSource &src);

/* Oldest successful download among enabled sources (0 if any never). */
qint64 bl_sources_oldest_update(const BlSources &sources);

using BlProgressFunc = std::function<void(const QString &message, double fraction)>;

/* Optionally downloads every enabled source (falling back to the cached
 * copy on failure), then merges them with the custom and allow lists into
 * bl_blacklist_path(). Each source's status fields are updated. Runs on
 * the calling thread (it spins a local event loop for downloads). */
bool bl_refresh_sync(BlSources &sources, bool download, unsigned *total_entries, QString *error,
                     const BlProgressFunc &progress = {});

/* The same in a worker thread. progress() and finished() are delivered on
 * the thread that created the object. */
class BlRefresher : public QObject
{
    Q_OBJECT
public:
    using QObject::QObject;
    void start(const BlSources &sources, bool download);
    bool running() const { return m_running; }

signals:
    void progress(const QString &message, double fraction);
    /* `sources` carries the updated status fields. */
    void finished(bool ok, unsigned total, const QString &error, const BlSources &sources);

private:
    bool m_running = false;
};
