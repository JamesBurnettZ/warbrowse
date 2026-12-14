/* analysis.h - privacy heuristics: fingerprinting verdicts, identifier
 * detection and identifier leakage in request URLs and bodies. Pure
 * functions so they can be unit tested. */
#pragma once

#include <QHash>
#include <QList>
#include <QString>

/* ---- Fingerprinting ---- */

enum FpVerdict {
    FP_NONE,
    FP_LOW,        /* a few common properties read */
    FP_POSSIBLE,   /* one strong technique, or several weak ones */
    FP_LIKELY,     /* several techniques combined: typical fingerprinting script */
};

QString fp_verdict_label(FpVerdict v);

/* `api_counts` maps probe API labels ("canvas.toDataURL") to call counts.
 * Returns the verdict and, in `techniques`, a human readable list of the
 * techniques that counted ("Canvas readout", "WebGL renderer", ...). */
FpVerdict fp_classify(const QHash<QString, unsigned> &api_counts, QString *techniques = nullptr);

/* ---- Identifiers ---- */

/* Heuristic: long, high-entropy, not a word, URL or timestamp. */
bool value_looks_like_id(const QString &value);

/* Splits a cookie or storage value into identifier-like tokens and adds
 * them to `known` (token -> `source` label) for leak matching. */
void leak_add_known_tokens(QHash<QString, QString> &known, const QString &value, const QString &source);

/* "Session", "30 min", "6 hours", "13 days", "2 years" */
QString format_lifetime(qint64 seconds);

/* ---- Leakage ---- */

enum LeakKind {
    LEAK_PAGE_URL,
    LEAK_CLICK_ID,
    LEAK_EMAIL,
    LEAK_HASHED_EMAIL,
    LEAK_COOKIE_ID,     /* value of a cookie/storage item seen in a request */
    LEAK_USER_ID,
    LEAK_SCREEN,
    LEAK_N_KINDS
};

struct Leak {
    LeakKind kind;
    QString  param;
    QString  value;
    QString  source;    /* where a matched identifier came from, or empty */
};

QString leak_kind_label(LeakKind kind);

struct LeakContext {
    QString page_url;                         /* current top-level page, may be empty */
    const QHash<QString, QString> *known = nullptr;   /* token -> source label */
};

/* Both return leaks de-duplicated by (kind, parameter). */
QList<Leak> leak_analyze_url(const QString &url, const LeakContext &ctx);
QList<Leak> leak_analyze_body(const QString &body, const LeakContext &ctx);
