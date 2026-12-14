/* analysis.cpp - privacy heuristics */
#include "analysis.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QRegularExpression>
#include <QUrl>

#include <cmath>

/* ------------------------------------------------------------------ */
/* Fingerprinting                                                      */
/* ------------------------------------------------------------------ */

QString fp_verdict_label(FpVerdict v)
{
    switch (v) {
    case FP_LIKELY: return QStringLiteral("Likely");
    case FP_POSSIBLE: return QStringLiteral("Possible");
    case FP_LOW: return QStringLiteral("Low");
    default: return QStringLiteral("None");
    }
}

FpVerdict fp_classify(const QHash<QString, unsigned> &c, QString *techniques)
{
    unsigned strong = 0, weak = 0;
    QStringList t;
    auto n = [&](const char *api) { return c.value(QLatin1String(api), 0u); };
    auto distinct_prefix = [&](const char *prefix) {
        unsigned d = 0;
        for (auto it = c.constBegin(); it != c.constEnd(); ++it)
            if (it.key().startsWith(QLatin1String(prefix)))
                d++;
        return d;
    };

    if (n("canvas.toDataURL") || n("canvas.toBlob") || n("canvas.getImageData")) {
        strong++;
        t << QStringLiteral("Canvas readout");
    }
    if (n("webgl.getParameter(UNMASKED_*)") || n("webgl.getExtension(debug_renderer_info)")) {
        strong++;
        t << QStringLiteral("WebGL renderer");
    } else if (n("webgl.getSupportedExtensions") || n("webgl.getShaderPrecisionFormat") || n("webgl.readPixels")) {
        weak++;
        t << QStringLiteral("WebGL parameters");
    }
    if (n("new OfflineAudioContext") || n("new webkitOfflineAudioContext") || n("AudioBuffer.getChannelData") ||
        n("AnalyserNode.getFloatFrequencyData")) {
        strong++;
        t << QStringLiteral("Audio");
    }
    /* measureText is everyday layout code; only mass probing counts. */
    if (n("canvas.measureText") >= 50 || n("document.fonts.check") >= 20) {
        strong++;
        t << QStringLiteral("Font probing");
    }
    if (n("new RTCPeerConnection") || n("new webkitRTCPeerConnection")) {
        strong++;
        t << QStringLiteral("WebRTC");
    }

    unsigned nav_props = distinct_prefix("navigator.");
    if (n("navigator.getBattery")) {
        weak++;
        t << QStringLiteral("Battery");
        nav_props--;
    }
    if (nav_props >= 3) {
        weak++;
        t << QStringLiteral("Navigator properties");
    }
    if (distinct_prefix("screen.") >= 3) {
        weak++;
        t << QStringLiteral("Screen");
    }
    if (n("mediaDevices.enumerateDevices")) {
        weak++;
        t << QStringLiteral("Media devices");
    }
    if (n("permissions.query")) {
        weak++;
        t << QStringLiteral("Permissions");
    }
    if (n("speechSynthesis.getVoices")) {
        weak++;
        t << QStringLiteral("Speech voices");
    }
    if (n("audio.createDynamicsCompressor") && !t.join(QStringLiteral(", ")).contains(QLatin1String("Audio"))) {
        weak++;
        t << QStringLiteral("Audio graph");
    }

    FpVerdict v;
    if (strong >= 2 || (strong == 1 && weak >= 2))
        v = FP_LIKELY;
    else if (strong == 1 || weak >= 3)
        v = FP_POSSIBLE;
    else if (weak >= 1 || !c.isEmpty())
        v = FP_LOW;
    else
        v = FP_NONE;

    if (techniques)
        *techniques = t.join(QStringLiteral(", "));
    return v;
}

/* ------------------------------------------------------------------ */
/* Identifiers                                                         */
/* ------------------------------------------------------------------ */

static double entropy(const QByteArray &s)
{
    unsigned counts[256] = { 0 };
    for (char ch : s)
        counts[uint8_t(ch)]++;
    double h = 0;
    for (unsigned count : counts) {
        if (!count)
            continue;
        double p = double(count) / double(s.size());
        h -= p * std::log2(p);
    }
    return h;
}

static bool looks_like_timestamp(const QByteArray &s)
{
    /* Unix seconds or milliseconds within a few years of now. */
    if (s.size() != 10 && s.size() != 13)
        return false;
    qint64 v = s.toLongLong();
    if (s.size() == 13)
        v /= 1000;
    qint64 now = QDateTime::currentSecsSinceEpoch();
    return v > now - 10LL * 365 * 86400 && v < now + 2LL * 365 * 86400;
}

static inline bool is_digit(char c) { return c >= '0' && c <= '9'; }
static inline bool is_alpha(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
static inline bool is_xdigit(char c) { return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }

bool value_looks_like_id(const QString &value)
{
    if (value.isNull())
        return false;
    const QByteArray v = value.toUtf8();
    const qsizetype len = v.size();
    if (len < 8 || len > 512)
        return false;
    if (v.contains("://") || v.contains(' '))
        return false;

    bool digits = true, hex = true;
    qsizetype ndigit = 0, nalpha = 0, nother = 0;
    for (char ch : v) {
        if (is_digit(ch))
            ndigit++;
        else if (is_alpha(ch))
            nalpha++;
        else
            nother++;
        if (!is_digit(ch))
            digits = false;
        if (!is_xdigit(ch) && ch != '-')
            hex = false;
    }
    if (digits)
        return len >= 8 && !looks_like_timestamp(v);
    if (nalpha == 0 && ndigit < 8)
        return false;
    if (hex && len >= 16)
        return true;
    /* Mixed letters and digits with enough randomness (not "true", JSON
     * fragments, words with a number appended, ...). */
    return ndigit >= 2 && nalpha >= 2 && nother * 4 < len && entropy(v) >= 3.0;
}

static const QRegularExpression &token_split()
{
    static const QRegularExpression re(QStringLiteral("[.:|,;=&\"'{}\\[\\]\\s]+"));
    return re;
}

void leak_add_known_tokens(QHash<QString, QString> &known, const QString &value, const QString &source)
{
    if (value.isEmpty())
        return;
    const QString v = QUrl::fromPercentEncoding(value.toUtf8());
    if (value_looks_like_id(v) && !known.contains(v))
        known.insert(v, source);
    for (const QString &p : v.split(token_split()))
        if (value_looks_like_id(p) && !known.contains(p))
            known.insert(p, source);
}

QString format_lifetime(qint64 s)
{
    if (s <= 0)
        return QStringLiteral("Session");
    if (s < 3600)
        return QStringLiteral("%1 min").arg(qMax<qint64>(1, s / 60));
    if (s < 2 * 86400)
        return QStringLiteral("%1 hours").arg(s / 3600);
    if (s < 365 * 86400)
        return QStringLiteral("%1 days").arg(s / 86400);
    double years = double(s) / (365.25 * 86400);
    return years < 1.95 ? QStringLiteral("1 year") : QStringLiteral("%1 years").arg(std::round(years), 0, 'f', 0);
}

/* ------------------------------------------------------------------ */
/* Leakage                                                             */
/* ------------------------------------------------------------------ */

QString leak_kind_label(LeakKind kind)
{
    switch (kind) {
    case LEAK_PAGE_URL: return QStringLiteral("Page URL");
    case LEAK_CLICK_ID: return QStringLiteral("Click ID");
    case LEAK_EMAIL: return QStringLiteral("Email address");
    case LEAK_HASHED_EMAIL: return QStringLiteral("Hashed email");
    case LEAK_COOKIE_ID: return QStringLiteral("Cookie/storage ID");
    case LEAK_USER_ID: return QStringLiteral("User/device ID");
    case LEAK_SCREEN: return QStringLiteral("Screen size");
    case LEAK_N_KINDS: break;
    }
    return QStringLiteral("?");
}

static const char *const click_ids[] = {
    "gclid", "fbclid", "msclkid", "dclid", "ttclid", "twclid", "yclid", "li_fat_id", "igshid", "wbraid",
    "gbraid", "mc_eid", "epik", "sccid", "irclickid", "_kx", "rdt_cid", "obclid", "s_kwcid", nullptr
};

static const char *const id_params[] = {
    "uid", "user_id", "userid", "cid", "client_id", "clientid", "puid", "vid", "visitor_id", "visitorid",
    "anonymous_id", "anonymousid", "ajs_aid", "ajs_uid", "device_id", "deviceid", "did", "fpid", "fbp", "_fbp",
    "fbc", "_fbc", "external_id", "partner_uid", "buyeruid", "uuid", "guid", "tuid", "muid", "bcookie", "idfa",
    "gaid", "adid", "ppid", "_ga", "ga_client_id", "_gid", "ruid", "xuid", "pid", "eid", "tid", "lid", nullptr
};

static const char *const email_params[] = {
    "em", "email", "e", "hem", "hashed_email", "email_hash", "sha256_email", "md5_email", "ud[em]",
    "udff[em]", "user_data[em]", "user_data.em", nullptr
};

static bool in_list(const char *const *list, const QString &s)
{
    for (; *list; list++)
        if (s.compare(QLatin1String(*list), Qt::CaseInsensitive) == 0)
            return true;
    return false;
}

static bool is_hex_hash(const QString &v)
{
    if (v.size() != 32 && v.size() != 40 && v.size() != 64)
        return false;
    for (QChar c : v)
        if (c.unicode() > 127 || !is_xdigit(char(c.unicode())))
            return false;
    return true;
}

static bool is_email(const QString &v)
{
    static const QRegularExpression re(QStringLiteral("^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$"));
    return re.match(v).hasMatch();
}

static QString url_without_fragment(const QString &url)
{
    int hash = url.indexOf(QLatin1Char('#'));
    return hash >= 0 ? url.left(hash) : url;
}

static QString host_of(const QString &url)
{
    QUrl u(url);
    return u.isValid() ? u.host() : QString();
}

static void add_leak(QList<Leak> &out, LeakKind kind, const QString &param, const QString &value, const QString &source)
{
    for (const Leak &l : out)
        if (l.kind == kind && l.param == param)
            return;
    out.append(Leak{ kind, param, value.left(300), source });
}

static QString known_match(const LeakContext &ctx, const QString &value)
{
    if (!ctx.known)
        return QString();
    auto it = ctx.known->constFind(value);
    if (it != ctx.known->constEnd())
        return it.value();
    for (const QString &p : value.split(token_split())) {
        if (!value_looks_like_id(p))
            continue;
        it = ctx.known->constFind(p);
        if (it != ctx.known->constEnd())
            return it.value();
    }
    return QString();
}

static void check_param(QList<Leak> &out, const QString &key, const QString &value, const LeakContext &ctx)
{
    if (value.isEmpty())
        return;
    int last = key.lastIndexOf(QLatin1Char('.'));
    const QString name = last >= 0 ? key.mid(last + 1) : key;

    if (!ctx.page_url.isEmpty() && value.startsWith(QLatin1String("http"))) {
        QString ph = host_of(url_without_fragment(ctx.page_url));
        QString vh = host_of(url_without_fragment(value));
        if (!ph.isEmpty() && ph == vh) {
            add_leak(out, LEAK_PAGE_URL, key, value, QString());
            return;
        }
    }
    if (in_list(click_ids, name)) {
        add_leak(out, LEAK_CLICK_ID, key, value, QString());
        return;
    }
    if (is_email(value)) {
        add_leak(out, LEAK_EMAIL, key, value, QString());
        return;
    }
    if ((in_list(email_params, name) || in_list(email_params, key) || name.contains(QLatin1String("email"))) &&
        is_hex_hash(value)) {
        add_leak(out, LEAK_HASHED_EMAIL, key, value, QString());
        return;
    }
    QString src = known_match(ctx, value);
    if (!src.isEmpty()) {
        add_leak(out, LEAK_COOKIE_ID, key, value, src);
        return;
    }
    if (in_list(id_params, name) && value_looks_like_id(value)) {
        add_leak(out, LEAK_USER_ID, key, value, QString());
        return;
    }
    static const QRegularExpression screen(QStringLiteral("^[0-9]{3,5}[x*X]([0-9]{3,5})$"));
    if (screen.match(value).hasMatch()) {
        add_leak(out, LEAK_SCREEN, key, value, QString());
        return;
    }
}

/* application/x-www-form-urlencoded: '+' is a space, then percent-decoding.
 * Pairs are separated by '&' or ';'. A later duplicate key wins. */
static QList<QPair<QString, QString>> parse_params(const QString &query)
{
    QList<QPair<QString, QString>> out;
    QHash<QString, int> index;
    auto decode = [](QString s) {
        s.replace(QLatin1Char('+'), QLatin1Char(' '));
        return QUrl::fromPercentEncoding(s.toUtf8());
    };
    for (const QString &part : query.split(QRegularExpression(QStringLiteral("[&;]")), Qt::SkipEmptyParts)) {
        int eq = part.indexOf(QLatin1Char('='));
        QString k = decode(eq >= 0 ? part.left(eq) : part);
        QString v = eq >= 0 ? decode(part.mid(eq + 1)) : QString();
        auto it = index.constFind(k);
        if (it != index.constEnd()) {
            out[*it].second = v;
        } else {
            index.insert(k, int(out.size()));
            out.append({ k, v });
        }
    }
    return out;
}

static void check_query(QList<Leak> &out, const QString &query, const LeakContext &ctx)
{
    if (query.isEmpty())
        return;
    for (const auto &kv : parse_params(query))
        check_param(out, kv.first, kv.second, ctx);
}

QList<Leak> leak_analyze_url(const QString &url, const LeakContext &ctx)
{
    QList<Leak> out;
    /* An absolute URL with a scheme; the query is read still encoded. */
    static const QRegularExpression scheme(QStringLiteral("^[A-Za-z][A-Za-z0-9+.-]*:"));
    if (!scheme.match(url).hasMatch() || url.contains(QLatin1Char(' ')))
        return out;
    int hash = url.indexOf(QLatin1Char('#'));
    QString before = hash >= 0 ? url.left(hash) : url;
    QString frag = hash >= 0 ? url.mid(hash + 1) : QString();
    int q = before.indexOf(QLatin1Char('?'));
    if (q >= 0)
        check_query(out, before.mid(q + 1), ctx);
    /* Some trackers put parameters in the fragment. */
    if (frag.contains(QLatin1Char('=')))
        check_query(out, frag, ctx);
    return out;
}

static void walk_json(QList<Leak> &out, const QJsonValue &node, const QString &path, const LeakContext &ctx, int depth)
{
    if (depth > 12)
        return;
    if (node.isObject()) {
        const QJsonObject o = node.toObject();
        for (auto it = o.constBegin(); it != o.constEnd(); ++it) {
            QString p = path.isEmpty() ? it.key() : path + QLatin1Char('.') + it.key();
            walk_json(out, it.value(), p, ctx, depth + 1);
        }
    } else if (node.isArray()) {
        const QJsonArray a = node.toArray();
        for (int i = 0; i < a.size() && i < 500; i++)
            walk_json(out, a.at(i), path, ctx, depth + 1);
    } else if (node.isString()) {
        check_param(out, path, node.toString(), ctx);
    } else if (node.isDouble()) {
        double d = node.toDouble();
        /* Integers only, like JSON integers in the GTK version. */
        if (std::isfinite(d) && std::floor(d) == d && std::fabs(d) < 9.0e15)
            check_param(out, path, QString::number(qint64(d)), ctx);
    }
}

QList<Leak> leak_analyze_body(const QString &body_in, const LeakContext &ctx)
{
    QList<Leak> out;
    if (body_in.isNull())
        return out;
    const QString body = body_in.trimmed();
    if (body.startsWith(QLatin1Char('{')) || body.startsWith(QLatin1Char('['))) {
        QJsonParseError err;
        QJsonDocument doc = QJsonDocument::fromJson(body.toUtf8(), &err);
        if (err.error == QJsonParseError::NoError) {
            walk_json(out, doc.isObject() ? QJsonValue(doc.object()) : QJsonValue(doc.array()), QString(), ctx, 0);
            return out;
        }
    }
    if (body.contains(QLatin1Char('='))) {
        /* Batched analytics (e.g. GA) send one hit per line. */
        const QStringList lines = body.split(QLatin1Char('\n'));
        for (int i = 0; i < lines.size() && i < 50; i++)
            check_query(out, lines[i], ctx);
    }
    return out;
}
