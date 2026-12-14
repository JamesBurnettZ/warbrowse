/* dialogs.cpp - Settings dialog and the Blocklists window */
#include "dialogs.h"

#include "blsources.h"
#include "geodata.h"
#include "mainwindow.h"
#include "rowmodel.h"
#include "widgets.h"

#include <QAction>
#include <QCheckBox>
#include <QCloseEvent>
#include <QComboBox>
#include <QDateTime>
#include <QDialogButtonBox>
#include <QFile>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QSaveFile>
#include <QSpinBox>
#include <QStyle>
#include <QTabWidget>
#include <QTreeView>
#include <QVBoxLayout>

/* ------------------------------------------------------------------ */
/* Settings                                                            */
/* ------------------------------------------------------------------ */

static const struct {
    const char *id, *label;
} dns_presets[] = {
    { "1.1.1.1", "Cloudflare (1.1.1.1)" },
    { "9.9.9.9", "Quad9 (9.9.9.9)" },
    { "8.8.8.8", "Google (8.8.8.8)" },
    { "208.67.222.222", "OpenDNS (208.67.222.222)" },
    { TM_DNS_SYSTEM, "System resolver only (no comparison)" },
    { "custom", "Custom server…" },
};

static QLabel *small_hint(const QString &text)
{
    QLabel *l = hint_label(text);
    l->setMaximumWidth(520);
    return l;
}

SettingsDialog::SettingsDialog(MainWindow *app) : QDialog(app), m_app(app)
{
    setWindowTitle(QStringLiteral("Settings"));
    const TmConfig &cfg = app->config();
    auto *form = new QFormLayout;
    form->setRowWrapPolicy(QFormLayout::DontWrapRows);
    form->setLabelAlignment(Qt::AlignRight);

    m_country = new QComboBox;
    for (const GeoCountry *c : geo_countries_sorted())
        m_country->addItem(QStringLiteral("%1 — %2").arg(c->code, c->name), c->code);
    m_country->setCurrentIndex(m_country->findData(cfg.originCountry));
    form->addRow(QStringLiteral("&Origin country"), m_country);
    form->addRow(QString(), small_hint(QStringLiteral("Where lines on the map start: your own location.")));

    m_mapStyle = new QComboBox;
    m_mapStyle->addItem(QStringLiteral("Dark (inverted atlas)"), QStringLiteral("dark"));
    m_mapStyle->addItem(QStringLiteral("Light"), QStringLiteral("light"));
    m_mapStyle->addItem(QStringLiteral("Follow desktop theme"), QStringLiteral("system"));
    m_mapStyle->setCurrentIndex(std::max(0, m_mapStyle->findData(cfg.mapStyle)));
    form->addRow(QStringLiteral("&Map style"), m_mapStyle);

    m_dns = new QComboBox;
    for (const auto &p : dns_presets)
        m_dns->addItem(QString::fromUtf8(p.label), QString::fromLatin1(p.id));
    m_dnsCustom = new QLineEdit;
    m_dnsCustom->setPlaceholderText(QStringLiteral("IPv4 address, e.g. 192.168.1.1"));
    int idx = m_dns->findData(cfg.dnsServer);
    if (idx < 0) {
        idx = m_dns->findData(QStringLiteral("custom"));
        m_dnsCustom->setText(cfg.dnsServer);
    }
    m_dns->setCurrentIndex(idx);
    auto sync_custom = [this] { m_dnsCustom->setEnabled(m_dns->currentData().toString() == QLatin1String("custom")); };
    connect(m_dns, &QComboBox::currentIndexChanged, this, sync_custom);
    sync_custom();
    form->addRow(QStringLiteral("&DNS resolver"), m_dns);
    form->addRow(QString(), m_dnsCustom);
    form->addRow(QString(), small_hint(QStringLiteral(
                                "Every hostname is also looked up with this server over plain DNS (port 53) and "
                                "compared with the system resolver, which the browser uses. Different answers are "
                                "flagged as a DNS mismatch.")));

    m_token = new QLineEdit(cfg.ipinfoToken);
    m_token->setEchoMode(QLineEdit::Password);
    QAction *reveal = m_token->addAction(style()->standardIcon(QStyle::SP_FileDialogContentsView), QLineEdit::TrailingPosition);
    reveal->setToolTip(QStringLiteral("Show / hide"));
    connect(reveal, &QAction::triggered, this, [this] {
        m_token->setEchoMode(m_token->echoMode() == QLineEdit::Password ? QLineEdit::Normal : QLineEdit::Password);
    });
    form->addRow(QStringLiteral("&ipinfo token"), m_token);
    form->addRow(QString(),
                 small_hint(QStringLiteral("Free ipinfo Lite token from ipinfo.io/signup (country and ASN data).")));

    m_cookies = new QCheckBox(QStringLiteral("Allow &third-party cookies (like Chrome)"));
    m_cookies->setChecked(cfg.allowThirdPartyCookies);
    form->addRow(QString(), m_cookies);
    form->addRow(QString(), small_hint(QStringLiteral(
                                "On: you see the cookies trackers set, as most users' browsers allow. Off: cookies "
                                "are accepted only from the site you visit.")));

    m_reload = new QCheckBox(QStringLiteral("&Refresh each address once after it loads"));
    m_reload->setChecked(cfg.reloadOnce);
    form->addRow(QString(), m_reload);
    form->addRow(QString(), small_hint(QStringLiteral(
                                "When you enter an address, the page is loaded, then refreshed once automatically "
                                "when it has gone quiet. Both loads count, which catches trackers that did not load "
                                "the first time (ad rotation, returning-visitor scripts).")));

    m_age = new QSpinBox;
    m_age->setRange(0, 365);
    m_age->setValue(cfg.listMaxAgeDays);
    m_age->setSuffix(QStringLiteral(" days (0 = never)"));
    form->addRow(QStringLiteral("Auto-refresh &lists every"), m_age);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    connect(buttons, &QDialogButtonBox::accepted, this, &SettingsDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &SettingsDialog::reject);
    auto *v = new QVBoxLayout(this);
    v->setContentsMargins(16, 16, 16, 16);
    v->addLayout(form);
    v->addWidget(buttons);
}

void SettingsDialog::accept()
{
    const QString dns = m_dns->currentData().toString();
    const QString dns_value = (dns == QLatin1String("custom") ? m_dnsCustom->text() : dns).trimmed();
    if (!tm_valid_dns_server(dns_value)) {
        QMessageBox::critical(this, windowTitle(), QStringLiteral("The custom DNS server must be an IPv4 address."));
        return;
    }
    const QString cc = m_country->currentData().toString();
    if (!tm_valid_country_code(cc)) {
        QMessageBox::critical(this, windowTitle(), QStringLiteral("Choose an origin country."));
        return;
    }
    TmConfig &cfg = m_app->config();
    const TmConfig old = cfg;
    cfg.originCountry = cc;
    cfg.dnsServer = dns_value;
    cfg.ipinfoToken = m_token->text().trimmed();
    cfg.listMaxAgeDays = m_age->value();
    cfg.allowThirdPartyCookies = m_cookies->isChecked();
    cfg.reloadOnce = m_reload->isChecked();
    cfg.mapStyle = m_mapStyle->currentData().toString();

    QString error;
    if (!tm_config_save(cfg, &error))
        QMessageBox::critical(this, windowTitle(), QStringLiteral("Could not save settings: %1").arg(error));
    m_app->applySettings(old);
    QDialog::accept();
}

/* ------------------------------------------------------------------ */
/* Blocklists window                                                   */
/* ------------------------------------------------------------------ */

enum { SRC_ENABLED, SRC_NAME, SRC_MATCH, SRC_ENTRIES, SRC_UPDATED, SRC_STATUS, SRC_URL, SRC_N };

static QString load_text(const QString &path, const QString &placeholder)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        return placeholder;
    return QString::fromUtf8(f.readAll());
}

static void save_text(const QPlainTextEdit *edit, const QString &path)
{
    QSaveFile f(path);
    if (!f.open(QIODevice::WriteOnly) || f.write(edit->toPlainText().toUtf8()) < 0 || !f.commit())
        qWarning("Could not write %s", qPrintable(path));
}

static QWidget *text_page(QPlainTextEdit **edit, const QString &path, const QString &explain,
                          const QString &placeholder)
{
    auto *w = new QWidget;
    auto *box = new QVBoxLayout(w);
    box->setContentsMargins(8, 8, 8, 8);
    box->addWidget(hint_label(explain));
    *edit = new QPlainTextEdit(load_text(path, placeholder));
    QFont mono(QStringLiteral("monospace"));
    mono.setStyleHint(QFont::Monospace);
    (*edit)->setFont(mono);
    box->addWidget(*edit, 1);
    return w;
}

BlocklistsWindow::BlocklistsWindow(MainWindow *app) : QWidget(app, Qt::Window), m_app(app)
{
    setWindowTitle(QStringLiteral("Blocklists"));
    setAttribute(Qt::WA_DeleteOnClose);
    resize(1100, 520);

    using C = RowModel::Column;
    C use{ "Use", SRC_ENABLED };
    use.checkable = true;
    m_model = new RowModel(SRC_N, { use, C{ "Name", SRC_NAME }, C{ "Matching", SRC_MATCH },
                                    C{ "Entries", SRC_ENTRIES, -1, Qt::AlignRight | Qt::AlignVCenter },
                                    C{ "Updated", SRC_UPDATED }, C{ "Status", SRC_STATUS }, C{ "URL", SRC_URL } },
                           this);
    m_model->setTooltipField(SRC_URL);
    m_tree = new QTreeView;
    m_tree->setModel(m_model);
    m_tree->setRootIsDecorated(false);
    m_tree->setUniformRowHeights(true);
    m_tree->setAlternatingRowColors(true);
    m_tree->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_tree->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_tree->setTextElideMode(Qt::ElideRight);
    const int widths[] = { 45, 220, 130, 80, 130, 160, 300 };
    for (int i = 0; i < SRC_N; i++)
        m_tree->setColumnWidth(i, widths[i]);
    connect(m_model, &RowModel::toggled, this, [this](int row, int, bool on) {
        if (m_app->refreshing() || row >= m_app->sources().size()) {
            fillSources();
            return;
        }
        m_app->sources()[row].enabled = on;
        bl_sources_save(m_app->sources());
    });
    connect(m_tree, &QTreeView::doubleClicked, this, [this] {
        if (!m_app->refreshing())
            onEdit();
    });
    fillSources();

    m_editBox = new QWidget;
    auto *eb = new QHBoxLayout(m_editBox);
    eb->setContentsMargins(0, 0, 0, 0);
    struct Btn {
        const char *label;
        void (BlocklistsWindow::*fn)();
    };
    for (const Btn &b : { Btn{ "&Add…", &BlocklistsWindow::onAdd }, Btn{ "&Edit…", &BlocklistsWindow::onEdit },
                          Btn{ "&Remove", &BlocklistsWindow::onRemove },
                          Btn{ "Restore &defaults", &BlocklistsWindow::onDefaults } }) {
        auto *pb = new QPushButton(QString::fromUtf8(b.label));
        connect(pb, &QPushButton::clicked, this, b.fn);
        eb->addWidget(pb);
    }
    eb->addStretch(1);

    auto *src_page = new QWidget;
    auto *sp = new QVBoxLayout(src_page);
    sp->setContentsMargins(8, 8, 8, 8);
    sp->addWidget(hint_label(QStringLiteral("All enabled lists are downloaded and merged into one blacklist. A host is "
                                            "reported as a tracker when any list matches it; the table shows which "
                                            "lists did.")));
    sp->addWidget(m_tree, 1);
    sp->addWidget(m_editBox);

    m_tabs = new QTabWidget;
    m_tabs->addTab(src_page, QStringLiteral("Sources"));
    m_tabs->addTab(text_page(&m_custom, bl_custom_path(),
                             QStringLiteral("Your own entries, one domain per line. Each also matches its subdomains. "
                                            "Lines starting with # are comments."),
                             QStringLiteral("# Example:\n# tracker.example.com\n")),
                   QStringLiteral("Custom blacklist"));
    m_tabs->addTab(text_page(&m_allow, bl_allow_path(),
                             QStringLiteral("Domains that are never reported as trackers, even when a list contains "
                                            "them (fixes false positives). Each also covers its subdomains."),
                             QStringLiteral("# Example:\n# cdn.example.com\n")),
                   QStringLiteral("Allowlist"));

    /* Bottom bar. */
    m_progress = new QProgressBar;
    m_progress->setRange(0, 1000);
    m_progress->setTextVisible(false);
    m_progressLabel = new QLabel(app->refreshing() ? QStringLiteral("Refresh in progress…") : QString());
    m_progressLabel->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    m_rebuild = new QPushButton(QStringLiteral("Re&build offline"));
    m_rebuild->setToolTip(QStringLiteral("Merge the cached downloads again (after editing the custom list, allowlist "
                                         "or enabling/disabling sources)"));
    connect(m_rebuild, &QPushButton::clicked, this, [this] { start(false); });
    m_refresh = new QPushButton(QStringLiteral("&Refresh lists"));
    m_refresh->setToolTip(QStringLiteral("Download every enabled list and rebuild the blacklist"));
    m_refresh->setDefault(true);
    connect(m_refresh, &QPushButton::clicked, this, [this] { start(true); });
    auto *close = new QPushButton(QStringLiteral("&Close"));
    connect(close, &QPushButton::clicked, this, &QWidget::close);

    auto *bottom = new QHBoxLayout;
    auto *pbox = new QVBoxLayout;
    pbox->setSpacing(2);
    pbox->addWidget(m_progressLabel);
    pbox->addWidget(m_progress);
    bottom->addLayout(pbox, 1);
    bottom->addWidget(m_rebuild);
    bottom->addWidget(m_refresh);
    bottom->addWidget(close);

    auto *v = new QVBoxLayout(this);
    v->setContentsMargins(8, 8, 8, 8);
    v->setSpacing(8);
    v->addWidget(m_tabs, 1);
    v->addLayout(bottom);
    setBusy(app->refreshing());

    connect(app, &MainWindow::refreshProgress, this, [this](const QString &msg, double f) {
        m_progress->setValue(int(f * 1000));
        m_progressLabel->setText(msg);
    });
    connect(app, &MainWindow::refreshDone, this, [this](bool ok, const QString &msg) {
        setBusy(false);
        m_progress->setValue(ok ? 1000 : 0);
        m_progressLabel->setText(msg);
        fillSources();
    });
}

void BlocklistsWindow::fillSources()
{
    m_model->clear();
    const BlSources &src = m_app->sources();
    for (int i = 0; i < src.size(); i++) {
        const BlSource &s = src[i];
        int row = m_model->ensureRow(QString::number(i));
        m_model->setFields(row, {
            { SRC_ENABLED, s.enabled },
            { SRC_NAME, s.name },
            { SRC_MATCH, s.match == BL_MATCH_EXACT ? QStringLiteral("Exact host") : QStringLiteral("Host + subdomains") },
            { SRC_ENTRIES, s.entries ? QLocale().toString(s.entries) : QStringLiteral("—") },
            { SRC_UPDATED, s.updated ? QDateTime::fromSecsSinceEpoch(s.updated).toString(QStringLiteral("yyyy-MM-dd HH:mm"))
                                     : QStringLiteral("never") },
            { SRC_STATUS, !s.error.isEmpty() ? s.error : s.updated ? QStringLiteral("OK") : QString() },
            { SRC_URL, s.url },
        });
    }
}

int BlocklistsWindow::selectedIndex() const
{
    QModelIndex i = m_tree->currentIndex();
    return i.isValid() && m_tree->selectionModel()->isSelected(i) ? i.row() : -1;
}

bool BlocklistsWindow::editSourceDialog(const QString &title, QString *name, QString *url, int *match)
{
    QDialog dlg(this);
    dlg.setWindowTitle(title);
    auto *form = new QFormLayout;
    auto *name_e = new QLineEdit(*name);
    auto *url_e = new QLineEdit(*url);
    url_e->setMinimumWidth(480);
    auto *match_c = new QComboBox;
    match_c->addItem(QStringLiteral("Exact host (hosts files, e.g. StevenBlack)"));
    match_c->addItem(QStringLiteral("Host and subdomains (wildcard lists, e.g. OISD, HaGeZi)"));
    match_c->setCurrentIndex(*match == BL_MATCH_EXACT ? 0 : 1);
    form->addRow(QStringLiteral("&Name"), name_e);
    form->addRow(QStringLiteral("&URL"), url_e);
    form->addRow(QStringLiteral("&Entries match"), match_c);
    form->addRow(QString(), hint_label(QStringLiteral("Supported formats: hosts files, plain domain lists, wildcard "
                                                      "lists (*.example.com), Adblock rules (||example.com^) and "
                                                      "dnsmasq (address=/example.com/).")));
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    auto *v = new QVBoxLayout(&dlg);
    v->setContentsMargins(16, 16, 16, 16);
    v->addLayout(form);
    v->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, [&] {
        QString n = name_e->text().trimmed(), u = url_e->text().trimmed();
        if (n.isEmpty() || !(u.startsWith(QLatin1String("https://")) || u.startsWith(QLatin1String("http://")))) {
            QMessageBox::critical(&dlg, title, QStringLiteral("Enter a name and an http(s) URL."));
            return;
        }
        dlg.accept();
    });
    if (dlg.exec() != QDialog::Accepted)
        return false;
    *name = name_e->text().trimmed();
    *url = url_e->text().trimmed();
    *match = match_c->currentIndex() == 0 ? BL_MATCH_EXACT : BL_MATCH_SUBDOMAINS;
    return true;
}

void BlocklistsWindow::onAdd()
{
    BlSources &src = m_app->sources();
    if (src.size() >= BL_MAX_SOURCES - 1) {
        QMessageBox::critical(this, windowTitle(), QStringLiteral("The maximum number of sources has been reached."));
        return;
    }
    QString name, url;
    int match = BL_MATCH_SUBDOMAINS;
    if (!editSourceDialog(QStringLiteral("Add blocklist"), &name, &url, &match))
        return;
    BlSource s;
    s.name = name;
    s.url = url;
    s.match = BlMatch(match);
    s.enabled = true;
    src << s;
    bl_sources_save(src);
    fillSources();
}

void BlocklistsWindow::onEdit()
{
    int idx = selectedIndex();
    BlSources &src = m_app->sources();
    if (idx < 0 || idx >= src.size())
        return;
    BlSource &s = src[idx];
    QString name = s.name, url = s.url;
    int match = s.match;
    if (!editSourceDialog(QStringLiteral("Edit blocklist"), &name, &url, &match))
        return;
    if (url != s.url) {
        s.entries = 0;
        s.updated = 0;
        s.error.clear();
    }
    s.name = name;
    s.url = url;
    s.match = BlMatch(match);
    bl_sources_save(src);
    fillSources();
}

void BlocklistsWindow::onRemove()
{
    int idx = selectedIndex();
    BlSources &src = m_app->sources();
    if (idx < 0 || idx >= src.size())
        return;
    src.removeAt(idx);
    bl_sources_save(src);
    fillSources();
}

void BlocklistsWindow::onDefaults()
{
    QMessageBox box(QMessageBox::Question, windowTitle(), QStringLiteral("Replace the source list with the defaults?"),
                    QMessageBox::Ok | QMessageBox::Cancel, this);
    box.setInformativeText(QStringLiteral("Your custom blocklist and allowlist are kept."));
    if (box.exec() != QMessageBox::Ok)
        return;
    m_app->sources() = bl_sources_defaults();
    bl_sources_save(m_app->sources());
    fillSources();
}

void BlocklistsWindow::setBusy(bool busy)
{
    m_refresh->setEnabled(!busy);
    m_rebuild->setEnabled(!busy);
    m_editBox->setEnabled(!busy);
    m_tabs->setEnabled(!busy);
}

void BlocklistsWindow::saveTexts()
{
    save_text(m_custom, bl_custom_path());
    save_text(m_allow, bl_allow_path());
}

void BlocklistsWindow::start(bool download)
{
    saveTexts();
    bl_sources_save(m_app->sources());
    setBusy(true);
    m_progress->setValue(0);
    m_progressLabel->setText(download ? QStringLiteral("Starting download…") : QStringLiteral("Rebuilding…"));
    m_app->startRefresh(download);
}

void BlocklistsWindow::closeEvent(QCloseEvent *e)
{
    if (!m_app->refreshing())
        saveTexts();
    QWidget::closeEvent(e);
}
