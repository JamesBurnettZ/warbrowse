/* research.cpp - the Research window process and its client */
#include "research.h"

#include "config.h"

#include <QApplication>
#include <QCoreApplication>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QLocalServer>
#include <QLocalSocket>
#include <QProcess>
#include <QProgressBar>
#include <QRandomGenerator>
#include <QStyle>
#include <QTimer>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>
#include <QWebEngineHistory>
#include <QWebEngineLoadingInfo>
#include <QWebEnginePage>
#include <QWebEngineProfile>
#include <QWebEngineSettings>
#include <QWebEngineView>

#ifdef Q_OS_WIN
#include <windows.h>
#endif

QString normalize_url(const QString &text)
{
    const QString t = text.trimmed();
    if (t.isEmpty())
        return QString();
    if (t.contains(QLatin1String("://")) || t.startsWith(QLatin1String("about:")))
        return t;
    if (!t.contains(QLatin1Char(' ')) && (t.contains(QLatin1Char('.')) || t.startsWith(QLatin1String("localhost"))))
        return QStringLiteral("https://") + t;
    return QStringLiteral("https://duckduckgo.com/?q=") + QString::fromLatin1(QUrl::toPercentEncoding(t));
}

/* ------------------------------------------------------------------ */
/* Client (main process)                                               */
/* ------------------------------------------------------------------ */

ResearchClient::ResearchClient(QObject *parent) : QObject(parent), m_server(new QLocalServer(this))
{
    m_server->setSocketOptions(QLocalServer::UserAccessOption);
    QString name = QStringLiteral("warbrowse-research-%1-%2")
                       .arg(QCoreApplication::applicationPid())
                       .arg(QRandomGenerator::global()->generate(), 8, 16, QLatin1Char('0'));
    if (!m_server->listen(name))
        qWarning("Research window: cannot listen on %s: %s", qPrintable(name), qPrintable(m_server->errorString()));
    connect(m_server, &QLocalServer::newConnection, this, [this] {
        while (QLocalSocket *s = m_server->nextPendingConnection()) {
            if (m_socket) {
                s->deleteLater();   /* only the one window we started */
                continue;
            }
            m_socket = s;
            connect(s, &QLocalSocket::disconnected, this, [this, s] {
                if (m_socket == s)
                    m_socket = nullptr;
                s->deleteLater();
            });
            flush();
        }
    });
}

ResearchClient::~ResearchClient()
{
    /* Closing the socket makes the window exit. */
    if (m_socket)
        m_socket->disconnectFromServer();
    if (m_process && m_process->state() != QProcess::NotRunning) {
        if (!m_process->waitForFinished(3000))
            m_process->kill();
    }
}

void ResearchClient::open(const QString &url)
{
    m_pending << url;
    if (m_socket) {
        flush();
        return;
    }
    if (m_process && m_process->state() != QProcess::NotRunning)
        return;   /* starting; flushed when it connects */

    if (m_process)
        m_process->deleteLater();
    m_process = new QProcess(this);
    m_process->setProcessChannelMode(QProcess::ForwardedChannels);
    connect(m_process, &QProcess::started, this, [this] { emit processStarted(m_process->processId()); });
    connect(m_process, &QProcess::errorOccurred, this, [](QProcess::ProcessError e) {
        qWarning("Research window failed to start (error %d)", int(e));
    });
    m_process->start(QCoreApplication::applicationFilePath(),
                     { QStringLiteral("--research-window"), m_server->fullServerName() });
}

void ResearchClient::flush()
{
    if (!m_socket || m_pending.isEmpty())
        return;
#ifdef Q_OS_WIN
    /* Windows only lets the foreground process hand the focus over. */
    if (m_process)
        AllowSetForegroundWindow(DWORD(m_process->processId()));
#endif
    for (const QString &u : std::as_const(m_pending))
        m_socket->write(u.toUtf8() + '\n');
    m_socket->flush();
    m_pending.clear();
}

/* ------------------------------------------------------------------ */
/* Window (research process)                                           */
/* ------------------------------------------------------------------ */

namespace {
/* Popups and target=_blank links open in place. */
class SingleWindowPage : public QWebEnginePage
{
public:
    using QWebEnginePage::QWebEnginePage;

protected:
    QWebEnginePage *createWindow(WebWindowType) override { return this; }
};
} // namespace

ResearchWindow::ResearchWindow(const QString &server_name) : m_socket(new QLocalSocket(this))
{
    setWindowTitle(QStringLiteral("Research — warbrowse"));
    setWindowIcon(QIcon(QStringLiteral(":/warbrowse.svg")));
    resize(1100, 860);

    /* Off the record: a throwaway session, separate from the one measured. */
    m_profile = new QWebEngineProfile(this);
    m_view = new QWebEngineView(this);
    m_view->setPage(new SingleWindowPage(m_profile, m_view));

    m_back = new QToolButton;
    m_back->setIcon(style()->standardIcon(QStyle::SP_ArrowBack));
    m_back->setToolTip(QStringLiteral("Back"));
    m_forward = new QToolButton;
    m_forward->setIcon(style()->standardIcon(QStyle::SP_ArrowForward));
    m_forward->setToolTip(QStringLiteral("Forward"));
    m_reload = new QToolButton;
    m_reload->setIcon(style()->standardIcon(QStyle::SP_BrowserReload));
    m_reload->setToolTip(QStringLiteral("Reload / stop"));
    m_url = new QLineEdit;
    m_url->setPlaceholderText(QStringLiteral("Enter a URL or search"));
    m_url->setClearButtonEnabled(true);
    auto *hint = new QLabel(QStringLiteral("Separate session — nothing here is measured"));
    hint->setEnabled(false);

    connect(m_back, &QToolButton::clicked, m_view, &QWebEngineView::back);
    connect(m_forward, &QToolButton::clicked, m_view, &QWebEngineView::forward);
    connect(m_reload, &QToolButton::clicked, this, [this] {
        if (m_loading)
            m_view->stop();
        else
            m_view->reload();
    });
    connect(m_url, &QLineEdit::returnPressed, this, [this] {
        QString u = normalize_url(m_url->text());
        if (!u.isEmpty()) {
            m_view->load(QUrl(u));
            m_view->setFocus();
        }
    });

    auto *tb = new QHBoxLayout;
    tb->setContentsMargins(4, 4, 4, 4);
    tb->setSpacing(4);
    tb->addWidget(m_back);
    tb->addWidget(m_forward);
    tb->addWidget(m_reload);
    tb->addWidget(m_url, 1);
    tb->addWidget(hint);

    m_progress = new QProgressBar;
    m_progress->setRange(0, 100);
    m_progress->setTextVisible(true);
    m_progress->setFormat(QStringLiteral("Idle"));
    m_progress->setValue(0);

    auto *central = new QWidget;
    auto *v = new QVBoxLayout(central);
    v->setContentsMargins(0, 0, 0, 0);
    v->setSpacing(0);
    v->addLayout(tb);
    v->addWidget(m_view, 1);
    auto *pb = new QHBoxLayout;
    pb->setContentsMargins(4, 4, 4, 4);
    pb->addWidget(m_progress);
    v->addLayout(pb);
    setCentralWidget(central);

    QWebEnginePage *page = m_view->page();
    connect(page, &QWebEnginePage::urlChanged, this, &ResearchWindow::syncToolbar);
    connect(page, &QWebEnginePage::titleChanged, this, &ResearchWindow::syncToolbar);
    connect(page, &QWebEnginePage::loadingChanged, this, [this](const QWebEngineLoadingInfo &info) {
        if (info.status() == QWebEngineLoadingInfo::LoadStartedStatus) {
            m_loading = true;
            m_loadTimer.start();
        } else {
            m_loading = false;
            m_lastLoadSecs = m_loadTimer.isValid() ? m_loadTimer.elapsed() / 1000.0 : 0;
        }
        syncToolbar();
    });
    connect(page, &QWebEnginePage::loadProgress, this, [this](int p) {
        m_progress->setValue(m_loading ? p : 100);
        syncToolbar();
    });

    connect(m_socket, &QLocalSocket::readyRead, this, [this] {
        while (m_socket->canReadLine()) {
            QString u = QString::fromUtf8(m_socket->readLine()).trimmed();
            if (!u.isEmpty())
                load(u);
        }
    });
    /* The main window went away: so does this one. */
    connect(m_socket, &QLocalSocket::disconnected, qApp, &QCoreApplication::quit);
    connect(m_socket, &QLocalSocket::errorOccurred, this, [this](QLocalSocket::LocalSocketError) {
        if (m_socket->state() != QLocalSocket::ConnectedState)
            QCoreApplication::quit();
    });
    m_socket->connectToServer(server_name);
    syncToolbar();
}

ResearchWindow::~ResearchWindow()
{
    /* Pages must go before their profile. */
    delete m_view;
    m_view = nullptr;
}

void ResearchWindow::load(const QString &url)
{
    m_url->setText(url);
    m_view->load(QUrl(url));
    bringToFront();
}

void ResearchWindow::bringToFront()
{
    if (isMinimized())
        showNormal();
    show();
    raise();
    activateWindow();
#ifdef Q_OS_WIN
    SetForegroundWindow(reinterpret_cast<HWND>(winId()));
#endif
}

void ResearchWindow::syncToolbar()
{
    if (!m_view)
        return;
    QWebEnginePage *page = m_view->page();
    if (!m_url->hasFocus())
        m_url->setText(page->url().toString());
    m_back->setEnabled(m_view->history()->canGoBack());
    m_forward->setEnabled(m_view->history()->canGoForward());
    m_reload->setIcon(style()->standardIcon(m_loading ? QStyle::SP_BrowserStop : QStyle::SP_BrowserReload));
    QString title = page->title();
    setWindowTitle(title.isEmpty() || title == page->url().toString()
                       ? QStringLiteral("Research — warbrowse")
                       : QStringLiteral("Research: %1 — warbrowse").arg(title));
    QString host = page->url().host().isEmpty() ? QStringLiteral("page") : page->url().host();
    if (m_loading)
        m_progress->setFormat(QStringLiteral("Loading %1 — %p%").arg(host));
    else if (page->url().isEmpty())
        m_progress->setFormat(QStringLiteral("Idle"));
    else
        m_progress->setFormat(QStringLiteral("Loaded in %1 s").arg(m_lastLoadSecs, 0, 'f', 1));
}

int research_main(const QString &server_name)
{
    ResearchWindow w(server_name);
    return qApp->exec();
}
