/* ask.cpp - Brave Search query used by the Research window */
#include "ask.h"

#include <QUrl>

QString ask_url(const QString &domain)
{
    QString prompt = QStringLiteral(
                         "Give me a short one paragraph summary of %1 in the context of privacy and tracking and "
                         "give a privacy score between 1 and 5 with 5 being the most serious privacy threat. Show "
                         "us the privacy score before the summary.")
                         .arg(domain);
    /* Like g_uri_escape_string(prompt, NULL, FALSE): only unreserved
     * characters stay as they are. */
    return QStringLiteral("https://search.brave.com/search?q=") + QString::fromLatin1(QUrl::toPercentEncoding(prompt));
}
