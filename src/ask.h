/* ask.h - Brave Search query used by the Research window */
#pragma once

#include <QString>

/* https://search.brave.com/search?q=<privacy summary prompt about domain> */
QString ask_url(const QString &domain);
