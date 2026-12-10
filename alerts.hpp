#pragma once
// Email alerts via SMTP through libcurl (optional; alerts are always stored in DB)
#include <curl/curl.h>
#include <cstdlib>
#include <string>
#include <algorithm>
#include <cctype>

namespace alerts {

// Sends an email if SMTP_URL, SMTP_USER, SMTP_PASS and ALERT_FROM are set.
// Returns true if sent, false if skipped or failed (never fatal).
inline bool send_email(const std::string& to, const std::string& subject,
                       const std::string& body) {
    const char* url  = std::getenv("SMTP_URL");   // e.g. smtp://smtp.gmail.com:587
    const char* user = std::getenv("SMTP_USER");
    const char* pass = std::getenv("SMTP_PASS");
    const char* from = std::getenv("ALERT_FROM");
    if (!url || !user || !pass || !from) return false;

    CURL* curl = curl_easy_init();
    if (!curl) return false;

    std::string payload =
        "To: " + to + "\r\n"
        "From: " + from + "\r\n"
        "Subject: " + subject + "\r\n"
        "\r\n" + body + "\r\n";

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_USERNAME, user);
    curl_easy_setopt(curl, CURLOPT_PASSWORD, pass);
    curl_easy_setopt(curl, CURLOPT_MAIL_FROM, from);
    struct curl_slist* rcpts = curl_slist_append(nullptr, to.c_str());
    curl_easy_setopt(curl, CURLOPT_MAIL_RCPT, rcpts);
    curl_easy_setopt(curl, CURLOPT_READFUNCTION, nullptr);
    curl_easy_setopt(curl, CURLOPT_UPLOAD, 1L);
    curl_easy_setopt(curl, CURLOPT_USE_SSL, (long)CURLUSESSL_ALL);

    // payload read callback
    struct Ctx { const std::string* s; size_t pos; } ctx{&payload, 0};
    curl_easy_setopt(curl, CURLOPT_READDATA, &ctx);
    curl_easy_setopt(curl, CURLOPT_READFUNCTION,
        [](char* buffer, size_t size, size_t nitems, void* instream) -> size_t {
            auto* c = static_cast<Ctx*>(instream);
            size_t want = size * nitems;
            size_t left = c->s->size() - c->pos;
            size_t n = want < left ? want : left;
            std::copy(c->s->data() + c->pos, c->s->data() + c->pos + n, buffer);
            c->pos += n;
            return n;
        });

    CURLcode res = curl_easy_perform(curl);
    curl_slist_free_all(rcpts);
    curl_easy_cleanup(curl);
    return res == CURLE_OK;
}

} // namespace alerts
