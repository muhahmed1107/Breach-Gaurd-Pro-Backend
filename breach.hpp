#pragma once
// Breach checking: Have I Been Pwned integration with local demo fallback
#include "auth.hpp"
#include <curl/curl.h>
#include <sstream>
#include <cstdlib>
#include <ctime>
#include <algorithm>
#include <mutex>

namespace breach {

inline size_t curl_write(char* ptr, size_t size, size_t nmemb, void* userdata) {
    auto* s = static_cast<std::string*>(userdata);
    s->append(ptr, size * nmemb);
    return size * nmemb;
}

struct CurlInit {
    CurlInit() { curl_global_init(CURL_GLOBAL_DEFAULT); }
};
inline CurlInit _curlInit;

// GET with optional headers, returns status code and body
inline long http_get(const std::string& url,
                     const std::vector<std::string>& headers,
                     std::string& body, long timeout = 10) {
    CURL* curl = curl_easy_init();
    if (!curl) return -1;
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &body);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, timeout);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    struct curl_slist* hdrs = nullptr;
    for (const auto& h : headers) hdrs = curl_slist_append(hdrs, h.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "BreachGuardPro/1.0");
    long code = 0;
    curl_easy_perform(curl);
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    curl_slist_free_all(hdrs);
    curl_easy_cleanup(curl);
    return code;
}

// ---------- Password check (k-anonymity, free, no API key needed) ----------
// Returns number of times the password appeared in known breaches (0 = safe).
inline int check_password_pwned(const std::string& password) {
    std::string sha1 = auth::sha1_hex(password);
    std::string prefix = sha1.substr(0, 5);
    std::string suffix = sha1.substr(5);
    std::string body;
    long code = http_get("https://api.pwnedpasswords.com/range/" + prefix, {}, body, 10);
    if (code != 200) return -1; // API unavailable
    std::istringstream stream(body);
    std::string line;
    while (std::getline(stream, line)) {
        size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string s = line.substr(0, colon);
        // trim
        while (!s.empty() && (s.back() == '\r' || s.back() == ' ')) s.pop_back();
        if (s == suffix) return std::stoi(line.substr(colon + 1));
    }
    return 0;
}

// ---------- Email breach check ----------
// If HIBP_API_KEY env var is set, calls the real HIBP v3 API.
// Otherwise falls back to the local demo_breaches table.
inline std::string check_email_breaches(sqlite3* db, const std::string& email,
                                        bool& usedLocalFallback) {
    const char* key = std::getenv("HIBP_API_KEY");
    usedLocalFallback = false;
    if (key && *key) {
        std::string body;
        std::vector<std::string> headers = {
            "hibp-api-key: " + std::string(key),
            "Accept: application/json"
        };
        long code = http_get(
            "https://haveibeenpwned.com/api/v3/breachedaccount/" + email +
            "?truncateResponse=false", headers, body, 15);
        if (code == 200) return body;               // JSON array of breaches
        if (code == 404) return "[]";               // not found = no breaches
        // rate limited or error: fall through to local data
    }
    usedLocalFallback = true;
    DbResult res = db_query(db,
        "SELECT breach_name, breach_date, data_leaked FROM demo_breaches WHERE email = ?",
        {email});
    std::string out = "[";
    for (size_t i = 0; i < res.rows.size(); ++i) {
        if (i) out += ",";
        out += "{\"Name\":\"" + res.rows[i][0] + "\",\"BreachDate\":\"" +
               res.rows[i][1] + "\",\"DataClasses\":[\"" + res.rows[i][2] + "\"]}";
    }
    out += "]";
    return out;
}

} // namespace breach
