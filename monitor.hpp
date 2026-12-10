#pragma once
// Login monitoring, suspicious-activity detection, alerts and risk score
#include "db.hpp"
#include <vector>
#include <cmath>
#include <algorithm>
#include <cstdlib>

namespace monitor {

// Record a login attempt and run rule-based detection.
// Returns list of alert messages generated.
inline std::vector<std::string> record_login(sqlite3* db, long long userId,
                                             const std::string& email,
                                             const std::string& ip,
                                             const std::string& location,
                                             bool success) {
    std::lock_guard<std::recursive_mutex> lock(DB_MUTEX);
    db_exec(db,
        "INSERT INTO login_events (user_id, email, ip, location, success) VALUES (?,?,?,?,?)",
        {std::to_string(userId), email, ip, location, success ? "1" : "0"});

    std::vector<std::string> alerts;

    // Rule 1: brute force - 3+ failed logins in the last 10 minutes
    DbResult fails = db_query(db,
        "SELECT COUNT(*) FROM login_events WHERE email = ? AND success = 0 "
        "AND created_at >= datetime('now', '-10 minutes')", {email});
    if (std::stoi(fails.scalar("0")) >= 3) {
        alerts.push_back("Brute force suspected: 3 or more failed logins for " + email +
                         " in the last 10 minutes (last IP: " + ip + ").");
    }

    // Rule 2: unusual location - successful login from a location not seen before
    if (success && !location.empty()) {
        DbResult seen = db_query(db,
            "SELECT COUNT(*) FROM login_events WHERE email = ? AND success = 1 "
            "AND location = ? AND created_at < datetime('now') AND id != last_insert_rowid()",
            {email, location});
        if (seen.scalar("0") == "0") {
            alerts.push_back("Login from a new location for " + email + ": " + location +
                             " (IP " + ip + "). If this was not you, change your password.");
        }
    }

    return alerts;
}

inline long long create_alert(sqlite3* db, long long userId, const std::string& type,
                              const std::string& severity, const std::string& message) {
    std::lock_guard<std::recursive_mutex> lock(DB_MUTEX);
    db_exec(db,
        "INSERT INTO alerts (user_id, type, severity, message) VALUES (?,?,?,?)",
        {std::to_string(userId), type, severity, message});
    return db_last_insert_id(db);
}

struct RiskReport {
    int score;                       // 0 (dangerous) .. 100 (safe)
    int breachCount;
    int recentFailedLogins;
    std::vector<std::string> recommendations;
};

inline RiskReport compute_risk(sqlite3* db, const std::string& email) {
    RiskReport r{100, 0, 0, {}};

    DbResult b = db_query(db,
        "SELECT COUNT(*) FROM demo_breaches WHERE email = ?", {email});
    r.breachCount = std::stoi(b.scalar("0"));
    if (r.breachCount > 0) {
        int deduction = std::min(15 * r.breachCount, 45);
        r.score -= deduction;
        r.recommendations.push_back("Your email appears in " + std::to_string(r.breachCount) +
            " known breaches. Change passwords on those services now and enable two-factor authentication.");
    }

    DbResult f = db_query(db,
        "SELECT COUNT(*) FROM login_events WHERE email = ? AND success = 0 "
        "AND created_at >= datetime('now', '-7 days')", {email});
    r.recentFailedLogins = std::stoi(f.scalar("0"));
    if (r.recentFailedLogins >= 3) {
        r.score -= 20;
        r.recommendations.push_back("We saw " + std::to_string(r.recentFailedLogins) +
            " failed login attempts in the last 7 days. Someone may be trying your password.");
    }

    if (r.breachCount == 0 && r.recentFailedLogins < 3)
        r.recommendations.push_back("Looks good. Keep using unique passwords and check back regularly.");

    if (r.score < 0) r.score = 0;
    return r;
}

} // namespace monitor
