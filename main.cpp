// Breach Guard Pro - REST API server (Crow + SQLite + HIBP)
#include "crow.h"
#include "db.hpp"
#include "auth.hpp"
#include "breach.hpp"
#include "monitor.hpp"
#include "alerts.hpp"
#include <cstdlib>
#include <iostream>

static std::string get_secret() {
    const char* s = std::getenv("JWT_SECRET");
    return (s && *s) ? std::string(s) : "dev-only-secret-change-me";
}

static crow::json::wvalue error_json(int code, const std::string& msg) {
    crow::json::wvalue j;
    j["error"] = msg;
    j["status"] = code;
    return j;
}

// Extract "Bearer <token>" and verify; returns user id or -1
static long long auth_user(const crow::request& req, sqlite3* db) {
    std::string h = req.get_header_value("Authorization");
    if (h.rfind("Bearer ", 0) != 0) return -1;
    try {
        std::string sub = auth::jwt_verify(h.substr(7), get_secret());
        DbResult r = db_query(db, "SELECT id FROM users WHERE id = ?", {sub});
        if (r.empty()) return -1;
        return std::stoll(r.scalar("0"));
    } catch (...) {
        return -1;
    }
}

static std::string user_field(sqlite3* db, long long id, const std::string& field) {
    DbResult r = db_query(db, "SELECT " + field + " FROM users WHERE id = ?",
                          {std::to_string(id)});
    return r.scalar("");
}

// CORS middleware so a hosted website can call this API
struct CorsMiddleware {
    struct context {};
    void before_handle(crow::request& req, crow::response& res, context&) {
        const char* origin = std::getenv("CORS_ORIGIN");
        res.add_header("Access-Control-Allow-Origin", origin && *origin ? origin : "*");
        res.add_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
        res.add_header("Access-Control-Allow-Headers", "Content-Type, Authorization");
        if (req.method == crow::HTTPMethod::Options) {
            res.code = 204;
            res.end();
        }
    }
    void after_handle(crow::request&, crow::response&, context&) {}
};

int main() {
    const char* dbPath = std::getenv("DB_PATH");
    sqlite3* db = db_open(dbPath && *dbPath ? dbPath : "breachguard.db");
    db_migrate(db);

    crow::App<CorsMiddleware> app;

    // ---------- health ----------
    CROW_ROUTE(app, "/health").methods("GET"_method)([] {
        crow::json::wvalue j;
        j["status"] = "ok";
        j["service"] = "Breach Guard Pro API";
        return j;
    });

    // ---------- register ----------
    CROW_ROUTE(app, "/api/auth/register").methods("POST"_method)([db](const crow::request& req) {
        auto body = crow::json::load(req.body);
        if (!body || !body.has("email") || !body.has("password"))
            return crow::response(400, error_json(400, "email and password are required"));
        std::string email = body["email"].s();
        std::string password = body["password"].s();
        std::string name = body.has("full_name") ? std::string(body["full_name"].s()) : "";
        if (password.size() < 8)
            return crow::response(400, error_json(400, "password must be at least 8 characters"));

        std::lock_guard<std::mutex> lock(DB_MUTEX);
        if (!db_query(db, "SELECT id FROM users WHERE email = ?", {email}).empty())
            return crow::response(409, error_json(409, "email already registered"));

        std::string salt = auth::gen_salt();
        std::string hash = auth::hash_password(password, salt);
        // first registered user becomes admin
        bool first = db_query(db, "SELECT COUNT(*) FROM users").scalar("0") == "0";
        db_exec(db, "INSERT INTO users (email, full_name, password_hash, salt, role) VALUES (?,?,?,?,?)",
                {email, name, hash, salt, first ? "admin" : "user"});
        long long id = db_last_insert_id(db);
        monitor::create_alert(db, id, "welcome", "info",
                              "Welcome to Breach Guard Pro! Add emails to monitor from your dashboard.");

        crow::json::wvalue j;
        j["id"] = id;
        j["email"] = email;
        j["token"] = auth::jwt_sign(std::to_string(id), get_secret());
        return crow::response{201, j};
    });

    // ---------- login ----------
    CROW_ROUTE(app, "/api/auth/login").methods("POST"_method)([db](const crow::request& req) {
        auto body = crow::json::load(req.body);
        if (!body || !body.has("email") || !body.has("password"))
            return crow::response(400, error_json(400, "email and password are required"));
        std::string email = body["email"].s();
        std::string password = body["password"].s();
        std::string ip = req.get_header_value("X-Forwarded-For");
        if (ip.empty()) ip = req.remoteIpAddress;
        std::string location = body.has("location") ? std::string(body["location"].s()) : "";

        DbResult r = db_query(db, "SELECT id, password_hash, salt FROM users WHERE email = ?", {email});
        if (r.empty() || !auth::verify_password(password, r.rows[0][2], r.rows[0][1])) {
            auto newAlerts = monitor::record_login(db, 0, email, ip, location, false);
            return crow::response(401, error_json(401, "invalid email or password"));
        }
        long long id = std::stoll(r.rows[0][0]);
        auto newAlerts = monitor::record_login(db, id, email, ip, location, true);
        for (const auto& a : newAlerts)
            monitor::create_alert(db, id, "suspicious_activity", "warning", a);

        crow::json::wvalue j;
        j["id"] = id;
        j["email"] = email;
        j["role"] = user_field(db, id, "role");
        j["token"] = auth::jwt_sign(std::to_string(id), get_secret());
        return crow::response{j};
    });

    // ---------- me ----------
    CROW_ROUTE(app, "/api/auth/me").methods("GET"_method)([db](const crow::request& req) {
        long long uid = auth_user(req, db);
        if (uid < 0) return crow::response(401, error_json(401, "unauthorized"));
        DbResult r = db_query(db,
            "SELECT id, email, full_name, role, created_at FROM users WHERE id = ?",
            {std::to_string(uid)});
        crow::json::wvalue j;
        j["id"] = std::stoll(r.rows[0][0]);
        j["email"] = r.rows[0][1];
        j["full_name"] = r.rows[0][2];
        j["role"] = r.rows[0][3];
        j["created_at"] = r.rows[0][4];
        return crow::response{j};
    });

    // ---------- monitor an email ----------
    CROW_ROUTE(app, "/api/monitor/emails").methods("POST"_method)([db](const crow::request& req) {
        long long uid = auth_user(req, db);
        if (uid < 0) return crow::response(401, error_json(401, "unauthorized"));
        auto body = crow::json::load(req.body);
        if (!body || !body.has("email"))
            return crow::response(400, error_json(400, "email is required"));
        std::string email = body["email"].s();
        {
            std::lock_guard<std::mutex> lock(DB_MUTEX);
            if (db_query(db, "SELECT id FROM monitored_emails WHERE user_id = ? AND email = ?",
                          {std::to_string(uid), email}).empty())
                db_exec(db, "INSERT INTO monitored_emails (user_id, email) VALUES (?,?)",
                        {std::to_string(uid), email});
        }
        crow::json::wvalue j;
        j["ok"] = true;
        j["email"] = email;
        return crow::response{201, j};
    });

    // ---------- breach check: email ----------
    CROW_ROUTE(app, "/api/breach/check/email").methods("GET"_method)([db](const crow::request& req) {
        long long uid = auth_user(req, db);
        if (uid < 0) return crow::response(401, error_json(401, "unauthorized"));
        std::string email = req.url_params.get("email") ? req.url_params.get("email") : "";
        if (email.empty())
            return crow::response(400, error_json(400, "query param 'email' is required"));

        bool local = false;
        std::string breaches = breach::check_email_breaches(db, email, local);

        crow::json::wvalue j;
        j["email"] = email;
        j["source"] = local ? "local_demo_data" : "haveibeenpwned";
        j["breaches"] = crow::json::load(breaches);
        if (local)
            j["breach_count"] = std::stoll(db_query(db,
                "SELECT COUNT(*) FROM demo_breaches WHERE email = ?", {email}).scalar("0"));
        return crow::response{j};
    });

    // ---------- breach check: password ----------
    CROW_ROUTE(app, "/api/breach/check/password").methods("POST"_method)([](const crow::request& req) {
        long long uid = -1;
        // optional auth: allow logged-in users, but the password itself is never stored
        (void)uid;
        auto body = crow::json::load(req.body);
        if (!body || !body.has("password"))
            return crow::response(400, error_json(400, "password is required"));
        std::string password = body["password"].s();

        // local strength heuristics
        int strength = 0;
        if (password.size() >= 8) strength++;
        if (password.size() >= 12) strength++;
        if (password.size() >= 16) strength++;
        bool hasUpper = false, hasLower = false, hasDigit = false, hasSpecial = false;
        for (char c : password) {
            if (std::isupper((unsigned char)c)) hasUpper = true;
            else if (std::islower((unsigned char)c)) hasLower = true;
            else if (std::isdigit((unsigned char)c)) hasDigit = true;
            else hasSpecial = true;
        }
        strength += (int)hasUpper + (int)hasLower + (int)hasDigit + (int)hasSpecial;

        int pwned = breach::check_password_pwned(password);

        crow::json::wvalue j;
        j["strength_score"] = strength;             // 0-7
        j["strength"] = strength <= 2 ? "weak" : strength <= 4 ? "fair" : strength <= 6 ? "strong" : "very strong";
        j["pwned_count"] = pwned;                   // -1 = API unavailable
        j["pwned"] = pwned > 0;
        if (pwned > 0)
            j["advice"] = "This password has appeared in " + std::to_string(pwned) +
                          " breaches. Never use it. Choose a long, unique passphrase.";
        else if (pwned == 0)
            j["advice"] = "Not found in known breach databases. Still use a unique, long password.";
        else
            j["advice"] = "Breach API unavailable, try again later.";
        return crow::response{j};
    });

    // ---------- login events ----------
    CROW_ROUTE(app, "/api/monitor/events").methods("GET"_method)([db](const crow::request& req) {
        long long uid = auth_user(req, db);
        if (uid < 0) return crow::response(401, error_json(401, "unauthorized"));
        DbResult r = db_query(db,
            "SELECT id, email, ip, location, success, created_at FROM login_events "
            "WHERE user_id = ? OR email = ? ORDER BY id DESC LIMIT 100",
            {std::to_string(uid), user_field(db, uid, "email")});
        crow::json::wvalue list = crow::json::wvalue::list();
        int i = 0;
        for (auto& row : r.rows) {
            crow::json::wvalue e;
            e["id"] = std::stoll(row[0]);
            e["email"] = row[1];
            e["ip"] = row[2];
            e["location"] = row[3];
            e["success"] = row[4] == "1";
            e["created_at"] = row[5];
            list[i++] = std::move(e);
        }
        return crow::response{std::move(list)};
    });

    // ---------- risk score ----------
    CROW_ROUTE(app, "/api/risk").methods("GET"_method)([db](const crow::request& req) {
        long long uid = auth_user(req, db);
        if (uid < 0) return crow::response(401, error_json(401, "unauthorized"));
        auto rep = monitor::compute_risk(db, user_field(db, uid, "email"));
        crow::json::wvalue j;
        j["risk_score"] = rep.score;
        j["breach_count"] = rep.breachCount;
        j["recent_failed_logins"] = rep.recentFailedLogins;
        j["recommendations"] = rep.recommendations;
        return crow::response{j};
    });

    // ---------- alerts ----------
    CROW_ROUTE(app, "/api/alerts").methods("GET"_method)([db](const crow::request& req) {
        long long uid = auth_user(req, db);
        if (uid < 0) return crow::response(401, error_json(401, "unauthorized"));
        DbResult r = db_query(db,
            "SELECT id, type, severity, message, is_read, created_at FROM alerts "
            "WHERE user_id = ? ORDER BY id DESC LIMIT 100", {std::to_string(uid)});
        crow::json::wvalue list = crow::json::wvalue::list();
        int i = 0;
        for (auto& row : r.rows) {
            crow::json::wvalue e;
            e["id"] = std::stoll(row[0]);
            e["type"] = row[1];
            e["severity"] = row[2];
            e["message"] = row[3];
            e["is_read"] = row[4] == "1";
            e["created_at"] = row[5];
            list[i++] = std::move(e);
        }
        return crow::response{std::move(list)};
    });

    CROW_ROUTE(app, "/api/alerts/<int>/read").methods("POST"_method)([db](const crow::request& req, int alertId) {
        long long uid = auth_user(req, db);
        if (uid < 0) return crow::response(401, error_json(401, "unauthorized"));
        std::lock_guard<std::mutex> lock(DB_MUTEX);
        db_exec(db, "UPDATE alerts SET is_read = 1 WHERE id = ? AND user_id = ?",
                {std::to_string(alertId), std::to_string(uid)});
        crow::json::wvalue j;
        j["ok"] = true;
        return crow::response{j};
    });

    // ---------- security tips ----------
    CROW_ROUTE(app, "/api/tips").methods("GET"_method)([] {
        crow::json::wvalue list = crow::json::wvalue::list();
        const char* tips[] = {
            "Use a unique, long passphrase for every account.",
            "Enable two-factor authentication wherever possible.",
            "Never reuse a password that appeared in a breach.",
            "Be suspicious of links in emails asking you to log in.",
            "Check haveibeenpwned.com regularly for your accounts.",
            "Update your software promptly to patch security holes."
        };
        for (int i = 0; i < 6; ++i) list[i] = tips[i];
        return crow::response{std::move(list)};
    });

    // ---------- admin ----------
    CROW_ROUTE(app, "/api/admin/users").methods("GET"_method)([db](const crow::request& req) {
        long long uid = auth_user(req, db);
        if (uid < 0) return crow::response(401, error_json(401, "unauthorized"));
        if (user_field(db, uid, "role") != "admin")
            return crow::response(403, error_json(403, "admin only"));
        DbResult r = db_query(db, "SELECT id, email, full_name, role, created_at FROM users");
        crow::json::wvalue list = crow::json::wvalue::list();
        int i = 0;
        for (auto& row : r.rows) {
            crow::json::wvalue e;
            e["id"] = std::stoll(row[0]);
            e["email"] = row[1];
            e["full_name"] = row[2];
            e["role"] = row[3];
            e["created_at"] = row[4];
            list[i++] = std::move(e);
        }
        return crow::response{std::move(list)};
    });

    CROW_ROUTE(app, "/api/admin/mock-breach").methods("POST"_method)([db](const crow::request& req) {
        long long uid = auth_user(req, db);
        if (uid < 0) return crow::response(401, error_json(401, "unauthorized"));
        if (user_field(db, uid, "role") != "admin")
            return crow::response(403, error_json(403, "admin only"));
        auto body = crow::json::load(req.body);
        if (!body || !body.has("email") || !body.has("breach_name"))
            return crow::response(400, error_json(400, "email and breach_name are required"));
        std::string date = body.has("breach_date") ? std::string(body["breach_date"].s()) : "2024-01-01";
        std::string data = body.has("data_leaked") ? std::string(body["data_leaked"].s()) : "emails, passwords";
        {
            std::lock_guard<std::mutex> lock(DB_MUTEX);
            db_exec(db, "INSERT INTO demo_breaches (email, breach_name, breach_date, data_leaked) VALUES (?,?,?,?)",
                    {body["email"].s(), body["breach_name"].s(), date, data});
        }
        // notify anyone monitoring that email
        DbResult watchers = db_query(db, "SELECT user_id FROM monitored_emails WHERE email = ?",
                                     {body["email"].s()});
        for (auto& w : watchers.rows) {
            long long id = monitor::create_alert(db, std::stoll(w[0]), "breach_found", "critical",
                "New breach detected for " + std::string(body["email"].s()) + ": " + body["breach_name"].s());
            (void)id;
            alerts::send_email("user@example.com", "Breach Guard Pro: breach detected",
                               "A new breach was found for " + std::string(body["email"].s()));
        }
        crow::json::wvalue j;
        j["ok"] = true;
        return crow::response{201, j};
    });

    std::cout << "Breach Guard Pro API running on http://0.0.0.0:18080" << std::endl;
    app.port(18080).multithreaded().run();
    sqlite3_close(db);
    return 0;
}
