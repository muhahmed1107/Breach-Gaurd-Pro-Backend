#pragma once
// SQLite helpers + schema for Breach Guard Pro
#include <sqlite3.h>
#include <string>
#include <stdexcept>
#include <vector>
#include <mutex>

inline std::recursive_mutex DB_MUTEX;

inline sqlite3* db_open(const std::string& path) {
    sqlite3* db = nullptr;
    if (sqlite3_open(path.c_str(), &db) != SQLITE_OK)
        throw std::runtime_error("Cannot open database: " + path);
    sqlite3_exec(db, "PRAGMA foreign_keys=ON;", nullptr, nullptr, nullptr);
    return db;
}

struct DbResult {
    std::vector<std::vector<std::string>> rows;
    bool empty() const { return rows.empty(); }
    // first column of first row
    std::string scalar(const std::string& fallback = "") const {
        return (!rows.empty() && !rows[0].empty()) ? rows[0][0] : fallback;
    }
};

inline DbResult db_query(sqlite3* db, const std::string& sql,
                         const std::vector<std::string>& params = {}) {
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK)
        throw std::runtime_error(std::string("SQL prepare error: ") + sqlite3_errmsg(db));
    for (size_t i = 0; i < params.size(); ++i)
        sqlite3_bind_text(stmt, (int)i + 1, params[i].c_str(), -1, SQLITE_TRANSIENT);
    DbResult res;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        std::vector<std::string> row;
        for (int c = 0; c < sqlite3_column_count(stmt); ++c) {
            const unsigned char* txt = sqlite3_column_text(stmt, c);
            row.push_back(txt ? reinterpret_cast<const char*>(txt) : "");
        }
        res.rows.push_back(row);
    }
    sqlite3_finalize(stmt);
    return res;
}

inline void db_exec(sqlite3* db, const std::string& sql,
                    const std::vector<std::string>& params = {}) {
    db_query(db, sql, params);
}

inline long long db_last_insert_id(sqlite3* db) {
    return sqlite3_last_insert_rowid(db);
}

inline void db_migrate(sqlite3* db) {
    db_exec(db, R"(
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL DEFAULT '',
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS monitored_emails (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            email TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS breach_cache (
            email TEXT PRIMARY KEY,
            data_json TEXT NOT NULL,
            checked_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS demo_breaches (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            breach_name TEXT NOT NULL,
            breach_date TEXT NOT NULL,
            data_leaked TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS login_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            email TEXT NOT NULL,
            ip TEXT NOT NULL DEFAULT '',
            location TEXT NOT NULL DEFAULT '',
            success INTEGER NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            type TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'info',
            message TEXT NOT NULL,
            is_read INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
    )");
    // Seed a few demo breach records so testing works without the paid HIBP key
    db_exec(db, "INSERT OR IGNORE INTO demo_breaches (email, breach_name, breach_date, data_leaked) VALUES"
                " ('ahmad@demo.com','DemoLeak2024','2024-06-01','emails, passwords'),"
                " ('ahmad@demo.com','OldForumBreach','2021-03-15','emails, usernames'),"
                " ('student@demo.com','CampusPortalLeak','2023-11-20','emails, phone numbers');");
}
