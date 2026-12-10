# Breach Guard Pro - Backend

A C++17 REST API for the Breach Guard Pro data-breach detection system, built with the Crow web framework, SQLite, and the Have I Been Pwned API.

## Features
- User registration/login with PBKDF2-hashed passwords and JWT tokens
- Breach check for emails (real HIBP API, or local demo data without an API key)
- Password safety check (pwned-password check via HIBP k-anonymity, free, no key needed; the real password is never stored)
- Login monitoring with rule-based suspicious-activity detection (brute force, new location)
- Risk score (0-100) with recommendations
- Alerts history with email notification (optional SMTP)
- Admin panel endpoints (user list, mock-breach injection)
- Security tips endpoint
- Unit tests

## API summary

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | /health | no | health check |
| POST | /api/auth/register | no | create account (first user becomes admin) |
| POST | /api/auth/login | no | login, records login event |
| GET | /api/auth/me | JWT | current user info |
| POST | /api/monitor/emails | JWT | add an email to monitor |
| GET | /api/breach/check/email?email= | JWT | check email against breaches |
| POST | /api/breach/check/password | no | password strength + pwned check |
| GET | /api/monitor/events | JWT | login event history |
| GET | /api/risk | JWT | risk score + recommendations |
| GET | /api/alerts | JWT | alert history |
| POST | /api/alerts/{id}/read | JWT | mark alert as read |
| GET | /api/tips | no | security tips |
| GET | /api/admin/users | admin | list all users |
| POST | /api/admin/mock-breach | admin | inject demo breach for testing |

## Build (Linux / WSL / macOS)

```bash
# Ubuntu dependencies
sudo apt update
sudo apt install -y build-essential cmake git libcurl4-openssl-dev libssl-dev libsqlite3-dev

# macOS: brew install cmake curl openssl sqlite3

mkdir build && cd build
cmake ..
make -j$(nproc)