import json
import sqlite3
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse


ROOT = Path(__file__).resolve().parent
DATABASE_PATH = ROOT / "digital_forensics.db"
HOST = "127.0.0.1"
PORT = 8000
ALLOWED_TABLES = {"cases", "evidence", "investigators", "users"}
ALLOWED_ORIGINS = {"null", f"http://{HOST}:{PORT}", f"http://localhost:{PORT}"}


def connect_database():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    with connect_database() as connection:
        connection.executescript(
            """
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS cases (
                case_id TEXT PRIMARY KEY,
                crime_type TEXT NOT NULL,
                device TEXT NOT NULL DEFAULT '',
                priority TEXT NOT NULL DEFAULT 'Medium',
                status TEXT NOT NULL DEFAULT 'Open',
                incident_date TEXT NOT NULL DEFAULT '',
                police_station TEXT NOT NULL DEFAULT '',
                station_officer TEXT NOT NULL DEFAULT '',
                complainant TEXT NOT NULL DEFAULT '',
                phone TEXT NOT NULL DEFAULT '',
                incident_time TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL DEFAULT '',
                assigned_at TEXT NOT NULL DEFAULT '',
                closed_at TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS evidence (
                evidence_id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                file_name TEXT NOT NULL,
                file_type TEXT NOT NULL DEFAULT '',
                date_collected TEXT NOT NULL DEFAULT '',
                file_size_bytes INTEGER,
                investigator TEXT NOT NULL DEFAULT '',
                priority TEXT NOT NULL DEFAULT 'Medium',
                status TEXT NOT NULL DEFAULT 'Awaiting analysis',
                storage TEXT NOT NULL DEFAULT '',
                record_json TEXT NOT NULL DEFAULT '{}'
            );
            CREATE TABLE IF NOT EXISTS investigators (
                investigator_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                skills TEXT NOT NULL,
                is_available INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                full_name TEXT NOT NULL,
                role TEXT NOT NULL,
                email TEXT NOT NULL DEFAULT '',
                phone TEXT NOT NULL DEFAULT '',
                police_station TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            """
        )

        case_count = connection.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
        if case_count == 0:
            connection.executemany(
                """INSERT INTO cases
                (case_id, crime_type, device, priority, status, incident_date, police_station, station_officer)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                [
                    ("DF-0012", "Cyber Fraud", "Mobile", "High", "Open", "2026-10-06", "Cyber Crime Police Station", "Officer A"),
                    ("DF-0011", "Cyber Bullying", "Laptop", "Medium", "Analysis", "2026-10-05", "Central Police Station", "Officer B"),
                    ("DF-0010", "Data Theft", "Desktop", "Medium", "Open", "2026-10-03", "District Cyber Crime Cell", "Officer C"),
                    ("DF-0009", "Identity Theft", "Mobile", "Low", "Closed", "2026-09-30", "Cyber Crime Police Station", "Officer D"),
                    ("DF-0008", "Malware", "Laptop", "High", "Analysis", "2026-09-28", "Central Police Station", "Officer E"),
                ],
            )

        evidence_count = connection.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
        if evidence_count == 0:
            sample_evidence = [
                {"id": "EV-1042", "caseId": "DF-0012", "name": "encrypted_chat_export.zip", "fileType": "ZIP archive", "dateCollected": "2026-10-06", "fileSizeBytes": 2516582, "investigator": "Riya Shah", "priority": "High", "status": "Awaiting analysis", "storage": "Mobile handset"},
                {"id": "EV-1018", "caseId": "DF-0012", "name": "bank_transfer_screenshots.pdf", "fileType": "PDF document", "dateCollected": "2026-10-07", "fileSizeBytes": 1258291, "investigator": "Riya Shah", "priority": "Critical", "status": "Hash verified", "storage": "Evidence drive A"},
                {"id": "EV-1086", "caseId": "DF-0011", "name": "browser_history_image.E01", "fileType": "Forensic image", "dateCollected": "2026-10-05", "fileSizeBytes": 536870912, "investigator": "Daniel Cho", "priority": "Medium", "status": "Under analysis", "storage": "Laptop image"},
                {"id": "EV-1031", "caseId": "DF-0010", "name": "server_access_log.csv", "fileType": "CSV log", "dateCollected": "2026-10-03", "fileSizeBytes": 786432, "investigator": "Amara Okafor", "priority": "High", "status": "Hash verified", "storage": "Secure server volume"},
            ]
            connection.executemany(
                """INSERT INTO evidence
                (evidence_id, case_id, file_name, file_type, date_collected, file_size_bytes,
                 investigator, priority, status, storage, record_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                [
                    (
                        item["id"], item["caseId"], item["name"], item["fileType"],
                        item["dateCollected"], item["fileSizeBytes"], item["investigator"],
                        item["priority"], item["status"], item["storage"], json.dumps(item),
                    )
                    for item in sample_evidence
                ],
            )

        investigator_count = connection.execute("SELECT COUNT(*) FROM investigators").fetchone()[0]
        if investigator_count == 0:
            connection.executemany(
                "INSERT INTO investigators (investigator_id, name, skills, is_available) VALUES (?, ?, ?, ?)",
                [
                    ("INV-RS", "Riya Shah", "Mobile Forensics, Fraud Analysis, Financial Analysis, Digital Evidence", 1),
                    ("INV-DC", "Daniel Cho", "Disk Imaging, Browser Forensics, Digital Evidence", 1),
                    ("INV-AO", "Amara Okafor", "Network Forensics, Log Analysis, Digital Evidence", 1),
                ],
            )

        user_count = connection.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if user_count == 0:
            connection.execute(
                "INSERT INTO users (user_id, full_name, role) VALUES (?, ?, ?)",
                ("USER-001", "JOSHLIN", "Forensic Investigator"),
            )


def text_value(value, default=""):
    if value is None:
        return default
    return str(value).strip()[:4000]


def upsert_records(connection, cases, evidence):
    for case in cases:
        if not isinstance(case, dict):
            continue
        case_id = text_value(case.get("id"))
        crime_type = text_value(case.get("type"))
        if not case_id or not crime_type:
            continue
        connection.execute(
            """INSERT INTO cases
            (case_id, crime_type, device, priority, status, incident_date, police_station,
             station_officer, complainant, phone, incident_time, description, assigned_at, closed_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(case_id) DO UPDATE SET
                crime_type=excluded.crime_type, device=excluded.device, priority=excluded.priority,
                status=excluded.status, incident_date=excluded.incident_date,
                police_station=excluded.police_station, station_officer=excluded.station_officer,
                complainant=excluded.complainant, phone=excluded.phone, incident_time=excluded.incident_time,
                description=excluded.description, assigned_at=excluded.assigned_at, closed_at=excluded.closed_at""",
            (
                case_id, crime_type, text_value(case.get("device")), text_value(case.get("priority"), "Medium"),
                text_value(case.get("status"), "Open"), text_value(case.get("date")),
                text_value(case.get("policeStation")), text_value(case.get("stationOfficer")),
                text_value(case.get("complainant")), text_value(case.get("phone")),
                text_value(case.get("incidentTime")), text_value(case.get("description")),
                text_value(case.get("assignedAt")), text_value(case.get("closedAt")),
            ),
        )

    for item in evidence:
        if not isinstance(item, dict):
            continue
        evidence_id = text_value(item.get("id")).upper()
        case_id = text_value(item.get("caseId")).upper()
        file_name = text_value(item.get("fileName") or item.get("name"))
        if not evidence_id or not case_id or not file_name:
            continue
        size = item.get("fileSizeBytes")
        try:
            size = max(0, int(size)) if size is not None else None
        except (TypeError, ValueError):
            size = None
        record_json = json.dumps(item, ensure_ascii=False)
        connection.execute(
            """INSERT INTO evidence
            (evidence_id, case_id, file_name, file_type, date_collected, file_size_bytes,
             investigator, priority, status, storage, record_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(evidence_id) DO UPDATE SET
                case_id=excluded.case_id, file_name=excluded.file_name, file_type=excluded.file_type,
                date_collected=excluded.date_collected, file_size_bytes=excluded.file_size_bytes,
                investigator=excluded.investigator, priority=excluded.priority,
                status=excluded.status, storage=excluded.storage, record_json=excluded.record_json""",
            (
                evidence_id, case_id, file_name, text_value(item.get("fileType")),
                text_value(item.get("dateCollected")), size, text_value(item.get("investigator")),
                text_value(item.get("priority"), "Medium"), text_value(item.get("status"), "Awaiting analysis"),
                text_value(item.get("storage")), record_json,
            ),
        )


def upsert_user(connection, profile):
    if not isinstance(profile, dict):
        return
    full_name = text_value(profile.get("name"), "JOSHLIN")
    role = text_value(profile.get("role"), "Forensic Investigator")
    if not full_name or not role:
        return
    connection.execute(
        """INSERT INTO users (user_id, full_name, role, email, phone, police_station, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(user_id) DO UPDATE SET full_name=excluded.full_name, role=excluded.role,
            email=excluded.email, phone=excluded.phone, police_station=excluded.police_station,
            updated_at=CURRENT_TIMESTAMP""",
        (
            text_value(profile.get("userId"), "USER-001"),
            full_name,
            role,
            text_value(profile.get("email")),
            text_value(profile.get("phone")),
            text_value(profile.get("policeStation")),
        ),
    )


def table_metadata(connection):
    names = [
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        )
        if row[0] in ALLOWED_TABLES
    ]
    result = []
    for name in names:
        columns = [row[1] for row in connection.execute(f"PRAGMA table_info({name})")]
        count = connection.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0]
        result.append({"name": name, "columns": columns, "rowCount": count})
    return result


class ForensicsHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def end_headers(self):
        origin = self.headers.get("Origin")
        if origin in ALLOWED_ORIGINS:
            self.send_header("Access-Control-Allow-Origin", origin)
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        super().end_headers()

    def send_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/health":
            self.send_json(200, {"status": "connected", "database": DATABASE_PATH.name})
            return
        if parsed.path == "/api/tables":
            with connect_database() as connection:
                self.send_json(200, {"tables": table_metadata(connection)})
            return
        if parsed.path == "/api/data":
            with connect_database() as connection:
                cases = [dict(row) for row in connection.execute("SELECT * FROM cases ORDER BY case_id")]
                evidence_rows = [dict(row) for row in connection.execute("SELECT * FROM evidence ORDER BY evidence_id")]
                profile_row = connection.execute("SELECT * FROM users ORDER BY user_id LIMIT 1").fetchone()
            evidence = []
            for row in evidence_rows:
                try:
                    item = json.loads(row.get("record_json") or "{}")
                except json.JSONDecodeError:
                    item = {}
                item.setdefault("id", row["evidence_id"])
                item.setdefault("caseId", row["case_id"])
                item.setdefault("name", row["file_name"])
                item.setdefault("fileName", row["file_name"])
                item.setdefault("fileType", row["file_type"])
                item.setdefault("dateCollected", row["date_collected"])
                item.setdefault("fileSizeBytes", row["file_size_bytes"])
                item.setdefault("investigator", row["investigator"])
                item.setdefault("priority", row["priority"])
                item.setdefault("status", row["status"])
                item.setdefault("storage", row["storage"])
                evidence.append(item)
            profile = None
            if profile_row:
                profile = {
                    "userId": profile_row["user_id"],
                    "name": profile_row["full_name"],
                    "role": profile_row["role"],
                    "email": profile_row["email"],
                    "phone": profile_row["phone"],
                    "policeStation": profile_row["police_station"],
                }
            self.send_json(200, {"cases": cases, "evidence": evidence, "profile": profile})
            return
        if parsed.path == "/api/table":
            table = parse_qs(parsed.query).get("name", [""])[0]
            if table not in ALLOWED_TABLES:
                self.send_json(400, {"error": "Unknown table name."})
                return
            with connect_database() as connection:
                columns = [row[1] for row in connection.execute(f"PRAGMA table_info({table})")]
                rows = [dict(row) for row in connection.execute(f"SELECT * FROM {table} ORDER BY 1 LIMIT 500")]
            self.send_json(200, {"name": table, "columns": columns, "rows": rows, "truncated": len(rows) == 500})
            return
        if parsed.path.startswith("/api/"):
            self.send_json(404, {"error": "API route not found."})
            return
        if parsed.path == "/":
            self.path = "/index.html"
        super().do_GET()

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path != "/api/sync":
            self.send_json(404, {"error": "API route not found."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 4_000_000:
                self.send_json(400, {"error": "Request body must be between 1 byte and 4 MB."})
                return
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            cases = payload.get("cases", [])
            evidence = payload.get("evidence", [])
            profile = payload.get("profile", {})
            if not isinstance(cases, list) or not isinstance(evidence, list) or not isinstance(profile, dict):
                self.send_json(400, {"error": "cases and evidence must be arrays and profile must be an object."})
                return
            with connect_database() as connection:
                upsert_records(connection, cases, evidence)
                upsert_user(connection, profile)
                metadata = table_metadata(connection)
            self.send_json(200, {"status": "synced", "tables": metadata})
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.send_json(400, {"error": "Request body must be valid JSON."})
        except Exception as error:
            self.send_json(500, {"error": "Database synchronization failed.", "detail": str(error)})


def main():
    initialize_database()
    server = ThreadingHTTPServer((HOST, PORT), ForensicsHandler)
    print(f"Digital Forensics backend ready at http://{HOST}:{PORT}")
    print(f"SQLite database: {DATABASE_PATH}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nBackend stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
