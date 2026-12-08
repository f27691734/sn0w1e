import os
from pathlib import Path
import sqlite3
import subprocess
import sys

BACKEND = Path(__file__).resolve().parents[1]


def test_phase1_history_survives_upgrade_and_downgrade(tmp_path):
    database = tmp_path / "legacy.db"
    environment = {**os.environ, "AUDIT_DATABASE_URL": f"sqlite:///{database}"}

    def migrate(target):
        subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", target],
            cwd=BACKEND, env=environment, check=True, timeout=30, capture_output=True,
        )

    migrate("0001")
    with sqlite3.connect(database) as connection:
        connection.execute("INSERT INTO projects VALUES ('project','Legacy project','2026-12-01')")
        connection.execute("INSERT INTO repository_snapshots VALUES ('snapshot','project','legacy.zip',?,1,'2026-12-01')", ("0" * 64,))
        connection.execute(
            "INSERT INTO scan_jobs VALUES ('job','snapshot','completed',100,1,1,?,NULL,'2026-12-01','2026-12-01')",
            ('["Python"]',),
        )
        connection.execute(
            "INSERT INTO findings VALUES ('finding','job','mock_standard','low',1,'confirmed','Legacy finding','Description','Advice','main.py',3,'2026-12-01')",
        )
        connection.execute("INSERT INTO finding_evidence VALUES ('evidence','finding','main.py',3,'original snippet')")
        connection.execute("INSERT INTO finding_reviews VALUES ('review','finding','confirmed','kept review','2026-12-01')")
    migrate("head")
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT scanner,technologies,warnings FROM scan_jobs").fetchone() == ("mock", "[]", "[]")
        assert connection.execute("SELECT engine,analysis_kind,end_line FROM findings").fetchone() == ("mock", "standards", 3)
        assert connection.execute("SELECT note FROM finding_reviews").fetchone() == ("kept review",)
        assert connection.execute("SELECT count(*) FROM security_rules").fetchone()[0] == 12
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    subprocess.run(
        [sys.executable, "-m", "alembic", "downgrade", "0001"],
        cwd=BACKEND, env=environment, check=True, timeout=30, capture_output=True,
    )
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT status FROM findings").fetchone() == ("confirmed",)
        assert connection.execute("SELECT snippet FROM finding_evidence").fetchone() == ("original snippet",)
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
