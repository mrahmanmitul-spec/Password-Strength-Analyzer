"""Flask web application for the Cyber Security Password Strength Analyzer."""

from __future__ import annotations

import csv
import io
from pathlib import Path

from flask import Flask, Response, render_template, request

from analyzer.engine import (
    DEFAULT_COMMON_PASSWORDS_PATH,
    analyze_batch,
    analyze_password,
)
from analyzer.generator import generate_passphrase, generate_password
from analyzer.patterns import load_common_passwords

BASE_DIR = Path(__file__).resolve().parent
SAMPLE_PASSWORDS_PATH = BASE_DIR / "data" / "sample_passwords.txt"
MAX_PASSWORD_LENGTH = 256
MAX_BATCH_ENTRIES = 200

DEMO_PRESETS = {
    "breached": ("123456", "Breached Numeric"),
    "leet": ("P@ssw0rd2025!", "Leetspeak + Year"),
    "keyboard": ("qwerty12345", "Keyboard Walk"),
    "passphrase": ("amber-glacier-lantern-quartz-42", "5-Word Passphrase"),
    "random": ("K9!mP2$vL8@xQ4#z", "High-Entropy Random"),
}


def _safe_int(value: str | None, default: int) -> int:
    """Parse an integer form field safely, falling back to default on invalid input."""
    try:
        return int(value) if value is not None else default
    except ValueError:
        return default


def _extract_passwords_from_csv(raw_text: str) -> list[str]:
    """Extract passwords from a CSV file using a 'password' column if present."""
    reader = csv.reader(io.StringIO(raw_text))
    rows = [row for row in reader if any(cell.strip() for cell in row)]
    if not rows:
        return []

    header = [cell.strip().lower() for cell in rows[0]]
    if "password" in header:
        pw_idx = header.index("password")
        data_rows = rows[1:]
    else:
        pw_idx = 0
        data_rows = rows

    extracted: list[str] = []
    for row in data_rows:
        if pw_idx < len(row):
            candidate = row[pw_idx].strip()
            if candidate:
                extracted.append(candidate[:MAX_PASSWORD_LENGTH])
    return extracted


def _extract_passwords_from_text(raw_text: str) -> list[str]:
    """Extract non-empty, non-comment passwords from newline-separated text."""
    items: list[str] = []
    for line in raw_text.splitlines():
        candidate = line.strip()
        if candidate and not candidate.startswith("#"):
            items.append(candidate[:MAX_PASSWORD_LENGTH])
    return items


def create_app() -> Flask:
    """Application factory for creating and configuring the Flask app."""
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 512 * 1024  # 512 KB max upload

    # Load the breach/common password corpus once in memory at startup
    common_passwords = load_common_passwords(DEFAULT_COMMON_PASSWORDS_PATH)

    @app.after_request
    def add_security_headers(response: Response) -> Response:
        """Apply strict security and no-store cache headers to every response."""
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; form-action 'self'; base-uri 'self'"
        )
        return response

    @app.route("/", methods=["GET", "POST"])
    def index() -> str:
        """Render and handle the Single Password Strength Analyzer."""
        analysis = None
        reveal_input = False
        analyzed_value = ""
        error_msg = ""

        if request.method == "POST":
            preset_key = request.form.get("preset", "").strip()
            reveal_input = request.form.get("reveal") == "on"

            if preset_key and preset_key in DEMO_PRESETS:
                password = DEMO_PRESETS[preset_key][0]
                reveal_input = True
            else:
                password = request.form.get("password", "")

            if not password:
                error_msg = "Please enter a password or select a demo preset to analyze."
            elif len(password) > MAX_PASSWORD_LENGTH:
                error_msg = f"Password exceeds maximum supported length ({MAX_PASSWORD_LENGTH} characters)."
            else:
                analysis = analyze_password(password, common_passwords=common_passwords)
                analyzed_value = password if reveal_input else ""

        return render_template(
            "index.html",
            active_tab="analyzer",
            analysis=analysis,
            reveal_input=reveal_input,
            analyzed_value=analyzed_value,
            error_msg=error_msg,
            presets=DEMO_PRESETS,
            corpus_size=len(common_passwords),
        )

    @app.route("/batch", methods=["GET", "POST"])
    def batch() -> str | Response:
        """Render and handle Batch Password Policy Audits and CSV export."""
        audit = None
        raw_input = ""
        reveal_passwords = False
        error_msg = ""

        if request.method == "POST":
            action = request.form.get("action", "analyze")
            reveal_passwords = request.form.get("reveal") == "on"

            if action == "load_sample":
                if SAMPLE_PASSWORDS_PATH.exists():
                    raw_input = SAMPLE_PASSWORDS_PATH.read_text(encoding="utf-8")
                passwords = _extract_passwords_from_text(raw_input)
            else:
                uploaded = request.files.get("batch_file")
                if uploaded and uploaded.filename:
                    raw_bytes = uploaded.read(256 * 1024)
                    decoded = raw_bytes.decode("utf-8", errors="ignore")
                    if uploaded.filename.lower().endswith(".csv"):
                        passwords = _extract_passwords_from_csv(decoded)
                        raw_input = "\n".join(passwords)
                    else:
                        raw_input = decoded
                        passwords = _extract_passwords_from_text(decoded)
                else:
                    raw_input = request.form.get("batch_text", "")
                    passwords = _extract_passwords_from_text(raw_input)

            if not passwords:
                error_msg = "Provide at least one password (one per line) or upload a .txt / .csv file."
            else:
                if len(passwords) > MAX_BATCH_ENTRIES:
                    passwords = passwords[:MAX_BATCH_ENTRIES]
                    error_msg = f"Input truncated to the first {MAX_BATCH_ENTRIES} entries for safe browser display."

                audit = analyze_batch(passwords, common_passwords=common_passwords)

                if action == "export_csv":
                    output = io.StringIO()
                    writer = csv.writer(output)
                    writer.writerow([
                        "Index",
                        "Masked_Password",
                        "Length",
                        "Effective_Entropy_Bits",
                        "Score_100",
                        "Rating",
                        "NIST_800_63B_Compliant",
                        "Breach_Match",
                        "Offline_GPU_Crack_Time",
                        "Primary_Finding",
                    ])
                    for row in audit["results"]:
                        writer.writerow([
                            row["index"],
                            row["masked"],
                            row["length"],
                            row["effective_entropy"],
                            row["score"],
                            row["rating"]["label"],
                            "PASS" if row["nist_compliant"] else "FAIL",
                            "YES" if row["breached"] else "NO",
                            row["offline_gpu_time"],
                            row["top_issue"],
                        ])
                    return Response(
                        output.getvalue(),
                        mimetype="text/csv",
                        headers={
                            "Content-Disposition": "attachment; filename=password_audit_report.csv"
                        },
                    )

        return render_template(
            "batch.html",
            active_tab="batch",
            audit=audit,
            raw_input=raw_input,
            reveal_passwords=reveal_passwords,
            error_msg=error_msg,
        )

    @app.route("/generator", methods=["GET", "POST"])
    def generator() -> str:
        """Render and handle CSPRNG Password & Diceware Passphrase Generation."""
        generated = ""
        mode = "password"
        length = 16
        include_symbols = True
        word_count = 5
        separator = "-"
        capitalize = False
        append_number = True
        analysis = None

        if request.method == "POST":
            mode = request.form.get("mode", "password")
            if mode == "passphrase":
                word_count = _safe_int(request.form.get("word_count"), 5)
                separator = request.form.get("separator", "-")
                if separator not in ("-", "_", ".", " "):
                    separator = "-"
                capitalize = request.form.get("capitalize") == "on"
                append_number = request.form.get("append_number") == "on"
                generated = generate_passphrase(
                    word_count=word_count,
                    separator=separator,
                    capitalize=capitalize,
                    append_number=append_number,
                )
            else:
                mode = "password"
                length = _safe_int(request.form.get("length"), 16)
                include_symbols = request.form.get("include_symbols") == "on"
                generated = generate_password(length=length, include_symbols=include_symbols)
        else:
            # Generate an initial example on first visit
            generated = generate_password(length=length, include_symbols=include_symbols)

        if generated:
            analysis = analyze_password(generated, common_passwords=common_passwords)

        return render_template(
            "generator.html",
            active_tab="generator",
            mode=mode,
            generated=generated,
            length=length,
            include_symbols=include_symbols,
            word_count=word_count,
            separator=separator,
            capitalize=capitalize,
            append_number=append_number,
            analysis=analysis,
        )

    @app.route("/methodology", methods=["GET"])
    def methodology() -> str:
        """Render the Cyber Security methodology, entropy formulas, and NIST reference."""
        return render_template(
            "methodology.html",
            active_tab="methodology",
            corpus_size=len(common_passwords),
        )

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
