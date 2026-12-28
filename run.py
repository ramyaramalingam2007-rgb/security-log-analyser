"""Entry point and Flask CLI commands for SentinelAI SOC."""

from __future__ import annotations

import getpass
import json
import os
import sys

import click

from app import create_app
from app.auth import hash_password
from app.services.repository import upsert_user
from ml.synthetic_data import write_sample_files

app = create_app()


@app.cli.command("create-admin")
@click.option("--username", default=None, help="Admin username (or set DEFAULT_ADMIN_USERNAME).")
@click.option("--email", default=None, help="Admin email (or set DEFAULT_ADMIN_EMAIL).")
@click.option("--password", default=None, help="Admin password (or set DEFAULT_ADMIN_PASSWORD).")
@click.option("--role", type=click.Choice(["admin", "analyst"]), default="admin", help="Account role.")
def create_admin(username: str | None, email: str | None, password: str | None, role: str) -> None:
    """Create or update an admin/analyst user safely with scrypt hashing."""
    username = (username or os.getenv("DEFAULT_ADMIN_USERNAME") or "admin").strip()
    email = (email or os.getenv("DEFAULT_ADMIN_EMAIL") or f"{username}@example.local").strip()
    password = password or os.getenv("DEFAULT_ADMIN_PASSWORD") or ""

    if not password:
        password = getpass.getpass(f"Enter password for '{username}' (min 8 chars): ")
    if len(password) < 8:
        click.echo("Error: Password must be at least 8 characters long.", err=True)
        sys.exit(1)

    user_id = upsert_user(username, email, hash_password(password), role=role)
    click.echo(f"User '{username}' ({role}) ready with id={user_id}.")


@app.cli.command("generate-samples")
@click.option("--out", default="data", help="Output folder for sample log files.")
def generate_samples(out: str) -> None:
    """Generate sample_logs.json, sample_logs.csv, and sample_syslog.log."""
    paths = write_sample_files(out)
    click.echo(json.dumps(paths, indent=2))


if __name__ == "__main__":
    app.run(
        host=os.getenv("HOST", "127.0.0.1"),
        port=int(os.getenv("PORT", "5000")),
        debug=app.config["DEBUG"],
    )
