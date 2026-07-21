"""
CLI smoke tests using Typer's test runner.

These tests invoke the CLI commands in-process via ``typer.testing.CliRunner``
and verify exit codes, output messages, and side effects.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from broadencrypt import __version__
from broadencrypt.cli.main import app

runner = CliRunner()


# ---------------------------------------------------------------------------
# --version
# ---------------------------------------------------------------------------


class TestVersion:
    def test_version_flag(self):
        result = runner.invoke(app, ["--version"])
        assert result.exit_code == 0
        assert __version__ in result.output


# ---------------------------------------------------------------------------
# genkey
# ---------------------------------------------------------------------------


class TestGenkey:
    def test_creates_key_files(self, tmp_path: Path):
        result = runner.invoke(
            app,
            ["genkey", "--output-dir", str(tmp_path), "--name", "test"],
        )
        assert result.exit_code == 0, result.output
        assert (tmp_path / "test_public.key").exists()
        assert (tmp_path / "test_private.key").exists()

    def test_success_message(self, tmp_path: Path):
        result = runner.invoke(app, ["genkey", "--output-dir", str(tmp_path)])
        assert "✓" in result.output or "Public key" in result.output

    def test_default_name(self, tmp_path: Path):
        runner.invoke(app, ["genkey", "--output-dir", str(tmp_path)])
        assert (tmp_path / "key_public.key").exists()


# ---------------------------------------------------------------------------
# encrypt
# ---------------------------------------------------------------------------


class TestEncrypt:
    @pytest.fixture()
    def keys_and_input(self, tmp_path: Path):
        """Return (pub_path, priv_path, input_path) for a fresh keypair."""
        from broadencrypt import Client

        client = Client()
        pub, priv = client.generate_keys(tmp_path / "keys", name="cli_test")
        inp = tmp_path / "input.txt"
        inp.write_bytes(b"CLI encryption test payload!")
        return pub, priv, inp

    def test_creates_pqc_file(self, tmp_path: Path, keys_and_input):
        pub, _, inp = keys_and_input
        out = tmp_path / "out.pqc"
        result = runner.invoke(app, ["encrypt", str(inp), str(out), str(pub)])
        assert result.exit_code == 0, result.output
        assert out.exists()

    def test_pqc_magic(self, tmp_path: Path, keys_and_input):
        pub, _, inp = keys_and_input
        out = tmp_path / "out.pqc"
        runner.invoke(app, ["encrypt", str(inp), str(out), str(pub)])
        assert out.read_bytes()[:4] == b"PQC\x01"

    def test_missing_input_nonzero_exit(self, tmp_path: Path, keys_and_input):
        pub, _, _ = keys_and_input
        result = runner.invoke(
            app,
            ["encrypt", str(tmp_path / "ghost.txt"), str(tmp_path / "out.pqc"), str(pub)],
        )
        assert result.exit_code != 0


# ---------------------------------------------------------------------------
# decrypt
# ---------------------------------------------------------------------------


class TestDecrypt:
    @pytest.fixture()
    def encrypted_setup(self, tmp_path: Path):
        """Return (priv_path, encrypted_path, original_bytes)."""
        from broadencrypt import Client

        client = Client()
        pub, priv = client.generate_keys(tmp_path / "keys", name="cli_test")
        inp = tmp_path / "input.txt"
        inp.write_bytes(b"Hello from CLI decrypt test!")
        enc = tmp_path / "out.pqc"
        client.encrypt_file(inp, enc, pub)
        return priv, enc, inp.read_bytes()

    def test_round_trip(self, tmp_path: Path, encrypted_setup):
        priv, enc, original = encrypted_setup
        out = tmp_path / "recovered.txt"
        result = runner.invoke(app, ["decrypt", str(enc), str(out), str(priv)])
        assert result.exit_code == 0, result.output
        assert out.read_bytes() == original

    def test_success_message(self, tmp_path: Path, encrypted_setup):
        priv, enc, _ = encrypted_setup
        out = tmp_path / "recovered.txt"
        result = runner.invoke(app, ["decrypt", str(enc), str(out), str(priv)])
        assert "✓" in result.output or "Decrypted" in result.output

    def test_missing_encrypted_file_nonzero_exit(self, tmp_path: Path, encrypted_setup):
        priv, _, _ = encrypted_setup
        result = runner.invoke(
            app,
            ["decrypt", str(tmp_path / "ghost.pqc"), str(tmp_path / "out.txt"), str(priv)],
        )
        assert result.exit_code != 0
