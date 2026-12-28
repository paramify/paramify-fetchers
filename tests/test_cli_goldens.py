"""tools/cli_goldens.py: normalise() swaps a root path only where it stands as a path; the code stamp's note is left out."""

from __future__ import annotations

import subprocess


def test_a_root_inside_a_url_or_a_longer_name_is_left_alone(cli_tools):
    text = "Uploading to production: https://app.paramify.com/api/v0  /app-old /apps /app.d"
    assert cli_tools.normalise(text, {"/app"}) == text


def test_a_root_standing_as_a_path_is_replaced(cli_tools):
    text = 'ran in /app/evidence, "/app" and /app.'
    assert cli_tools.normalise(text, {"/app"}) == 'ran in <repo>/evidence, "<repo>" and <repo>.'


def test_an_unknown_code_stamp_note_is_left_out_so_any_checkout_matches(cli_tools):
    stderr = "  NOTE  code stamp unknown: HEAD shares no fetched history with the public repo\n  SKIP  f (why)\n"
    unknown = cli_tools._capture(["run"], subprocess.CompletedProcess([], 0, "Run r\n", stderr))
    known = cli_tools._capture(["run"], subprocess.CompletedProcess([], 0, "Run r\n", "  SKIP  f (why)\n"))
    assert unknown == known
    assert "SKIP  f (why)" in known[0]
