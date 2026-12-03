"""azure_attack_simulation_training against a fake Microsoft Graph: no SDK, no credentials, no network."""

from __future__ import annotations

import importlib.util
import json
import sys
from collections import namedtuple
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "azure" / "attack_simulation_training" / "fetcher.py"

spec = importlib.util.spec_from_file_location("azure_attack_simulation_training_under_test", FETCHER)
ast_fetcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ast_fetcher)
azure_rest = sys.modules["azure_rest"]

TENANT = "00000000-0000-0000-0000-0000000000aa"
GRAPH = "https://graph.microsoft.com"
NOW = datetime.now(timezone.utc)
SIMS = "/security/attackSimulation/simulations"
SIM_COVERAGE = "/reports/security/getAttackSimulationSimulationUserCoverage"
TRAINING = "/reports/security/getAttackSimulationTrainingUserCoverage"
OFFENDERS = "/reports/security/getAttackSimulationRepeatOffenders"
STATUSES = ("simulation_list", "simulation_coverage_report", "training_coverage_report", "repeat_offenders_report")
SETTINGS = ("lookback_days", "window_start")


def ago(days):
    return (NOW - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def users_path(sim_id):
    return f"{SIMS}/{sim_id}/report/simulationUsers"


def person(uid):
    return {"userId": uid, "displayName": f"User {uid}", "email": f"{uid}@contoso.test"}


def sim(sid, status, launched=None, completed=None):
    return {"id": sid, "displayName": f"Sim {sid}", "status": status, "attackType": "social",
            "attackTechnique": "credentialHarvesting", "payloadDeliveryPlatform": "email", "isAutomated": False,
            "launchDateTime": launched, "completionDateTime": completed, "durationInDays": 7}


def sim_user(uid, events=(), compromised=False, reported=None, assigned=0, completed=0):
    return {"simulationUser": person(uid), "isCompromised": compromised, "reportedPhishDateTime": reported,
            "simulationEvents": [{"eventName": e, "eventDateTime": ago(9)} for e in events],
            "assignedTrainingsCount": assigned, "completedTrainingsCount": completed, "inProgressTrainingsCount": 0}


def coverage_row(uid, count, latest):
    return {"attackSimulationUser": person(uid), "simulationCount": count, "latestSimulationDateTime": latest,
            "clickCount": None, "compromisedCount": None}


def training_row(uid, *statuses):
    return {"attackSimulationUser": person(uid),
            "userTrainings": [{"displayName": f"Course {i}", "trainingStatus": s, "assignedDateTime": ago(30)}
                              for i, s in enumerate(statuses)]}


DELIVERED = "SuccessfullyDeliveredEmail"


def tenant_routes():
    """Every collection in two pages where it has more than one item."""
    return {
        SIMS: [
            [sim("s-recent", "succeeded", ago(20), ago(10)), sim("s-running", "running", ago(2))],
            [sim("s-old", "succeeded", ago(200), ago(190)), sim("s-draft", "draft"),
             sim("s-sched", "scheduled", (NOW + timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ"))],
        ],
        users_path("s-recent"): [
            [sim_user("u1", [DELIVERED, "EmailLinkClicked"], compromised=True, assigned=2, completed=2),
             sim_user("u2", [DELIVERED], reported=ago(9))],
            [sim_user("u3", assigned=1), sim_user("u4", [DELIVERED], assigned=1, completed=1)],
        ],
        users_path("s-running"): [[sim_user("u1", [DELIVERED])]],
        SIM_COVERAGE: [
            [coverage_row("u1", 3, ago(2)), coverage_row("u2", 1, ago(10))],
            [coverage_row("u3", 1, ago(200)), coverage_row("u5", None, None)],
        ],
        TRAINING: [
            [training_row("u1", "completed", "completed"), training_row("u3", "overdue", "assigned")],
            [training_row("u4", "inProgress"), training_row("u5")],
        ],
        OFFENDERS: [
            [{"attackSimulationUser": person("u1"), "repeatOffenceCount": 2}],
            [{"attackSimulationUser": person("u3"), "repeatOffenceCount": 3}],
        ],
    }


class Resp:
    def __init__(self, status, body):
        self.status_code, self._body = status, body
        self.reason = "OK" if status < 400 else "Error"
        self.text = json.dumps(body)
        self.headers = {}

    def json(self):
        return self._body


def error(status, code, message):
    return Resp(status, {"error": {"code": code, "message": message}})


DENIED = error(403, "Forbidden", "Insufficient privileges to complete the operation.")
NOT_LICENSED = error(403, "Forbidden", "The tenant does not have a valid license for Attack Simulation Training.")


class FakeGraph:
    """A Graph collection per path: a list of pages, or one error Resp; a page may be an error Resp too."""

    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def get(self, url, params=None, headers=None, timeout=None, allow_redirects=True):
        parsed = urlparse(url)
        assert parsed.netloc == "graph.microsoft.com" and parsed.path.startswith("/v1.0/")
        path = parsed.path[len("/v1.0"):]
        page = int(parse_qs(parsed.query).get("$skiptoken", ["0"])[0])
        self.calls.append((path, page))
        pages = self.routes.get(path)
        if pages is None:
            return error(404, "ResourceNotFound", f"no {path}")
        if isinstance(pages, Resp):
            return pages
        if isinstance(pages[page], Resp):
            return pages[page]
        body = {"value": pages[page]}
        if page + 1 < len(pages):
            body["@odata.nextLink"] = f"{GRAPH}/v1.0{path}?$skiptoken={page + 1}"
        return Resp(200, body)


class FakeCred:
    def get_token(self, scope):
        return namedtuple("T", "token expires_on")("tok", 9_999_999_999)


@pytest.fixture
def graph(monkeypatch, tmp_path):
    fake = FakeGraph(tenant_routes())
    monkeypatch.setattr(azure_rest, "pinned_credential", lambda sub: FakeCred())
    monkeypatch.setattr(azure_rest, "REPO_ROOT", tmp_path / "repo")
    monkeypatch.setattr(azure_rest.time, "sleep", lambda s: None)
    monkeypatch.setattr("requests.Session", lambda: fake)
    monkeypatch.setenv("AZURE_TENANT_ID", TENANT)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    for env in ("AZURE_AUTHORITY_HOST", "AZURE_SUBSCRIPTION_ID", "ATTACK_SIMULATION_LOOKBACK_DAYS",
                "AZURE_TARGET_SUBSCRIPTION_ONLY"):
        monkeypatch.delenv(env, raising=False)
    return fake


def run(tmp_path):
    code = ast_fetcher.main()
    files = list(tmp_path.glob("azure_attack_simulation_training_*.json"))
    assert [f.name for f in files] == [f"azure_attack_simulation_training_{TENANT}.json"]
    return code, json.loads(files[0].read_text())


def figures(summary):
    return {k: v for k, v in summary.items() if k not in STATUSES + SETTINGS}


def test_reads_every_report_and_answers_the_three_questions(graph, tmp_path, assert_summary_documented):
    code, evidence = run(tmp_path)
    summary = evidence["summary"]
    assert code == 0 and evidence["metadata"]["api_failures"] == []
    assert_summary_documented("azure/attack_simulation_training", summary)
    assert summary == {
        "simulation_list": "read", "simulation_coverage_report": "read",
        "training_coverage_report": "read", "repeat_offenders_report": "read",
        "lookback_days": 92, "window_start": summary["window_start"],
        # was a simulation completed recently
        "simulations_total": 5, "simulations_in_lookback": 2, "simulations_completed_in_lookback": 1,
        "simulations_running": 1, "last_simulation_completed": ago(10), "days_since_last_simulation_completed": 10,
        # what share of targeted users was reached
        "simulation_users_targeted": 5, "simulation_users_delivered": 4, "simulation_delivered_percentage": 80,
        "simulation_users_compromised": 1, "simulation_users_reported": 1,
        "users_in_coverage_report": 4, "users_simulated_in_lookback": 2, "users_simulated_percentage": 50,
        "users_not_simulated_in_lookback": 2, "users_never_simulated": 1,
        # is assigned training completed
        "simulation_users_assigned_training": 3, "simulation_users_completed_training": 2,
        "simulation_training_completion_percentage": 66,
        "trainings_assigned": 5, "trainings_completed": 2, "trainings_in_progress": 1, "trainings_not_started": 1,
        "trainings_overdue": 1, "training_completion_percentage": 40, "users_with_training": 3,
        "users_with_overdue_training": 1,
        "repeat_offenders": 2,
    }
    results = evidence["results"]
    by_id = {s["id"]: s for s in results["simulations"]}
    assert by_id["s-recent"]["users_by_event"] == {"EmailLinkClicked": 1, DELIVERED: 3}
    assert by_id["s-recent"]["users_read"] == "read" and by_id["s-recent"]["in_lookback"] is True
    # Outside the lookback, unsent or old: counted, never read in detail.
    for sid in ("s-old", "s-draft", "s-sched"):
        assert by_id[sid]["in_lookback"] is False and by_id[sid]["users_read"] is None
        assert by_id[sid]["users_targeted"] is None
    assert [u["user_id"] for u in results["users_not_simulated_in_lookback"]] == ["u3", "u5"]
    assert set(results["users_not_simulated_in_lookback"][0]) == {
        "user_id", "simulation_count", "latest_simulation_date_time"}
    assert results["users_with_overdue_training"] == [{"user_id": "u3", "overdue_trainings": ["Course 0"]}]
    # Users are listed by id only: no name or email anywhere in the evidence.
    assert "User u" not in json.dumps(evidence) and "contoso.test" not in json.dumps(evidence)
    # Repeat offenders are counted only: no list, and no offender's name anywhere in the results.
    assert set(results) == {"simulations", "users_not_simulated_in_lookback", "users_with_overdue_training"}
    assert "repeatOffenceCount" not in json.dumps(evidence) and "repeat_offence_count" not in json.dumps(evidence)


def test_every_collection_is_read_to_its_last_page(graph, tmp_path):
    run(tmp_path)
    for path in (SIMS, SIM_COVERAGE, TRAINING, OFFENDERS, users_path("s-recent")):
        assert (path, 1) in graph.calls, path
    assert not any(p in (users_path("s-old"), users_path("s-draft"), users_path("s-sched")) for p, _ in graph.calls)


def test_no_grant_reads_not_authorized_and_null_figures(graph, tmp_path):
    graph.routes = {path: DENIED for path in (SIMS, SIM_COVERAGE, TRAINING, OFFENDERS)}
    code, evidence = run(tmp_path)
    summary = evidence["summary"]
    assert code == 1
    assert [summary[k] for k in STATUSES] == ["not_authorized"] * 4
    assert set(figures(summary).values()) == {None}
    assert set(evidence["results"].values()) == {None}
    status = json.loads((tmp_path / "status.json").read_text())
    assert status["code"] == "not_authorized"


def test_unlicensed_tenant_reads_not_licensed_and_succeeds(graph, tmp_path):
    graph.routes = {SIMS: NOT_LICENSED}
    code, evidence = run(tmp_path)
    summary = evidence["summary"]
    assert code == 0 and evidence["metadata"]["api_failures"] == []
    assert [summary[k] for k in STATUSES] == ["not_licensed"] * 4
    assert set(figures(summary).values()) == {None}
    assert graph.calls == [(SIMS, 0)]  # the reports aren't asked for


@pytest.mark.parametrize("routes, broken", [
    # A licence refusal after the first read, or on a later page, is a failure, not the tenant's state.
    ({TRAINING: NOT_LICENSED}, "training_coverage_report"),
    ({SIMS: [tenant_routes()[SIMS][0], NOT_LICENSED]}, "simulation_list"),
])
def test_a_licence_refusal_past_the_first_read_fails_the_run(graph, tmp_path, routes, broken):
    graph.routes.update(routes)
    code, evidence = run(tmp_path)
    assert code == 1
    assert evidence["summary"][broken] in ("not_authorized", "not_read")
    assert evidence["summary"][broken] != "not_licensed"


def test_an_empty_tenant_reads_real_zeros(graph, tmp_path):
    graph.routes = {path: [[]] for path in (SIMS, SIM_COVERAGE, TRAINING, OFFENDERS)}
    code, evidence = run(tmp_path)
    summary = evidence["summary"]
    assert code == 0
    assert [summary[k] for k in STATUSES] == ["read"] * 4
    zero = {k for k, v in summary.items() if v == 0}
    assert zero == {
        "simulations_total", "simulations_in_lookback", "simulations_completed_in_lookback", "simulations_running",
        "simulation_users_targeted", "simulation_users_delivered", "simulation_users_compromised",
        "simulation_users_reported", "simulation_users_assigned_training", "simulation_users_completed_training",
        "users_in_coverage_report", "users_simulated_in_lookback", "users_not_simulated_in_lookback",
        "users_never_simulated", "trainings_assigned", "trainings_completed", "trainings_in_progress",
        "trainings_not_started", "trainings_overdue", "users_with_training", "users_with_overdue_training",
        "repeat_offenders",
    }
    # Nothing to divide by and nothing completed: unknown, not 0% or 100%.
    assert {k for k, v in figures(summary).items() if v is None} == {
        "last_simulation_completed", "days_since_last_simulation_completed", "simulation_delivered_percentage",
        "users_simulated_percentage", "simulation_training_completion_percentage", "training_completion_percentage",
    }
    assert evidence["results"] == {"simulations": [], "users_not_simulated_in_lookback": [],
                                   "users_with_overdue_training": []}


def test_a_failed_later_page_leaves_that_report_null_not_partial(graph, tmp_path):
    graph.routes[SIM_COVERAGE] = [tenant_routes()[SIM_COVERAGE][0], error(400, "BadRequest", "bad skiptoken")]
    code, evidence = run(tmp_path)
    summary = evidence["summary"]
    assert code == 1 and summary["simulation_coverage_report"] == "not_read"
    assert summary["users_in_coverage_report"] is None and summary["users_simulated_percentage"] is None
    assert evidence["results"]["users_not_simulated_in_lookback"] is None
    assert summary["trainings_assigned"] == 5  # the other reports still read


def test_unread_simulation_users_leave_the_reach_figures_null(graph, tmp_path):
    graph.routes[users_path("s-recent")] = DENIED
    code, evidence = run(tmp_path)
    summary = evidence["summary"]
    assert code == 1
    recent = next(s for s in evidence["results"]["simulations"] if s["id"] == "s-recent")
    assert recent["users_read"] == "not_authorized" and recent["users_targeted"] is None
    assert {k: v for k, v in summary.items() if k.startswith("simulation_users") or k.startswith("simulation_")} == {
        "simulation_list": "read", "simulation_coverage_report": "read",
        "simulation_users_targeted": None, "simulation_users_delivered": None, "simulation_delivered_percentage": None,
        "simulation_users_compromised": None, "simulation_users_reported": None,
        "simulation_users_assigned_training": None, "simulation_users_completed_training": None,
        "simulation_training_completion_percentage": None,
    }
    assert summary["simulations_completed_in_lookback"] == 1


def test_a_compromised_or_reporting_user_counts_as_reached_without_a_delivery_event(graph, tmp_path):
    graph.routes[users_path("s-recent")] = [[
        sim_user("u1", [DELIVERED]),
        sim_user("u2", ["EmailLinkClicked"], compromised=True),
        sim_user("u3", reported=ago(9)),
        sim_user("u4"),
    ]]
    code, evidence = run(tmp_path)
    recent = next(s for s in evidence["results"]["simulations"] if s["id"] == "s-recent")
    assert code == 0 and recent["users_delivered"] == 3
    # Plus the running simulation's one delivered user.
    assert evidence["summary"]["simulation_users_delivered"] == 4
    assert evidence["summary"]["simulation_users_delivered"] >= evidence["summary"]["simulation_users_compromised"]


def test_a_simulation_with_no_delivery_event_reads_unknown_reach_not_zero(graph, tmp_path):
    graph.routes[SIMS] = [[sim("s-teams", "succeeded", ago(20), ago(10)) | {"payloadDeliveryPlatform": "teams"}]]
    graph.routes[users_path("s-teams")] = [[sim_user("u1", ["TeamsMessageSent"]), sim_user("u2")]]
    code, evidence = run(tmp_path)
    summary = evidence["summary"]
    teams = evidence["results"]["simulations"][0]
    assert code == 0
    assert teams["users_delivered"] is None and teams["users_by_event"] == {"TeamsMessageSent": 1}
    assert summary["simulation_users_delivered"] is None and summary["simulation_delivered_percentage"] is None
    assert summary["simulation_users_targeted"] == 2  # the other figures still count


def test_a_short_lookback_counts_no_recent_completion_but_keeps_the_last_one(graph, tmp_path, monkeypatch):
    monkeypatch.setenv("ATTACK_SIMULATION_LOOKBACK_DAYS", "5")
    code, evidence = run(tmp_path)
    summary = evidence["summary"]
    assert code == 0 and summary["lookback_days"] == 5
    assert summary["simulations_completed_in_lookback"] == 0
    assert summary["simulations_in_lookback"] == 1  # the running one
    assert summary["last_simulation_completed"] == ago(10)
    assert summary["users_simulated_in_lookback"] == 1 and summary["simulation_users_targeted"] == 1


@pytest.mark.parametrize("value, days, ok", [("400", 366, True), ("0", 92, False), ("quarter", 92, False)])
def test_lookback_is_capped_and_a_bad_one_fails_the_run(graph, tmp_path, monkeypatch, value, days, ok):
    monkeypatch.setenv("ATTACK_SIMULATION_LOOKBACK_DAYS", value)
    graph.routes[users_path("s-old")] = [[sim_user("u3", [DELIVERED])]]
    code, evidence = run(tmp_path)
    assert evidence["summary"]["lookback_days"] == days
    assert (code == 0) is ok


def test_user_lists_are_capped_but_counted_in_full(graph, tmp_path, monkeypatch):
    monkeypatch.setattr(ast_fetcher, "USER_LIST_LIMIT", 1)
    _, evidence = run(tmp_path)
    assert evidence["summary"]["users_not_simulated_in_lookback"] == 2
    assert len(evidence["results"]["users_not_simulated_in_lookback"]) == 1


def test_a_missing_simulation_count_with_a_latest_simulation_is_not_never_simulated(graph, tmp_path):
    graph.routes[SIM_COVERAGE] = [[coverage_row("u1", None, ago(2)), coverage_row("u2", None, None),
                                   coverage_row("u3", 0, None)]]
    _, evidence = run(tmp_path)
    assert evidence["summary"]["users_never_simulated"] == 2
    assert evidence["summary"]["users_simulated_in_lookback"] == 1


@pytest.mark.parametrize("exc, refused", [
    (azure_rest.ArmError(403, "Forbidden", "Tenant has no license for this feature"), True),
    (azure_rest.ArmError(400, "BadRequest", "A valid licence is required"), True),
    (azure_rest.ArmError(403, "Authorization_RequestDenied", "Insufficient privileges to complete the operation."), False),
    (azure_rest.ArmError(401, "InvalidAuthenticationToken", "license check skipped"), False),
    (RuntimeError("license"), False),
])
def test_only_a_400_or_403_naming_licensing_is_a_licence_refusal(exc, refused):
    assert ast_fetcher.licence_refused(exc) is refused
