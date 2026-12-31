from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

SESSION, AUTO, JOBS, STATS = (("macie2", "get_macie_session"), ("macie2", "get_automated_discovery_configuration"),
                              ("macie2", "list_classification_jobs"), ("macie2", "get_finding_statistics"))
TIMES = {"createdAt": "2026-01-01T00:00:00+00:00", "updatedAt": "2026-02-01T00:00:00.123000+00:00"}
ON = on(*SESSION, {"status": "ENABLED", "findingPublishingFrequency": "FIFTEEN_MINUTES", "serviceRole": "arn:role", **TIMES})
AUTO_ON = on(*AUTO, {"status": "ENABLED", "classificationScopeId": "c", "firstEnabledAt": TIMES["createdAt"]})
NO_JOBS, NO_STATS = on(*JOBS, {"items": []}), on(*STATS, {"countsByGroup": []})


def job(ident: str, **extra) -> dict:
    return {"jobId": ident, "name": f"job {ident}é", "jobStatus": "RUNNING", "jobType": "SCHEDULED",
            "createdAt": TIMES["createdAt"], **extra}


CASES = {
    "empty": case(ON, on(*AUTO, {"status": "DISABLED"}), NO_JOBS, NO_STATS),
    "populated": case(ON, AUTO_ON,
                      on(*JOBS, {"items": [job("j2", bucketDefinitions=[]), {"jobId": "j1"}]}, {"items": [job("j3")]}),
                      on(*STATS, {"countsByGroup": [{"groupKey": "SensitiveData:S3Object/Personal", "count": 3},
                                                    {"groupKey": "Policy:IAMUser/S3BucketPublic", "count": 0}]})),
    "jobs_answer_without_items": case(ON, AUTO_ON, on(*JOBS), NO_STATS),
    "paused": case(on(*SESSION, {"status": "PAUSED", **TIMES})),
    "session_without_status": case(on(*SESSION, TIMES)),
    "not_enabled": case(on(*SESSION, error="AccessDeniedException", message="Macie is not enabled")),
    "session_denied": case(on(*SESSION, error="AccessDeniedException")),
    "every_other_call_denied": case(ON, on(*AUTO, error="AccessDeniedException"), on(*JOBS, error="ThrottlingException"),
                                    on(*STATS, error="InternalServerException")),
    "jobs_second_page_fails": case(ON, AUTO_ON, on(*JOBS, {"items": [job("j1")]}, error="ThrottlingException", on_page=1), NO_STATS),
}
