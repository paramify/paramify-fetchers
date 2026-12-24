from tests.aws_parity import case, on

RULE, TARGETS = ("events", "describe_rule"), ("events", "list_targets_by_rule")
FUNCTION = ("lambda", "get_function_configuration")
ENV = {"LAMBDA_CLEANUP_RULE_NAME": "cleanup-daily", "LAMBDA_CLEANUP_FUNCTION_NAME": "cleanup"}
ARN = "arn:aws-us-gov:lambda:us-gov-west-1:111122223333:function:cleanup"

RULE_OK = on(*RULE, {"Name": "cleanup-daily", "Arn": "arn:aws-us-gov:events:us-gov-west-1:111122223333:rule/cleanup-daily",
                     "ScheduleExpression": "rate(1 day)", "State": "ENABLED", "Description": "Disable unused accounts",
                     "EventBusName": "default"}, when={"Name": "cleanup-daily"})
TARGETS_OK = on(*TARGETS, {"Targets": [{"Id": "1", "Arn": ARN, "Input": "{\"days\": 60}", "RoleArn": "not kept"}]},
                {"Targets": [{"Id": "2", "Arn": ARN + ":live", "InputPath": "$.detail"}]}, when={"Rule": "cleanup-daily"})
FUNCTION_OK = on(*FUNCTION, {"FunctionName": "cleanup", "FunctionArn": ARN, "Runtime": "python3.12", "Handler": "app.handler",
                             "LastModified": "2026-01-01T00:00:00.000+0000", "State": "Inactive", "StateReason": "Idle",
                             "Timeout": 30, "MemorySize": 128, "Description": "", "CodeSize": 9}, when={"FunctionName": "cleanup"})
# The settings are read after the caller is identified; the bash stopped before that call.
NO_SETTING = {"same_requests": False}
CASES = {
    "empty": case(on(*RULE, {}), on(*TARGETS, {"Targets": []}), on(*FUNCTION, {}), env=ENV),
    "no_targets_key": case(RULE_OK, on(*TARGETS, {}), FUNCTION_OK, env=ENV),
    "populated": case(RULE_OK, TARGETS_OK, FUNCTION_OK, env=ENV),
    "rule_denied": case(on(*RULE, error="AccessDenied"), TARGETS_OK, FUNCTION_OK, env=ENV),
    "targets_second_page_fails": case(RULE_OK, on(*TARGETS, {"Targets": [{"Id": "1", "Arn": ARN}]}, error="ThrottlingException",
                                                  on_page=1), FUNCTION_OK, env=ENV),
    "function_not_found": case(RULE_OK, TARGETS_OK, on(*FUNCTION, error="ResourceNotFoundException"), env=ENV),
    "everything_denied": case(on("sts", "get_caller_identity", error="AccessDenied"), on(*RULE, error="AccessDenied"),
                              on(*TARGETS, error="AccessDenied"), on(*FUNCTION, error="AccessDenied"), env=ENV),
    "no_settings": case(**NO_SETTING),
    "no_rule_name": case(env={"LAMBDA_CLEANUP_FUNCTION_NAME": "cleanup"}, **NO_SETTING),
    "blank_function_name": case(env={**ENV, "LAMBDA_CLEANUP_FUNCTION_NAME": ""}, **NO_SETTING),
    # The missing setting is still the reason when the credentials do not work either.
    "no_settings_and_no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), **NO_SETTING),
}
