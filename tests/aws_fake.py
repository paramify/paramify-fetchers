"""One fake AWS behind both botocore and an `aws` command.

A case describes AWS by its raw API answers, so the same case can drive a bash
fetcher (through the fake `aws` CLI, which this file also is) and a Python one
(through boto3). Both run the real client code above one patched botocore method,
so paging, request validation and response shapes are botocore's own:

    on("efs", "describe_file_systems", {"FileSystems": [...]})
    on("iam", "list_roles", {"Roles": [a]}, {"Roles": [b]})            # two pages
    on("rds", "describe_db_instances", when={"DBInstanceIdentifier": "x"}, error="AccessDenied")

The first rule that matches answers. A call no rule describes fails as
AccessDenied and is listed in `unexpected`, so a test cannot pass by accident.
A parameter or answer field the service model does not have raises.
"""
from __future__ import annotations

import base64
import json
import os
import sys
from typing import Any

import botocore.client
from botocore import xform_name
from botocore.exceptions import (
    ClientError,
    EndpointConnectionError,
    NoCredentialsError,
    NoRegionError,
)
from botocore.utils import parse_timestamp
from botocore.validate import validate_parameters

IDENTITY = {"Account": "111122223333", "UserId": "AROAEXAMPLE:reader",
            "Arn": "arn:aws:sts::111122223333:assumed-role/evidence-reader/run"}
MESSAGES = {"AccessDenied": "User is not authorized to perform this action"}


def on(service: str, operation: str, *pages: dict, error: str = "", message: str = "",
       when: dict | None = None, region: str = "", on_page: int = 0) -> dict:
    """A rule. `when` lists parameters the call must carry; `error` fails it, from
    page `on_page` on (0 is the first)."""
    return {"service": service, "operation": operation, "pages": list(pages) or [{}], "error": error,
            "message": message, "when": when or {}, "region": region, "on_page": on_page}


def _typed(shape: Any, value: Any, path: str) -> Any:
    """A JSON answer as botocore would parse it; a field the model lacks raises."""
    if value is None:
        raise ValueError(f"{path}: AWS leaves an unset field out, it does not send null")
    kind = shape.type_name
    if kind == "structure":
        unknown = set(value) - set(shape.members)
        if unknown and not getattr(shape, "is_document_type", False):
            raise ValueError(f"{path}: {shape.name} has no {sorted(unknown)}")
        return {k: _typed(shape.members[k], v, f"{path}.{k}") if k in shape.members else v for k, v in value.items()}
    if kind == "list":
        return [_typed(shape.member, v, f"{path}[{i}]") for i, v in enumerate(value)]
    if kind == "map":
        return {k: _typed(shape.value, v, f"{path}.{k}") for k, v in value.items()}
    if kind == "timestamp":
        return parse_timestamp(value)
    if kind == "blob":
        return base64.b64decode(value)
    expected: Any = {"string": str, "character": str, "boolean": bool, "integer": int, "long": int,
                "float": (int, float), "double": (int, float)}[kind]
    # botocore decodes IAM policy documents into objects.
    if not isinstance(value, expected) and not (kind == "string" and isinstance(value, dict)
                                                and "policy" in shape.name.lower()):
        raise ValueError(f"{path}: {value!r} is not a {kind}")
    if kind != "boolean" and isinstance(value, bool):
        raise ValueError(f"{path}: {value!r} is not a {kind}")
    return value


def _put(target: dict, expression: str, value: Any) -> None:
    *parents, last = expression.split("||")[0].strip().split(".")
    for key in parents:
        target = target.setdefault(key, {})
    target[last] = value


def _as_list(value: Any) -> list:
    return value if isinstance(value, list) else [value]


class FakeAws:
    """Answers calls from `rules` and keeps them in `calls`."""

    def __init__(self, rules: list[dict]) -> None:
        self.rules = rules
        self.calls: list[list] = []
        self.unexpected: list[str] = []

    def install(self) -> None:
        fake = self
        botocore.client.BaseClient._make_api_call = lambda client, name, params: fake.answer(client, name, params)

    def answer(self, client: Any, name: str, params: dict) -> dict:
        service, operation = client.meta.service_model.service_name, xform_name(name)
        model = client.meta.service_model.operation_model(name)
        params = {k: v for k, v in params.items() if v is not None}
        if model.input_shape is not None:
            validate_parameters(params, model.input_shape)
        paging = client.get_paginator(operation)._pagination_cfg if client.can_paginate(operation) else None
        tokens = _as_list(paging["input_token"]) if paging else ["NextToken", "nextToken", "NextMarker"]
        token = next((params[t] for t in tokens if t in params), None)
        page = int(str(token).removeprefix("page-")) if token else 0
        region = client.meta.region_name
        asked = {k: v for k, v in params.items() if k not in tokens}
        if not page:
            # The key that signs is recorded when it is not the one every case has. null: no key.
            credentials = client._request_signer._credentials
            key = credentials.access_key if credentials else None
            self.calls.append([service, operation, region, asked] + ([key] if key != "testing" else []))

        for rule in self.rules:
            if ((rule["service"], rule["operation"]) == (service, operation) and rule["region"] in ("", region)
                    and all(params.get(k) == v for k, v in rule["when"].items())):
                break
        else:
            if service == "sts" and operation == "get_caller_identity":
                return {**IDENTITY, "ResponseMetadata": {}}
            self.unexpected.append(f"{service} {operation} {region} {asked}")
            rule = on(service, operation, error="AccessDenied", message="no rule for this call")
        if rule["error"] and page >= rule["on_page"]:
            if rule["error"] == "EndpointConnectionError":
                raise EndpointConnectionError(endpoint_url=client.meta.endpoint_url)
            if rule["error"] == "NoCredentialsError":
                raise NoCredentialsError()
            message = rule["message"] or MESSAGES.get(rule["error"], "example message")
            raise ClientError({"Error": {"Code": rule["error"], "Message": message}, "ResponseMetadata": {}}, name)

        body = json.loads(json.dumps(rule["pages"][page]))
        answer = _typed(model.output_shape, body, f"{service} {operation}") if model.output_shape else {}
        more = page + 1 < len(rule["pages"]) or (rule["error"] and page < rule["on_page"])
        outputs = _as_list(paging["output_token"]) if paging else [
            t for t in tokens if model.output_shape and t in model.output_shape.members]
        if more:
            if not outputs:
                raise ValueError(f"{service} {operation} does not page")
            _put(answer, outputs[0], f"page-{page + 1}")
        # A last page can say itself that AWS has more, without a token.
        if paging and paging.get("more_results") and (more or paging["more_results"] not in answer):
            _put(answer, paging["more_results"], bool(more))
        answer["ResponseMetadata"] = {}
        return answer


# --------------------------------------------------------------------------- #
# The `aws` command
# --------------------------------------------------------------------------- #

SERVICES = {"configservice": "config", "s3api": "s3", "deploy": "codedeploy"}
# Flags the CLI renames.
FLAGS = {("ec2", "owner-ids"): "OwnerIds", ("ec2", "restorable-by-user-ids"): "RestorableByUserIds"}


def _split(text: str, separator: str) -> list[str]:
    parts, depth, current = [], 0, ""
    for char in text:
        depth += (char in "[{") - (char in "]}")
        if char == separator and not depth:
            parts.append(current)
            current = ""
        else:
            current += char
    return [*parts, current]


def _shorthand(shape: Any, text: str) -> Any:
    kind = shape.type_name
    if kind in ("structure", "map"):
        text = text[1:-1] if text.startswith("{") else text
        pairs: dict[str, list[str]] = {}
        key = ""
        for part in _split(text, ","):
            name, equals, rest = part.partition("=")
            if equals:
                key, part = name, rest
            pairs.setdefault(key, []).append(part)
        out = {}
        for name, values in pairs.items():
            member = shape.members[name] if kind == "structure" else shape.value
            if member.type_name == "list" and not values[0].startswith("["):
                out[name] = [_shorthand(member.member, v) for v in values]
            else:
                out[name] = _shorthand(member, ",".join(values))
        return out
    if kind == "list":
        return [_shorthand(shape.member, v) for v in _split(text[1:-1] if text.startswith("[") else text, ",")]
    if kind in ("integer", "long"):
        return int(text)
    if kind == "boolean":
        return text.lower() == "true"
    return float(text) if kind in ("float", "double") else text


def _argument(shape: Any, words: list[str]) -> Any:
    if shape.type_name in ("structure", "list", "map") and words[0].lstrip()[:1] in ("[", "{") \
            and (len(words) == 1 and '"' in words[0] or words[0].strip() in ("[]", "{}")):
        return json.loads(words[0])
    if shape.type_name == "list":
        return [_shorthand(shape.member, w) for w in words]
    return _shorthand(shape, words[0])


def _text(value: Any) -> str:
    if isinstance(value, dict):
        raise NotImplementedError("--output text of an object")
    if isinstance(value, list):
        if any(isinstance(v, list) for v in value):
            return "".join(_text(v) for v in value)
        return "\t".join(_scalar(v) for v in value) + "\n" if value else ""
    return _scalar(value) + "\n"


def _scalar(value: Any) -> str:
    return "None" if value is None else str(value)


def cli(argv: list[str]) -> int:
    import boto3
    import jmespath

    with open(os.environ["FAKE_AWS_RULES"]) as stream:
        fake = FakeAws(json.load(stream))
    fake.install()
    service, command, *rest = argv
    service = SERVICES.get(service, service)
    options: dict[str, list[str]] = {}
    for word in rest:
        if word.startswith("--"):
            flag, equals, value = word[2:].partition("=")
            current = options[flag] = [value] if equals else []
        else:
            current.append(word)
    region = options.pop("region", [os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or ""])[0] or None
    query = options.pop("query", [""])[0]
    output = options.pop("output", ["json"])[0]
    no_paginate = options.pop("no-paginate", None) is not None

    status = 0
    try:
        client = boto3.client(service, region_name=region)
        operation = command.replace("-", "_")
        # On a call the CLI does not page, --page-size is the call's own parameter.
        flags = ("max-items", "page-size", "starting-token") if client.can_paginate(operation) else ()
        paging_flags = {k: options.pop(k, [None])[0] for k in flags}
        model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[operation])
        params: dict[str, Any] = {}
        if service == "emr" and options.pop("active", None) is not None:
            params["ClusterStates"] = ["STARTING", "BOOTSTRAPPING", "RUNNING", "WAITING", "TERMINATING"]
        for flag, words in options.items():
            members = model.input_shape.members if model.input_shape else {}
            name = FLAGS.get((service, flag)) or next((m for m in members if xform_name(m, "-") == flag), None)
            if name is None and not flag.startswith("no-"):
                # Like the CLI, take an unambiguous beginning of a flag.
                begun = [m for m in members if xform_name(m, "-").startswith(flag)]
                name = begun[0] if len(begun) == 1 else None
            if name is None and flag.startswith("no-"):
                name = next(m for m in members if xform_name(m, "-") == flag[3:])
                params[name] = False
            elif name is None:
                raise SystemExit(f"fake aws: {service} {command} has no --{flag}")
            else:
                params[name] = True if not words else _argument(members[name], words)
        pages = None
        if client.can_paginate(operation) and not no_paginate:
            paging = client.get_paginator(operation)._pagination_cfg
            # Paging by hand turns the CLI's own paging off.
            if not {*_as_list(paging["input_token"]), paging.get("limit_key")} & set(params):
                max_items, page_size, start = (paging_flags[k] for k in flags)
                config = {"MaxItems": max_items and int(max_items), "PageSize": page_size and int(page_size),
                          "StartingToken": start}
                pages = client.get_paginator(operation).paginate(
                    **params, PaginationConfig={k: v for k, v in config.items() if v})
        if output == "text" and pages is not None:
            answers = list(pages)
        else:
            answers = [pages.build_full_result() if pages is not None else getattr(client, operation)(**params)]
        for answer in answers:
            answer.pop("ResponseMetadata", None)
            value = json.loads(json.dumps(answer, default=_default))
            if query:
                value = jmespath.search(query, value)
            if output == "text":
                sys.stdout.write(_text(value))
            elif value != {}:
                print(json.dumps(value, indent=4, ensure_ascii=False))
    except (ClientError, EndpointConnectionError, NoCredentialsError, NoRegionError) as exc:
        print(f"\naws: [ERROR]: {exc}", file=sys.stderr)
        status = 254 if isinstance(exc, ClientError) else 255
    finally:
        with open(os.environ["FAKE_AWS_CALLS"], "a") as log:
            log.write(json.dumps({"calls": fake.calls, "unexpected": fake.unexpected}) + "\n")
    return status


def _default(value: Any) -> str:
    return base64.b64encode(value).decode() if isinstance(value, bytes) else value.isoformat()


if __name__ == "__main__":
    sys.exit(cli(sys.argv[1:]))
