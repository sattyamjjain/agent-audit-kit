"""AAK-A2A-015, -016 and -017: Python a2a-sdk code that fetches Agent Cards and
sends or registers push notifications (`scanners/a2a_code.py`).

The SDK shapes are read from a2a-sdk 1.4.0 and 0.3.26; the specification
sections each rule rests on are in tests/fixtures/a2a_v1/README.md.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.scanners import a2a_code

FIXTURES = Path(__file__).parent / "fixtures" / "a2a_v1"
CODE_RULES = ("AAK-A2A-015", "AAK-A2A-016", "AAK-A2A-017")
VERIFY_RULE = "AAK-A2A-015"
SENDER_RULE = "AAK-A2A-016"
PUSH_CONFIG_RULE = "AAK-A2A-017"


def _found(tmp_path: Path, source: str, rule_id: str, name: str = "agent.py") -> list:
    (tmp_path / name).write_text(textwrap.dedent(source), encoding="utf-8")
    return [f for f in a2a_code.scan(tmp_path)[0] if f.rule_id == rule_id]


def _lines(findings: list) -> list[int]:
    return [f.line_number for f in findings]


@pytest.mark.parametrize("rule_id", CODE_RULES)
def test_each_code_rule_reports_its_vulnerable_fixture_and_not_the_fixed_one(rule_id: str) -> None:
    vulnerable = [f for f in a2a_code.scan(FIXTURES / "vulnerable" / rule_id)[0] if f.rule_id == rule_id]
    assert vulnerable and all(f.line_number for f in vulnerable)
    assert not [f for f in a2a_code.scan(FIXTURES / "negative" / rule_id)[0] if f.rule_id in CODE_RULES]


def test_the_vulnerable_fixtures_report_each_call_once() -> None:
    by_rule = {
        rule_id: sorted((f.file_path, f.line_number) for f in a2a_code.scan(FIXTURES / "vulnerable" / rule_id)[0]
                        if f.rule_id == rule_id)
        for rule_id in CODE_RULES
    }
    assert by_rule == {
        VERIFY_RULE: [("client.py", 12), ("client.py", 17), ("client.py", 21), ("client.py", 25)],
        SENDER_RULE: [("custom_sender.py", 17), ("server.py", 16)],
        PUSH_CONFIG_RULE: [("register.py", 9), ("register.py", 14), ("register_v03.py", 9)],
    }


def test_the_scanner_is_registered_and_reads_only_files_that_import_a2a(tmp_path: Path) -> None:
    (tmp_path / "client.py").write_text("from a2a.client import create_client\n\nCLIENT = create_client('https://a.example')\n")
    (tmp_path / "other.py").write_text("# a2a mentioned only in a comment\nimport json\n")
    (tmp_path / "strings.py").write_text("SOURCE = 'from a2a.client import create_client'\n")
    assert a2a_code.scan(tmp_path)[1] == {"client.py"}
    result = run_scan(project_root=tmp_path, rules=[VERIFY_RULE])
    assert [(f.rule_id, f.file_path, f.line_number) for f in result.findings] == [(VERIFY_RULE, "client.py", 3)]


# ---------------------------------------------------------------------------
# AAK-A2A-015: a card fetched without a signature_verifier
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("call", "name"), [
    ("A2ACardResolver(http, url).get_agent_card()", "get_agent_card"),
    ("resolver.get_agent_card(relative_card_path='/card.json')", "get_agent_card"),
    ("self.card_resolver.get_agent_card()", "get_agent_card"),
    ("factory.create_from_url(url)", "create_from_url"),
    ("create_client(url)", "create_client"),
    ("a2a.client.create_client('https://agent.example')", "create_client"),
    ("ClientFactory.connect(agent_url)", "ClientFactory.connect"),
    ("client.get_extended_agent_card(request)", "get_extended_agent_card"),
    ("create_client(url, signature_verifier=None)", "create_client"),
])
def test_a2a_015_each_card_fetch_without_a_verifier_is_reported(tmp_path: Path, call: str, name: str) -> None:
    source = f"""\
        import a2a.client
        from a2a.client import A2ACardResolver, ClientFactory, create_client

        resolver = A2ACardResolver(None, "https://agent.example")

        async def run(self, http, url, factory, agent_url, client, request):
            return await {call}
        """
    found = _found(tmp_path, source, VERIFY_RULE)
    assert [f.evidence for f in found] == [
        f"{name}() fetches an Agent Card with no signature_verifier, so the card is trusted as fetched"]
    assert _lines(found) == [7]


@pytest.mark.parametrize("call", [
    "resolver.get_agent_card(signature_verifier=verify)",
    "resolver.get_agent_card('/card.json', None, verify)",
    "factory.create_from_url(url, None, None, None, verify)",
    "create_client(url, None, None, None, None, verify)",
    "ClientFactory.connect(agent_url, signature_verifier=verify)",
    "client.get_extended_agent_card(request, signature_verifier=verify)",
    "create_client(AgentCard(name='a'))",
    "create_client(agent_card)",
    "ClientFactory.connect(card)",
    "registry.get_agent_card(agent_id)",
    "session.create_client('s3')",
    "pool.connect(agent_url)",
    "resolver.get_agent_card(**options)",
    "create_client(*args)",
])
def test_a2a_015_a_verified_fetch_a_card_in_hand_or_another_api_is_not_reported(tmp_path: Path, call: str) -> None:
    source = f"""\
        from a2a.client import A2ACardResolver, ClientFactory, create_client
        from a2a.types import AgentCard

        resolver = A2ACardResolver(None, "https://agent.example")

        async def run(url, factory, agent_url, client, request, verify, agent_card, card, registry,
                      agent_id, session, pool, options, args):
            return await {call}
        """
    assert not _found(tmp_path, source, VERIFY_RULE)


def test_a2a_015_reads_nothing_in_a_file_that_does_not_import_a2a(tmp_path: Path) -> None:
    source = """\
        from other_sdk import create_client

        async def run(url):
            return await create_client(url).get_extended_agent_card(None)
        """
    assert not _found(tmp_path, source, VERIFY_RULE)


# ---------------------------------------------------------------------------
# AAK-A2A-016: push notifications posted to a client-registered URL unchecked
# ---------------------------------------------------------------------------

_SDK_SENDER = """\
    import httpx
    from a2a.server.request_handlers import DefaultRequestHandler
    from a2a.server.tasks import BasePushNotificationSender, InMemoryPushNotificationConfigStore
    from a2a.utils.push_url_validator import validate_push_notification_url

    store = InMemoryPushNotificationConfigStore()
    sender = BasePushNotificationSender(httpx.AsyncClient(), store{sender_args})
    handler = DefaultRequestHandler(agent_executor=None, task_store=None, agent_card=None,
                                    push_config_store=store, push_sender=sender{handler_args})
    """


@pytest.mark.parametrize(("sender_args", "handler_args", "reported"), [
    ("", "", True),
    (", push_url_validator=None", "", True),
    (", None, push_url_validator=validate_push_notification_url", "", False),
    ("", ", push_url_validator=validate_push_notification_url", False),
    ("", ", push_url_validator=None", True),
    (", **options", "", False),
])
def test_a2a_016_the_sdk_sender_needs_a_validator_on_itself_or_its_handler(
    tmp_path: Path, sender_args: str, handler_args: str, reported: bool,
) -> None:
    found = _found(tmp_path, _SDK_SENDER.format(sender_args=sender_args, handler_args=handler_args), SENDER_RULE)
    assert _lines(found) == ([7] if reported else [])
    if reported:
        assert found[0].evidence.startswith("BasePushNotificationSender is built with no push_url_validator")


_CUSTOM_SENDER = """\
    import httpx
    from a2a.server.tasks import PushNotificationSender
    {extra}

    class Sender(PushNotificationSender):
        async def send_notification(self, task_id, event):
            for config in await self.store.get_info_for_dispatch(task_id):
                {body}
    """


@pytest.mark.parametrize("body", [
    "await self.client.post(config.url, json={})",
    "await self.client.post(url=config.url, json={})",
    "await self.client.request('POST', config.url, json={})",
    "target = config.url; await httpx.AsyncClient().post(target)",
])
def test_a2a_016_a_custom_sender_posting_to_the_config_url_is_reported(tmp_path: Path, body: str) -> None:
    found = _found(tmp_path, _CUSTOM_SENDER.format(extra="", body=body), SENDER_RULE)
    assert [f.evidence for f in found] == [
        "Sender.send_notification posts task updates to a push config's url with no address or allow-list check"]
    assert _lines(found) == [8]


@pytest.mark.parametrize(("extra", "body"), [
    ("from a2a.utils.push_url_validator import validate_push_notification_url",
     "await validate_push_notification_url(config.url) and await self.client.post(config.url)"),
    ("import ipaddress", "ipaddress.ip_address(config.url) and await self.client.post(config.url)"),
    ("ALLOWED = set()", "config.url in allowed_hosts() and await self.client.post(config.url)"),
    ("", "await self.client.post(FIXED_RECEIVER, json={})"),
    ("", "await self.client.get(config.url)"),
    ("", "await self.client.request('GET', config.url)"),
])
def test_a2a_016_a_checked_fixed_or_read_only_custom_sender_is_not_reported(
    tmp_path: Path, extra: str, body: str,
) -> None:
    assert not _found(tmp_path, _CUSTOM_SENDER.format(extra=extra, body=body), SENDER_RULE)


def test_a2a_016_a_class_that_is_not_a_push_sender_is_not_read(tmp_path: Path) -> None:
    source = _CUSTOM_SENDER.format(extra="", body="await self.client.post(config.url)").replace(
        "class Sender(PushNotificationSender):", "class Sender:")
    assert not _found(tmp_path, source, SENDER_RULE)


# ---------------------------------------------------------------------------
# AAK-A2A-017: a push config without credentials or over cleartext http
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("call", "problems"), [
    ("TaskPushNotificationConfig(url='https://c.example/hook')", "neither a token nor authentication"),
    ("TaskPushNotificationConfig(url='https://c.example/hook', token='')", "neither a token nor authentication"),
    ("TaskPushNotificationConfig(url='https://c.example/hook', authentication=None)",
     "neither a token nor authentication"),
    ("PushNotificationConfig(url='https://c.example/hook')", "neither a token nor authentication"),
    ("TaskPushNotificationConfig(url='http://10.0.0.5/hook', token=token)",
     "a cleartext http webhook URL (http://10.0.0.5/hook)"),
    ("TaskPushNotificationConfig(url='http://c.example/hook')",
     "neither a token nor authentication and a cleartext http webhook URL (http://c.example/hook)"),
    ("a2a.types.TaskPushNotificationConfig(url='https://c.example/hook')", "neither a token nor authentication"),
])
def test_a2a_017_a_config_without_credentials_or_over_http_is_reported(
    tmp_path: Path, call: str, problems: str,
) -> None:
    source = f"""\
        import a2a.types
        from a2a.types import PushNotificationConfig, TaskPushNotificationConfig

        def register(token):
            return {call}
        """
    found = _found(tmp_path, source, PUSH_CONFIG_RULE)
    name = call.split("(")[0].rsplit(".", 1)[-1]
    assert [f.evidence for f in found] == [f"{name} is registered with {problems}"]
    assert _lines(found) == [5]


@pytest.mark.parametrize("call", [
    "TaskPushNotificationConfig(url='https://c.example/hook', token=token)",
    "TaskPushNotificationConfig(url='https://c.example/hook', authentication=AuthenticationInfo(scheme='Bearer'))",
    "TaskPushNotificationConfig(url='http://localhost:9000/hook', token=token)",
    "TaskPushNotificationConfig(url='http://127.0.0.1:9000/hook', token=token)",
    "TaskPushNotificationConfig(url=webhook_url, token=token)",
    "TaskPushNotificationConfig(task_id='t', push_notification_config=PushNotificationConfig(url='https://c.example/h', token=token))",
    "TaskPushNotificationConfig(task_id='t')",
    "TaskPushNotificationConfig(**fields)",
])
def test_a2a_017_a_credentialed_https_or_unreadable_config_is_not_reported(tmp_path: Path, call: str) -> None:
    source = f"""\
        from a2a.types import AuthenticationInfo, PushNotificationConfig, TaskPushNotificationConfig

        def register(token, webhook_url, fields):
            return {call}
        """
    assert not _found(tmp_path, source, PUSH_CONFIG_RULE)


@pytest.mark.parametrize("assignment", [
    "config.token = token",
    "config.authentication.scheme = 'Bearer'",
    "config.authentication.CopyFrom(auth)",
    "self.config.token = token",
])
def test_a2a_017_a_credential_assigned_to_the_same_name_counts(tmp_path: Path, assignment: str) -> None:
    target = "self.config" if assignment.startswith("self.") else "config"
    source = f"""\
        from a2a.types import TaskPushNotificationConfig

        def register(self, token, auth):
            {target} = TaskPushNotificationConfig(url='https://c.example/hook')
            {assignment}
        """
    assert not _found(tmp_path, source, PUSH_CONFIG_RULE)


def test_a_file_that_does_not_parse_is_skipped(tmp_path: Path) -> None:
    (tmp_path / "broken.py").write_text("from a2a.client import create_client\ndef (:\n")
    assert a2a_code.scan(tmp_path) == ([], set())
