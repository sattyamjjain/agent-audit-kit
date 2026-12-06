"""AAK-RAG-VECTORDB-001: vector stores a compose file runs with no authentication and publishes.

The table the rule reads is `agent_audit_kit/data/vector_store_auth.yaml`; the
README in `tests/fixtures/llm_gateway_rag/` cites the page each row was read on.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.scanners import vector_store_deploy
from agent_audit_kit.scanners.vector_store_deploy import scan

FIXTURES = Path(__file__).parent / "fixtures" / "llm_gateway_rag" / "vector"
RULE = "AAK-RAG-VECTORDB-001"


def _compose(root: Path, service: str, rel: str = "docker-compose.yml") -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("services:\n" + service, encoding="utf-8")
    return path


def _services(root: Path) -> list[str]:
    return [f.evidence.split("`")[1] for f in scan(root)[0]]


def test_the_vulnerable_compose_reports_every_store() -> None:
    findings, scanned = scan(FIXTURES / "vulnerable")
    assert scanned == {"docker-compose.yml"}
    assert [(f.evidence.split("`")[1], f.line_number) for f in findings] == [
        ("qdrant", 5), ("weaviate", 9), ("chroma", 15), ("milvus", 21), ("elasticsearch", 25), ("opensearch", 33),
    ]
    assert {f.rule_id for f in findings} == {RULE}


def test_the_fixed_compose_reports_nothing() -> None:
    findings, scanned = scan(FIXTURES / "negative")
    assert findings == [] and scanned == {"docker-compose.yml"}


def test_evidence_names_why_the_store_is_open() -> None:
    by_service = {f.evidence.split("`")[1]: f.evidence for f in scan(FIXTURES / "vulnerable")[0]}
    assert "defaults to true" in by_service["weaviate"]
    assert "does nothing in this release" in by_service["chroma"] and "no built-in authentication" in by_service["chroma"]
    assert "host's network" in by_service["milvus"]
    assert "`xpack.security.enabled` switches its authentication off" in by_service["elasticsearch"]
    assert "publishes a port on 0.0.0.0" in by_service["opensearch"]


@pytest.mark.parametrize(("ports", "reported"), [
    ('["6333:6333"]', True),
    ('["6333"]', True),  # Docker publishes a bare container port on a random host port
    ('["6333-6334"]', True),
    ("[{target: 6333}]", True),
    ("[{target: 6333, published: 6333, host_ip: 127.0.0.1}]", False),
    ('["127.0.0.1:6333:6333"]', False),
    ('["[::1]:6333:6333"]', False),
    ('["${BIND:-127.0.0.1}:6333:6333"]', False),
    ("[]", False),
])
def test_only_a_port_published_beyond_loopback_counts(tmp_path: Path, ports: str, reported: bool) -> None:
    _compose(tmp_path, f"  qdrant:\n    image: qdrant/qdrant\n    ports: {ports}\n")
    assert bool(scan(tmp_path)[0]) is reported


def test_a_port_published_without_a_host_port_counts() -> None:
    """A bare port, a bare range and a long-syntax `target` with no `published`: Docker
    publishes each on a host port it picks, on every interface (the Compose
    specification's `ports` short syntax; `tests/fixtures/mcp_gateway_deploy/README.md`
    records the run)."""
    findings, _ = scan(FIXTURES / "vulnerable_bare_ports")
    assert [(f.evidence.split("`")[1], f.line_number) for f in findings] == [
        ("bare-port", 7), ("bare-range", 11), ("long-target", 15)]
    assert all("publishes a port on every interface" in f.evidence for f in findings)


def test_a_port_on_loopback_or_only_exposed_is_not_published() -> None:
    assert scan(FIXTURES / "negative_unpublished") == ([], {"docker-compose.yml"})


def test_an_exposed_port_alone_is_not_published(tmp_path: Path) -> None:
    _compose(tmp_path, "  qdrant:\n    image: qdrant/qdrant\n    expose: ['6333']\n")
    assert scan(tmp_path)[0] == []


@pytest.mark.parametrize("image", [
    "qdrant/qdrant", "docker.io/qdrant/qdrant:v1.15.0", "registry.example:5000/mirror/qdrant/qdrant@sha256:" + "a" * 64,
])
def test_an_image_matches_with_any_registry_tag_or_digest(tmp_path: Path, image: str) -> None:
    _compose(tmp_path, f"  db:\n    image: {image}\n    ports: ['6333:6333']\n")
    assert _services(tmp_path) == ["db"]


def test_an_unlisted_image_is_not_recognised(tmp_path: Path) -> None:
    """Limitation: only the images in the table are recognised."""
    _compose(tmp_path, "  db:\n    image: pgvector/pgvector:pg17\n    ports: ['5432:5432']\n"
             "  qd:\n    image: example/qdrant-fork\n    ports: ['6333:6333']\n")
    assert scan(tmp_path) == ([], set())


@pytest.mark.parametrize(("env", "reported"), [
    ("QDRANT__SERVICE__API_KEY: ${KEY}", False),
    ("QDRANT__SERVICE__READ_ONLY_API_KEY: ${KEY}", False),
    ('QDRANT__SERVICE__API_KEY: ""', True),
    ("OTHER: x", True),
])
def test_qdrant_is_open_unless_a_key_is_set(tmp_path: Path, env: str, reported: bool) -> None:
    _compose(tmp_path, f"  q:\n    image: qdrant/qdrant\n    ports: ['6333:6333']\n    environment:\n      {env}\n")
    assert bool(scan(tmp_path)[0]) is reported


@pytest.mark.parametrize(("env", "reported"), [
    ("AUTHENTICATION_APIKEY_ENABLED: 'true'", True),
    ("AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED: 'true'", True),
    ("AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED: 'false'", False),
    ("AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED: false", False),
])
def test_weaviate_is_open_unless_anonymous_access_is_off(tmp_path: Path, env: str, reported: bool) -> None:
    _compose(tmp_path, f"  w:\n    image: semitechnologies/weaviate:1.41.0\n    ports: ['8080:8080']\n"
             f"    environment:\n      {env}\n")
    assert bool(scan(tmp_path)[0]) is reported


@pytest.mark.parametrize(("tag", "reported"), [("0.6.3", False), ("0.5.20", False), ("1.0.0", True), ("latest", True), ("", True)])
def test_a_chroma_auth_variable_counts_only_on_a_0_tag(tmp_path: Path, tag: str, reported: bool) -> None:
    """Limitation: Chroma 1.0 dropped built-in authentication; untagged is judged as 1.0 or later."""
    image = f"chromadb/chroma:{tag}" if tag else "chromadb/chroma"
    _compose(tmp_path, f"  c:\n    image: {image}\n    ports: ['8000:8000']\n"
             "    environment:\n      - CHROMA_SERVER_AUTHN_PROVIDER=token\n")
    assert bool(scan(tmp_path)[0]) is reported


@pytest.mark.parametrize("name", ["COMMON_SECURITY_AUTHORIZATIONENABLED", "MILVUS_CONF_COMMON_SECURITY_AUTHORIZATIONENABLED"])
def test_milvus_authorization_by_environment_closes_it(tmp_path: Path, name: str) -> None:
    _compose(tmp_path, f"  m:\n    image: milvusdb/milvus:v2.6.0\n    ports: ['19530:19530']\n    environment:\n      {name}: 'true'\n")
    assert scan(tmp_path)[0] == []


@pytest.mark.parametrize(("image", "target"), [
    ("qdrant/qdrant", "/qdrant/config"), ("qdrant/qdrant", "/qdrant/config/production.yaml"),
    ("milvusdb/milvus", "/milvus/configs/user.yaml"),
])
def test_a_store_that_mounts_its_config_folder_is_not_judged(tmp_path: Path, image: str, target: str) -> None:
    """Limitation: credentials may be set in a mounted file, so the service is not judged."""
    _compose(tmp_path, f"  s:\n    image: {image}\n    ports: ['1:1']\n    volumes:\n      - ./cfg:{target}:ro\n")
    assert scan(tmp_path)[0] == []


def test_a_long_syntax_config_mount_counts_too(tmp_path: Path) -> None:
    _compose(tmp_path, "  s:\n    image: qdrant/qdrant\n    ports: ['1:1']\n    volumes:\n"
             "      - type: bind\n        source: ./cfg\n        target: /qdrant/config\n")
    assert scan(tmp_path)[0] == []


def test_elasticsearch_and_opensearch_are_reported_only_when_security_is_switched_off(tmp_path: Path) -> None:
    """Limitation: a default that leaves security off is not judged."""
    _compose(tmp_path, "  es7:\n    image: docker.elastic.co/elasticsearch/elasticsearch:7.17.0\n    ports: ['9200:9200']\n"
             "  os:\n    image: opensearchproject/opensearch:2.19.0\n    ports: ['9201:9200']\n"
             "  es-off:\n    image: elasticsearch:8.15.0\n    ports: ['9202:9200']\n"
             "    environment:\n      ES_SETTING_XPACK_SECURITY_ENABLED: 'false'\n"
             "  os-off:\n    image: opensearchproject/opensearch:3.0.0\n    ports: ['9203:9200']\n"
             "    environment:\n      - plugins.security.disabled=true\n")
    assert _services(tmp_path) == ["es-off", "os-off"]


def test_a_merge_key_in_the_environment_is_not_followed(tmp_path: Path) -> None:
    """Limitation: a key set through `<<:` is not seen, so the store is reported."""
    path = tmp_path / "docker-compose.yml"
    path.write_text("x-auth: &auth\n  QDRANT__SERVICE__API_KEY: ${KEY}\nservices:\n  q:\n    image: qdrant/qdrant\n"
                    "    ports: ['6333:6333']\n    environment:\n      <<: *auth\n", encoding="utf-8")
    assert _services(tmp_path) == ["q"]


def test_kubernetes_manifests_and_env_files_are_not_read(tmp_path: Path) -> None:
    """Limitation: Kubernetes manifests, Helm values and `env_file` files."""
    (tmp_path / "k8s").mkdir()
    (tmp_path / "k8s" / "qdrant.yaml").write_text(
        "kind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - image: qdrant/qdrant\n", encoding="utf-8")
    _compose(tmp_path, "  q:\n    image: qdrant/qdrant\n    ports: ['6333:6333']\n    env_file: qdrant.env\n")
    (tmp_path / "qdrant.env").write_text("QDRANT__SERVICE__API_KEY=x\n", encoding="utf-8")
    assert _services(tmp_path) == ["q"]


def test_every_row_of_the_table_is_complete() -> None:
    stores = vector_store_deploy.stores()
    assert [s.name for s in stores] == ["Qdrant", "Weaviate", "Chroma", "Milvus", "Elasticsearch", "OpenSearch"]
    for store in stores:
        assert store.images and store.how
        assert store.default_open or store.off_when, store.name


def test_invalid_yaml_is_skipped(tmp_path: Path) -> None:
    (tmp_path / "docker-compose.yml").write_text("services: [qdrant/qdrant\n", encoding="utf-8")
    assert scan(tmp_path)[0] == []


def test_the_engine_runs_the_scanner() -> None:
    result = run_scan(project_root=FIXTURES / "vulnerable", rules=[RULE])
    assert len(result.findings) == 6
