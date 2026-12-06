# Adjacent surfaces: models, gateways, vector stores, templates, guardrails and memory

An agent project ships more than its agent configs. The model files it loads, the LLM gateway its traffic goes through, the vector store it retrieves from, its prompt templates, its guardrail configuration and the memory files its agent reads back all decide what the agent does. AAK reads these next to the agent surfaces. Like every other rule, these read files only: nothing is loaded, started, unpickled or downloaded.

## Model files and the code that loads them

Model weights and fitted estimators are code when they are pickles, and so is the Python that loads them.

### What is read

`model_artifacts` reads two things.

**Pickle-based model files** (AAK-MODEL-PICKLE-001, CRITICAL). It reads files named `*.pkl`, `*.pickle`, `*.pt`, `*.pth`, `*.bin`, `*.ckpt` and `*.joblib`. A PyTorch zip file is read through its `<folder>/data.pkl`, and an older PyTorch file is read as consecutive pickles. AAK walks the pickle opcodes with the standard library's opcode table and compares each import a pickle names (`GLOBAL`, `INST`, `STACK_GLOBAL`, including operands read back from the pickle's memo) with a short list of callables that run commands or code: `os.system` and the exec and spawn families, `subprocess`, `runpy`, `socket`, `builtins.eval`, `exec`, `compile`, `__import__` and `getattr`, `importlib.import_module`, `webbrowser.open`, `shutil.rmtree` and `pty.spawn`. Python 2 names are mapped the way the unpickler maps them. When a pickle computes an import instead of writing it as a string, that is reported too.

**Python code that loads models** (`.py` files):

- AAK-MODEL-LOAD-001 (HIGH) covers `torch.load` with `weights_only=False`, or with a `pickle_module` and no `weights_only`. A `torch.load` that sets nothing is reported where the project's torch may be below 2.6, the release that made `weights_only=True` the default. That version comes from the nearest `uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements*.txt` or `pyproject.toml` that names torch. The rule also covers `numpy.load(..., allow_pickle=True)`, `joblib.load` and `pandas.read_pickle` on a path the code does not fix.
- AAK-MODEL-REMOTE-CODE-001 (HIGH) covers any call given `trust_remote_code=True`, and any dict that sets it, such as `from_pretrained`, `pipeline`, `load_dataset`, sentence-transformers or vLLM. The evidence says whether `revision` pins a 40-character commit.

### What is not read

- Model files in formats other than pickle: safetensors (which holds no code), ONNX, Keras, TensorFlow. Compressed joblib files aren't read either.
- In a joblib file, anything after the first array, which joblib writes as raw bytes inside the stream.
- Zip members other than `<folder>/data.pkl`.
- A callable that is not on the list, even one that runs code itself.
- Notebooks (`.ipynb`), a loader assigned to another name before it is called, options passed through `**kwargs` or set from a variable, YAML training configs and `--trust-remote-code` launch flags.

## LLM gateways

`llm_gateway_config` reads two gateways' files.

**The LiteLLM proxy's `config.yaml`**: any YAML file whose first document has a `model_list` list beside a `general_settings` or `litellm_settings` mapping.

- AAK-LLMGW-001 (HIGH) covers a credential written into the config instead of read from the environment: `general_settings.master_key`, a `general_settings.database_url` with a password in it, and each model's `litellm_params.api_key` and `aws_secret_access_key`. LiteLLM reads any value written `os.environ/NAME` from the environment, so that form, `${NAME}` and `{{ ... }}` are not reported. A model key shorter than 8 characters, or a placeholder word such as `none`, `EMPTY` or `sk-no-key-required`, is taken as no key, since a local backend that needs none is given one.
- AAK-LLMGW-002 (HIGH) covers the opt-out from the check LiteLLM 1.104.0 and later run on the master key at start-up: `general_settings.dangerously_permit_weak_or_unset_master_key` set to the YAML boolean `true`, or `LITELLM_DANGEROUSLY_PERMIT_WEAK_OR_UNSET_MASTER_KEY=true` in a compose service's `environment` or a Kubernetes container's `env` list. Those are the only values LiteLLM reads as on.
- AAK-LLMGW-003 (MEDIUM) covers `general_settings.use_x_forwarded_for: true` beside an `allowed_ips` list. LiteLLM then compares the whole `X-Forwarded-For` header, which the client writes, with the allow-list.

**Kong's `ai-proxy` and `ai-proxy-advanced` plugins**, in a declarative `kong.yml` or a `KongPlugin` resource: AAK-LLMGW-001 also covers a literal `auth.header_value` or `auth.param_value` (under `config.auth`, `config.targets[].auth` or `config.embeddings.auth`). A `{vault://...}` reference and decK's `${{ env "..." }}` placeholder are not literals.

Not read: a LiteLLM config with a `model_list` alone, other LiteLLM provider fields (`vertex_credentials`, `azure_ad_token`), its top-level `environment_variables` block, the opt-out variable set in a `.env` file, a Dockerfile or a shell script, and whether a reverse proxy in front of LiteLLM overwrites `X-Forwarded-For`. Portkey's configs live in its dashboard or travel with each request, so there is no file to read. Other gateways are not read.

## Vector stores

`vector_store_deploy` reads compose files (YAML with a `services` key) for AAK-RAG-VECTORDB-001 (HIGH): a vector store whose environment leaves authentication off, on a port published beyond loopback or on the host's network. The stores and the variables that decide it are a data table, `agent_audit_kit/data/vector_store_auth.yaml`:

| Store | Images | Reported when |
|---|---|---|
| Qdrant | `qdrant/qdrant` | neither `QDRANT__SERVICE__API_KEY` nor `QDRANT__SERVICE__READ_ONLY_API_KEY` is set |
| Weaviate | `semitechnologies/weaviate` (any registry) | `AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED` is not `false`; it defaults to `true`, even with API keys on beside it |
| Chroma | `chromadb/chroma` | always from 1.0, which has no built-in authentication; before 1.0, unless `CHROMA_SERVER_AUTHN_PROVIDER` is set. An untagged or `latest` image is judged as 1.0 or later |
| Milvus | `milvusdb/milvus` | `COMMON_SECURITY_AUTHORIZATIONENABLED` (or its `MILVUS_CONF_` form) is not `true` |
| Elasticsearch | `elasticsearch` (any registry) | `xpack.security.enabled` or `ES_SETTING_XPACK_SECURITY_ENABLED` is `false` |
| OpenSearch | `opensearchproject/opensearch` | `DISABLE_SECURITY_PLUGIN` or `plugins.security.disabled` is `true` |

A port entry that names only the container port counts as published, since Docker publishes it on a random host port on every interface; `127.0.0.1:`, `[::1]:` and a `${VAR:-127.0.0.1}` default do not. A service that mounts a volume at the store's config folder (`/qdrant/config`, `/milvus/configs`) may set its credentials in a file there, so it is not judged.

Not read: Kubernetes manifests, Helm values, `env_file` files, a YAML merge key (`<<:`) in a service's environment, and images outside the table. Elasticsearch and OpenSearch are not judged by a release's default.

## Prompt templates

`langchain_prompt_loader` reads Python files that import a LangChain prompt-template class or module. AAK-PROMPT-TEMPLATE-001 (HIGH) covers a template rendered as Jinja2 (`template_format="jinja2"` on `PromptTemplate`, its `from_template` or `from_file`, `ChatPromptTemplate.from_template` or `from_messages`, or a message template's `from_template`) whose text comes from a parameter of the enclosing function, a request, the command line, the environment, `input()`, or a file at a path taken from one of those. LangChain renders Jinja2 in a sandbox that its own documentation calls best effort, and says never to accept a Jinja2 template from an untrusted source.

The template is followed through up to three assignments in its function and at module level, and through concatenation, f-strings, `str`, `Path` and `os.path.join`. Not followed: a template passed through another function first, an attribute such as `self.template`, an enclosing function's variable, and a `template_format` set from a variable. A template read from a file at a path the code fixes is part of the project and not reported. `FewShotPromptTemplate` is not read.

## Guardrails

`guardrail_config` reads NeMo Guardrails configurations for AAK-GUARDRAIL-001 (LOW): a `config.yml` or `config.yaml` whose `models` list holds an entry with a `type` and an `engine`, and that lists no flow under `rails.input.flows` and none under `rails.output.flows`. NeMo Guardrails merges every YAML file of the folder and its subfolders into one configuration, so before reporting, the first 20 of those other files are read for a rail list too. A configuration that sets `colang_version` to 2.x and lists no rail is not judged, because Colang 2 can activate rails in its `.co` files.

Not read: models named only in a YAML file of another name, a configuration built in code (`RailsConfig.from_content`), and whether a Colang file or the built-in library defines a listed flow.

## Memory banks

Some agents keep a memory bank: Markdown files the agent writes as it works and reads back at the start of every task. AAK reads Cline's (`memory-bank/**/*.md`) and Kilo Code's (`.kilo/rules/memory-bank/**/*.md`, and the older `.kilocode/rules/memory-bank/**/*.md`) with the instruction-file rules, AAK-AGENT-001 to AAK-AGENT-006, since a directive planted there is read as an instruction. No new rule reads them. The HIGH and CRITICAL instruction-file rules report but fail no build until their precision on instruction files is published (`benchmarks/false_positive/RESULTS.md`), and memory-bank files fall under the same hold. Claude Code's auto memory, which lives in the user's home directory, is not read yet.

## Limits

| Limit | Value | Past it |
|---|---|---|
| Model file size | 64 MiB | not read |
| Opcodes per file | 5,000,000 | reported as not read (`AAK-INTERNAL-SCANNER-FAIL`) unless a listed import was already found |
| Zip central directory | 4 MiB | reported as not read |
| `data.pkl` once decompressed | 64 MiB | reported as not read |
| Python file size | 512,000 bytes | not read |
| YAML file size (gateways, compose files, guardrails, memory banks) | 1,000,000 bytes | not read |
| Other YAML files read beside a guardrail configuration | 20 | the rest are not read, so a rail listed only there does not count |
| Assignments a prompt template is followed through | 3 | not followed |

A pickle that stores an object at a memo index no pickler writes, and a zip archive Python's `zipfile` cannot read, are reported as not read too. These checks sit next to dedicated model scanners, gateway and database hardening guides, and don't replace them. Use them to catch a file that shouldn't be in a pull request.

Each rule's page, with its limitations, is in the [rule index](rules/index.md).
