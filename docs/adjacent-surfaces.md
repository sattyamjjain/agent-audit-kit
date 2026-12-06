# Model files and the code that loads them

An agent project often ships more than its configs: model weights, fitted estimators and the Python that loads them. Those files are code when they are pickles, so AAK reads them next to the agent surfaces. Like every other rule, these read files only. Nothing is loaded, unpickled or downloaded.

## What is read

`model_artifacts` reads two things.

**Pickle-based model files** (AAK-MODEL-PICKLE-001, CRITICAL). It reads files named `*.pkl`, `*.pickle`, `*.pt`, `*.pth`, `*.bin`, `*.ckpt` and `*.joblib`. A PyTorch zip file is read through its `<folder>/data.pkl`, and an older PyTorch file is read as consecutive pickles. AAK walks the pickle opcodes with the standard library's opcode table and compares each import a pickle names (`GLOBAL`, `INST`, `STACK_GLOBAL`, including operands read back from the pickle's memo) with a short list of callables that run commands or code: `os.system` and the exec and spawn families, `subprocess`, `runpy`, `socket`, `builtins.eval`, `exec`, `compile`, `__import__` and `getattr`, `importlib.import_module`, `webbrowser.open`, `shutil.rmtree` and `pty.spawn`. Python 2 names are mapped the way the unpickler maps them. When a pickle computes an import instead of writing it as a string, that is reported too.

**Python code that loads models** (`.py` files):

- AAK-MODEL-LOAD-001 (HIGH) covers `torch.load` with `weights_only=False`, or with a `pickle_module` and no `weights_only`. A `torch.load` that sets nothing is reported where the project's torch may be below 2.6, the release that made `weights_only=True` the default. That version comes from the nearest `uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements*.txt` or `pyproject.toml` that names torch. The rule also covers `numpy.load(..., allow_pickle=True)`, `joblib.load` and `pandas.read_pickle` on a path the code does not fix.
- AAK-MODEL-REMOTE-CODE-001 (HIGH) covers any call given `trust_remote_code=True`, and any dict that sets it, such as `from_pretrained`, `pipeline`, `load_dataset`, sentence-transformers or vLLM. The evidence says whether `revision` pins a 40-character commit.

## What is not read

- Model files in formats other than pickle: safetensors (which holds no code), ONNX, Keras, TensorFlow. Compressed joblib files aren't read either.
- In a joblib file, anything after the first array, which joblib writes as raw bytes inside the stream.
- Zip members other than `<folder>/data.pkl`.
- A callable that is not on the list, even one that runs code itself.
- Notebooks (`.ipynb`), a loader assigned to another name before it is called, options passed through `**kwargs` or set from a variable, YAML training configs and `--trust-remote-code` launch flags.

## Limits

| Limit | Value | Past it |
|---|---|---|
| Model file size | 64 MiB | not read |
| Opcodes per file | 5,000,000 | reported as not read (`AAK-INTERNAL-SCANNER-FAIL`) unless a listed import was already found |
| Zip central directory | 4 MiB | reported as not read |
| `data.pkl` once decompressed | 64 MiB | reported as not read |
| Python file size | 512,000 bytes | not read |

A pickle that stores an object at a memo index no pickler writes, and a zip archive Python's `zipfile` cannot read, are reported as not read too. These checks sit next to dedicated model scanners and don't replace them. Use them to catch a model file or loader that shouldn't be in a pull request.

Each rule's page, with its limitations, is in the [rule index](rules/index.md).
