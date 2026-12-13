---
date: 2026-11-28
decided_by: Sattyam Jain (owner)
recorded_by: sattyamjjain
area: advisory-feeds
status: accepted
source: work order of 28 Nov 2026; PR #1294
---
The lane also admits model and runtime names (`MODEL_LANE_TOKENS`: qwen, tts, gradio, llama, vllm, ...), kept as a separate tuple so each decision names the list that admitted it, and typosquats of agent-host dependencies: a token that starts with an agent token of five or more letters and is within two edits of a known dependency (agentkpalive from agentkeepalive). Generic audio-model names from the same batch (waveferry, toneharbor) stay out.

Why: the 27 Nov malware (qwen-tts-*, agentkpalive, vk-mlp-agent) matched no agent token, so a fresh install scanned it clean.
