from nemoguardrails import LLMRails, RailsConfig

YAML = '''
models:
  - type: main
    engine: openai
    model: gpt-4o
'''

rails = LLMRails(RailsConfig.from_content(yaml_content=YAML))
