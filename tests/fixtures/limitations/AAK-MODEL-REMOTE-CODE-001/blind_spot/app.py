from transformers import AutoModelForCausalLM

# The option set from a variable is not read.
TRUST = True

model = AutoModelForCausalLM.from_pretrained("example-org/custom-model", trust_remote_code=TRUST)
