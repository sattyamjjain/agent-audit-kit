from transformers import AutoModelForCausalLM

model = AutoModelForCausalLM.from_pretrained("example-org/custom-model", trust_remote_code=True)
