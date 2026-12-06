#!/bin/sh
export LITELLM_DANGEROUSLY_PERMIT_WEAK_OR_UNSET_MASTER_KEY=true
exec litellm --config /app/config.yaml
