def request_id_jag(id_token: str) -> dict:
    return {"requested_token_type": "urn:ietf:params:oauth:token-type:id-jag", "subject_token": id_token}
