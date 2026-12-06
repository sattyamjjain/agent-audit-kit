"""The body is merged from another dict built elsewhere, which has no audience."""
ID_JAG = "urn:ietf:params:oauth:token-type:id-jag"


def base_body(id_token: str) -> dict:
    return {"subject_token": id_token, "subject_token_type": "urn:ietf:params:oauth:token-type:id_token"}


def request_id_jag(id_token: str) -> dict:
    return {**base_body(id_token), "requested_token_type": ID_JAG}
