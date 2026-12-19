from dreadseal.core.redact import REDACTED, redact_mapping, redact_string, redact_value


def test_redact_mapping_masks_sensitive_keys():
    data = {
        "username": "alice",
        "password": "s3cr3t",
        "api_token": "tok",
        "nested": {"ntlm_hash": "abcd", "ok": "yes"},
    }
    redacted = redact_mapping(data)
    assert redacted["username"] == "alice"
    assert redacted["password"] == REDACTED
    assert redacted["api_token"] == REDACTED
    assert redacted["nested"]["ntlm_hash"] == REDACTED
    assert redacted["nested"]["ok"] == "yes"


def test_redact_string_masks_inline_secret_patterns():
    text = "password=hunter2 token: abcdef ccache=/tmp/a.ccache"
    out = redact_string(text)
    assert "hunter2" not in out
    assert "abcdef" not in out
    assert "/tmp/a.ccache" not in out
    assert REDACTED in out


def test_redact_value_handles_lists_and_tuples():
    value = [{"secret": "x"}, ("token=y", "safe")]
    out = redact_value(value)
    assert out[0]["secret"] == REDACTED
    assert "token=y" not in str(out)


def test_redact_mapping_does_not_redact_substring_tokens():
    data = {"monkey": "safe", "keyboard": "safe", "username": "alice"}

    redacted = redact_mapping(data)

    assert redacted == data


def test_redact_string_masks_bearer_and_inline_key_patterns():
    text = "Authorization: Bearer abc123XYZ and api_key: supertopsecret"

    redacted = redact_string(text)

    assert "abc123XYZ" not in redacted
    assert "supertopsecret" not in redacted
    assert REDACTED in redacted


def test_redact_value_masks_nested_json_structures_recursively():
    data = {
        "outer": {
            "api_token": "topsecret",
            "items": [
                {"password": "hunter2", "safe": "keep"},
                {"nested": {"client_secret": "abc"}},
            ],
        }
    }

    redacted = redact_value(data)

    assert redacted["outer"]["api_token"] == REDACTED
    assert redacted["outer"]["items"][0]["password"] == REDACTED
    assert redacted["outer"]["items"][0]["safe"] == "keep"
    assert redacted["outer"]["items"][1]["nested"]["client_secret"] == REDACTED


def test_redact_mapping_masks_camel_case_sensitive_keys():
    data = {
        "ntlmHash": "aabbcc001122",
        "passwordHash": "pwhash-value",
        "authToken": "tok-secret",
        "apiKey": "key-secret",
        "accessToken": "access-secret",
        "username": "alice",
        "monkey": "safe",
        "keyboard": "safe",
    }

    redacted = redact_mapping(data)

    assert redacted["ntlmHash"] == REDACTED
    assert redacted["passwordHash"] == REDACTED
    assert redacted["authToken"] == REDACTED
    assert redacted["apiKey"] == REDACTED
    assert redacted["accessToken"] == REDACTED
    assert redacted["username"] == "alice"
    assert redacted["monkey"] == "safe"
    assert redacted["keyboard"] == "safe"


def test_redact_string_masks_camel_case_inline_forms():
    text = "ntlmHash: aabbcc001122 authToken=secret-token"

    redacted = redact_string(text)

    assert "aabbcc001122" not in redacted
    assert "secret-token" not in redacted
    assert "ntlmHash" in redacted
    assert "authToken" in redacted
    assert REDACTED in redacted
