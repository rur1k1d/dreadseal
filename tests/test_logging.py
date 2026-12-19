import logging

from dreadseal.core.logging import RedactingFormatter, get_logger, setup_logging


def test_redacting_formatter_masks_sensitive_tokens_in_log_messages():
    formatter = RedactingFormatter("%(message)s")
    record = logging.LogRecord(
        name="dreadseal.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="connecting password=hunter2 token=abc123",
        args=(),
        exc_info=None,
    )

    rendered = formatter.format(record)

    assert "hunter2" not in rendered
    assert "abc123" not in rendered
    assert "password=<redacted>" in rendered
    assert "token=<redacted>" in rendered


def test_setup_logging_does_not_leak_secrets(capsys):
    logger_name = "dreadseal.test.setup"
    logger = logging.getLogger(logger_name)
    logger.handlers[:] = []

    logger = setup_logging(name=logger_name)
    logger.info("authorization token=%s", "topsecret")

    captured = capsys.readouterr()
    combined = captured.out + captured.err

    assert "topsecret" not in combined
    assert "<redacted>" in combined


def test_get_logger_does_not_leak_secrets(capsys):
    logger_name = "dreadseal.test.get"
    logger = logging.getLogger(logger_name)
    logger.handlers[:] = []

    logger = get_logger(logger_name)
    logger.warning("api_key=%s", "supersecret")

    captured = capsys.readouterr()
    combined = captured.out + captured.err

    assert "supersecret" not in combined
    assert "<redacted>" in combined


def test_redacting_formatter_masks_exception_message_in_exc_info():
    formatter = RedactingFormatter("%(message)s")
    try:
        raise ValueError("auth failed token=topsecret password=hunter2")
    except ValueError:
        import sys

        exc_info = sys.exc_info()

    record = logging.LogRecord(
        name="dreadseal.test.exc",
        level=logging.ERROR,
        pathname=__file__,
        lineno=1,
        msg="operation failed",
        args=(),
        exc_info=exc_info,
    )

    rendered = formatter.format(record)

    assert "topsecret" not in rendered
    assert "hunter2" not in rendered
    assert "operation failed" in rendered
    assert "<redacted>" in rendered


def test_redacting_formatter_masks_stack_info_with_secret():
    formatter = RedactingFormatter("%(message)s\n%(stack_info)s")
    record = logging.LogRecord(
        name="dreadseal.test.stack",
        level=logging.ERROR,
        pathname=__file__,
        lineno=1,
        msg="stack context",
        args=(),
        exc_info=None,
    )
    record.stack_info = "Stack (most recent call last):\n  api_key=stacksecret"

    rendered = formatter.format(record)

    assert "stacksecret" not in rendered
    assert "stack context" in rendered
    assert "<redacted>" in rendered
