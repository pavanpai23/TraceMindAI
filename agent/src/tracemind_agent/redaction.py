import re


SECRET_ASSIGNMENT = re.compile(
    r"""(?ix)
    ((?<![A-Za-z0-9])(?:password|passwd|pwd|secret(?:[_-]?(?:key|access[_-]?key))?|
    api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|
    private[_-]?key|aws[_-]?secret[_-]?access[_-]?key|connection[_-]?string|
    credential|token)(?![A-Za-z0-9])
    \s*[:=]\s*)
    (?:"([^"]*)"|'([^']*)'|([^\s,;]+))
    """
)
AUTH_ASSIGNMENT = re.compile(
    r"""(?ix)
    (\b(?:auth|authorization)\b\s*[:=]\s*)
    (?!(?:Bearer|Basic)\b)
    (?:"([^"]*)"|'([^']*)'|([^\s,;]+))
    """
)
BEARER_SECRET = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
BASIC_SECRET = re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]+")
URL_PASSWORD = re.compile(
    r"(?i)\b((?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis(?:s)?|amqps?)"
    r"://[^:/@\s]+:)"
    r"([^@/\s]+)(@)"
)


def redact_log_line(line):
    line = BEARER_SECRET.sub("Bearer [REDACTED]", line)
    line = BASIC_SECRET.sub("Basic [REDACTED]", line)
    line = URL_PASSWORD.sub(r"\1[REDACTED]\3", line)

    def replace_secret(
        match,
        prefix_group=1,
        double_quote_group=2,
        single_quote_group=3,
    ):
        quote = '"' if match.group(double_quote_group) is not None else (
            "'" if match.group(single_quote_group) is not None else ""
        )
        return f"{match.group(prefix_group)}{quote}[REDACTED]{quote}"

    line = AUTH_ASSIGNMENT.sub(replace_secret, line)
    return SECRET_ASSIGNMENT.sub(replace_secret, line)
