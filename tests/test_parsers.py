from cgsie.parsers import parse


def test_sshd_failed_password():
    ev = parse("<38>Dec  5 10:00:00 bastion sshd[123]: Failed password for invalid user admin from 203.0.113.5 port 4444 ssh2")
    assert ev["event.dataset"] == "linux.auth"
    assert ev["event.outcome"] == "failure"
    assert ev["user.name"] == "admin"
    assert ev["source.ip"] == "203.0.113.5"
    assert ev["source.port"] == 4444
    assert ev["host.name"] == "bastion"


def test_sudo_command():
    ev = parse("Dec  5 10:00:00 web01 sudo[9]:    bob : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls -la")
    assert ev["user.name"] == "bob" and ev["process.command_line"] == "/bin/ls -la"


def test_rfc5424_with_structured_data():
    ev = parse('<165>1 2026-12-05T10:00:00Z host1 app 42 ID47 [ex@1 env="prod"] hello world')
    assert ev["host.name"] == "host1" and ev["labels.env"] == "prod" and ev["message"] == "hello world"
    assert ev["@timestamp"] == 1796464800.0


def test_cef():
    ev = parse("CEF:0|Acme|FW|1.0|100|Blocked|7|src=10.0.0.1 dst=1.2.3.4 dpt=443 msg=bad thing happened")
    assert ev["source.ip"] == "10.0.0.1" and ev["destination.port"] == 443
    assert ev["event.severity"] == 7 and ev["message"] == "bad thing happened"


def test_leef():
    ev = parse("LEEF:1.0|IBM|QRadar|1.0|Login|src=10.1.1.1\tusrName=joe")
    assert ev["source.ip"] == "10.1.1.1" and ev["event.action"] == "Login"


def test_access_log_with_spaces_in_url():
    ev = parse('1.2.3.4 - - [05/Dec/2026:10:00:00 +0000] "GET /a?id=1\' UNION SELECT x HTTP/1.1" 403 12 "-" "sqlmap"')
    assert ev["source.ip"] == "1.2.3.4" and "UNION SELECT" in ev["url.original"]
    assert ev["http.response.status_code"] == 403 and ev["event.outcome"] == "failure"


def test_json_nested_and_aliases():
    ev = parse('{"timestamp": "2026-12-05T10:00:00Z", "src_ip": "10.0.0.9", "user": {"name": "x"}, "msg": "hi"}')
    assert ev["source.ip"] == "10.0.0.9" and ev["user.name"] == "x" and ev["message"] == "hi"


def test_kv_and_fallback():
    ev = parse('action=allow src=10.0.0.1 user="Jane Doe"')
    assert ev["user.name"] == "Jane Doe" and ev["source.ip"] == "10.0.0.1"
    ev = parse("just some text")
    assert ev["event.dataset"] == "generic" and ev["message"] == "just some text"


def test_declarative_windows_spec_loaded(siem):
    ev = parse("EventID=4625 An account failed to log on. Account Name: bob Source Network Address: 10.1.1.9")
    assert ev["event.dataset"] == "windows.security" and ev["user.name"] == "bob"


def test_invalid_ip_dropped():
    ev = parse({"source.ip": "not-an-ip", "message": "x"})
    assert "source.ip" not in ev
