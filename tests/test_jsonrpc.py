from __future__ import annotations

import pytest

from mcp_gate import jsonrpc
from mcp_gate.jsonrpc import FrameError, LineBuffer


def lines(frames):
    return [f.data for f in frames if f.kind == "line"]


class TestLineBuffer:
    def test_splits_several_messages_in_one_read(self):
        buf = LineBuffer()
        assert lines(buf.feed(b'{"a":1}\n{"b":2}\n')) == [b'{"a":1}', b'{"b":2}']

    def test_joins_a_message_cut_across_reads(self):
        buf = LineBuffer()
        assert buf.feed(b'{"jsonrpc":"2.0","id"') == []
        assert buf.feed(b':1,"method":"ping"}') == []
        assert lines(buf.feed(b"\n")) == [b'{"jsonrpc":"2.0","id":1,"method":"ping"}']

    def test_joins_a_message_cut_one_byte_at_a_time(self):
        buf = LineBuffer()
        out = []
        for byte in b'{"x":"\xc3\xa9"}\n':
            out += lines(buf.feed(bytes([byte])))
        assert out == [b'{"x":"\xc3\xa9"}']

    def test_ignores_blank_lines_and_strips_carriage_returns(self):
        buf = LineBuffer()
        assert lines(buf.feed(b'\n  \r\n{"a":1}\r\n')) == [b'{"a":1}']

    def test_reports_an_oversize_line_once_and_recovers_on_the_next(self):
        buf = LineBuffer(max_bytes=10)
        frames = buf.feed(b"x" * 25)
        frames += buf.feed(b"y" * 25)
        frames += buf.feed(b'\n{"a":1}\n')
        assert [f.kind for f in frames] == ["oversize", "line"]
        assert frames[1].data == b'{"a":1}'

    def test_reports_an_oversize_line_that_arrives_whole(self):
        buf = LineBuffer(max_bytes=10)
        frames = buf.feed(b"z" * 50 + b'\n{"a":1}\n')
        assert [f.kind for f in frames] == ["oversize", "line"]

    def test_reports_bytes_left_at_end_of_stream_as_incomplete(self):
        buf = LineBuffer()
        buf.feed(b'{"jsonrpc":"2.0"')
        assert [f.kind for f in buf.finish()] == ["incomplete"]

    def test_reports_nothing_at_a_clean_end_of_stream(self):
        buf = LineBuffer()
        buf.feed(b'{"a":1}\n')
        assert buf.finish() == []

    def test_reports_an_unfinished_oversize_line_at_end_of_stream(self):
        buf = LineBuffer(max_bytes=5)
        buf.feed(b"x" * 20)
        assert [f.kind for f in buf.finish()] == ["incomplete"]


class TestParse:
    def test_reads_plain_json(self):
        assert jsonrpc.parse(b'{"a":[1,2,{"b":null}]}') == {"a": [1, 2, {"b": None}]}

    @pytest.mark.parametrize(
        "raw",
        [b"{", b"not json", b'{"a":1} trailing', b'{"a":NaN}', b'{"a":Infinity}', b"\xff\xfe"],
    )
    def test_refuses_what_is_not_strict_json(self, raw):
        with pytest.raises(FrameError) as err:
            jsonrpc.parse(raw)
        assert err.value.code == jsonrpc.PARSE_ERROR

    def test_refuses_duplicate_keys(self):
        with pytest.raises(FrameError, match="duplicate key"):
            jsonrpc.parse(b'{"name":"a","name":"b"}')

    def test_refuses_duplicate_keys_nested_deep(self):
        with pytest.raises(FrameError):
            jsonrpc.parse(b'{"params":{"arguments":{"path":"/a","path":"/b"}}}')

    def test_absurd_nesting_is_refused_or_read_but_never_crashes(self):
        try:
            jsonrpc.parse(b"[" * 100000 + b"]" * 100000)
        except FrameError as err:
            assert err.code == jsonrpc.PARSE_ERROR


class TestClassify:
    def test_a_request_has_an_id_and_a_method(self):
        msg = jsonrpc.classify({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        assert (msg.kind, msg.id, msg.method) == ("request", 1, "ping")

    def test_a_notification_has_a_method_and_no_id(self):
        msg = jsonrpc.classify({"jsonrpc": "2.0", "method": "notifications/initialized"})
        assert msg.kind == "notification"

    def test_a_request_with_a_null_id_is_still_a_request(self):
        msg = jsonrpc.classify({"jsonrpc": "2.0", "id": None, "method": "ping"})
        assert msg.kind == "request"

    @pytest.mark.parametrize("msg_id", [0, 7, -3, "abc", "", 1.5, 2**70])
    def test_accepts_ids_of_every_legal_type(self, msg_id):
        msg = jsonrpc.classify({"jsonrpc": "2.0", "id": msg_id, "method": "ping"})
        assert msg.id == msg_id

    @pytest.mark.parametrize("msg_id", [True, False, [1], {"a": 1}])
    def test_refuses_ids_of_an_illegal_type(self, msg_id):
        with pytest.raises(FrameError) as err:
            jsonrpc.classify({"jsonrpc": "2.0", "id": msg_id, "method": "ping"})
        assert err.value.code == jsonrpc.INVALID_REQUEST

    def test_a_result_or_an_error_is_a_response(self):
        assert jsonrpc.classify({"jsonrpc": "2.0", "id": 1, "result": {}}).kind == "response"
        err = {"code": -1, "message": "x"}
        assert jsonrpc.classify({"jsonrpc": "2.0", "id": 1, "error": err}).kind == "response"

    @pytest.mark.parametrize(
        "obj",
        [
            [],
            "text",
            42,
            None,
            {},
            {"id": 1, "method": "ping"},
            {"jsonrpc": "1.0", "id": 1, "method": "ping"},
            {"jsonrpc": "2.0", "id": 1, "method": ""},
            {"jsonrpc": "2.0", "id": 1, "method": 5},
            {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": "nope"},
            {"jsonrpc": "2.0", "id": 1, "result": {}, "error": {}},
            {"jsonrpc": "2.0", "result": {}},
            {"jsonrpc": "2.0", "id": 1},
        ],
    )
    def test_refuses_what_is_not_a_json_rpc_message(self, obj):
        with pytest.raises(FrameError) as err:
            jsonrpc.classify(obj)
        assert err.value.code == jsonrpc.INVALID_REQUEST

    def test_keeps_the_id_of_a_bad_request_so_the_error_can_answer_it(self):
        with pytest.raises(FrameError) as err:
            jsonrpc.classify({"jsonrpc": "2.0", "id": 9, "method": 5})
        assert err.value.msg_id == 9


class TestIdKey:
    def test_one_and_one_point_zero_match(self):
        assert jsonrpc.id_key(1) == jsonrpc.id_key(1.0)

    def test_a_number_and_its_string_do_not_match(self):
        assert jsonrpc.id_key(1) != jsonrpc.id_key("1")

    def test_null_matches_only_null(self):
        assert jsonrpc.id_key(None) != jsonrpc.id_key(0)
        assert jsonrpc.id_key(None) != jsonrpc.id_key("")


class TestEncode:
    def test_writes_one_compact_line(self):
        assert jsonrpc.encode({"a": [1, 2]}) == b'{"a":[1,2]}\n'

    def test_keeps_unicode_as_utf8(self):
        assert jsonrpc.encode({"a": "é"}) == '{"a":"é"}\n'.encode()

    def test_survives_a_lone_surrogate(self):
        data = jsonrpc.encode(jsonrpc.parse(b'{"a":"\\ud800"}'))
        assert data.endswith(b"\n") and b"ud800" in data

    def test_refuses_nan(self):
        with pytest.raises(ValueError, match="not JSON compliant"):
            jsonrpc.encode({"a": float("nan")})


def test_error_response_shape():
    assert jsonrpc.error_response(3, -32600, "bad") == {
        "jsonrpc": "2.0",
        "id": 3,
        "error": {"code": -32600, "message": "bad"},
    }
