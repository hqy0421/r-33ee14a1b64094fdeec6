"""HTTP contract for intake, assessment, proof issuance, and replay."""

import argparse
import json
import sqlite3
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .catalog import Catalog, Conflict, KINDS, Missing, encode
from .proof import Proofs
from .trust import ScopeLimit


MAX_BODY = 64 * 1024


class RequestTooLarge(Exception):
    pass


def decode_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def invalid_constant(value):
    raise ValueError(f"invalid JSON constant {value}")


class Handler(BaseHTTPRequestHandler):
    def payload(self):
        if self.headers.get_content_type() != "application/json":
            raise ValueError("Content-Type must be application/json")
        if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) != 1:
            raise ValueError("exactly one Content-Length is required")
        length = int(self.headers["Content-Length"])
        if length < 1:
            raise ValueError("JSON request body is required")
        if length > MAX_BODY:
            raise RequestTooLarge()
        body = self.rfile.read(length)
        if len(body) != length:
            raise ValueError("incomplete request body")
        try:
            result = json.loads(body.decode("utf-8"), object_pairs_hook=decode_object,
                                parse_constant=invalid_constant)
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            raise ValueError("invalid JSON body") from exc
        if not isinstance(result, dict):
            raise ValueError("expected a JSON object")
        return result

    def respond(self, status, body):
        content = encode(body).encode("ascii")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def parts(self):
        parsed = urlsplit(self.path)
        if parsed.query or parsed.fragment:
            raise ValueError("route does not accept query parameters or fragments")
        return parsed.path.removeprefix("/").split("/")

    def read_route(self, parts):
        if parts == ["health"]:
            return {"status": "ok"}
        if len(parts) == 2 and parts[0] in KINDS:
            return self.server.catalog.get(*parts)
        if len(parts) == 2 and parts[0] == "proofs":
            return self.server.proofs.get(parts[1])
        if len(parts) == 3 and parts[0] == "proofs" and parts[2] == "verify":
            return self.server.proofs.verify(parts[1])
        raise Missing("route")

    def write_route(self, parts):
        if len(parts) == 1 and parts[0] in KINDS:
            return HTTPStatus.CREATED, self.server.catalog.add(parts[0], self.payload())
        if parts == ["assessments", "preview"]:
            return HTTPStatus.OK, self.server.proofs.preview(self.payload())
        if parts == ["proofs"]:
            return HTTPStatus.CREATED, self.server.proofs.issue(self.payload())
        raise Missing("route")

    def dispatch(self, write):
        try:
            parts = self.parts()
            if write:
                status, body = self.write_route(parts)
            else:
                status, body = HTTPStatus.OK, self.read_route(parts)
        except RequestTooLarge:
            status, body = HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "request too large"}
        except ValueError as exc:
            status, body = HTTPStatus.BAD_REQUEST, {"error": str(exc)}
        except Missing as exc:
            status, body = HTTPStatus.NOT_FOUND, {"error": str(exc)}
        except Conflict as exc:
            status, body = HTTPStatus.CONFLICT, {"error": str(exc)}
        except ScopeLimit as exc:
            status, body = HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(exc)}
        except sqlite3.OperationalError as exc:
            self.log_error("SQLite operation failed: %s", exc)
            status, body = HTTPStatus.SERVICE_UNAVAILABLE, {"error": "catalog temporarily unavailable"}
        self.respond(status, body)

    def do_GET(self):
        self.dispatch(write=False)

    def do_POST(self):
        self.dispatch(write=True)


class Server(ThreadingHTTPServer):
    def __init__(self, address, path):
        self.catalog = Catalog(path)
        self.proofs = Proofs(self.catalog)
        super().__init__(address, Handler)


def main():
    parser = argparse.ArgumentParser(description="Run the MeasureAccord evidence service.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--db", default="measureaccord.sqlite")
    args = parser.parse_args()
    with Server((args.host, args.port), args.db) as server:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
