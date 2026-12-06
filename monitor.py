import json
import math
import random
import socket
import ssl
import threading
import time

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import certifi


# Two connections per server:
# one TCP connection and one SSL connection.
CONNECTIONS_PER_SERVER = 50

CONNECT_TIMEOUT = 10
READ_TIMEOUT = 5

# Close successful sessions after this duration,
# then reconnect after the configured delay.
SUCCESS_SESSION_SECONDS = 20

RETRY_MIN = 30
RETRY_MAX = 300
RETRY_JITTER = 5

# Maximum size of one newline-delimited JSON message.
MAX_MESSAGE_BYTES = 64 * 1024

SERVERS = {
    "Global": "prl.kryptex.network",
    "Europe": "prl-eu.kryptex.network",
    "North America": "prl-us.kryptex.network",
    "South America": "prl-br.kryptex.network",
    "Singapore": "prl-sg.kryptex.network",
    "Hong Kong": "prl-hk.kryptex.network",
    "Russia": "prl-ru.kryptex.network",
    "Middle East": "prl-ae.kryptex.network",
}

MODES = {
    "TCP": 7048,
    "SSL": 8048,
}

TOTAL_CONNECTIONS = (
    len(SERVERS) * CONNECTIONS_PER_SERVER
)

STOP = threading.Event()
LOCK = threading.Lock()
ACTIVE = set()

TLS_CONTEXT = ssl.create_default_context(
    cafile=certifi.where()
)


def log(message):
    with LOCK:
        timestamp = datetime.now().strftime("%H:%M:%S")
        print(f"[{timestamp}] {message}", flush=True)


class StratumProtocolError(Exception):
    """Invalid or oversized application message."""


class StratumMessageHandler:
    """
    Passive parser for newline-delimited Stratum JSON.

    This class does not send requests, authenticate,
    submit shares, or execute server-provided methods.
    """

    def __init__(self, label):
        self.label = label
        self.buffer = bytearray()

        self.messages_received = 0
        self.jobs_received = 0

        self.last_job_id = None
        self.difficulty = None

    @staticmethod
    def reject_nonstandard_number(value):
        raise ValueError(
            f"Invalid JSON numeric constant: {value}"
        )

    @staticmethod
    def display(value):
        # Escape control characters and limit log output.
        return json.dumps(
            value,
            ensure_ascii=True,
        )[:180]

    def feed(self, data):
        self.buffer.extend(data)

        while True:
            newline = self.buffer.find(b"\n")

            if newline == -1:
                if len(self.buffer) > MAX_MESSAGE_BYTES:
                    raise StratumProtocolError(
                        "Unterminated message exceeds size limit"
                    )
                return

            if newline > MAX_MESSAGE_BYTES:
                raise StratumProtocolError(
                    "Message exceeds size limit"
                )

            raw_message = bytes(
                self.buffer[:newline]
            ).strip()

            del self.buffer[:newline + 1]

            if not raw_message:
                continue

            try:
                message = json.loads(
                    raw_message.decode("utf-8"),
                    parse_constant=(
                        self.reject_nonstandard_number
                    ),
                )

            except (
                UnicodeDecodeError,
                ValueError,
                RecursionError,
            ) as error:
                raise StratumProtocolError(
                    "Invalid UTF-8 or JSON message"
                ) from error

            if not isinstance(message, dict):
                raise StratumProtocolError(
                    "Expected a JSON object"
                )

            self.messages_received += 1
            self.handle_message(message)

    def handle_message(self, message):
        method = message.get("method")

        if method is not None:
            if not isinstance(method, str):
                raise StratumProtocolError(
                    "Invalid method type"
                )

            params = message.get("params", [])

            if method == "mining.notify":
                self.handle_mining_notify(params)
                return

            if method == "mining.set_difficulty":
                self.handle_difficulty(params)
                return

            # Recognition only for an alternate job format.
            # This is not a complete implementation of that dialect.
            if method == "job" and isinstance(params, dict):
                self.jobs_received += 1
                self.last_job_id = params.get("job_id")

                log(
                    f"{self.label}: JOB NOTIFICATION "
                    f"id={self.display(self.last_job_id)}"
                )
                return

            # Unknown methods are never executed.
            # Server-directed reconnect requests are not followed.
            log(
                f"{self.label}: APPLICATION METHOD "
                f"name={self.display(method)} "
                f"(not executed)"
            )
            return

        if "result" in message or "error" in message:
            self.handle_response(message)
            return

        log(
            f"{self.label}: "
            "UNRECOGNIZED APPLICATION MESSAGE"
        )

    def handle_mining_notify(self, params):
        if (
            not isinstance(params, list)
            or not params
            or not isinstance(params[0], str)
        ):
            raise StratumProtocolError(
                "Invalid mining.notify parameters"
            )

        # Extract the job identifier only.
        # Remaining fields depend on the protocol dialect.
        self.last_job_id = params[0]
        self.jobs_received += 1

        log(
            f"{self.label}: STRATUM JOB "
            f"id={self.display(self.last_job_id)}"
        )

    def handle_difficulty(self, params):
        if (
            not isinstance(params, list)
            or len(params) != 1
        ):
            raise StratumProtocolError(
                "Invalid mining.set_difficulty parameters"
            )

        difficulty = params[0]

        if (
            isinstance(difficulty, bool)
            or not isinstance(difficulty, (int, float))
        ):
            raise StratumProtocolError(
                "Difficulty must be a positive number"
            )

        if (
            difficulty <= 0
            or (
                isinstance(difficulty, float)
                and not math.isfinite(difficulty)
            )
        ):
            raise StratumProtocolError(
                "Difficulty must be positive and finite"
            )

        self.difficulty = difficulty

        log(
            f"{self.label}: STRATUM DIFFICULTY "
            f"value={self.display(self.difficulty)}"
        )

    def handle_response(self, message):
        request_id = self.display(message.get("id"))
        error = message.get("error")

        if error is not None:
            log(
                f"{self.label}: STRATUM ERROR "
                f"id={request_id} "
                f"error={self.display(error)}"
            )
            return

        # Do not dump result contents:
        # they may contain session-related data.
        result_type = type(
            message.get("result")
        ).__name__

        log(
            f"{self.label}: STRATUM RESPONSE "
            f"id={request_id} "
            f"result_type={result_type}"
        )

    def finish(self):
        if self.buffer.strip():
            log(
                f"{self.label}: INCOMPLETE MESSAGE "
                f"discarded_bytes={len(self.buffer)}"
            )

        self.buffer.clear()

        if self.messages_received:
            log(
                f"{self.label}: APPLICATION SUMMARY "
                f"messages={self.messages_received} "
                f"jobs={self.jobs_received}"
            )


def monitor(
    connection_id,
    server_slot,
    region,
    host,
    mode,
    port,
):
    label = (
        f"#{connection_id:03d} "
        f"{region}/{mode} "
        f"slot={server_slot:02d}"
    )

    retry_delay = RETRY_MIN
    attempt = 0

    # Stagger initial connection attempts.
    if STOP.wait(random.uniform(0, 10)):
        return

    while not STOP.is_set():
        connection = None
        completed_session = False

        # Each connection gets an independent parser.
        protocol = StratumMessageHandler(label)

        attempt += 1

        try:
            log(
                f"{label}: CONNECTING "
                f"attempt={attempt}"
            )

            connection = socket.create_connection(
                (host, port),
                timeout=CONNECT_TIMEOUT,
            )

            connection.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_KEEPALIVE,
                1,
            )

            if mode == "SSL":
                connection = TLS_CONTEXT.wrap_socket(
                    connection,
                    server_hostname=host,
                )

            deadline = (
                time.monotonic()
                + SUCCESS_SESSION_SECONDS
            )

            with LOCK:
                ACTIVE.add(connection_id)

            log(f"{label}: CONNECTED")

            while not STOP.is_set():
                remaining = (
                    deadline - time.monotonic()
                )

                if remaining <= 0:
                    completed_session = True

                    log(
                        f"{label}: SESSION COMPLETE; "
                        "CLOSING FOR RECONNECT"
                    )
                    break

                connection.settimeout(
                    min(READ_TIMEOUT, remaining)
                )

                try:
                    data = connection.recv(4096)

                    if not data:
                        log(
                            f"{label}: CLOSED BY SERVER"
                        )
                        break

                    protocol.feed(data)

                except socket.timeout:
                    continue

        except StratumProtocolError as error:
            log(
                f"{label}: PROTOCOL ERROR — {error}"
            )

        except OSError as error:
            log(
                f"{label}: CONNECTION ERROR — {error}"
            )

        finally:
            with LOCK:
                ACTIVE.discard(connection_id)

            if connection is not None:
                try:
                    connection.close()
                except OSError:
                    pass

            protocol.finish()

        if STOP.is_set():
            break

        if completed_session:
            retry_delay = RETRY_MIN

        delay = (
            retry_delay
            + random.uniform(0, RETRY_JITTER)
        )

        log(
            f"{label}: RECONNECT IN {delay:.1f}s"
        )

        if STOP.wait(delay):
            break

        if not completed_session:
            retry_delay = min(
                retry_delay * 2,
                RETRY_MAX,
            )


def main():
    if not SERVERS:
        raise ValueError(
            "At least one server must be configured"
        )

    if CONNECTIONS_PER_SERVER < 1:
        raise ValueError(
            "CONNECTIONS_PER_SERVER must be positive"
        )

    STOP.clear()

    with LOCK:
        ACTIVE.clear()

    modes = list(MODES.items())
    tasks = []

    for region, host in SERVERS.items():
        for index in range(CONNECTIONS_PER_SERVER):
            mode, port = modes[
                index % len(modes)
            ]

            tasks.append(
                (
                    len(tasks) + 1,
                    index + 1,
                    region,
                    host,
                    mode,
                    port,
                )
            )

    print(
        f"Servers: {len(SERVERS)}\n"
        f"Connections per server: "
        f"{CONNECTIONS_PER_SERVER}\n"
        f"Total connection slots: "
        f"{TOTAL_CONNECTIONS}\n"
        f"Successful session duration: "
        f"{SUCCESS_SESSION_SECONDS}s\n"
        f"Maximum message size: "
        f"{MAX_MESSAGE_BYTES} bytes\n"
        "Application parser: enabled\n"
        "Mode: receive and parse only\n"
        "Login / subscription / mining: disabled\n"
        "Reconnect on success and failure: enabled\n"
        "Press Ctrl+C to stop.\n",
        flush=True,
    )

    with ThreadPoolExecutor(
        max_workers=TOTAL_CONNECTIONS
    ) as executor:
        futures = []

        try:
            for task in tasks:
                futures.append(
                    executor.submit(
                        monitor,
                        *task,
                    )
                )

            while not STOP.wait(10):
                with LOCK:
                    active_count = len(ACTIVE)

                log(
                    f"STATUS: {active_count}/"
                    f"{TOTAL_CONNECTIONS} connected"
                )

                if all(
                    future.done()
                    for future in futures
                ):
                    break

        except KeyboardInterrupt:
            log("Stopping...")

        finally:
            STOP.set()

        for future in futures:
            try:
                future.result()

            except Exception as error:
                log(
                    f"WORKER ERROR: {error}"
                )

    log("Stopped.")


if __name__ == "__main__":
    main()
