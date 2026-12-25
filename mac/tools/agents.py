#!/usr/bin/env python3
"""Checks what agents get from a protected store: the command and MCP servers that keep running while the
installed app locks, unlocks, crashes (as when the Mac loses power), and starts again. Works on a sample
store in /tmp, behind other windows, prints AGENTS lines, and exits with 1 on a failure.
APP_NAME="OpenBoard Dev" tools/agents.py uses the app from build.sh --dev."""

import json
import os
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

APP = Path.home() / "Applications" / f"{os.environ.get('APP_NAME', 'OpenBoard')}.app"
COMMAND = APP / "Contents/Helpers/openboard"
LOCKED = "OpenBoard is locked. Unlock it in the app, then try again."
SECRET = "Words only the agents check writes"
TIMEOUT = 5  # seconds an agent may wait for an answer
failures = 0


def check(passed: bool, what: str, detail: object = "") -> None:
    global failures
    failures += not passed
    print(f"AGENTS {'ok' if passed else 'FAIL'} {what}" + ("" if passed else f": {str(detail)[:300]}"), flush=True)


class App:
    """The app on the sample store, told what to do through files (Testing/LockRemote.swift)."""

    def __init__(self, work: Path) -> None:
        self.folder, self.store = work, work / "store.sqlite"
        env = {"APP_STORE": self.store, "APP_SEED": 1, "APP_LOCK_REMOTE": work}
        options = [part for name, value in env.items() for part in ("--env", f"{name}={value}")]
        subprocess.run(["open", "-g", "-n", *options, APP, "--args", "-AppleLanguages", "(en)"], check=True)
        self.pid = int(self._answer())

    def tell(self, command: str) -> None:
        draft = self.folder / "command.draft"
        draft.write_text(command)
        draft.rename(self.folder / "command")
        answer = self._answer()
        if answer != "ok":
            raise RuntimeError(f"the app couldn't {command}: {answer}")

    def lock(self) -> None:
        """The window locks at once; the data closes a moment later, once the fields are saved."""
        self.tell("lock")
        started = time.monotonic()
        while cli(self.store, "projects").returncode == 0 and time.monotonic() - started < TIMEOUT:
            pass
        waited = time.monotonic() - started
        check(waited < 1, "the data closes within a second of locking", f"{waited:.1f} s")

    def quit(self) -> None:
        self.tell("quit")
        for _ in range(100):
            if subprocess.run(["ps", "-p", str(self.pid)], capture_output=True).returncode:
                return
            time.sleep(0.05)
        raise RuntimeError("the app doesn't quit")

    def crash(self) -> None:
        os.kill(self.pid, signal.SIGKILL)
        time.sleep(0.5)

    def _answer(self) -> str:
        file = self.folder / "answer"
        for _ in range(300):
            if file.exists():
                text = file.read_text()
                file.unlink()
                return text
            time.sleep(0.05)
        raise RuntimeError("the app doesn't answer")


class Agent:
    """An MCP server that stays open, as an agent keeps it."""

    def __init__(self, store: Path, command: Path = COMMAND) -> None:
        self.process = subprocess.Popen([command, "mcp", "--store", store], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.last = 0
        self.ask("initialize", {"protocolVersion": "2025-06-18", "clientInfo": {"name": "agents-check"}})

    def ask(self, method: str, params: dict) -> dict:
        self.last += 1
        message = {"jsonrpc": "2.0", "id": self.last, "method": method, "params": params}
        self.process.stdin.write(json.dumps(message).encode() + b"\n")
        self.process.stdin.flush()
        if not select.select([self.process.stdout], [], [], TIMEOUT)[0]:
            raise RuntimeError(f"no answer to {method} in {TIMEOUT} s")
        return json.loads(self.process.stdout.readline())["result"]

    def call(self, tool: str, **arguments: object) -> tuple[bool, str]:
        result = self.ask("tools/call", {"name": tool, "arguments": arguments})
        return not result["isError"], result["content"][0]["text"]

    def close(self) -> None:
        self.process.stdin.close()
        self.process.wait(TIMEOUT)


def cli(store: Path, *arguments: str, stdin: str = "") -> subprocess.CompletedProcess:
    return subprocess.run([COMMAND, *arguments, "--store", store], input=stdin, capture_output=True, text=True, timeout=TIMEOUT)


def prompts() -> bool:
    """Whether macOS is showing a password prompt."""
    return subprocess.run(["pgrep", "-x", "SecurityAgent"], capture_output=True).returncode == 0


def has_key(store: Path) -> bool:
    """Whether the key agents use is in the Keychain. Looks at the item's name only."""
    name = json.loads(Path(f"{store}.keys").read_text())["id"]
    found = ["security", "find-generic-password", "-s", "OpenBoard data (unlocked)", "-a", name]
    return subprocess.run(found, capture_output=True).returncode == 0


def refused(agent: Agent, store: Path, when: str) -> None:
    started = time.monotonic()
    for tool, arguments in [("list_projects", {}), ("create_task", {"project": "WEB", "title": "Refused"}), ("open_attachment", {"id": "WEB-1", "attachment_id": "x"})]:
        answer = agent.call(tool, **arguments)
        check(answer == (False, LOCKED), f"MCP {tool} is refused {when}", answer)
    check(bool(agent.ask("tools/list", {})["tools"]), f"MCP still lists its tools {when}")
    calls = json.dumps({"tool": "create_task", "args": {"project": "WEB", "title": "Refused"}})
    for arguments, stdin in [(["projects"], ""), (["add", "WEB", "Refused"], ""), (["export"], ""), (["batch"], calls), (["changes"], "")]:
        done = cli(store, *arguments, stdin=stdin)
        check((done.returncode, done.stdout, done.stderr.strip()) == (1, "", f"openboard: {LOCKED}"), f"openboard {arguments[0]} is refused {when}", done)
    check(time.monotonic() - started < TIMEOUT, f"and quickly {when}")


def works(agent: Agent, store: Path, when: str) -> None:
    ok, text = agent.call("create_task", project="WEB", title=f"Made {when}", notes=SECRET)
    check(ok, f"MCP writes {when}", text)
    done = cli(store, "search", f"Made {when}")
    check(done.returncode == 0 and f"Made {when}" in done.stdout, f"openboard reads it {when}", done)


def readable(work: Path) -> list[str]:
    return [str(file) for file in work.rglob("*") if file.is_file() and file.suffix != ".source" and SECRET.encode() in file.read_bytes()]


def attachments(app: App, agent: Agent) -> None:
    source = app.folder / "note.source"
    source.write_text(SECRET)
    ok, text = agent.call("add_attachment", id="WEB-1", path=str(source))
    check(ok, "MCP attaches a file", text)
    ok, text = agent.call("list_attachments", id="WEB-1")
    attached = json.loads(text)
    attached = (attached if isinstance(attached, list) else attached["attachments"])[0]
    check(attached["encrypted"] and attached["path"] is None, "the list says it is encrypted", attached)
    check(not readable(app.folder), "it is encrypted on the disk", readable(app.folder))
    ok, text = agent.call("open_attachment", id="WEB-1", attachment_id=attached["id"])
    copy = Path(json.loads(text)["path"]) if ok else Path("/none")
    check(ok and copy.read_text() == SECRET, "MCP opens it", text)
    export = app.folder / "all.openboard"
    done = cli(app.store, "export", str(export))
    check(done.returncode == 0 and SECRET.encode() not in export.read_bytes(), "openboard export writes an encrypted file", done)
    app.lock()
    # Agents are refused first, then the copy goes.
    started = time.monotonic()
    while copy.exists() and time.monotonic() - started < 1:
        time.sleep(0.02)
    check(not copy.exists(), "the opened copy goes when the app locks")


def after_an_update(app: App) -> None:
    """An MCP server the agent started before the app was updated: the same program, signed anew."""
    old = app.folder / "old" / "openboard"
    old.parent.mkdir()
    shutil.copy(APP / "Contents/MacOS/OpenBoard", old)
    subprocess.run(["codesign", "-f", "-s", "-", "-i", "openboard.old", old], check=True, capture_output=True)
    agent = Agent(app.store, old)
    ok, text = agent.call("list_projects")
    check(not ok and text != LOCKED and "restart" in text.lower(), "a server from before an update says to restart it", text)
    app.lock()
    check(agent.call("list_projects") == (False, LOCKED), "and that the app is locked when it is")
    app.tell("unlock")
    agent.close()


def run(work: Path) -> None:
    app = App(work)
    try:
        store = app.store
        agent = Agent(store)
        works(agent, store, "before protection")
        app.tell("protect")
        works(agent, store, "with protection on")
        attachments(app, agent)
        refused(agent, store, "while locked")
        check(not has_key(store), "no key is left while locked")
        app.tell("unlock")
        works(agent, store, "after unlocking")
        after_an_update(app)

        follower = subprocess.Popen([COMMAND, "changes", "--follow", "--store", store], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        time.sleep(1)
        check(follower.poll() is None, "changes --follow keeps running while unlocked")
        app.crash()
        check(has_key(store), "a crash leaves the key behind, as this check needs")
        refused(agent, store, "after a crash")
        check(LOCKED in follower.communicate(timeout=TIMEOUT)[1] and follower.returncode == 1, "changes --follow stops")

        app = App(work)
        check(not has_key(store), "the next start removes the key")
        refused(agent, store, "after starting again")
        app.tell("unlock")
        works(agent, store, "after starting again and unlocking")
        check("Refused" not in cli(store, "search", "Refused").stdout, "nothing refused was written")
        check(not readable(work), "nothing on the disk shows the data", readable(work))
        check(not prompts(), "no password prompt is open")
        agent.close()
    finally:
        app.quit()
    check(not has_key(app.store), "quitting removes the key")


if __name__ == "__main__":
    had_prompt = prompts()
    folder = Path(tempfile.mkdtemp(prefix="OpenBoard-agents.", dir="/private/tmp"))
    try:
        run(folder)
    except Exception as error:  # one line and a failed run, not a half-finished check
        check(False, "the check ran to its end", repr(error))
    finally:
        shutil.rmtree(folder)
    if had_prompt:
        print("AGENTS note: a password prompt was already open before the check")
    print(f"AGENTS done, {failures} failures")
    sys.exit(1 if failures else 0)
