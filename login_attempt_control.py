"""
Login Attempt Control System
----------------------------
A small login system that blocks brute-force password guessing.

Rules (all configurable):
  * After MAX_ATTEMPTS wrong passwords the account is locked temporarily.
  * While locked, even the CORRECT password is refused.
  * Progressive lockout: each new lockout doubles the wait
    (30s -> 60s -> 120s ... up to a maximum), so repeat attackers slow down.
  * A successful login clears the failure history.

Security practices included:
  * Passwords are never stored - only a salted PBKDF2-HMAC-SHA256 hash.
  * hmac.compare_digest gives a constant-time comparison.
  * Unknown usernames behave exactly like real ones (same message, same
    attempt counter, same timing), so attackers cannot discover valid accounts.
  * Lock state is saved to disk, so restarting the program does not reset it.
  * Every event is written to an audit log (never the password).

Standard library only.

Usage:
    python login_attempt_control.py --demo      # automatic simulation (no waiting)
    python login_attempt_control.py             # interactive menu
    python login_attempt_control.py --max-attempts 5 --lockout 60
"""

import argparse
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

PBKDF2_ITERATIONS = 600_000
USERNAME_RE = re.compile(r"^[a-z0-9_.-]{3,30}$")


@dataclass
class LoginResult:
    status: str                 # "SUCCESS", "FAILED" or "LOCKED"
    message: str
    attempts_left: int = None
    retry_after: float = None   # seconds until the lock ends


def format_duration(seconds: float) -> str:
    seconds = max(0, int(round(seconds)))
    minutes, secs = divmod(seconds, 60)
    return f"{minutes}m {secs:02d}s" if minutes else f"{secs}s"


class LoginSystem:
    def __init__(self, data_file="users.json", log_file="login_audit.log",
                 max_attempts=3, base_lockout=30, max_lockout=900, clock=time.time):
        self.data_file = Path(data_file)
        self.log_file = Path(log_file)
        self.max_attempts = max_attempts
        self.base_lockout = base_lockout
        self.max_lockout = max_lockout
        self.clock = clock                      # replaceable so tests need not wait
        self.users = {}                         # username -> credential record
        self.state = {}                         # username -> {failed, locked_until, lock_count}
        # Dummy credential: lets us spend the same hashing time for unknown usernames
        self._dummy = self._make_record(secrets.token_hex(16))
        self._load()

    # ---------------- storage ----------------
    def _load(self):
        if not self.data_file.exists():
            return
        try:
            data = json.loads(self.data_file.read_text(encoding="utf-8"))
            self.users = data["users"]
            self.state = data["state"]
        except (json.JSONDecodeError, KeyError) as err:
            # Never silently start fresh: that would wipe active lockouts.
            raise RuntimeError(f"{self.data_file} is corrupt ({err}). Fix or delete it.") from err

    def _save(self):
        payload = json.dumps({"users": self.users, "state": self.state}, indent=2)
        tmp = self.data_file.with_suffix(".tmp")
        tmp.write_text(payload, encoding="utf-8")
        os.replace(tmp, self.data_file)         # atomic: no half-written file

    def _log(self, event: str, username: str, detail: str = ""):
        safe_name = re.sub(r"[^\w.\-@]", "?", username)[:50]   # blocks log injection
        stamp = datetime.fromtimestamp(self.clock()).strftime("%Y-%m-%d %H:%M:%S")
        with self.log_file.open("a", encoding="utf-8") as fh:
            fh.write(f"{stamp} | {event:<14} | {safe_name} | {detail}\n")

    # ---------------- hashing ----------------
    @staticmethod
    def _hash(password: str, salt: bytes, iterations: int) -> bytes:
        return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)

    def _make_record(self, password: str) -> dict:
        salt = os.urandom(16)
        return {"salt": salt.hex(), "iterations": PBKDF2_ITERATIONS,
                "hash": self._hash(password, salt, PBKDF2_ITERATIONS).hex()}

    def _check(self, record: dict, password: str) -> bool:
        candidate = self._hash(password, bytes.fromhex(record["salt"]), record["iterations"])
        return hmac.compare_digest(candidate, bytes.fromhex(record["hash"]))

    # ---------------- public API ----------------
    def register(self, username: str, password: str):
        username = username.strip().lower()
        if not USERNAME_RE.match(username):
            return False, "Username must be 3-30 characters: letters, digits, _ . -"
        if len(password) < 8 or not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
            return False, "Password needs 8+ characters with at least one letter and one digit."
        if username in self.users:
            return False, "That username is already taken."
        self.users[username] = self._make_record(password)
        self._save()
        self._log("REGISTER", username)
        return True, f"Account '{username}' created."

    def login(self, username: str, password: str) -> LoginResult:
        username = username.strip().lower()
        now = self.clock()
        st = self.state.get(username, {"failed": 0, "locked_until": 0, "lock_count": 0})

        # 1. Currently locked? Refuse WITHOUT even checking the password.
        if st["locked_until"] > now:
            wait = st["locked_until"] - now
            self._log("BLOCKED", username, f"locked for {format_duration(wait)} more")
            return LoginResult("LOCKED", f"Account temporarily locked. Try again in {format_duration(wait)}.",
                               retry_after=wait)

        # 2. Lock has expired -> give a fresh set of attempts (lock_count is kept)
        if st["locked_until"]:
            st["failed"], st["locked_until"] = 0, 0

        # 3. Verify password (dummy hash for unknown users keeps timing identical)
        record = self.users.get(username)
        ok = self._check(record or self._dummy, password) and record is not None

        if ok:
            self.state.pop(username, None)       # success clears all history
            self._save()
            self._log("LOGIN_OK", username)
            return LoginResult("SUCCESS", f"Welcome, {username}! Login successful.")

        # 4. Wrong password: count it
        st["failed"] += 1
        self._log("LOGIN_FAIL", username, f"attempt {st['failed']}/{self.max_attempts}")

        if st["failed"] >= self.max_attempts:
            st["lock_count"] += 1
            duration = min(self.base_lockout * 2 ** (st["lock_count"] - 1), self.max_lockout)
            st["locked_until"] = now + duration
            self.state[username] = st
            self._save()
            self._log("LOCKED", username, f"lockout #{st['lock_count']} for {format_duration(duration)}")
            return LoginResult("LOCKED",
                               f"Too many failed attempts. Account locked for {format_duration(duration)}.",
                               retry_after=duration)

        self.state[username] = st
        self._save()
        left = self.max_attempts - st["failed"]
        return LoginResult("FAILED", f"Invalid username or password. {left} attempt(s) left.",
                           attempts_left=left)

    def admin_unlock(self, username: str) -> bool:
        """Clear a lock (a real system would require administrator authentication)."""
        username = username.strip().lower()
        if self.state.pop(username, None) is None:
            return False
        self._save()
        self._log("ADMIN_UNLOCK", username)
        return True


# --------------------------------------------------------------------------
# Demo (uses a fake clock, so no real waiting)
# --------------------------------------------------------------------------
class FakeClock:
    def __init__(self):
        self.now = 1_700_000_000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def run_demo(max_attempts: int, base_lockout: int):
    clock = FakeClock()
    with tempfile.TemporaryDirectory() as tmp:
        system = LoginSystem(Path(tmp) / "users.json", Path(tmp) / "audit.log",
                             max_attempts=max_attempts, base_lockout=base_lockout, clock=clock)
        system.register("alice", "Secret#2026")
        print(f"DEMO: max {max_attempts} attempts, first lockout {base_lockout}s, doubling each time\n")

        def attempt(label, user, password):
            r = system.login(user, password)
            print(f"  [{r.status:<7}] {label:<38} -> {r.message}")

        print("Step 1 - attacker guesses wrong passwords")
        for guess in ["123456", "password", "qwerty"][:max_attempts]:
            attempt(f"alice / {guess}", "alice", guess)

        print("\nStep 2 - even the correct password is refused while locked")
        attempt("alice / Secret#2026 (correct)", "alice", "Secret#2026")

        print(f"\nStep 3 - wait {base_lockout + 1}s, attacker tries again")
        clock.advance(base_lockout + 1)
        for guess in ["letmein", "admin", "welcome"][:max_attempts]:
            attempt(f"alice / {guess}", "alice", guess)
        print(f"  (second lockout is longer: {base_lockout * 2}s)")

        print("\nStep 4 - unknown usernames behave identically (no account discovery)")
        attempt("ghost / anything", "ghost", "anything")

        print(f"\nStep 5 - after waiting, the real user logs in and history is cleared")
        clock.advance(base_lockout * 2 + 1)
        attempt("alice / Secret#2026 (correct)", "alice", "Secret#2026")

        print("\nAudit log:")
        for line in (Path(tmp) / "audit.log").read_text().splitlines():
            print("  " + line)


# --------------------------------------------------------------------------
# Interactive menu
# --------------------------------------------------------------------------
def interactive(system: LoginSystem):
    print("=== Login Attempt Control System ===")
    print(f"Rule: {system.max_attempts} wrong attempts -> locked {format_duration(system.base_lockout)} "
          f"(doubles each time, max {format_duration(system.max_lockout)})")
    while True:
        print("\n1) Register   2) Login   3) Admin unlock   4) Exit")
        choice = input("Choose: ").strip()
        if choice == "1":
            user = input("New username: ")
            pw = getpass.getpass("New password: ")
            print(system.register(user, pw)[1])
        elif choice == "2":
            user = input("Username: ")
            pw = getpass.getpass("Password: ")
            print(system.login(user, pw).message)
        elif choice == "3":
            user = input("Username to unlock: ")
            print("Account unlocked." if system.admin_unlock(user) else "No lock/failure record for that user.")
        elif choice == "4":
            print("Goodbye!")
            break
        else:
            print("Please choose 1-4.")


def main():
    parser = argparse.ArgumentParser(description="Login system with brute-force lockout.")
    parser.add_argument("--demo", action="store_true", help="run an automatic simulation")
    parser.add_argument("--max-attempts", type=int, default=3, help="failures before lockout (default 3)")
    parser.add_argument("--lockout", type=int, default=30, help="first lockout in seconds (default 30)")
    parser.add_argument("--max-lockout", type=int, default=900, help="longest lockout in seconds (default 900)")
    args = parser.parse_args()

    if args.max_attempts < 1 or args.lockout < 1:
        sys.exit("--max-attempts and --lockout must be at least 1.")
    if args.demo:
        run_demo(args.max_attempts, args.lockout)
    else:
        interactive(LoginSystem(max_attempts=args.max_attempts, base_lockout=args.lockout,
                                max_lockout=args.max_lockout))


if __name__ == "__main__":
    main()
